use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::fs;
use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

use lesta_replay_decoder::{
    decrypt_and_decompress_with_limits, parse_binary_block_with_limits,
    read_replay_binary_section_with_limits, to_json_limited, BattleEventDecodeResult,
    BattleEventDecoder, DecodeError, DecodeLimits, DecoderEnvelope, DecoderIssue, DecoderProfile,
    DECODER_PROTOCOL_VERSION, DECODER_VERSION, REPLAY_PACKET_HEADER_SIZE,
};
use serde::Serialize;
use serde_json::{json, Map, Value};

mod analysis;

/// Avatar state packet: Avatar entity id at offset 0, `playerVehicleID` at offset 10.
const PACKET_AVATAR_STATE: u32 = 0x01;
const AVATAR_STATE_PLAYER_VEHICLE_OFFSET: usize = 10;

#[derive(Serialize)]
struct SummaryOutput<'a> {
    binary_sha256: &'a str,
    binary_size: usize,
    decompressed_size: usize,
    packet_count: usize,
    event_count: usize,
    packet_type_counts: &'a BTreeMap<u32, usize>,
    estimated_values: &'a BTreeMap<String, i32>,
    diagnostics: &'a BTreeMap<String, serde_json::Value>,
    owner_vehicle_id: Option<i32>,
    protocol_notes: &'a [String],
}

/// Events profile data serialized straight from the decode result: building an
/// intermediate `serde_json::Value` tree for hundreds of thousands of events of a
/// long battle costs gigabytes of memory.
#[derive(Serialize)]
struct EventsOutput<'a> {
    #[serde(flatten)]
    result: &'a BattleEventDecodeResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    packets: Option<Vec<RawPacketOutput>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol_context: Option<BinaryProtocolContext>,
}

#[derive(Debug, Serialize)]
struct RawPacketOutput {
    packet_index: usize,
    packet_type: u32,
    clock: f32,
    payload_hex: String,
}

/// Position of one packet inside the decompressed packet buffer.
#[derive(Debug, Clone)]
struct PacketRef {
    index: usize,
    packet_type: u32,
    clock: f32,
    payload: Range<usize>,
}

impl PacketRef {
    fn payload<'a>(&self, packet_buffer: &'a [u8]) -> &'a [u8] {
        &packet_buffer[self.payload.clone()]
    }

    fn to_output(&self, packet_buffer: &[u8]) -> RawPacketOutput {
        RawPacketOutput {
            packet_index: self.index,
            packet_type: self.packet_type,
            clock: self.clock,
            payload_hex: hex::encode(self.payload(packet_buffer)),
        }
    }
}

/// Контекст BigWorld-протокола, восстановленный исключительно из binary packet stream.
///
/// На этом этапе подтверждены:
/// - 0x18: GameVersion;
/// - 0x00: CreateAvatar;
/// - 0x05: CreateEntity;
/// - 0x01: Avatar state, `playerVehicleID` at offset 10 (Lesta 1.44+);
/// - entity_type_id=2: Avatar для исследованных Lesta 1.42/1.44;
/// - entity_type_id=6: Vehicle для исследованных Lesta 1.42/1.44.
///
/// Неизвестные entity type намеренно не угадываются.
#[derive(Debug, Default, Serialize)]
struct BinaryProtocolContext {
    game_version: Option<String>,
    avatar_id: Option<i32>,
    entities: BTreeMap<i32, BinaryEntity>,
    /// Pairs (Avatar entity id, `playerVehicleID`) from Avatar state packets.
    #[serde(skip)]
    avatar_vehicle_links: BTreeSet<(i32, i32)>,
}

#[derive(Debug, Clone, Serialize)]
struct BinaryEntity {
    entity_type_id: u16,
    semantic_type: String,
    vehicle_id: Option<i32>,
}

impl BinaryProtocolContext {
    fn observe_packet(&mut self, packet_type: u32, payload: &[u8]) {
        match packet_type {
            0x18 => self.observe_game_version(payload),
            0x00 => self.observe_create_avatar(payload),
            0x05 => self.observe_create_entity(payload),
            PACKET_AVATAR_STATE => self.observe_avatar_state(payload),
            _ => {}
        }
    }

    fn observe_avatar_state(&mut self, payload: &[u8]) {
        let (Ok(avatar_id), Ok(vehicle_id)) = (
            read_i32_at(payload, 0),
            read_i32_at(payload, AVATAR_STATE_PLAYER_VEHICLE_OFFSET),
        ) else {
            return;
        };
        self.avatar_vehicle_links.insert((avatar_id, vehicle_id));
    }

    fn observe_game_version(&mut self, payload: &[u8]) {
        let Ok(length) = read_u32_at(payload, 0) else {
            return;
        };
        let length = length as usize;
        let Some(raw_version) = payload.get(4..4usize.saturating_add(length)) else {
            return;
        };
        let Ok(version) = std::str::from_utf8(raw_version) else {
            return;
        };
        if !version.is_empty()
            && version
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.')
        {
            self.game_version = Some(version.to_string());
        }
    }

    fn observe_create_avatar(&mut self, payload: &[u8]) {
        let (Ok(entity_id), Ok(entity_type_id)) = (read_i32_at(payload, 0), read_u16_at(payload, 4))
        else {
            return;
        };
        let semantic_type = semantic_entity_type(entity_type_id).to_string();
        if semantic_type == "avatar" {
            self.avatar_id = Some(entity_id);
        }
        self.entities.insert(
            entity_id,
            BinaryEntity {
                entity_type_id,
                semantic_type,
                vehicle_id: None,
            },
        );
    }

    fn observe_create_entity(&mut self, payload: &[u8]) {
        let (Ok(entity_id), Ok(entity_type_id)) = (read_i32_at(payload, 0), read_u16_at(payload, 4))
        else {
            return;
        };

        // Для современных replay после entity_type_id присутствует дополнительный i32,
        // который wot_replay_parser называет vehicle_id. Мы сохраняем его как raw identity,
        // но не используем как account/player id и не приписываем ему иной смысл.
        let vehicle_id = read_i32_at(payload, 6).ok();
        self.entities.insert(
            entity_id,
            BinaryEntity {
                entity_type_id,
                semantic_type: semantic_entity_type(entity_type_id).to_string(),
                vehicle_id,
            },
        );
    }

    fn semantic_type_for(&self, entity_id: i32) -> Option<&str> {
        self.entities
            .get(&entity_id)
            .map(|entity| entity.semantic_type.as_str())
    }

    /// Vehicle entity of the player who recorded the replay.
    ///
    /// Accepted only when the Avatar state stream names exactly one
    /// `playerVehicleID` for the binary CreateAvatar entity and that id is a
    /// binary CreateEntity Vehicle. A contradictory stream resolves to `None`.
    fn player_vehicle_id(&self) -> Option<i32> {
        let avatar_id = self.avatar_id?;
        let mut candidates = self
            .avatar_vehicle_links
            .iter()
            .filter(|(link_avatar_id, vehicle_id)| {
                *link_avatar_id == avatar_id
                    && self.semantic_type_for(*vehicle_id) == Some("vehicle")
            })
            .map(|(_, vehicle_id)| *vehicle_id);
        let player_vehicle_id = candidates.next()?;
        candidates.next().is_none().then_some(player_vehicle_id)
    }

    fn vehicle_ids(&self) -> impl Iterator<Item = i32> + '_ {
        self.entities.iter().filter_map(|(entity_id, entity)| {
            (entity.semantic_type == "vehicle").then_some(*entity_id)
        })
    }

    /// Временный compatibility adapter к старому API библиотеки decoder.
    ///
    /// В Value ниже нет ни одного байта из JSON-секций .mtreplay: объект строится
    /// только из CreateEntity binary packets. После следующего рефакторинга
    /// `replay_payload` будет удалён из API библиотеки полностью.
    fn as_legacy_decoder_context(&self) -> Value {
        let mut vehicle_block = Map::new();
        for entity_id in self.vehicle_ids() {
            vehicle_block.insert(entity_id.to_string(), json!({}));
        }
        Value::Array(vec![json!({}), Value::Array(vec![json!({}), Value::Object(vehicle_block)])])
    }
}

fn semantic_entity_type(entity_type_id: u16) -> &'static str {
    match entity_type_id {
        2 => "avatar",
        6 => "vehicle",
        _ => "unknown",
    }
}

#[derive(Serialize)]
struct AuditReport {
    path: String,
    elapsed_seconds: f64,
    counters: BTreeMap<String, usize>,
    rows: Vec<AuditRow>,
}

#[derive(Serialize)]
struct AuditRow {
    path: String,
    file_name: String,
    status: String,
    message: String,
    packet_count: Option<usize>,
    owner_vehicle_id: Option<i32>,
    estimated_values: Option<BTreeMap<String, i32>>,
    binary_sha256: Option<String>,
    decompressed_size: Option<usize>,
}

fn main() {
    let process_args = env::args().skip(1).collect::<Vec<_>>();
    let profile = requested_profile(&process_args);
    let legacy_output = requests_legacy_output(&process_args);
    if let Err(error) = run() {
        let (code, message, details) = error
            .downcast_ref::<DecodeError>()
            .map(|decode_error| {
                (
                    decode_error.code(),
                    decode_error.to_string(),
                    decode_error.details(),
                )
            })
            .unwrap_or((
                "decoder_internal_error",
                error.to_string(),
                BTreeMap::new(),
            ));
        let payload = if legacy_output {
            serde_json::to_string(&json!({
                "error": {"code": code, "message": message}
            }))
        } else {
            let envelope =
                DecoderEnvelope::failure(profile, DecoderIssue::new(code, message, details));
            serde_json::to_string(&envelope)
        };
        eprintln!(
            "{}",
            payload.unwrap_or_else(|_| {
                "{\"schema_version\":1,\"decoder_version\":\"unknown\",\"profile\":\"command\",\"status\":\"error\",\"data\":null,\"warnings\":[],\"errors\":[{\"code\":\"decoder_internal_error\",\"message\":\"decoder failed\",\"details\":{}}],\"provenance\":{\"decoder\":\"lesta-replay-decoder\",\"implementation\":\"rust\",\"protocol_version\":1,\"binary_sha256\":null}}".to_string()
            })
        );
        process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        print_usage();
        process::exit(2);
    };

    match command.as_str() {
        "--version" | "version" => {
            if args.next().is_some() {
                print_usage();
                process::exit(2);
            }
            println!("lesta-replay-decoder {DECODER_VERSION} protocol={DECODER_PROTOCOL_VERSION}");
        }
        "decode" | "decode-binary" => {
            let Some(path) = args.next() else {
                print_usage();
                process::exit(2);
            };
            let remaining: Vec<String> = args.collect();
            let Some(options) = parse_decode_options(&command, &remaining) else {
                print_usage();
                process::exit(2);
            };
            let summary_only = options.profile == DecoderProfile::Summary;
            let limits = DecodeLimits::from_env()?;
            if options.profile == DecoderProfile::Analysis {
                // The analysis profile never reads replay JSON: the container is
                // only split to find the binary section, as in decode-binary.
                let binary = read_replay_binary_section_with_limits(&path, &limits)?;
                let decoded = decode_binary_only(&binary, &limits)?;
                let (output, warnings) = analysis::build_analysis_output(
                    decoded.result,
                    &decoded.packet_buffer,
                    &decoded.packets,
                    &decoded.protocol_context,
                );
                let binary_sha256 = Some(output.binary_sha256.clone());
                let envelope = DecoderEnvelope::success(
                    DecoderProfile::Analysis,
                    output,
                    warnings,
                    binary_sha256,
                );
                envelope.validate()?;
                write_json(&envelope, limits.max_output_bytes)?;
            } else if command == "decode-binary" {
                let binary = fs::read(path)?;
                let decoded = decode_binary_only(&binary, &limits)?;
                let packets = decoded
                    .packets
                    .iter()
                    .map(|packet| packet.to_output(&decoded.packet_buffer))
                    .collect();
                emit_decode_result(
                    decoded.result,
                    summary_only,
                    options.legacy_output,
                    &limits,
                    Some(packets),
                    Some(decoded.protocol_context),
                )?;
            } else {
                let result = BattleEventDecoder::decode_file_with_limits(path, &limits)?;
                emit_decode_result(
                    result,
                    summary_only,
                    options.legacy_output,
                    &limits,
                    None,
                    None,
                )?;
            }
        }
        "audit" => {
            let Some(path) = args.next() else {
                print_usage();
                process::exit(2);
            };
            let mut report_path = None;
            let mut progress_every = 100usize;
            let remaining: Vec<String> = args.collect();
            let mut index = 0usize;
            while index < remaining.len() {
                match remaining[index].as_str() {
                    "--report" => {
                        let Some(value) = remaining.get(index + 1) else {
                            print_usage();
                            process::exit(2);
                        };
                        report_path = Some(PathBuf::from(value));
                        index += 2;
                    }
                    "--progress-every" => {
                        let Some(value) = remaining.get(index + 1) else {
                            print_usage();
                            process::exit(2);
                        };
                        progress_every = value.parse()?;
                        index += 2;
                    }
                    _ => {
                        print_usage();
                        process::exit(2);
                    }
                }
            }

            let limits = DecodeLimits::from_env()?;
            let report = audit_directory(Path::new(&path), progress_every, &limits)?;
            if let Some(report_path) = report_path {
                fs::write(&report_path, to_json_limited(&report, limits.max_output_bytes)?)?;
                println!("Отчет: {}", report_path.display());
                write_json(&report.counters, limits.max_output_bytes)?;
            } else {
                write_json(&report, limits.max_output_bytes)?;
            }
        }
        _ => {
            print_usage();
            process::exit(2);
        }
    }

    Ok(())
}

struct DecodeOptions {
    profile: DecoderProfile,
    legacy_output: bool,
}

/// Parse `decode`/`decode-binary` flags after the input path.
///
/// `--summary` (alias `--no-events`) and `--profile <name>` select one profile.
/// The analysis profile reads an `.mtreplay` and has no legacy output.
fn parse_decode_options(command: &str, flags: &[String]) -> Option<DecodeOptions> {
    let mut profile = None;
    let mut legacy_output = false;
    let mut index = 0usize;
    while index < flags.len() {
        let selected = match flags[index].as_str() {
            "--summary" | "--no-events" => DecoderProfile::Summary,
            "--profile" => {
                index += 1;
                match flags.get(index).map(String::as_str) {
                    Some("events") => DecoderProfile::Events,
                    Some("summary") => DecoderProfile::Summary,
                    Some("analysis") => DecoderProfile::Analysis,
                    _ => return None,
                }
            }
            "--legacy-json" if !legacy_output => {
                legacy_output = true;
                index += 1;
                continue;
            }
            _ => return None,
        };
        if profile.replace(selected).is_some() {
            return None;
        }
        index += 1;
    }
    let profile = profile.unwrap_or(DecoderProfile::Events);
    if profile == DecoderProfile::Analysis && (legacy_output || command != "decode") {
        return None;
    }
    Some(DecodeOptions {
        profile,
        legacy_output,
    })
}

/// Result of decoding a binary section with entity context taken only from
/// binary packets.
struct BinaryOnlyDecode {
    result: BattleEventDecodeResult,
    packet_buffer: Vec<u8>,
    packets: Vec<PacketRef>,
    protocol_context: BinaryProtocolContext,
}

fn decode_binary_only(
    binary: &[u8],
    limits: &DecodeLimits,
) -> Result<BinaryOnlyDecode, Box<dyn std::error::Error>> {
    let block = parse_binary_block_with_limits(binary, limits)?;
    let packet_buffer = decrypt_and_decompress_with_limits(&block, limits)?;
    let (packets, protocol_context) = scan_packets(&packet_buffer, limits)?;
    let compatibility_context = protocol_context.as_legacy_decoder_context();
    let mut result = BattleEventDecoder::decode_packet_buffer_with_limits(
        &packet_buffer,
        Some(&block),
        Some(&compatibility_context),
        limits,
    )?;
    enrich_result_from_binary_context(&mut result, &protocol_context);
    Ok(BinaryOnlyDecode {
        result,
        packet_buffer,
        packets,
        protocol_context,
    })
}

fn scan_packets(
    packet_buffer: &[u8],
    limits: &DecodeLimits,
) -> Result<(Vec<PacketRef>, BinaryProtocolContext), DecodeError> {
    let mut packets = Vec::new();
    let mut context = BinaryProtocolContext::default();
    let mut offset = 0usize;
    let mut index = 0usize;

    while offset < packet_buffer.len() {
        if index >= limits.max_packets {
            return Err(DecodeError::PacketLimitExceeded {
                limit: limits.max_packets,
            });
        }
        let header_end = offset
            .checked_add(REPLAY_PACKET_HEADER_SIZE)
            .filter(|end| *end <= packet_buffer.len())
            .ok_or(DecodeError::PacketHeaderOutOfBounds { offset })?;
        let payload_size = read_u32_at(packet_buffer, offset)? as usize;
        let packet_type = read_u32_at(packet_buffer, offset + 4)?;
        let clock = read_f32_at(packet_buffer, offset + 8)?;
        let end = header_end
            .checked_add(payload_size)
            .filter(|end| *end <= packet_buffer.len())
            .ok_or(DecodeError::PacketOutOfBounds {
                index,
                offset,
                size: REPLAY_PACKET_HEADER_SIZE.saturating_add(payload_size),
            })?;
        context.observe_packet(packet_type, &packet_buffer[header_end..end]);
        packets.push(PacketRef {
            index,
            packet_type,
            clock,
            payload: header_end..end,
        });
        offset = end;
        index += 1;
    }

    Ok((packets, context))
}

fn enrich_result_from_binary_context(
    result: &mut BattleEventDecodeResult,
    context: &BinaryProtocolContext,
) {
    for event in &mut result.events {
        let Some(entity_id) = event.entity_id else {
            continue;
        };
        let Some(semantic_type) = context.semantic_type_for(entity_id) else {
            continue;
        };
        if semantic_type != "unknown" {
            event.entity_type = semantic_type.to_string();
        }
    }

    let vehicle_count = context.vehicle_ids().count();
    result.diagnostics.insert(
        "binary_protocol_context".to_string(),
        json!({
            "game_version": context.game_version,
            "avatar_id": context.avatar_id,
            "entity_count": context.entities.len(),
            "vehicle_count": vehicle_count,
        }),
    );
    result.protocol_notes.push(
        "Entity context for decode-binary and the analysis profile is reconstructed only from binary GameVersion/CreateAvatar/CreateEntity packets; replay JSON blocks are not used."
            .to_string(),
    );
}

fn read_u16_at(data: &[u8], offset: usize) -> Result<u16, DecodeError> {
    let bytes: [u8; 2] = data
        .get(offset..offset + 2)
        .ok_or(DecodeError::PacketHeaderOutOfBounds { offset })?
        .try_into()
        .map_err(|_| DecodeError::PacketHeaderOutOfBounds { offset })?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_i32_at(data: &[u8], offset: usize) -> Result<i32, DecodeError> {
    Ok(read_u32_at(data, offset)? as i32)
}

fn read_u32_at(data: &[u8], offset: usize) -> Result<u32, DecodeError> {
    let bytes: [u8; 4] = data
        .get(offset..offset + 4)
        .ok_or(DecodeError::PacketHeaderOutOfBounds { offset })?
        .try_into()
        .map_err(|_| DecodeError::PacketHeaderOutOfBounds { offset })?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_f32_at(data: &[u8], offset: usize) -> Result<f32, DecodeError> {
    Ok(f32::from_bits(read_u32_at(data, offset)?))
}

fn emit_decode_result(
    result: BattleEventDecodeResult,
    summary_only: bool,
    legacy_output: bool,
    limits: &DecodeLimits,
    packets: Option<Vec<RawPacketOutput>>,
    protocol_context: Option<BinaryProtocolContext>,
) -> Result<(), Box<dyn std::error::Error>> {
    if summary_only {
        let output = SummaryOutput {
            binary_sha256: &result.binary_sha256,
            binary_size: result.binary_size,
            decompressed_size: result.decompressed_size,
            packet_count: result.packet_count,
            event_count: result.events.len(),
            packet_type_counts: &result.packet_type_counts,
            estimated_values: &result.estimated_values,
            diagnostics: &result.diagnostics,
            owner_vehicle_id: result.owner_vehicle_id,
            protocol_notes: &result.protocol_notes,
        };
        if legacy_output {
            write_json(&output, limits.max_output_bytes)?;
        } else {
            let envelope = DecoderEnvelope::success(
                DecoderProfile::Summary,
                output,
                protocol_warnings(&result.protocol_notes),
                Some(result.binary_sha256.clone()),
            );
            envelope.validate()?;
            write_json(&envelope, limits.max_output_bytes)?;
        }
        return Ok(());
    }

    let warnings = protocol_warnings(&result.protocol_notes);
    let binary_sha256 = Some(result.binary_sha256.clone());
    let data = EventsOutput {
        result: &result,
        packets,
        protocol_context,
    };

    if legacy_output {
        write_json(&data, limits.max_output_bytes)?;
    } else {
        let envelope = DecoderEnvelope::success(
            DecoderProfile::Events,
            data,
            warnings,
            binary_sha256,
        );
        envelope.validate()?;
        write_json(&envelope, limits.max_output_bytes)?;
    }
    Ok(())
}

fn write_json<T: Serialize>(
    value: &T,
    max_output_bytes: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let payload = to_json_limited(value, max_output_bytes)?;
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&payload)?;
    stdout.write_all(b"\n")?;
    Ok(())
}

fn print_usage() {
    eprintln!("Использование:");
    eprintln!("  lesta-replay-decoder --version");
    eprintln!("  lesta-replay-decoder decode <path-to-replay.mtreplay>");
    eprintln!("  lesta-replay-decoder decode <path-to-replay.mtreplay> --summary");
    eprintln!("  lesta-replay-decoder decode <path-to-replay.mtreplay> --profile analysis");
    eprintln!("  lesta-replay-decoder decode-binary <path-to-binary-block> [--summary]");
    eprintln!("  lesta-replay-decoder decode <path-to-replay.mtreplay> [--summary] --legacy-json");
    eprintln!(
        "  lesta-replay-decoder audit <directory> --report <report.json> [--progress-every 100]"
    );
}

fn requested_decode_options(args: &[String]) -> Option<DecodeOptions> {
    match args.first().map(String::as_str) {
        Some(command @ ("decode" | "decode-binary")) => {
            parse_decode_options(command, args.get(2..).unwrap_or_default())
        }
        _ => None,
    }
}

fn requested_profile(args: &[String]) -> DecoderProfile {
    match args.first().map(String::as_str) {
        Some("decode" | "decode-binary") => requested_decode_options(args)
            .map(|options| options.profile)
            .unwrap_or(DecoderProfile::Events),
        Some("audit") => DecoderProfile::Audit,
        _ => DecoderProfile::Command,
    }
}

fn requests_legacy_output(args: &[String]) -> bool {
    requested_decode_options(args).is_some_and(|options| options.legacy_output)
}

fn protocol_warnings(notes: &[String]) -> Vec<DecoderIssue> {
    notes
        .iter()
        .map(|note| DecoderIssue::new("protocol_note", note, BTreeMap::new()))
        .collect()
}

fn audit_directory(
    path: &Path,
    progress_every: usize,
    limits: &DecodeLimits,
) -> Result<AuditReport, Box<dyn std::error::Error>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let entry_path = entry.path();
        if entry_path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| extension.eq_ignore_ascii_case("mtreplay"))
        {
            files.push(entry_path);
        }
    }
    files.sort();

    let started_at = Instant::now();
    let mut counters = BTreeMap::from([
        ("total_files".to_string(), files.len()),
        ("ok".to_string(), 0usize),
        ("decode_error".to_string(), 0usize),
    ]);
    let mut rows = Vec::with_capacity(files.len());
    let progress_every = progress_every.max(1);

    for (index, file_path) in files.iter().enumerate() {
        let file_name = file_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_string();

        match BattleEventDecoder::decode_file_with_limits(file_path, limits) {
            Ok(result) => {
                *counters.entry("ok".to_string()).or_default() += 1;
                rows.push(AuditRow {
                    path: file_path.display().to_string(),
                    file_name,
                    status: "ok".to_string(),
                    message: String::new(),
                    packet_count: Some(result.packet_count),
                    owner_vehicle_id: result.owner_vehicle_id,
                    estimated_values: Some(result.estimated_values),
                    binary_sha256: Some(result.binary_sha256),
                    decompressed_size: Some(result.decompressed_size),
                });
            }
            Err(error) => {
                *counters.entry("decode_error".to_string()).or_default() += 1;
                rows.push(AuditRow {
                    path: file_path.display().to_string(),
                    file_name,
                    status: "decode_error".to_string(),
                    message: error.to_string(),
                    packet_count: None,
                    owner_vehicle_id: None,
                    estimated_values: None,
                    binary_sha256: None,
                    decompressed_size: None,
                });
            }
        }

        let done = index + 1;
        if done % progress_every == 0 || done == files.len() {
            eprintln!(
                "Прогресс: {}/{} | OK={} | decode_error={} | {:.1}s",
                done,
                files.len(),
                counters.get("ok").copied().unwrap_or_default(),
                counters.get("decode_error").copied().unwrap_or_default(),
                started_at.elapsed().as_secs_f64(),
            );
        }
    }

    Ok(AuditReport {
        path: path.display().to_string(),
        elapsed_seconds: started_at.elapsed().as_secs_f64(),
        counters,
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_context_tracks_version_avatar_and_vehicle() {
        let mut context = BinaryProtocolContext::default();

        let mut version = Vec::new();
        version.extend_from_slice(&8u32.to_le_bytes());
        version.extend_from_slice(b"1.44.0.0");
        context.observe_packet(0x18, &version);

        let mut avatar = Vec::new();
        avatar.extend_from_slice(&6_274_928i32.to_le_bytes());
        avatar.extend_from_slice(&2u16.to_le_bytes());
        avatar.extend_from_slice(&0u32.to_le_bytes());
        context.observe_packet(0x00, &avatar);

        let mut vehicle = Vec::new();
        vehicle.extend_from_slice(&6_239_979i32.to_le_bytes());
        vehicle.extend_from_slice(&6u16.to_le_bytes());
        vehicle.extend_from_slice(&123i32.to_le_bytes());
        context.observe_packet(0x05, &vehicle);

        assert_eq!(context.game_version.as_deref(), Some("1.44.0.0"));
        assert_eq!(context.avatar_id, Some(6_274_928));
        assert_eq!(context.semantic_type_for(6_274_928), Some("avatar"));
        assert_eq!(context.semantic_type_for(6_239_979), Some("vehicle"));
        assert_eq!(context.vehicle_ids().collect::<Vec<_>>(), vec![6_239_979]);
    }

    fn decode_profile(command: &str, flags: &[&str]) -> Option<DecoderProfile> {
        let flags: Vec<String> = flags.iter().map(|flag| flag.to_string()).collect();
        parse_decode_options(command, &flags).map(|options| options.profile)
    }

    #[test]
    fn decode_flags_select_one_profile() {
        assert_eq!(decode_profile("decode", &[]), Some(DecoderProfile::Events));
        assert_eq!(
            decode_profile("decode", &["--summary"]),
            Some(DecoderProfile::Summary)
        );
        assert_eq!(
            decode_profile("decode", &["--profile", "analysis"]),
            Some(DecoderProfile::Analysis)
        );
        assert_eq!(
            decode_profile("decode", &["--summary", "--profile", "analysis"]),
            None
        );
        assert_eq!(
            decode_profile("decode", &["--profile", "analysis", "--legacy-json"]),
            None
        );
        assert_eq!(
            decode_profile("decode-binary", &["--profile", "analysis"]),
            None
        );
        assert_eq!(decode_profile("decode", &["--profile"]), None);
    }

    #[test]
    fn player_vehicle_requires_one_binary_vehicle_for_the_avatar() {
        fn avatar_state(avatar_id: i32, vehicle_id: i32) -> Vec<u8> {
            let mut payload = avatar_id.to_le_bytes().to_vec();
            payload.extend([0u8; 6]);
            payload.extend(vehicle_id.to_le_bytes());
            payload
        }
        let mut context = BinaryProtocolContext::default();
        let mut avatar = 100i32.to_le_bytes().to_vec();
        avatar.extend(2u16.to_le_bytes());
        context.observe_packet(0x00, &avatar);
        for vehicle_id in [200i32, 300] {
            let mut vehicle = vehicle_id.to_le_bytes().to_vec();
            vehicle.extend(6u16.to_le_bytes());
            vehicle.extend(0i32.to_le_bytes());
            context.observe_packet(0x05, &vehicle);
        }

        context.observe_packet(PACKET_AVATAR_STATE, &avatar_state(999, 300));
        context.observe_packet(PACKET_AVATAR_STATE, &avatar_state(100, 555));
        assert_eq!(context.player_vehicle_id(), None);
        context.observe_packet(PACKET_AVATAR_STATE, &avatar_state(100, 200));
        assert_eq!(context.player_vehicle_id(), Some(200));
        context.observe_packet(PACKET_AVATAR_STATE, &avatar_state(100, 300));
        assert_eq!(context.player_vehicle_id(), None);
    }

    #[test]
    fn unknown_entity_types_are_not_guessed() {
        let mut context = BinaryProtocolContext::default();
        let mut entity = Vec::new();
        entity.extend_from_slice(&42i32.to_le_bytes());
        entity.extend_from_slice(&12u16.to_le_bytes());
        entity.extend_from_slice(&0i32.to_le_bytes());
        context.observe_packet(0x05, &entity);

        assert_eq!(context.semantic_type_for(42), Some("unknown"));
        assert_eq!(context.vehicle_ids().count(), 0);
    }

    #[test]
    fn legacy_decoder_adapter_contains_only_binary_vehicle_ids() {
        let mut context = BinaryProtocolContext::default();
        let mut vehicle = Vec::new();
        vehicle.extend_from_slice(&777i32.to_le_bytes());
        vehicle.extend_from_slice(&6u16.to_le_bytes());
        vehicle.extend_from_slice(&0i32.to_le_bytes());
        context.observe_packet(0x05, &vehicle);

        let adapter = context.as_legacy_decoder_context();
        let vehicle_block = adapter
            .get(1)
            .and_then(Value::as_array)
            .and_then(|items| items.get(1))
            .and_then(Value::as_object)
            .expect("vehicle block");
        assert!(vehicle_block.contains_key("777"));
        assert_eq!(vehicle_block.len(), 1);
    }
}
