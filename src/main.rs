use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write;

use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

use lesta_replay_decoder::{
    read_replay_binary_section_with_limits, to_json_limited, BattleEventDecodeResult,
    BattleEventDecoder, DecodeError, DecodeLimits, DecoderEnvelope, DecoderIssue, DecoderProfile,
    DECODER_PROTOCOL_VERSION, DECODER_VERSION,
};
use serde::Serialize;
use serde_json::json;

use lesta_replay_decoder::binary::*;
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
            .unwrap_or(("decoder_internal_error", error.to_string(), BTreeMap::new()));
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
                let json = analysis_json(&binary, &limits, options.resolved)?;
                std::io::stdout().lock().write_all(&json)?;
                println!();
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
                fs::write(
                    &report_path,
                    to_json_limited(&report, limits.max_output_bytes)?,
                )?;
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
    resolved: bool,
    profile: DecoderProfile,
    legacy_output: bool,
}

/// Parse `decode`/`decode-binary` flags after the input path.
///
/// `--summary` (alias `--no-events`) and `--profile <name>` select one profile.
/// The analysis profile reads an `.mtreplay` and has no legacy output.
fn parse_decode_options(command: &str, flags: &[String]) -> Option<DecodeOptions> {
    let mut resolved = false;
    let mut profile = None;
    let mut legacy_output = false;
    let mut index = 0usize;
    while index < flags.len() {
        let selected = match flags[index].as_str() {
            "--summary" | "--no-events" => DecoderProfile::Summary,
            "--resolved" if !resolved => {
                resolved = true;
                index += 1;
                continue;
            }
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
    if resolved && profile != DecoderProfile::Analysis {
        return None;
    }
    Some(DecodeOptions {
        resolved,
        profile,
        legacy_output,
    })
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
        let envelope =
            DecoderEnvelope::success(DecoderProfile::Events, data, warnings, binary_sha256);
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
    eprintln!(
        "  lesta-replay-decoder decode <path-to-replay.mtreplay> --profile analysis [--resolved]"
    );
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
}
