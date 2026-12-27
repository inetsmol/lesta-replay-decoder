use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use blowfish::Blowfish;
use cipher::generic_array::GenericArray;
use cipher::{BlockDecrypt, KeyInit};
use flate2::read::ZlibDecoder;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

mod contract;
pub mod playback;

pub use contract::{
    DecoderContractError, DecoderEnvelope, DecoderIssue, DecoderProfile, DecoderProvenance,
    DecoderStatus, DECODER_NAME, DECODER_SCHEMA_VERSION,
};

pub const WOT_BLOWFISH_KEY: [u8; 16] = [
    0xDE, 0x72, 0xBE, 0xA0, 0xDE, 0x04, 0xBE, 0xB1, 0xDE, 0xFE, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF,
];
pub const REPLAY_PACKET_HEADER_SIZE: usize = 12;
pub const DECODER_PROTOCOL_VERSION: u32 = 1;
pub const DECODER_VERSION: &str = env!("CARGO_PKG_VERSION");
const MTREPLAY_MAGIC: u32 = 0x1134_3212;
const MTREPLAY_PARTIAL_JSON_BLOCK_COUNT: u32 = 1;
const MTREPLAY_COMPLETE_JSON_BLOCK_COUNT: u32 = 2;
const MIB: usize = 1024 * 1024;
const LEGACY_TANK_DESTROYED_SIGNATURE: u32 = 0x0280_1306;
const MODERN_HEALTH_CHANGED_METHOD: i32 = 3;
const AVATAR_NOTIFICATION_METHOD: i32 = 39;
const MODERN_BATTLE_EVENT_METHOD: i32 = 66;
const POP_UP_RECORD_DAMAGE: i64 = 218;
const BATTLE_EVENT_TYPE_RADIO_ASSIST: u8 = 1;
const BATTLE_EVENT_TYPE_TRACK_ASSIST: u8 = 2;
const BATTLE_EVENT_TYPE_TANKING: u8 = 5;
const BATTLE_EVENT_TYPE_CRIT: u8 = 6;
const BATTLE_EVENT_TYPE_DAMAGE: u8 = 7;
const BATTLE_EVENT_TYPE_KILL: u8 = 8;
const BATTLE_EVENT_TYPE_RECEIVED_DAMAGE: u8 = 10;
const BATTLE_EVENT_TYPE_STUN_ASSIST: u8 = 11;
const BATTLE_EVENT_TYPE_SMOKE_ASSIST: u8 = 18;
const BATTLE_EVENT_TYPE_INSPIRE_ASSIST: u8 = 19;
const VEHICLE_KILLED_BATTLE_EVENTS: [[u8; 2]; 4] =
    [[0x06, 0x11], [0x06, 0x14], [0x06, 0x15], [0x06, 0x18]];

/// Resource limits applied before or while untrusted replay data is decoded.
///
/// The defaults are intentionally well above the observed production corpus,
/// while still preventing a malformed replay from consuming unbounded memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeLimits {
    pub max_input_bytes: usize,
    pub max_compressed_bytes: usize,
    pub max_decompressed_bytes: usize,
    pub max_compression_ratio: usize,
    pub max_packets: usize,
    pub max_events: usize,
    pub max_output_bytes: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 64 * MIB,
            max_compressed_bytes: 64 * MIB,
            max_decompressed_bytes: 128 * MIB,
            max_compression_ratio: 100,
            max_packets: 1_000_000,
            max_events: 500_000,
            // An event serializes to ~370 bytes, so `max_events` alone needs ~180 MiB.
            max_output_bytes: 256 * MIB,
        }
    }
}

impl DecodeLimits {
    /// Read CLI limits from the environment. Missing variables use safe
    /// defaults; malformed or zero values fail closed.
    pub fn from_env() -> Result<Self, DecodeError> {
        let defaults = Self::default();
        Ok(Self {
            max_input_bytes: env_limit(
                "LESTA_REPLAY_DECODER_MAX_INPUT_BYTES",
                defaults.max_input_bytes,
            )?,
            max_compressed_bytes: env_limit(
                "LESTA_REPLAY_DECODER_MAX_COMPRESSED_BYTES",
                defaults.max_compressed_bytes,
            )?,
            max_decompressed_bytes: env_limit(
                "LESTA_REPLAY_DECODER_MAX_DECOMPRESSED_BYTES",
                defaults.max_decompressed_bytes,
            )?,
            max_compression_ratio: env_limit(
                "LESTA_REPLAY_DECODER_MAX_COMPRESSION_RATIO",
                defaults.max_compression_ratio,
            )?,
            max_packets: env_limit("LESTA_REPLAY_DECODER_MAX_PACKETS", defaults.max_packets)?,
            max_events: env_limit("LESTA_REPLAY_DECODER_MAX_EVENTS", defaults.max_events)?,
            max_output_bytes: env_limit(
                "LESTA_REPLAY_DECODER_MAX_OUTPUT_BYTES",
                defaults.max_output_bytes,
            )?,
        })
    }
}

fn env_limit(name: &'static str, default: usize) -> Result<usize, DecodeError> {
    let Some(raw) = env::var_os(name) else {
        return Ok(default);
    };
    let value = raw.to_string_lossy();
    match value.parse::<usize>() {
        Ok(parsed) if parsed > 0 => Ok(parsed),
        _ => Err(DecodeError::InvalidLimit {
            name,
            value: value.into_owned(),
        }),
    }
}

#[derive(Debug, Error)]
pub enum DecodeError {
    #[error("некорректные данные воспроизведения: {0}")]
    InvalidPlayback(&'static str),
    #[error("файл слишком короткий для заголовка .mtreplay")]
    ShortReplayHeader,
    #[error("неизвестная сигнатура .mtreplay: 0x{0:08X}")]
    InvalidReplayMagic(u32),
    #[error("неподдерживаемая версия .mtreplay: {0}")]
    UnsupportedReplayVersion(u32),
    #[error("JSON-блок выходит за границы файла")]
    JsonBlockOutOfBounds,
    #[error("JSON-блок имеет некорректные границы")]
    InvalidJsonBlockEdges,
    #[error("ошибка JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("ошибка ввода-вывода: {0}")]
    Io(#[from] std::io::Error),
    #[error("бинарная секция короче 8 байт")]
    ShortBinarySection,
    #[error("бинарная секция обрезана: нужно {needed} байт, есть {actual}")]
    TruncatedBinarySection { needed: usize, actual: usize },
    #[error("длина Blowfish-потока не кратна 8 байт")]
    InvalidBlowfishLength,
    #[error("не удалось инициализировать Blowfish")]
    BlowfishInit,
    #[error("zlib не распаковал поток пакетов: {0}")]
    Zlib(String),
    #[error("размер распакованного потока не совпал: ожидалось {expected}, получено {actual}")]
    DecompressedSizeMismatch { expected: usize, actual: usize },
    #[error("остаток потока меньше заголовка пакета на смещении {offset}")]
    PacketHeaderOutOfBounds { offset: usize },
    #[error("пакет #{index} выходит за границы потока: offset={offset}, size={size}")]
    PacketOutOfBounds {
        index: usize,
        offset: usize,
        size: usize,
    },
    #[error("invalid decoder limit {name}={value:?}; expected a positive integer")]
    InvalidLimit { name: &'static str, value: String },
    #[error("replay input is too large: {actual} bytes exceeds the {limit}-byte limit")]
    InputSizeLimitExceeded { actual: usize, limit: usize },
    #[error(
        "compressed replay stream is too large: {actual} bytes exceeds the {limit}-byte limit"
    )]
    CompressedSizeLimitExceeded { actual: usize, limit: usize },
    #[error(
        "decompressed replay stream is too large: {actual} bytes exceeds the {limit}-byte limit"
    )]
    DecompressedSizeLimitExceeded { actual: usize, limit: usize },
    #[error(
        "replay compression ratio is too high: {decompressed}/{compressed} exceeds {max_ratio}:1"
    )]
    CompressionRatioLimitExceeded {
        decompressed: usize,
        compressed: usize,
        max_ratio: usize,
    },
    #[error("replay contains more than {limit} packets")]
    PacketLimitExceeded { limit: usize },
    #[error("replay produces more than {limit} events")]
    EventLimitExceeded { limit: usize },
    #[error("decoder JSON output exceeds the {limit}-byte limit")]
    OutputLimitExceeded { limit: usize },
    #[error("integer overflow while calculating {field}")]
    SizeOverflow { field: &'static str },
}

impl DecodeError {
    /// Stable machine-readable error code used by the CLI adapter.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidPlayback(_) => "invalid_playback",
            Self::ShortReplayHeader => "short_replay_header",
            Self::InvalidReplayMagic(_) => "invalid_replay_magic",
            Self::UnsupportedReplayVersion(_) => "unsupported_replay_version",
            Self::JsonBlockOutOfBounds => "json_block_out_of_bounds",
            Self::InvalidJsonBlockEdges => "invalid_json_block_edges",
            Self::Json(_) => "invalid_json",
            Self::Io(_) => "io_error",
            Self::ShortBinarySection => "short_binary_section",
            Self::TruncatedBinarySection { .. } => "truncated_binary_section",
            Self::InvalidBlowfishLength => "invalid_blowfish_length",
            Self::BlowfishInit => "blowfish_init_error",
            Self::Zlib(_) => "zlib_error",
            Self::DecompressedSizeMismatch { .. } => "decompressed_size_mismatch",
            Self::PacketHeaderOutOfBounds { .. } => "packet_header_out_of_bounds",
            Self::PacketOutOfBounds { .. } => "packet_out_of_bounds",
            Self::InvalidLimit { .. } => "invalid_limit",
            Self::InputSizeLimitExceeded { .. } => "input_size_limit_exceeded",
            Self::CompressedSizeLimitExceeded { .. } => "compressed_size_limit_exceeded",
            Self::DecompressedSizeLimitExceeded { .. } => "decompressed_size_limit_exceeded",
            Self::CompressionRatioLimitExceeded { .. } => "compression_ratio_limit_exceeded",
            Self::PacketLimitExceeded { .. } => "packet_limit_exceeded",
            Self::EventLimitExceeded { .. } => "event_limit_exceeded",
            Self::OutputLimitExceeded { .. } => "output_limit_exceeded",
            Self::SizeOverflow { .. } => "size_overflow",
        }
    }

    /// Structured fields included in the versioned CLI error envelope.
    pub fn details(&self) -> BTreeMap<String, Value> {
        match self {
            Self::InvalidReplayMagic(actual) => BTreeMap::from([
                ("actual".to_string(), json!(actual)),
                ("expected".to_string(), json!(MTREPLAY_MAGIC)),
            ]),
            Self::UnsupportedReplayVersion(actual) => BTreeMap::from([
                ("actual".to_string(), json!(actual)),
                (
                    "supported_json_block_counts".to_string(),
                    json!([
                        MTREPLAY_PARTIAL_JSON_BLOCK_COUNT,
                        MTREPLAY_COMPLETE_JSON_BLOCK_COUNT,
                    ]),
                ),
            ]),
            Self::Json(error) => BTreeMap::from([
                ("line".to_string(), json!(error.line())),
                ("column".to_string(), json!(error.column())),
            ]),
            Self::Io(error) => {
                BTreeMap::from([("kind".to_string(), json!(format!("{:?}", error.kind())))])
            }
            Self::TruncatedBinarySection { needed, actual } => BTreeMap::from([
                ("needed".to_string(), json!(needed)),
                ("actual".to_string(), json!(actual)),
            ]),
            Self::Zlib(reason) => BTreeMap::from([("reason".to_string(), json!(reason))]),
            Self::DecompressedSizeMismatch { expected, actual } => BTreeMap::from([
                ("expected".to_string(), json!(expected)),
                ("actual".to_string(), json!(actual)),
            ]),
            Self::PacketHeaderOutOfBounds { offset } => {
                BTreeMap::from([("offset".to_string(), json!(offset))])
            }
            Self::PacketOutOfBounds {
                index,
                offset,
                size,
            } => BTreeMap::from([
                ("index".to_string(), json!(index)),
                ("offset".to_string(), json!(offset)),
                ("size".to_string(), json!(size)),
            ]),
            Self::InvalidLimit { name, value } => BTreeMap::from([
                ("name".to_string(), json!(name)),
                ("value".to_string(), json!(value)),
            ]),
            Self::InputSizeLimitExceeded { actual, limit }
            | Self::CompressedSizeLimitExceeded { actual, limit }
            | Self::DecompressedSizeLimitExceeded { actual, limit } => BTreeMap::from([
                ("actual".to_string(), json!(actual)),
                ("limit".to_string(), json!(limit)),
            ]),
            Self::CompressionRatioLimitExceeded {
                decompressed,
                compressed,
                max_ratio,
            } => BTreeMap::from([
                ("decompressed".to_string(), json!(decompressed)),
                ("compressed".to_string(), json!(compressed)),
                ("max_ratio".to_string(), json!(max_ratio)),
            ]),
            Self::PacketLimitExceeded { limit }
            | Self::EventLimitExceeded { limit }
            | Self::OutputLimitExceeded { limit } => {
                BTreeMap::from([("limit".to_string(), json!(limit))])
            }
            Self::SizeOverflow { field } => BTreeMap::from([("field".to_string(), json!(field))]),
            Self::InvalidPlayback(_)
            | Self::ShortReplayHeader
            | Self::JsonBlockOutOfBounds
            | Self::InvalidJsonBlockEdges
            | Self::ShortBinarySection
            | Self::InvalidBlowfishLength
            | Self::BlowfishInit => BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplayBinaryBlock {
    pub raw: Vec<u8>,
    pub decompressed_size: usize,
    pub compressed_size: usize,
    #[serde(skip_serializing)]
    pub encrypted_payload: Vec<u8>,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BattleEvent {
    pub event_type: String,
    pub packet_index: usize,
    pub packet_type: u32,
    pub clock: f32,
    pub entity_id: Option<i32>,
    pub entity_type: String,
    pub method_id: Option<i32>,
    pub method_name: String,
    pub target_id: Option<i32>,
    pub source_id: Option<i32>,
    pub old_health: Option<i32>,
    pub new_health: Option<i32>,
    pub damage: Option<i32>,
    pub attack_reason: Option<u8>,
    pub data: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BattleEventDecodeResult {
    pub binary_sha256: String,
    pub binary_size: usize,
    pub decompressed_size: usize,
    pub packet_count: usize,
    pub packet_type_counts: BTreeMap<u32, usize>,
    pub events: Vec<BattleEvent>,
    pub estimated_values: BTreeMap<String, i32>,
    pub diagnostics: BTreeMap<String, Value>,
    pub owner_vehicle_id: Option<i32>,
    pub protocol_notes: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct DecodeContext {
    vehicle_ids: HashSet<i32>,
    vehicle_teams: HashMap<i32, i32>,
    vehicle_max_health: HashMap<i32, i32>,
    owner_vehicle_id: Option<i32>,
    battle_type: Option<i32>,
}

#[derive(Debug, Clone)]
struct PacketView<'a> {
    index: usize,
    _offset: usize,
    _payload_size: usize,
    packet_type: u32,
    clock: f32,
    payload: &'a [u8],
    raw: &'a [u8],
}

#[derive(Debug, Clone, Copy)]
struct PackedDamageDetails {
    damage: i32,
    attack_reason: u8,
    is_burst: bool,
    shell_type_id: u8,
    shell_is_gold: bool,
    secondary_attack_reason: u8,
    is_role_action: bool,
}

#[derive(Debug, Clone)]
enum PickleScalar {
    Int(i64),
    Tuple(Vec<PickleScalar>),
    Mark,
}

impl PickleScalar {
    fn as_i32(&self) -> Option<i32> {
        match self {
            PickleScalar::Int(value) => i32::try_from(*value).ok(),
            _ => None,
        }
    }

    fn to_json(&self) -> Value {
        match self {
            PickleScalar::Int(value) => json!(value),
            PickleScalar::Tuple(items) => {
                Value::Array(items.iter().map(PickleScalar::to_json).collect())
            }
            PickleScalar::Mark => Value::Null,
        }
    }
}

pub struct BattleEventDecoder;

impl BattleEventDecoder {
    pub fn decode_file(path: impl AsRef<Path>) -> Result<BattleEventDecodeResult, DecodeError> {
        Self::decode_file_with_limits(path, &DecodeLimits::default())
    }

    pub fn decode_file_with_limits(
        path: impl AsRef<Path>,
        limits: &DecodeLimits,
    ) -> Result<BattleEventDecodeResult, DecodeError> {
        let data = read_input_with_limits(path.as_ref(), limits)?;
        let (payload, binary) = extract_payload_and_binary(&data)?;
        Self::decode_binary_section_with_limits(&binary, payload.as_ref(), limits)
    }

    pub fn decode_binary_section(
        binary: &[u8],
        replay_payload: Option<&Value>,
    ) -> Result<BattleEventDecodeResult, DecodeError> {
        Self::decode_binary_section_with_limits(binary, replay_payload, &DecodeLimits::default())
    }

    pub fn decode_binary_section_with_limits(
        binary: &[u8],
        replay_payload: Option<&Value>,
        limits: &DecodeLimits,
    ) -> Result<BattleEventDecodeResult, DecodeError> {
        let block = parse_binary_block_with_limits(binary, limits)?;
        let packet_buffer = decrypt_and_decompress_with_limits(&block, limits)?;
        Self::decode_packet_buffer_with_limits(&packet_buffer, Some(&block), replay_payload, limits)
    }

    pub fn decode_packet_buffer(
        packet_buffer: &[u8],
        block: Option<&ReplayBinaryBlock>,
        replay_payload: Option<&Value>,
    ) -> Result<BattleEventDecodeResult, DecodeError> {
        Self::decode_packet_buffer_with_limits(
            packet_buffer,
            block,
            replay_payload,
            &DecodeLimits::default(),
        )
    }

    pub fn decode_packet_buffer_with_limits(
        packet_buffer: &[u8],
        block: Option<&ReplayBinaryBlock>,
        replay_payload: Option<&Value>,
        limits: &DecodeLimits,
    ) -> Result<BattleEventDecodeResult, DecodeError> {
        if packet_buffer.len() > limits.max_decompressed_bytes {
            return Err(DecodeError::DecompressedSizeLimitExceeded {
                actual: packet_buffer.len(),
                limit: limits.max_decompressed_bytes,
            });
        }

        let mut context = context_from_payload(replay_payload);
        enrich_context_from_packet_stream(packet_buffer, &mut context)?;
        let mut packet_count = 0usize;
        let mut packet_type_counts: BTreeMap<u32, usize> = BTreeMap::new();
        let mut events = Vec::new();

        for packet in PacketIter::new(packet_buffer) {
            let packet = packet?;
            if packet_count >= limits.max_packets {
                return Err(DecodeError::PacketLimitExceeded {
                    limit: limits.max_packets,
                });
            }
            packet_count += 1;
            *packet_type_counts.entry(packet.packet_type).or_default() += 1;
            let packet_events = decode_packet(&packet, &context);
            let next_event_count =
                events
                    .len()
                    .checked_add(packet_events.len())
                    .ok_or(DecodeError::SizeOverflow {
                        field: "event count",
                    })?;
            if next_event_count > limits.max_events {
                return Err(DecodeError::EventLimitExceeded {
                    limit: limits.max_events,
                });
            }
            events.extend(packet_events);
        }

        let estimated_values = estimate_owner_values(&events, &context);
        let diagnostics = build_diagnostics(&events);
        let binary_sha256 = block
            .map(|item| item.sha256.clone())
            .unwrap_or_else(|| sha256_hex(packet_buffer));
        let binary_size = block.map(|item| item.raw.len()).unwrap_or(0);
        let decompressed_size = block
            .map(|item| item.decompressed_size)
            .unwrap_or(packet_buffer.len());

        Ok(BattleEventDecodeResult {
            binary_sha256,
            binary_size,
            decompressed_size,
            packet_count,
            packet_type_counts,
            events,
            estimated_values,
            diagnostics,
            owner_vehicle_id: context.owner_vehicle_id,
            protocol_notes: vec![
                "Урон берется из бинарного replay stream: при наличии postbattle notification используется popUpRecords record 218, иначе остается реконструкция по battle/health событиям.".to_string(),
                "Фраги берутся объединением Vehicle.onHealthChanged, replayEvent kill codes и BattleFeedback KILL.".to_string(),
                "BattleFeedback не оценивается в Rust: exact Avatar.onBattleEvents разбирается после Rust по versioned client schema.".to_string(),
                "Чистый опыт не найден в battle replay stream: postbattle results запрашиваются отдельным account-service/cache payload.".to_string(),
            ],
        })
    }
}

pub fn parse_binary_block(binary: &[u8]) -> Result<ReplayBinaryBlock, DecodeError> {
    parse_binary_block_with_limits(binary, &DecodeLimits::default())
}

pub fn parse_binary_block_with_limits(
    binary: &[u8],
    limits: &DecodeLimits,
) -> Result<ReplayBinaryBlock, DecodeError> {
    if binary.len() < 8 {
        return Err(DecodeError::ShortBinarySection);
    }

    let decompressed_size = read_u32(binary, 0)? as usize;
    let compressed_size = read_u32(binary, 4)? as usize;
    if compressed_size > limits.max_compressed_bytes {
        return Err(DecodeError::CompressedSizeLimitExceeded {
            actual: compressed_size,
            limit: limits.max_compressed_bytes,
        });
    }
    if decompressed_size > limits.max_decompressed_bytes {
        return Err(DecodeError::DecompressedSizeLimitExceeded {
            actual: decompressed_size,
            limit: limits.max_decompressed_bytes,
        });
    }
    validate_compression_ratio(decompressed_size, compressed_size, limits)?;

    let encrypted_size = compressed_size
        .checked_add(7)
        .and_then(|value| value.checked_div(8))
        .and_then(|value| value.checked_mul(8))
        .ok_or(DecodeError::SizeOverflow {
            field: "encrypted stream size",
        })?;
    let expected_size = 8usize
        .checked_add(encrypted_size)
        .ok_or(DecodeError::SizeOverflow {
            field: "binary section size",
        })?;
    if binary.len() < expected_size {
        return Err(DecodeError::TruncatedBinarySection {
            needed: expected_size,
            actual: binary.len(),
        });
    }

    let raw = binary[..expected_size].to_vec();
    let encrypted_payload = binary[8..expected_size].to_vec();
    let sha256 = sha256_hex(&raw);
    Ok(ReplayBinaryBlock {
        raw,
        decompressed_size,
        compressed_size,
        encrypted_payload,
        sha256,
    })
}

pub fn decrypt_and_decompress(block: &ReplayBinaryBlock) -> Result<Vec<u8>, DecodeError> {
    decrypt_and_decompress_with_limits(block, &DecodeLimits::default())
}

pub fn decrypt_and_decompress_with_limits(
    block: &ReplayBinaryBlock,
    limits: &DecodeLimits,
) -> Result<Vec<u8>, DecodeError> {
    if block.compressed_size > limits.max_compressed_bytes {
        return Err(DecodeError::CompressedSizeLimitExceeded {
            actual: block.compressed_size,
            limit: limits.max_compressed_bytes,
        });
    }
    if block.decompressed_size > limits.max_decompressed_bytes {
        return Err(DecodeError::DecompressedSizeLimitExceeded {
            actual: block.decompressed_size,
            limit: limits.max_decompressed_bytes,
        });
    }
    validate_compression_ratio(block.decompressed_size, block.compressed_size, limits)?;

    let mut decrypted = blowfish_decrypt(&block.encrypted_payload)?;

    // Формат использует CBC-подобный XOR: каждый байт после первых 8
    // ксорится с уже восстановленным байтом на 8 позиций раньше.
    for index in 8..decrypted.len() {
        decrypted[index] ^= decrypted[index - 8];
    }

    if decrypted.len() < block.compressed_size {
        return Err(DecodeError::TruncatedBinarySection {
            needed: block.compressed_size,
            actual: decrypted.len(),
        });
    }
    decompress_zlib_with_limits(
        &decrypted[..block.compressed_size],
        block.decompressed_size,
        limits,
    )
}

fn decompress_zlib_with_limits(
    compressed: &[u8],
    declared_decompressed_size: usize,
    limits: &DecodeLimits,
) -> Result<Vec<u8>, DecodeError> {
    let mut decoder = ZlibDecoder::new(compressed);
    let read_limit =
        limits
            .max_decompressed_bytes
            .checked_add(1)
            .ok_or(DecodeError::SizeOverflow {
                field: "decompression read limit",
            })?;
    let mut limited_decoder = decoder.by_ref().take(read_limit as u64);
    let initial_capacity = declared_decompressed_size
        .min(limits.max_decompressed_bytes)
        .min(16 * MIB);
    let mut packet_buffer = Vec::with_capacity(initial_capacity);
    limited_decoder
        .read_to_end(&mut packet_buffer)
        .map_err(|error| DecodeError::Zlib(error.to_string()))?;

    if packet_buffer.len() > limits.max_decompressed_bytes {
        return Err(DecodeError::DecompressedSizeLimitExceeded {
            actual: packet_buffer.len(),
            limit: limits.max_decompressed_bytes,
        });
    }
    validate_compression_ratio(packet_buffer.len(), compressed.len(), limits)?;

    if declared_decompressed_size != 0 && packet_buffer.len() != declared_decompressed_size {
        return Err(DecodeError::DecompressedSizeMismatch {
            expected: declared_decompressed_size,
            actual: packet_buffer.len(),
        });
    }

    Ok(packet_buffer)
}

fn validate_compression_ratio(
    decompressed: usize,
    compressed: usize,
    limits: &DecodeLimits,
) -> Result<(), DecodeError> {
    if decompressed == 0 {
        return Ok(());
    }
    if compressed == 0 || decompressed.div_ceil(compressed) > limits.max_compression_ratio {
        return Err(DecodeError::CompressionRatioLimitExceeded {
            decompressed,
            compressed,
            max_ratio: limits.max_compression_ratio,
        });
    }
    Ok(())
}

/// Serialize JSON into a bounded buffer so a replay cannot produce unbounded
/// CLI output. The returned bytes are UTF-8 JSON without a trailing newline.
pub fn to_json_limited<T: Serialize>(
    value: &T,
    max_output_bytes: usize,
) -> Result<Vec<u8>, DecodeError> {
    let mut writer = LimitedWriter::new(max_output_bytes);
    let serialization = serde_json::to_writer(&mut writer, value);
    if writer.exceeded {
        return Err(DecodeError::OutputLimitExceeded {
            limit: max_output_bytes,
        });
    }
    serialization.map_err(DecodeError::Json)?;
    Ok(writer.buffer)
}

struct LimitedWriter {
    buffer: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl LimitedWriter {
    fn new(limit: usize) -> Self {
        Self {
            buffer: Vec::with_capacity(limit.min(MIB)),
            limit,
            exceeded: false,
        }
    }
}

impl Write for LimitedWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.buffer.len());
        if bytes.len() > remaining {
            self.exceeded = true;
            return Err(std::io::Error::other("decoder JSON output limit exceeded"));
        }
        self.buffer.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn blowfish_decrypt(encrypted_payload: &[u8]) -> Result<Vec<u8>, DecodeError> {
    if !encrypted_payload.len().is_multiple_of(8) {
        return Err(DecodeError::InvalidBlowfishLength);
    }

    let cipher: Blowfish =
        Blowfish::new_from_slice(&WOT_BLOWFISH_KEY).map_err(|_| DecodeError::BlowfishInit)?;
    let mut decrypted = encrypted_payload.to_vec();
    for chunk in decrypted.chunks_exact_mut(8) {
        let block = GenericArray::from_mut_slice(chunk);
        cipher.decrypt_block(block);
    }
    Ok(decrypted)
}

fn read_input_with_limits(path: &Path, limits: &DecodeLimits) -> Result<Vec<u8>, DecodeError> {
    let metadata = fs::metadata(path)?;
    let input_size = usize::try_from(metadata.len()).unwrap_or(usize::MAX);
    if input_size > limits.max_input_bytes {
        return Err(DecodeError::InputSizeLimitExceeded {
            actual: input_size,
            limit: limits.max_input_bytes,
        });
    }

    let data = fs::read(path)?;
    if data.len() > limits.max_input_bytes {
        return Err(DecodeError::InputSizeLimitExceeded {
            actual: data.len(),
            limit: limits.max_input_bytes,
        });
    }
    Ok(data)
}

/// Read an `.mtreplay` file and return only its encrypted binary section.
///
/// The JSON blocks are used solely to find where the binary section starts:
/// their edges are checked, but their content is never parsed or returned.
pub fn read_replay_binary_section_with_limits(
    path: impl AsRef<Path>,
    limits: &DecodeLimits,
) -> Result<Vec<u8>, DecodeError> {
    let data = read_input_with_limits(path.as_ref(), limits)?;
    let blocks = split_replay_container(&data)?;
    Ok(data[blocks.binary_offset..].to_vec())
}

struct ReplayContainerBlocks<'a> {
    first: &'a [u8],
    second: Option<&'a [u8]>,
    binary_offset: usize,
}

fn split_replay_container(data: &[u8]) -> Result<ReplayContainerBlocks<'_>, DecodeError> {
    if data.len() < 12 {
        return Err(DecodeError::ShortReplayHeader);
    }

    let magic = read_u32(data, 0)?;
    if magic != MTREPLAY_MAGIC {
        return Err(DecodeError::InvalidReplayMagic(magic));
    }
    let version = read_u32(data, 4)?;
    if version != MTREPLAY_PARTIAL_JSON_BLOCK_COUNT && version != MTREPLAY_COMPLETE_JSON_BLOCK_COUNT
    {
        return Err(DecodeError::UnsupportedReplayVersion(version));
    }

    let len_first = read_u32(data, 8)? as usize;
    let first_start = 12usize;
    let first_end = first_start
        .checked_add(len_first)
        .ok_or(DecodeError::SizeOverflow {
            field: "first JSON block end",
        })?;
    if first_end > data.len() {
        return Err(DecodeError::JsonBlockOutOfBounds);
    }
    let first = &data[first_start..first_end];
    if !first.starts_with(b"{") || !first.ends_with(b"}") {
        return Err(DecodeError::InvalidJsonBlockEdges);
    }

    if version == MTREPLAY_PARTIAL_JSON_BLOCK_COUNT {
        // A terminal partial container ends right after the first JSON block.
        return Ok(ReplayContainerBlocks {
            first,
            second: None,
            binary_offset: first_end,
        });
    }

    let second_start = first_end.checked_add(4).ok_or(DecodeError::SizeOverflow {
        field: "second JSON block start",
    })?;
    if second_start > data.len() {
        return Err(DecodeError::JsonBlockOutOfBounds);
    }
    let len_second = read_u32(data, first_end)? as usize;
    let second_end = second_start
        .checked_add(len_second)
        .ok_or(DecodeError::SizeOverflow {
            field: "second JSON block end",
        })?;
    if second_end > data.len() {
        return Err(DecodeError::JsonBlockOutOfBounds);
    }
    let second = &data[second_start..second_end];
    if !second.starts_with(b"[") || !second.ends_with(b"]") {
        return Err(DecodeError::InvalidJsonBlockEdges);
    }

    Ok(ReplayContainerBlocks {
        first,
        second: Some(second),
        binary_offset: second_end,
    })
}

fn extract_payload_and_binary(data: &[u8]) -> Result<(Option<Value>, Vec<u8>), DecodeError> {
    let blocks = split_replay_container(data)?;
    let first_json: Value = serde_json::from_slice(blocks.first)?;
    // A partial container has no second block. Keep the decoder context shape
    // stable without fabricating battle results that were never recorded.
    let second_json = match blocks.second {
        Some(second) => serde_json::from_slice(second)?,
        None => Value::Array(Vec::new()),
    };
    let payload = Value::Array(vec![first_json, second_json]);
    Ok((Some(payload), data[blocks.binary_offset..].to_vec()))
}

struct PacketIter<'a> {
    packet_buffer: &'a [u8],
    offset: usize,
    index: usize,
}

impl<'a> PacketIter<'a> {
    fn new(packet_buffer: &'a [u8]) -> Self {
        Self {
            packet_buffer,
            offset: 0,
            index: 0,
        }
    }
}

impl<'a> Iterator for PacketIter<'a> {
    type Item = Result<PacketView<'a>, DecodeError>;

    fn next(&mut self) -> Option<Self::Item> {
        let total_size = self.packet_buffer.len();
        if self.offset >= total_size {
            return None;
        }

        let offset = self.offset;
        let index = self.index;
        let header_end = match offset.checked_add(REPLAY_PACKET_HEADER_SIZE) {
            Some(value) if value <= total_size => value,
            _ => {
                self.offset = total_size;
                return Some(Err(DecodeError::PacketHeaderOutOfBounds { offset }));
            }
        };

        let payload_size = match read_u32(self.packet_buffer, offset) {
            Ok(value) => value as usize,
            Err(error) => {
                self.offset = total_size;
                return Some(Err(error));
            }
        };
        let packet_type = match read_u32(self.packet_buffer, offset + 4) {
            Ok(value) => value,
            Err(error) => {
                self.offset = total_size;
                return Some(Err(error));
            }
        };
        let packet_size = match payload_size.checked_add(REPLAY_PACKET_HEADER_SIZE) {
            Some(value) => value,
            None => {
                self.offset = total_size;
                return Some(Err(DecodeError::PacketOutOfBounds {
                    index,
                    offset,
                    size: usize::MAX,
                }));
            }
        };
        let end = match offset.checked_add(packet_size) {
            Some(value) if value <= total_size => value,
            _ => {
                self.offset = total_size;
                return Some(Err(DecodeError::PacketOutOfBounds {
                    index,
                    offset,
                    size: packet_size,
                }));
            }
        };
        let clock = match read_f32(self.packet_buffer, offset + 8) {
            Ok(value) => value,
            Err(error) => {
                self.offset = total_size;
                return Some(Err(error));
            }
        };

        self.offset = end;
        self.index += 1;
        Some(Ok(PacketView {
            index,
            _offset: offset,
            _payload_size: payload_size,
            packet_type,
            clock,
            payload: &self.packet_buffer[header_end..end],
            raw: &self.packet_buffer[offset..end],
        }))
    }
}

fn decode_packet(packet: &PacketView<'_>, context: &DecodeContext) -> Vec<BattleEvent> {
    match packet.packet_type {
        0x08 => decode_entity_method(packet, context),
        0x0A => vec![decode_position(packet, context)],
        0x23 => decode_chat(packet).into_iter().collect(),
        0x03 | 0x05 => decode_visibility_or_create_entity(packet, context),
        0x07 => vec![decode_legacy_status(packet, context)],
        0x37 => decode_own_vehicle_battle_events_packet(packet, context),
        _ => Vec::new(),
    }
}

/// Extend JSON-derived context with confirmed Vehicle entities from the
/// packet stream.  Partial containers commonly have no participant table in
/// their sole JSON block, while their CreateEntity packets still carry the
/// stable avatar-session entity IDs used by subsequent position events.
fn enrich_context_from_packet_stream(
    packet_buffer: &[u8],
    context: &mut DecodeContext,
) -> Result<(), DecodeError> {
    for packet in PacketIter::new(packet_buffer) {
        register_vehicle(&packet?, context)?;
    }
    Ok(())
}

fn register_vehicle(
    packet: &PacketView<'_>,
    context: &mut DecodeContext,
) -> Result<(), DecodeError> {
    if packet.packet_type == 0x05 && packet.payload.len() >= 6 && read_u16(packet.payload, 4)? == 6
    {
        context.vehicle_ids.insert(read_i32(packet.payload, 0)?);
    }
    Ok(())
}

fn decode_entity_method(packet: &PacketView<'_>, context: &DecodeContext) -> Vec<BattleEvent> {
    if packet.payload.len() < 12 {
        return Vec::new();
    }

    let entity_id = read_i32(packet.payload, 0).unwrap_or_default();
    let method_id = read_i32(packet.payload, 4).unwrap_or_default();
    let declared_size = read_u32(packet.payload, 8).unwrap_or_default();
    let args = &packet.payload[12..];
    let mut entity_type = entity_type(entity_id, context).to_string();
    if entity_type == "unknown" && is_avatar_feedback_method(method_id) {
        entity_type = "avatar".to_string();
    }
    let method_name = method_name(&entity_type, method_id).to_string();
    let mut base_data = data_map([
        ("declared_size", json!(declared_size)),
        ("actual_size", json!(args.len())),
    ]);
    if entity_type != "vehicle"
        || matches!(
            method_id,
            MODERN_BATTLE_EVENT_METHOD | 5 | 7 | 8 | 10 | 39 | 63
        )
    {
        let prefix_len = args.len().min(32);
        base_data.insert(
            "args_prefix_hex".to_string(),
            json!(hex::encode(&args[..prefix_len])),
        );
    }

    let mut events = vec![BattleEvent {
        event_type: "entity_method".to_string(),
        packet_index: packet.index,
        packet_type: packet.packet_type,
        clock: packet.clock,
        entity_id: Some(entity_id),
        entity_type: entity_type.clone(),
        method_id: Some(method_id),
        method_name: method_name.clone(),
        target_id: None,
        source_id: None,
        old_health: None,
        new_health: None,
        damage: None,
        attack_reason: None,
        data: base_data.clone(),
    }];

    if entity_type == "vehicle" && method_id == MODERN_HEALTH_CHANGED_METHOD && args.len() >= 9 {
        let new_health = read_i16(args, 0).unwrap_or_default() as i32;
        let old_health = read_i16(args, 2).unwrap_or_default() as i32;
        let attacker_id = read_i32(args, 4).unwrap_or_default();
        let attack_reason = args[8];
        let damage = 0.max(old_health - 0.max(new_health));
        events.push(BattleEvent {
            event_type: "health_changed".to_string(),
            packet_index: packet.index,
            packet_type: packet.packet_type,
            clock: packet.clock,
            entity_id: Some(entity_id),
            entity_type: entity_type.clone(),
            method_id: Some(method_id),
            method_name: method_name.clone(),
            target_id: Some(entity_id),
            source_id: Some(attacker_id),
            old_health: Some(old_health),
            new_health: Some(new_health),
            damage: Some(damage),
            attack_reason: Some(attack_reason),
            data: base_data.clone(),
        });
        if old_health > 0 && new_health <= 0 {
            events.push(BattleEvent {
                event_type: "vehicle_killed".to_string(),
                packet_index: packet.index,
                packet_type: packet.packet_type,
                clock: packet.clock,
                entity_id: Some(entity_id),
                entity_type: entity_type.clone(),
                method_id: Some(method_id),
                method_name: method_name.clone(),
                target_id: Some(entity_id),
                source_id: Some(attacker_id),
                old_health: Some(old_health),
                new_health: Some(new_health),
                damage: Some(damage),
                attack_reason: Some(attack_reason),
                data: base_data.clone(),
            });
        }
    }

    if entity_type == "vehicle" && matches!(method_id, 5 | 10) && args.len() >= 4 {
        let source_id = read_i32(args, 0)
            .ok()
            .filter(|source_id| context.vehicle_ids.contains(source_id));
        events.push(BattleEvent {
            event_type: "show_damage_from_shot".to_string(),
            packet_index: packet.index,
            packet_type: packet.packet_type,
            clock: packet.clock,
            entity_id: Some(entity_id),
            entity_type: entity_type.clone(),
            method_id: Some(method_id),
            method_name: method_name.clone(),
            target_id: Some(entity_id),
            source_id,
            old_health: None,
            new_health: None,
            damage: None,
            attack_reason: None,
            data: base_data.clone(),
        });
    }

    if entity_type == "vehicle" && matches!(method_id, 7 | 8) && args.len() >= 4 {
        let source_id = read_i32(args, 0)
            .ok()
            .filter(|source_id| context.vehicle_ids.contains(source_id));
        events.push(BattleEvent {
            event_type: "show_damage_from_explosion".to_string(),
            packet_index: packet.index,
            packet_type: packet.packet_type,
            clock: packet.clock,
            entity_id: Some(entity_id),
            entity_type: entity_type.clone(),
            method_id: Some(method_id),
            method_name: method_name.clone(),
            target_id: Some(entity_id),
            source_id,
            old_health: None,
            new_health: None,
            damage: None,
            attack_reason: None,
            data: base_data.clone(),
        });
    }

    if entity_type == "vehicle" && method_id == 6 {
        events.push(BattleEvent {
            event_type: "show_shooting".to_string(),
            packet_index: packet.index,
            packet_type: packet.packet_type,
            clock: packet.clock,
            entity_id: Some(entity_id),
            entity_type: entity_type.clone(),
            method_id: Some(method_id),
            method_name: method_name.clone(),
            target_id: None,
            source_id: Some(entity_id),
            old_health: None,
            new_health: None,
            damage: None,
            attack_reason: None,
            data: base_data.clone(),
        });
    }

    if method_id == MODERN_BATTLE_EVENT_METHOD {
        if let Some(event) = decode_battle_event_method(
            args,
            packet,
            entity_id,
            &entity_type,
            method_id,
            &method_name,
            &base_data,
            context,
        ) {
            events.push(event);
        }
    }

    if method_id == AVATAR_NOTIFICATION_METHOD {
        if let Some(event) = decode_postbattle_damage_record(
            args,
            packet,
            entity_id,
            &entity_type,
            method_id,
            &method_name,
            &base_data,
            context,
        ) {
            events.push(event);
        }
    }

    if method_id == 0x01 && packet.raw.len() >= 30 {
        let new_health = read_u16(packet.raw, 24).unwrap_or_default() as i32;
        let source_id = read_u32(packet.raw, 26).unwrap_or_default() as i32;
        events.push(BattleEvent {
            event_type: "legacy_health_changed".to_string(),
            packet_index: packet.index,
            packet_type: packet.packet_type,
            clock: packet.clock,
            entity_id: Some(entity_id),
            entity_type: entity_type.clone(),
            method_id: Some(method_id),
            method_name: method_name.clone(),
            target_id: Some(entity_id),
            source_id: Some(source_id),
            old_health: None,
            new_health: Some(new_health),
            damage: None,
            attack_reason: None,
            data: base_data.clone(),
        });
    }

    if packet.raw.len() >= 43
        && read_u32(packet.raw, 24).unwrap_or_default() == LEGACY_TANK_DESTROYED_SIGNATURE
    {
        let target_id = read_u32(packet.raw, 30).unwrap_or_default() as i32;
        let destroyed_by = read_u32(packet.raw, 35).unwrap_or_default() as i32;
        let mut data = base_data.clone();
        data.insert("destruction_type".to_string(), json!(packet.raw[42]));
        events.push(BattleEvent {
            event_type: "legacy_vehicle_killed".to_string(),
            packet_index: packet.index,
            packet_type: packet.packet_type,
            clock: packet.clock,
            entity_id: Some(entity_id),
            entity_type,
            method_id: Some(method_id),
            method_name,
            target_id: Some(target_id),
            source_id: Some(destroyed_by),
            old_health: None,
            new_health: None,
            damage: None,
            attack_reason: None,
            data,
        });
    }

    events
}

#[allow(clippy::too_many_arguments)]
fn decode_postbattle_damage_record(
    args: &[u8],
    packet: &PacketView<'_>,
    entity_id: i32,
    entity_type: &str,
    method_id: i32,
    method_name: &str,
    base_data: &BTreeMap<String, Value>,
    context: &DecodeContext,
) -> Option<BattleEvent> {
    context.owner_vehicle_id?;
    let damage = extract_pop_up_record(args, POP_UP_RECORD_DAMAGE)?;
    if damage <= 0 || damage > i32::MAX as i64 {
        return None;
    }

    let mut data = base_data.clone();
    data.insert("record_id".to_string(), json!(POP_UP_RECORD_DAMAGE));
    data.insert("record_name".to_string(), json!("damageDealt"));
    data.insert("record_value".to_string(), json!(damage));
    data.insert(
        "source".to_string(),
        json!("Avatar.notification.data.popUpRecords"),
    );

    Some(BattleEvent {
        event_type: "postbattle_damage_record".to_string(),
        packet_index: packet.index,
        packet_type: packet.packet_type,
        clock: packet.clock,
        entity_id: Some(entity_id),
        entity_type: entity_type.to_string(),
        method_id: Some(method_id),
        method_name: method_name.to_string(),
        target_id: context.owner_vehicle_id,
        source_id: context.owner_vehicle_id,
        old_health: None,
        new_health: None,
        damage: Some(damage as i32),
        attack_reason: None,
        data,
    })
}

#[allow(clippy::too_many_arguments)]
fn decode_battle_event_method(
    args: &[u8],
    packet: &PacketView<'_>,
    entity_id: i32,
    entity_type: &str,
    method_id: i32,
    method_name: &str,
    base_data: &BTreeMap<String, Value>,
    context: &DecodeContext,
) -> Option<BattleEvent> {
    if args.len() < 3 {
        return None;
    }

    let event_code = [args[0], args[1]];
    if !VEHICLE_KILLED_BATTLE_EVENTS.contains(&event_code) {
        return None;
    }

    let value = decode_safe_pickle_scalars(&args[2..])?;
    let PickleScalar::Tuple(items) = &value else {
        return None;
    };
    if items.len() < 2 {
        return None;
    }
    let target_id = items[0].as_i32()?;
    let killer_id = items[1].as_i32()?;
    if !context.vehicle_ids.contains(&target_id) || !context.vehicle_ids.contains(&killer_id) {
        return None;
    }

    let mut data = base_data.clone();
    data.insert("event_code".to_string(), json!(hex::encode(event_code)));
    data.insert("decoded_payload".to_string(), value.to_json());

    Some(BattleEvent {
        event_type: "battle_vehicle_killed".to_string(),
        packet_index: packet.index,
        packet_type: packet.packet_type,
        clock: packet.clock,
        entity_id: Some(entity_id),
        entity_type: entity_type.to_string(),
        method_id: Some(method_id),
        method_name: method_name.to_string(),
        target_id: Some(target_id),
        source_id: Some(killer_id),
        old_health: None,
        new_health: None,
        damage: None,
        attack_reason: None,
        data,
    })
}

fn decode_safe_pickle_scalars(data: &[u8]) -> Option<PickleScalar> {
    let mut stack: Vec<PickleScalar> = Vec::new();
    let mut offset = 0usize;

    while offset < data.len() {
        let opcode = data[offset];
        offset += 1;
        match opcode {
            0x80 => {
                // PROTO: следующий байт содержит версию pickle.
                offset += 1;
                if offset > data.len() {
                    return None;
                }
            }
            0x28 => stack.push(PickleScalar::Mark),
            0x4A => {
                if offset + 4 > data.len() {
                    return None;
                }
                let value = i32::from_le_bytes(data[offset..offset + 4].try_into().ok()?) as i64;
                offset += 4;
                stack.push(PickleScalar::Int(value));
            }
            0x4B => {
                if offset >= data.len() {
                    return None;
                }
                let value = data[offset] as i64;
                offset += 1;
                stack.push(PickleScalar::Int(value));
            }
            0x4D => {
                if offset + 2 > data.len() {
                    return None;
                }
                let value = u16::from_le_bytes(data[offset..offset + 2].try_into().ok()?) as i64;
                offset += 2;
                stack.push(PickleScalar::Int(value));
            }
            0x8A => {
                if offset >= data.len() {
                    return None;
                }
                let size = data[offset] as usize;
                offset += 1;
                if size > 8 || offset + size > data.len() {
                    return None;
                }
                let mut buffer = [0u8; 8];
                buffer[..size].copy_from_slice(&data[offset..offset + size]);
                offset += size;
                stack.push(PickleScalar::Int(i64::from_le_bytes(buffer)));
            }
            0x29 => stack.push(PickleScalar::Tuple(Vec::new())),
            0x85 => {
                let value = stack.pop()?;
                stack.push(PickleScalar::Tuple(vec![value]));
            }
            0x86 => {
                let right = stack.pop()?;
                let left = stack.pop()?;
                stack.push(PickleScalar::Tuple(vec![left, right]));
            }
            0x87 => {
                let third = stack.pop()?;
                let second = stack.pop()?;
                let first = stack.pop()?;
                stack.push(PickleScalar::Tuple(vec![first, second, third]));
            }
            0x74 => {
                let mut items = Vec::new();
                while let Some(item) = stack.pop() {
                    if matches!(item, PickleScalar::Mark) {
                        items.reverse();
                        stack.push(PickleScalar::Tuple(items));
                        break;
                    }
                    items.push(item);
                }
                if !matches!(stack.last(), Some(PickleScalar::Tuple(_))) {
                    return None;
                }
            }
            0x2E => return stack.last().cloned(),
            _ => return None,
        }
    }

    None
}

fn extract_pop_up_record(data: &[u8], wanted_record_id: i64) -> Option<i64> {
    let key_pos = find_bytes(data, b"popUpRecords")?;
    let mut offset = key_pos + b"popUpRecords".len();

    while offset < data.len() && data[offset] != 0x5D {
        offset += 1;
    }
    if offset >= data.len() {
        return None;
    }
    offset += 1;

    let mut stack = Vec::<i64>::new();
    while offset < data.len() {
        let opcode = data[offset];
        offset += 1;
        match opcode {
            0x28 | 0x5D => {}
            0x4A => {
                if offset + 4 > data.len() {
                    return None;
                }
                let value = i32::from_le_bytes(data[offset..offset + 4].try_into().ok()?) as i64;
                offset += 4;
                stack.push(value);
            }
            0x4B => {
                if offset >= data.len() {
                    return None;
                }
                let value = data[offset] as i64;
                offset += 1;
                stack.push(value);
            }
            0x4D => {
                if offset + 2 > data.len() {
                    return None;
                }
                let value = u16::from_le_bytes(data[offset..offset + 2].try_into().ok()?) as i64;
                offset += 2;
                stack.push(value);
            }
            0x86 => {
                let value = stack.pop()?;
                let record_id = stack.pop()?;
                if record_id == wanted_record_id {
                    return Some(value);
                }
            }
            0x88 => stack.push(1),
            0x89 => stack.push(0),
            0x65 => return None,
            0x71 => offset += 1,
            0x72 => offset += 4,
            _ => return None,
        }
    }

    None
}

/// `0x0A` payload (45 bytes): entity id, space id, position, position error,
/// yaw, pitch, roll (`f32`) and an `is_volatile` byte. Yaw is the hull
/// heading: the direction `(sin yaw, cos yaw)` in the horizontal `x`/`z` plane.
fn position_vector(raw: &[u8], offset: usize) -> Option<[f32; 3]> {
    Some([
        read_f32(raw, offset).ok()?,
        read_f32(raw, offset + 4).ok()?,
        read_f32(raw, offset + 8).ok()?,
    ])
}

fn position_components(
    packet: &PacketView<'_>,
) -> (Option<i32>, Option<[f32; 3]>, Option<[f32; 3]>) {
    (
        read_i32(packet.raw, 12).ok(),
        position_vector(packet.raw, 20),
        position_vector(packet.raw, 44),
    )
}

fn decode_position(packet: &PacketView<'_>, context: &DecodeContext) -> BattleEvent {
    let (entity_id, position, orientation) = position_components(packet);
    let mut data = BTreeMap::new();
    if let Some(xyz) = position {
        data.insert("position".to_string(), json!(xyz));
    }
    if let Some(angles) = orientation {
        data.insert("hull_orientation".to_string(), json!(angles));
    }

    BattleEvent {
        event_type: "position".to_string(),
        packet_index: packet.index,
        packet_type: packet.packet_type,
        clock: packet.clock,
        entity_id,
        entity_type: entity_id
            .map(|id| entity_type(id, context).to_string())
            .unwrap_or_default(),
        method_id: None,
        method_name: String::new(),
        target_id: None,
        source_id: None,
        old_health: None,
        new_health: None,
        damage: None,
        attack_reason: None,
        data,
    }
}

fn decode_chat(packet: &PacketView<'_>) -> Option<BattleEvent> {
    if packet.raw.len() < 16 {
        return None;
    }
    let message_size = read_u32(packet.raw, 12).ok()? as usize;
    let start = 16usize;
    let end = start + message_size;
    if end > packet.raw.len() {
        return None;
    }
    let message = String::from_utf8_lossy(&packet.raw[start..end]).to_string();
    let mut data = BTreeMap::new();
    data.insert("message".to_string(), json!(message));
    Some(BattleEvent {
        event_type: "chat".to_string(),
        packet_index: packet.index,
        packet_type: packet.packet_type,
        clock: packet.clock,
        entity_id: None,
        entity_type: String::new(),
        method_id: None,
        method_name: String::new(),
        target_id: None,
        source_id: None,
        old_health: None,
        new_health: None,
        damage: None,
        attack_reason: None,
        data,
    })
}

fn decode_legacy_status(packet: &PacketView<'_>, context: &DecodeContext) -> BattleEvent {
    let entity_id = (packet.raw.len() >= 16)
        .then(|| read_u32(packet.raw, 12).ok().map(|value| value as i32))
        .flatten();
    let subtype = (packet.raw.len() >= 20)
        .then(|| read_u32(packet.raw, 16).ok().map(|value| value as i32))
        .flatten();
    let mut data = BTreeMap::new();
    data.insert("subtype".to_string(), json!(subtype));
    let mut event_type_name = "legacy_status";
    let mut new_health = None;
    if subtype == Some(0x05) && packet.raw.len() >= 26 {
        event_type_name = "legacy_health_status";
        new_health = read_u16(packet.raw, 24).ok().map(|value| value as i32);
    } else if subtype == Some(0x07) && packet.raw.len() >= 29 {
        event_type_name = "legacy_track_status";
        data.insert("destroyed_track_id".to_string(), json!(packet.raw[28]));
    }

    BattleEvent {
        event_type: event_type_name.to_string(),
        packet_index: packet.index,
        packet_type: packet.packet_type,
        clock: packet.clock,
        entity_id,
        entity_type: entity_id
            .map(|id| entity_type(id, context).to_string())
            .unwrap_or_default(),
        method_id: subtype,
        method_name: String::new(),
        target_id: None,
        source_id: None,
        old_health: None,
        new_health,
        damage: None,
        attack_reason: None,
        data,
    }
}

fn simple_entity_event(
    packet: &PacketView<'_>,
    event_type_name: &str,
    context: &DecodeContext,
) -> BattleEvent {
    let entity_id = (packet.raw.len() >= 16)
        .then(|| read_u32(packet.raw, 12).ok().map(|value| value as i32))
        .flatten();
    BattleEvent {
        event_type: event_type_name.to_string(),
        packet_index: packet.index,
        packet_type: packet.packet_type,
        clock: packet.clock,
        entity_id,
        entity_type: entity_id
            .map(|id| entity_type(id, context).to_string())
            .unwrap_or_default(),
        method_id: None,
        method_name: String::new(),
        target_id: None,
        source_id: None,
        old_health: None,
        new_health: None,
        damage: None,
        attack_reason: None,
        data: BTreeMap::new(),
    }
}

fn decode_own_vehicle_battle_events_packet(
    packet: &PacketView<'_>,
    context: &DecodeContext,
) -> Vec<BattleEvent> {
    let Some(owner_vehicle_id) = context.owner_vehicle_id else {
        return Vec::new();
    };
    let mut events = Vec::new();
    let mut offset = 0usize;
    while offset + 16 <= packet.payload.len() {
        if packet.payload[offset] != 0x01 || packet.payload[offset + 1] != BATTLE_EVENT_TYPE_DAMAGE
        {
            offset += 1;
            continue;
        }
        let Ok(target_id) = read_i32(packet.payload, offset + 2) else {
            offset += 1;
            continue;
        };
        if !context.vehicle_ids.contains(&target_id) {
            offset += 1;
            continue;
        }
        if packet.payload[offset + 6..offset + 9] != [0x10, 0xFE, 0x00] {
            offset += 1;
            continue;
        }
        if packet.payload[offset + 13..offset + 16] != [0x00, 0x01, 0x00] {
            offset += 1;
            continue;
        }
        let Ok(encoded_damage) = read_u32(packet.payload, offset + 9) else {
            offset += 1;
            continue;
        };
        if encoded_damage == 0 || encoded_damage % 2 != 0 {
            offset += 1;
            continue;
        }
        let damage = (encoded_damage / 2) as i32;
        let mut data = data_map([
            ("encoded_damage", json!(encoded_damage)),
            ("battle_event_type", json!(BATTLE_EVENT_TYPE_DAMAGE)),
            (
                "battle_event_name",
                json!(battle_event_type_name(BATTLE_EVENT_TYPE_DAMAGE)),
            ),
            ("record_offset", json!(offset)),
        ]);
        data.insert(
            "payload_prefix_hex".to_string(),
            json!(hex::encode(&packet.payload[..packet.payload.len().min(64)])),
        );
        events.push(BattleEvent {
            event_type: "own_vehicle_battle_damage_event".to_string(),
            packet_index: packet.index,
            packet_type: packet.packet_type,
            clock: packet.clock,
            entity_id: Some(owner_vehicle_id),
            entity_type: "own_vehicle".to_string(),
            method_id: None,
            method_name: "OwnVehicle.onBattleEvents".to_string(),
            target_id: Some(target_id),
            source_id: Some(owner_vehicle_id),
            old_health: None,
            new_health: None,
            damage: Some(damage),
            attack_reason: None,
            data,
        });
        offset += 16;
    }
    events
}

fn decode_visibility_or_create_entity(
    packet: &PacketView<'_>,
    context: &DecodeContext,
) -> Vec<BattleEvent> {
    let base_event = simple_entity_event(packet, "visibility_or_create_entity", context);
    let Some(entity_id) = base_event.entity_id else {
        return vec![base_event];
    };
    if base_event.entity_type != "vehicle" {
        return vec![base_event];
    }

    let Some((health, marker_offset)) = extract_visibility_health(packet.payload) else {
        return vec![base_event];
    };
    if context
        .vehicle_max_health
        .get(&entity_id)
        .is_some_and(|max_health| health > *max_health)
    {
        return vec![base_event];
    }

    let mut data = BTreeMap::new();
    data.insert("marker_offset".to_string(), json!(marker_offset));
    vec![
        base_event,
        BattleEvent {
            event_type: "visibility_health_snapshot".to_string(),
            packet_index: packet.index,
            packet_type: packet.packet_type,
            clock: packet.clock,
            entity_id: Some(entity_id),
            entity_type: "vehicle".to_string(),
            method_id: None,
            method_name: String::new(),
            target_id: Some(entity_id),
            source_id: None,
            old_health: None,
            new_health: Some(health),
            damage: None,
            attack_reason: None,
            data,
        },
    ]
}

fn extract_visibility_health(payload: &[u8]) -> Option<(i32, usize)> {
    if payload.len() < 64 {
        return None;
    }

    let search_end = payload.len().saturating_sub(6).min(96);
    for offset in 48..search_end {
        if payload[offset] == 0x0E && payload[offset + 3] == 0x0F && payload[offset + 6] == 0x10 {
            let health = read_u16(payload, offset + 4).ok()? as i32;
            return Some((health, offset));
        }
    }
    None
}

fn estimate_owner_values(events: &[BattleEvent], context: &DecodeContext) -> BTreeMap<String, i32> {
    let Some(owner_vehicle_id) = context.owner_vehicle_id else {
        return BTreeMap::new();
    };
    let owner_team = context.vehicle_teams.get(&owner_vehicle_id).copied();
    let owner_death_clock = events
        .iter()
        .filter(|event| {
            matches!(
                event.event_type.as_str(),
                "vehicle_killed" | "battle_vehicle_killed" | "legacy_vehicle_killed"
            ) && event.target_id == Some(owner_vehicle_id)
        })
        .map(|event| event.clock)
        .min_by(|left, right| left.total_cmp(right));
    let mut owner_health_kill_targets = HashSet::new();
    for event in events {
        if event.event_type != "vehicle_killed" || event.source_id != Some(owner_vehicle_id) {
            continue;
        }
        let Some(target_id) = event.target_id else {
            continue;
        };
        let target_team = context.vehicle_teams.get(&target_id).copied();
        if owner_team.is_none() || target_team != owner_team {
            owner_health_kill_targets.insert(target_id);
        }
    }

    let mut health_damage = 0i32;
    let mut feedback_damage = 0i32;
    let mut spotting_damage = 0i32;
    let mut track_assist_damage = 0i32;
    let mut stun_assist_damage = 0i32;
    let mut smoke_assist_damage = 0i32;
    let mut inspire_assist_damage = 0i32;
    let mut postbattle_damage = None::<i32>;
    let mut killed = HashSet::new();
    let mut last_health: HashMap<i32, i32> = HashMap::new();
    let mut direct_damage_by_target: HashMap<i32, i32> = HashMap::new();

    for event in events {
        if event.event_type == "postbattle_damage_record" {
            postbattle_damage = event.damage;
            continue;
        }

        if matches!(
            event.event_type.as_str(),
            "health_changed" | "visibility_health_snapshot" | "legacy_health_status"
        ) {
            if let (Some(target_id), Some(new_health)) = (event.target_id, event.new_health) {
                if event.event_type == "health_changed" || new_health > 0 {
                    last_health.insert(target_id, new_health);
                }
            }
        }

        if event.event_type == "battle_feedback_event" {
            let Some(target_id) = event.target_id else {
                continue;
            };
            let target_team = context.vehicle_teams.get(&target_id).copied();
            if owner_team.is_some() && target_team == owner_team {
                continue;
            }
            let damage_value = event.damage.unwrap_or_default().max(0);
            match battle_event_type_from_data(event) {
                Some(BATTLE_EVENT_TYPE_DAMAGE) => feedback_damage += damage_value,
                Some(BATTLE_EVENT_TYPE_KILL) => {
                    killed.insert(target_id);
                }
                Some(BATTLE_EVENT_TYPE_RADIO_ASSIST) => spotting_damage += damage_value,
                Some(BATTLE_EVENT_TYPE_TRACK_ASSIST) => track_assist_damage += damage_value,
                Some(BATTLE_EVENT_TYPE_STUN_ASSIST) => stun_assist_damage += damage_value,
                Some(BATTLE_EVENT_TYPE_SMOKE_ASSIST) => smoke_assist_damage += damage_value,
                Some(BATTLE_EVENT_TYPE_INSPIRE_ASSIST) => inspire_assist_damage += damage_value,
                _ => {}
            }
            continue;
        }

        if event.event_type == "own_vehicle_battle_damage_event" {
            if context.battle_type != Some(1) {
                continue;
            }
            if owner_death_clock.is_some_and(|death_clock| event.clock > death_clock + 0.25) {
                continue;
            }
            let Some(target_id) = event.target_id else {
                continue;
            };
            let target_team = context.vehicle_teams.get(&target_id).copied();
            if owner_team.is_some() && target_team == owner_team {
                continue;
            }
            let damage = event.damage.unwrap_or_default().max(0);
            feedback_damage += damage;
            if damage > 0 {
                *direct_damage_by_target.entry(target_id).or_default() += damage;
            }
            continue;
        }

        if !matches!(
            event.event_type.as_str(),
            "health_changed" | "vehicle_killed" | "battle_vehicle_killed"
        ) {
            continue;
        }
        if event.source_id != Some(owner_vehicle_id) {
            continue;
        }
        let Some(target_id) = event.target_id else {
            continue;
        };
        let target_team = context.vehicle_teams.get(&target_id).copied();
        if owner_team.is_some() && target_team == owner_team {
            continue;
        }

        if event.event_type == "health_changed" {
            let damage = event.damage.unwrap_or_default().max(0);
            health_damage += damage;
            if damage > 0 {
                *direct_damage_by_target.entry(target_id).or_default() += damage;
            }
        }
        if event.event_type == "battle_vehicle_killed" {
            let mut residual_health = last_health
                .get(&target_id)
                .copied()
                .unwrap_or_default()
                .max(0);
            if owner_health_kill_targets.contains(&target_id) {
                residual_health = 0;
            }
            if residual_health == 0
                && !direct_damage_by_target.contains_key(&target_id)
                && !last_health.contains_key(&target_id)
            {
                residual_health = context
                    .vehicle_max_health
                    .get(&target_id)
                    .copied()
                    .unwrap_or_default()
                    .max(0);
            }
            if residual_health > 0 {
                health_damage += residual_health;
                *direct_damage_by_target.entry(target_id).or_default() += residual_health;
                last_health.insert(target_id, 0);
            }
        }
        if matches!(
            event.event_type.as_str(),
            "vehicle_killed" | "battle_vehicle_killed"
        ) {
            killed.insert(target_id);
        }
    }

    let damage = postbattle_damage.unwrap_or_else(|| health_damage.max(feedback_damage));
    BTreeMap::from([
        ("damage".to_string(), damage),
        ("kills".to_string(), killed.len() as i32),
        ("spotting_damage".to_string(), spotting_damage),
        ("track_assist_damage".to_string(), track_assist_damage),
        ("stun_assist_damage".to_string(), stun_assist_damage),
        ("smoke_assist_damage".to_string(), smoke_assist_damage),
        ("inspire_assist_damage".to_string(), inspire_assist_damage),
    ])
}

fn build_diagnostics(events: &[BattleEvent]) -> BTreeMap<String, Value> {
    let mut event_type_counts: HashMap<String, usize> = HashMap::new();
    let mut feedback_counts: HashMap<String, usize> = HashMap::new();
    let mut unknown_method_counts: HashMap<String, usize> = HashMap::new();

    for event in events {
        *event_type_counts
            .entry(event.event_type.clone())
            .or_default() += 1;

        if event.event_type == "battle_feedback_event" {
            let event_type = battle_event_type_from_data(event).unwrap_or_default();
            let event_name = event
                .data
                .get("battle_event_name")
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN");
            *feedback_counts
                .entry(format!("{event_type}:{event_name}"))
                .or_default() += 1;
        }

        if event.event_type == "entity_method"
            && (event.method_name.is_empty() || event.entity_type == "unknown")
        {
            let method_id = event.method_id.unwrap_or_default();
            let actual_size = event
                .data
                .get("actual_size")
                .and_then(Value::as_u64)
                .unwrap_or_default();
            *unknown_method_counts
                .entry(format!(
                    "{}|{}|{}|{}",
                    event.entity_type, method_id, event.method_name, actual_size
                ))
                .or_default() += 1;
        }
    }

    BTreeMap::from([
        (
            "top_event_types".to_string(),
            json!(top_count_objects(&event_type_counts, 20)),
        ),
        (
            "battle_feedback_event_counts".to_string(),
            json!(top_count_objects(&feedback_counts, 30)),
        ),
        (
            "top_unknown_methods".to_string(),
            json!(top_count_objects(&unknown_method_counts, 30)),
        ),
    ])
}

fn top_count_objects(counts: &HashMap<String, usize>, limit: usize) -> Vec<Value> {
    let mut items: Vec<_> = counts.iter().collect();
    items.sort_by(|(left_key, left_count), (right_key, right_count)| {
        right_count
            .cmp(left_count)
            .then_with(|| left_key.cmp(right_key))
    });
    items
        .into_iter()
        .take(limit)
        .map(|(key, count)| json!({"key": key, "count": count}))
        .collect()
}

fn context_from_payload(replay_payload: Option<&Value>) -> DecodeContext {
    let mut context = DecodeContext::default();
    let Some(Value::Array(payload)) = replay_payload else {
        return context;
    };
    if payload.len() < 2 {
        return context;
    }

    context.battle_type = payload
        .first()
        .and_then(Value::as_object)
        .and_then(|first| first.get("battleType"))
        .and_then(value_to_i32);

    let owner_name = payload
        .first()
        .and_then(Value::as_object)
        .and_then(|first| first.get("playerName"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let vehicle_block = payload
        .get(1)
        .and_then(Value::as_array)
        .and_then(|second| second.get(1))
        .and_then(Value::as_object)
        .or_else(|| {
            payload
                .first()
                .and_then(Value::as_object)
                .and_then(|first| first.get("vehicles"))
                .and_then(Value::as_object)
        });
    let Some(vehicle_block) = vehicle_block else {
        return context;
    };

    for (raw_id, data) in vehicle_block {
        let Ok(vehicle_id) = raw_id.parse::<i32>() else {
            continue;
        };
        context.vehicle_ids.insert(vehicle_id);
        if let Some(data) = data.as_object() {
            if let Some(team) = data.get("team").and_then(value_to_i32) {
                context.vehicle_teams.insert(vehicle_id, team);
            }
            if let Some(max_health) = data.get("maxHealth").and_then(value_to_i32) {
                context.vehicle_max_health.insert(vehicle_id, max_health);
            }
            if !owner_name.is_empty()
                && data.get("name").and_then(Value::as_str) == Some(owner_name)
            {
                context.owner_vehicle_id = Some(vehicle_id);
            }
        }
    }

    context
}

fn entity_type(entity_id: i32, context: &DecodeContext) -> &'static str {
    if context.vehicle_ids.contains(&entity_id) {
        "vehicle"
    } else {
        "unknown"
    }
}

fn method_name(entity_type: &str, method_id: i32) -> &'static str {
    if method_id == MODERN_BATTLE_EVENT_METHOD {
        return "replayEvent";
    }
    if entity_type == "avatar" {
        return match method_id {
            38 => "avatarMethod38",
            AVATAR_NOTIFICATION_METHOD => "avatarNotification",
            60 => "showShotResults",
            64 => "onBattleEvents",
            66 => "replayEvent",
            67 => "avatarMethod67",
            73 => "questProgress",
            _ => "",
        };
    }
    if entity_type == "vehicle" {
        return match method_id {
            3 => "onHealthChanged",
            5 | 10 => "showDamageFromShot",
            6 => "showShooting",
            7 => "showDamageFromExplosion",
            8 => "showExplosionOrTracer",
            1 => "onHealthChanged",
            11 => "moduleDamage",
            17 => "trackOrTarget",
            _ => "",
        };
    }
    match method_id {
        1 => "onHealthChanged",
        5 => "showDamageFromShot",
        11 => "moduleDamage",
        17 => "trackOrTarget",
        _ => "",
    }
}

fn is_avatar_feedback_method(method_id: i32) -> bool {
    matches!(
        method_id,
        38 | AVATAR_NOTIFICATION_METHOD | 60 | 64 | MODERN_BATTLE_EVENT_METHOD | 67 | 73
    )
}

fn battle_event_type_from_data(event: &BattleEvent) -> Option<u8> {
    event
        .data
        .get("battle_event_type")
        .and_then(Value::as_u64)
        .and_then(|value| u8::try_from(value).ok())
}

fn battle_event_details_are_damage_like(event_type: u8) -> bool {
    matches!(
        event_type,
        BATTLE_EVENT_TYPE_RADIO_ASSIST
            | BATTLE_EVENT_TYPE_TRACK_ASSIST
            | BATTLE_EVENT_TYPE_TANKING
            | BATTLE_EVENT_TYPE_CRIT
            | BATTLE_EVENT_TYPE_DAMAGE
            | BATTLE_EVENT_TYPE_RECEIVED_DAMAGE
            | BATTLE_EVENT_TYPE_STUN_ASSIST
            | BATTLE_EVENT_TYPE_SMOKE_ASSIST
            | BATTLE_EVENT_TYPE_INSPIRE_ASSIST
    )
}

fn unpack_damage_details(packed: u64) -> PackedDamageDetails {
    PackedDamageDetails {
        damage: ((packed >> 25) & 0xFFFF) as i32,
        attack_reason: ((packed >> 17) & 0xFF) as u8,
        is_burst: ((packed >> 16) & 1) != 0,
        shell_type_id: ((packed >> 9) & 0x7F) as u8,
        shell_is_gold: ((packed >> 8) & 1) != 0,
        secondary_attack_reason: (packed & 0xFF) as u8,
        is_role_action: ((packed >> 41) & 1) != 0,
    }
}

fn battle_event_type_name(event_type: u8) -> &'static str {
    match event_type {
        0 => "SPOTTED",
        BATTLE_EVENT_TYPE_RADIO_ASSIST => "RADIO_ASSIST",
        BATTLE_EVENT_TYPE_TRACK_ASSIST => "TRACK_ASSIST",
        3 => "BASE_CAPTURE_POINTS",
        4 => "BASE_CAPTURE_DROPPED",
        BATTLE_EVENT_TYPE_TANKING => "TANKING",
        BATTLE_EVENT_TYPE_CRIT => "CRIT",
        BATTLE_EVENT_TYPE_DAMAGE => "DAMAGE",
        BATTLE_EVENT_TYPE_KILL => "KILL",
        9 => "RECEIVED_CRIT",
        BATTLE_EVENT_TYPE_RECEIVED_DAMAGE => "RECEIVED_DAMAGE",
        BATTLE_EVENT_TYPE_STUN_ASSIST => "STUN_ASSIST",
        12 => "TARGET_VISIBILITY",
        13 => "ENEMY_SECTOR_CAPTURED",
        14 => "DESTRUCTIBLE_DAMAGED",
        15 => "DESTRUCTIBLE_DESTROYED",
        16 => "DESTRUCTIBLES_DEFENDED",
        17 => "DEFENDER_BONUS",
        BATTLE_EVENT_TYPE_SMOKE_ASSIST => "SMOKE_ASSIST",
        BATTLE_EVENT_TYPE_INSPIRE_ASSIST => "INSPIRE_ASSIST",
        20 => "BASE_CAPTURE_BLOCKED",
        21 => "MULTI_STUN",
        22 => "DETECTED",
        23 => "EQUIPMENT_TIMER_EXPIRED",
        24 => "BUFF_APPLIED",
        25 => "BUFF_EFFECT_APPLIED",
        _ => "UNKNOWN",
    }
}

fn data_map(items: impl IntoIterator<Item = (&'static str, Value)>) -> BTreeMap<String, Value> {
    items
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect()
}

fn value_to_i32(value: &Value) -> Option<i32> {
    if let Some(value) = value.as_i64() {
        return i32::try_from(value).ok();
    }
    value.as_str()?.parse::<i32>().ok()
}

fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, DecodeError> {
    let bytes: [u8; 2] = data
        .get(offset..offset + 2)
        .ok_or(DecodeError::JsonBlockOutOfBounds)?
        .try_into()
        .map_err(|_| DecodeError::JsonBlockOutOfBounds)?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_i16(data: &[u8], offset: usize) -> Result<i16, DecodeError> {
    Ok(read_u16(data, offset)? as i16)
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, DecodeError> {
    let bytes: [u8; 4] = data
        .get(offset..offset + 4)
        .ok_or(DecodeError::JsonBlockOutOfBounds)?
        .try_into()
        .map_err(|_| DecodeError::JsonBlockOutOfBounds)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_i32(data: &[u8], offset: usize) -> Result<i32, DecodeError> {
    Ok(read_u32(data, offset)? as i32)
}

fn read_f32(data: &[u8], offset: usize) -> Result<f32, DecodeError> {
    let bytes: [u8; 4] = data
        .get(offset..offset + 4)
        .ok_or(DecodeError::JsonBlockOutOfBounds)?
        .try_into()
        .map_err(|_| DecodeError::JsonBlockOutOfBounds)?;
    Ok(f32::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_container_keeps_binary_boundary_and_header_vehicle_context() {
        let first = br#"{"playerName":"Owner","vehicles":{"42":{"name":"Owner","team":1,"maxHealth":1500}}}"#;
        let binary = b"partial-binary";
        let mut data = Vec::new();
        data.extend_from_slice(&MTREPLAY_MAGIC.to_le_bytes());
        data.extend_from_slice(&MTREPLAY_PARTIAL_JSON_BLOCK_COUNT.to_le_bytes());
        data.extend_from_slice(&(first.len() as u32).to_le_bytes());
        data.extend_from_slice(first);
        data.extend_from_slice(binary);

        let (payload, extracted_binary) = extract_payload_and_binary(&data).expect("partial");

        assert_eq!(extracted_binary, binary);
        let context = context_from_payload(payload.as_ref());
        assert!(context.vehicle_ids.contains(&42));
        assert_eq!(context.owner_vehicle_id, Some(42));
        assert_eq!(context.vehicle_teams.get(&42), Some(&1));
    }

    #[test]
    fn unsupported_container_block_count_reports_both_supported_kinds() {
        let error = DecodeError::UnsupportedReplayVersion(3);

        assert_eq!(
            error.details().get("supported_json_block_counts"),
            Some(&json!([
                MTREPLAY_PARTIAL_JSON_BLOCK_COUNT,
                MTREPLAY_COMPLETE_JSON_BLOCK_COUNT,
            ])),
        );
    }

    #[test]
    fn binary_create_entity_marks_partial_position_as_vehicle_without_json_vehicle_table() {
        fn packet(packet_type: u32, clock: f32, payload: &[u8]) -> Vec<u8> {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&packet_type.to_le_bytes());
            bytes.extend_from_slice(&clock.to_le_bytes());
            bytes.extend_from_slice(payload);
            bytes
        }

        let vehicle_id = 42_i32;
        let mut create_entity = Vec::new();
        create_entity.extend_from_slice(&vehicle_id.to_le_bytes());
        create_entity.extend_from_slice(&6_u16.to_le_bytes());
        create_entity.extend_from_slice(&0_i32.to_le_bytes());

        let mut position = Vec::new();
        position.extend_from_slice(&vehicle_id.to_le_bytes());
        position.extend_from_slice(&0_u32.to_le_bytes());
        position.extend_from_slice(&10_f32.to_le_bytes());
        position.extend_from_slice(&20_f32.to_le_bytes());
        position.extend_from_slice(&30_f32.to_le_bytes());

        let mut packet_buffer = packet(0x05, 0.0, &create_entity);
        packet_buffer.extend(packet(0x0A, 1.0, &position));
        let partial_payload = json!([{"playerName": "Owner"}, []]);

        let result =
            BattleEventDecoder::decode_packet_buffer(&packet_buffer, None, Some(&partial_payload))
                .expect("partial event stream");
        let position_event = result
            .events
            .iter()
            .find(|event| event.event_type == "position")
            .expect("position event");

        assert_eq!(position_event.entity_id, Some(vehicle_id));
        assert_eq!(position_event.entity_type, "vehicle");
    }

    #[test]
    fn position_reads_hull_orientation_from_the_45_byte_payload() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&42_i32.to_le_bytes());
        payload.extend_from_slice(&0_u32.to_le_bytes());
        for value in [10_f32, 20.0, 30.0, 0.0, 0.0, 0.0, 2.5, 0.125, -0.25] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        payload.push(1);
        assert_eq!(payload.len(), 45);
        let mut raw = Vec::new();
        raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        raw.extend_from_slice(&0x0A_u32.to_le_bytes());
        raw.extend_from_slice(&1_f32.to_le_bytes());
        raw.extend_from_slice(&payload);

        let result = BattleEventDecoder::decode_packet_buffer(&raw, None, None)
            .expect("position event stream");
        let position = result
            .events
            .iter()
            .find(|event| event.event_type == "position")
            .expect("position event");

        assert_eq!(
            position.data.get("position"),
            Some(&json!([10.0, 20.0, 30.0]))
        );
        assert_eq!(
            position.data.get("hull_orientation"),
            Some(&json!([2.5, 0.125, -0.25]))
        );
    }
}

pub mod binary;
mod methods;
mod network;
mod pickle;
mod registry;
mod state;
mod wire;

pub fn analyze_replay(
    input: &[u8],
    limits: &DecodeLimits,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if input.len() > limits.max_input_bytes {
        return Err("input too large".into());
    }
    binary::analysis_json(
        &input[split_replay_container(input)?.binary_offset..],
        limits,
        true,
    )
}
const SCHEMAS: &[(&str, [&str; 3])] = include!(concat!(env!("OUT_DIR"), "/schemas.rs"));

fn resolve(data: &mut Value) -> Result<(), Box<dyn std::error::Error>> {
    let mut schemas = [Value::Null, Value::Null, Value::Null];
    if let Some((version, files)) = SCHEMAS
        .iter()
        .find(|(v, _)| data["protocol_context"]["game_version"] == *v)
    {
        for (schema, file) in schemas.iter_mut().zip(files) {
            *schema = serde_json::from_str(file)?;
            if schema["game_version"] != *version
                || schema["source"]["kind"] != "lesta_entity_defs_generated"
            {
                return Err("invalid embedded protocol schema".into());
            }
        }
    }
    let [methods, props, components] = schemas;
    methods::relationships(data);
    if let Some((ty, p)) = props["entity_types"]
        .as_object()
        .and_then(|m| m.iter().find(|(_, v)| v["name"] == "vehicle"))
    {
        state::apply(data, ty, &p["exposed_properties"]);
    }
    methods::apply(data, &methods);
    network::enrich(data, &components);
    Ok(())
}

#[test]
fn exact_protocol_versions() {
    for (version, _) in SCHEMAS.iter().chain(std::iter::once(&("0.0.0.0", [""; 3]))) {
        let mut data = json!({"protocol_context":{"game_version":version},"packets":[],"events":[],"diagnostics":{}});
        resolve(&mut data).unwrap();
        assert_eq!(
            data["diagnostics"]["protocol_schema"]["loaded"],
            *version != "0.0.0.0"
        );
    }
}
