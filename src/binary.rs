use crate::{
    decrypt_and_decompress_with_limits, parse_binary_block_with_limits, to_json_limited,
    BattleEventDecodeResult, BattleEventDecoder, DecodeError, DecodeLimits, DecoderEnvelope,
    DecoderIssue, DecoderProfile, REPLAY_PACKET_HEADER_SIZE,
};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
#[path = "analysis.rs"]
pub(crate) mod analysis;
/// Avatar state packet: Avatar entity id at offset 0, `playerVehicleID` at offset 10.
const PACKET_AVATAR_STATE: u32 = 0x01;
const AVATAR_STATE_PLAYER_VEHICLE_OFFSET: usize = 10;

#[derive(Debug, Serialize)]
pub struct RawPacketOutput {
    packet_index: usize,
    packet_type: u32,
    clock: f32,
    payload_hex: String,
}

/// Position of one packet inside the decompressed packet buffer.
#[derive(Debug, Clone)]
pub struct PacketRef {
    index: usize,
    packet_type: u32,
    clock: f32,
    payload: Range<usize>,
}

impl PacketRef {
    fn payload<'a>(&self, packet_buffer: &'a [u8]) -> &'a [u8] {
        &packet_buffer[self.payload.clone()]
    }

    pub fn to_output(&self, packet_buffer: &[u8]) -> RawPacketOutput {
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
pub struct BinaryProtocolContext {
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
        let (Ok(entity_id), Ok(entity_type_id)) =
            (read_i32_at(payload, 0), read_u16_at(payload, 4))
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
        let (Ok(entity_id), Ok(entity_type_id)) =
            (read_i32_at(payload, 0), read_u16_at(payload, 4))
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
        Value::Array(vec![
            json!({}),
            Value::Array(vec![json!({}), Value::Object(vehicle_block)]),
        ])
    }
}

fn semantic_entity_type(entity_type_id: u16) -> &'static str {
    match entity_type_id {
        2 => "avatar",
        6 => "vehicle",
        _ => "unknown",
    }
}

/// Result of decoding a binary section with entity context taken only from
/// binary packets.
pub struct BinaryOnlyDecode {
    pub result: BattleEventDecodeResult,
    pub packet_buffer: Vec<u8>,
    pub packets: Vec<PacketRef>,
    pub protocol_context: BinaryProtocolContext,
}

pub fn decode_binary_only(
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

pub fn protocol_warnings(notes: &[String]) -> Vec<DecoderIssue> {
    notes
        .iter()
        .map(|note| DecoderIssue::new("protocol_note", note, BTreeMap::new()))
        .collect()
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

/// Decode the binary section, without consulting results or replay metadata.
pub fn analysis_json(
    binary: &[u8],
    limits: &DecodeLimits,
    resolved: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let decoded = decode_binary_only(binary, limits)?;
    let (output, warnings) = analysis::build_analysis_output(
        decoded.result,
        &decoded.packet_buffer,
        &decoded.packets,
        &decoded.protocol_context,
    );
    let hash = Some(output.binary_sha256.clone());
    if !resolved {
        let envelope = DecoderEnvelope::success(DecoderProfile::Analysis, output, warnings, hash);
        envelope.validate()?;
        return Ok(to_json_limited(&envelope, limits.max_output_bytes)?);
    }
    let mut data: Value =
        serde_json::from_slice(&to_json_limited(&output, limits.max_output_bytes)?)?;
    drop(output);
    crate::resolve(&mut data)?;
    if data["events"]
        .as_array()
        .is_some_and(|v| v.len() > limits.max_events)
    {
        return Err(DecodeError::EventLimitExceeded {
            limit: limits.max_events,
        }
        .into());
    }
    let envelope = DecoderEnvelope::success(DecoderProfile::Analysis, data, warnings, hash);
    envelope.validate()?;
    Ok(to_json_limited(&envelope, limits.max_output_bytes)?)
}
