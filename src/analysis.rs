//! Профиль `analysis` команды `decode`: только то, что нужно разбору боя.
//!
//! Полный поток событий реплея — 50–140 тыс. записей, почти все из них позиции
//! и обновления свойств машин, не связанные с владельцем. Профиль оставляет:
//!
//! - методы сущностей, где владелец — участник: все методы Avatar записавшего
//!   игрока, все методы машины владельца и методы других машин, где владелец
//!   указан атакующим (`source_id`);
//! - `health_changed` и `vehicle_killed` всех машин;
//! - пакеты видимости и CreateEntity (контекст арены);
//! - позиции владельца, прореженные до одной точки в секунду, плюс ближайшие
//!   точки вокруг каждого события с его участием;
//! - позиции остальных машин в окне ±2 с вокруг событий с участием владельца
//!   и последнюю точку перед их смертью;
//! - события `arena_period` из `Avatar.updateArena` (`ARENA_UPDATE.PERIOD`);
//! - треки всех машин для тепловых карт: `track_positions` — позиции `0x0A`,
//!   прореженные до одной точки в секунду, и `minimap_positions` — позиции
//!   миникарты из `Avatar.updatePositions` с ID машин. Это отдельные типы
//!   событий: в позиции разбора боя (`position`) они не попадают.
//!
//! Сырые пакеты передаются только те, для которых нужны схемы протокола: пакеты
//! отобранных методов (для разбора аргументов по схеме версии), CreateEntity,
//! состояние/свойства машины владельца и все пакеты сетевых объектов
//! `0x32`/`0x37` (компоненты сущностей: `OwnVehicle.onBattleEvents` и др.,
//! разбираются по схеме компонентов версии в `network`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;

use crate::{BattleEvent, BattleEventDecodeResult, DecoderIssue};
use flate2::read::ZlibDecoder;
use serde::Serialize;
use serde_json::{json, Value};

use super::{protocol_warnings, BinaryProtocolContext, PacketRef, RawPacketOutput};

const PACKET_VISIBILITY: u32 = 0x03;
const PACKET_CREATE_ENTITY: u32 = 0x05;
const PACKET_OWNER_STATE: u32 = 0x06;
const PACKET_ENTITY_PROPERTY: u32 = 0x07;
const PACKET_ENTITY_METHOD: u32 = 0x08;
const PACKET_NETWORK_OBJECT_CREATE: u32 = 0x32;
const PACKET_NETWORK_OBJECT_MESSAGES: u32 = 0x37;
const ENTITY_METHOD_ARGS_OFFSET: usize = 12;

/// Индексы `Avatar.updateArena` и `Avatar.updatePositions` в точных схемах
/// Lesta 1.44–1.46. Rust не знает имён методов: Python отбрасывает
/// `arena_period` и `minimap_positions`, если схема версии называет метод иначе.
const AVATAR_UPDATE_ARENA_METHOD: i32 = 66;
const AVATAR_UPDATE_POSITIONS_METHOD: i32 = 67;
const ARENA_UPDATE_VEHICLE_LIST: u8 = 1;
const ARENA_UPDATE_VEHICLE_ADDED: u8 = 2;
const ARENA_UPDATE_PERIOD: u8 = 3;
const ARENA_PERIOD_NAMES: [&str; 5] = ["idle", "waiting", "prebattle", "battle", "afterbattle"];
const MAX_ARENA_UPDATE_BYTES: usize = 4096;
const MAX_ARENA_VEHICLES_BYTES: usize = 256 * 1024;

const POSITION_STEP_SECONDS: f32 = 1.0;
const OWNER_EVENT_WINDOW_SECONDS: f32 = 2.0;
/// Позиция миникарты отстаёт от точной позиции той же машины примерно на
/// секунду во всех режимах (docs/heatmap-spatial-audit.md).
const MINIMAP_LAG_SECONDS: f32 = 1.0;

#[derive(Serialize)]
pub(crate) struct AnalysisOutput<'a> {
    pub(crate) binary_sha256: String,
    binary_size: usize,
    decompressed_size: usize,
    packet_count: usize,
    packet_type_counts: BTreeMap<u32, usize>,
    estimated_values: BTreeMap<String, i32>,
    diagnostics: BTreeMap<String, Value>,
    owner_vehicle_id: Option<i32>,
    protocol_notes: Vec<String>,
    events: Vec<BattleEvent>,
    packets: Vec<RawPacketOutput>,
    protocol_context: &'a BinaryProtocolContext,
}

pub(crate) fn build_analysis_output<'a>(
    result: BattleEventDecodeResult,
    packet_buffer: &[u8],
    packets: &[PacketRef],
    context: &'a BinaryProtocolContext,
) -> (AnalysisOutput<'a>, Vec<DecoderIssue>) {
    let owner_vehicle_id = context.player_vehicle_id();
    let source_event_count = result.events.len();
    let selection = select_events(
        result.events,
        context.avatar_id,
        owner_vehicle_id,
        |packet_index| {
            packets
                .get(packet_index)
                .filter(|packet| packet.index == packet_index)
                .map(|packet| packet.payload(packet_buffer))
        },
    );
    let output_packets =
        select_packets(packet_buffer, packets, &selection.events, owner_vehicle_id);

    let mut diagnostics = result.diagnostics;
    diagnostics.insert(
        "analysis_profile".to_string(),
        json!({
            "owner_resolution": if owner_vehicle_id.is_some() {
                "avatar_state_packet"
            } else {
                "unresolved"
            },
            "source_event_count": source_event_count,
            "event_count": selection.events.len(),
            "source_position_count": selection.stats.source_positions,
            "position_count": selection.stats.positions,
            "owner_position_count": selection.stats.owner_positions,
            "owner_event_moment_count": selection.stats.owner_moments,
            "arena_period_count": selection.stats.arena_periods,
            "track_position_count": selection.stats.track_positions,
            "minimap_position_count": selection.stats.minimap_positions,
            "minimap_unmapped_count": selection.stats.minimap_unmapped,
            "arena_vehicle_count": selection.stats.arena_vehicles,
            "arena_update_error_count": selection.stats.arena_update_errors,
            "packet_count": output_packets.len(),
        }),
    );

    let mut warnings = protocol_warnings(&result.protocol_notes);
    if owner_vehicle_id.is_none() {
        warnings.push(DecoderIssue::new(
            "owner_vehicle_unresolved",
            "Машина владельца не определена по бинарному состоянию Avatar: события и позиции с его участием не отобраны.",
            BTreeMap::from([("avatar_id".to_string(), json!(context.avatar_id))]),
        ));
    }

    let output = AnalysisOutput {
        binary_sha256: result.binary_sha256,
        binary_size: result.binary_size,
        decompressed_size: result.decompressed_size,
        packet_count: result.packet_count,
        packet_type_counts: result.packet_type_counts,
        estimated_values: result.estimated_values,
        diagnostics,
        owner_vehicle_id,
        protocol_notes: result.protocol_notes,
        events: selection.events,
        packets: output_packets,
        protocol_context: context,
    };
    (output, warnings)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct SelectionStats {
    source_positions: usize,
    positions: usize,
    owner_positions: usize,
    owner_moments: usize,
    arena_periods: usize,
    track_positions: usize,
    minimap_positions: usize,
    minimap_unmapped: usize,
    arena_vehicles: usize,
    arena_update_errors: usize,
}

struct EventSelection {
    events: Vec<BattleEvent>,
    stats: SelectionStats,
}

/// Отобрать события профиля в исходном порядке пакетов.
///
/// `packet_payload` возвращает payload пакета по индексу: он нужен только для
/// разбора `updateArena` и `updatePositions`, аргументы которых длиннее
/// префикса в событии.
fn select_events<'p>(
    events: Vec<BattleEvent>,
    avatar_id: Option<i32>,
    owner_id: Option<i32>,
    packet_payload: impl Fn(usize) -> Option<&'p [u8]>,
) -> EventSelection {
    let mut keep = vec![false; events.len()];
    let mut stats = SelectionStats::default();

    let mut group_start = 0usize;
    while group_start < events.len() {
        let packet_index = events[group_start].packet_index;
        let group_end = events[group_start..]
            .iter()
            .position(|event| event.packet_index != packet_index)
            .map_or(events.len(), |offset| group_start + offset);
        let group = &events[group_start..group_end];
        match group[0].packet_type {
            PACKET_ENTITY_METHOD => {
                // Один пакет метода порождает базовое entity_method и производные
                // события; они отбираются вместе, чтобы Python видел пару целиком.
                let owner_involved = group.iter().any(|event| {
                    same_id(event.entity_id, avatar_id)
                        || same_id(event.entity_id, owner_id)
                        || same_id(event.source_id, owner_id)
                });
                // Попадания всех машин, видимые клиенту: список попаданий «Раскатки».
                let shot_hit = group.iter().any(|event| {
                    matches!(
                        event.event_type.as_str(),
                        "show_damage_from_shot" | "show_damage_from_explosion"
                    )
                });
                for (offset, event) in group.iter().enumerate() {
                    keep[group_start + offset] = owner_involved
                        || shot_hit
                        || matches!(
                            event.event_type.as_str(),
                            "health_changed" | "vehicle_killed"
                        );
                }
            }
            PACKET_VISIBILITY | PACKET_CREATE_ENTITY | PACKET_NETWORK_OBJECT_MESSAGES => {
                keep[group_start..group_end].fill(true);
            }
            _ => {}
        }
        group_start = group_end;
    }

    let mut owner_moments: Vec<f32> = events
        .iter()
        .zip(&keep)
        .filter(|(event, kept)| {
            **kept
                && matches!(
                    event.packet_type,
                    PACKET_ENTITY_METHOD | PACKET_NETWORK_OBJECT_MESSAGES
                )
                && (same_id(event.entity_id, owner_id)
                    || same_id(event.source_id, owner_id)
                    || same_id(event.target_id, owner_id))
        })
        .map(|(event, _)| event.clock)
        .collect();
    owner_moments.sort_by(f32::total_cmp);
    owner_moments.dedup();
    stats.owner_moments = owner_moments.len();

    let mut death_clocks: HashMap<i32, f32> = HashMap::new();
    for (event, _) in events
        .iter()
        .zip(&keep)
        .filter(|(event, kept)| **kept && event.event_type == "vehicle_killed")
    {
        if let Some(entity_id) = event.entity_id {
            death_clocks
                .entry(entity_id)
                .and_modify(|clock| *clock = clock.min(event.clock))
                .or_insert(event.clock);
        }
    }

    let positions: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, event)| {
            event.event_type == "position"
                && event.entity_type == "vehicle"
                && event.entity_id.is_some()
        })
        .map(|(index, _)| index)
        .collect();
    stats.source_positions = positions.len();
    let mut track_batches = track_position_batches(&events, &positions);
    stats.track_positions = track_batches.values().map(|batch| batch_size(batch)).sum();
    if owner_id.is_some() {
        select_positions(
            &events,
            &positions,
            owner_id,
            &owner_moments,
            &death_clocks,
            &mut keep,
        );
    }

    let mut arena_vehicles = ArenaVehicles::default();
    let mut selected =
        Vec::with_capacity(keep.iter().filter(|kept| **kept).count() + track_batches.len());
    for (index, (event, kept)) in events.into_iter().zip(keep).enumerate() {
        if kept {
            if event.event_type == "position" {
                stats.positions += 1;
                if same_id(event.entity_id, owner_id) {
                    stats.owner_positions += 1;
                }
            }
            let derived = avatar_method_event(
                &event,
                avatar_id,
                &packet_payload,
                &mut arena_vehicles,
                &mut stats,
            );
            selected.push(event);
            selected.extend(derived);
        }
        // Пачка треков идёт сразу после последней своей позиции, даже если
        // сама позиция в разбор боя не отобрана.
        if let Some(batch) = track_batches.remove(&index) {
            selected.push(batch);
        }
    }
    stats.arena_vehicles = arena_vehicles.ids.len();

    EventSelection {
        events: selected,
        stats,
    }
}

fn select_positions(
    events: &[BattleEvent],
    positions: &[usize],
    owner_id: Option<i32>,
    owner_moments: &[f32],
    death_clocks: &HashMap<i32, f32>,
    keep: &mut [bool],
) {
    let mut owner_positions: Vec<usize> = positions
        .iter()
        .copied()
        .filter(|index| same_id(events[*index].entity_id, owner_id))
        .collect();
    owner_positions.sort_by(|left, right| {
        events[*left]
            .clock
            .total_cmp(&events[*right].clock)
            .then(left.cmp(right))
    });

    // Последняя точка каждой секунды.
    for pair in owner_positions.windows(2) {
        if position_step(events[pair[0]].clock) != position_step(events[pair[1]].clock) {
            keep[pair[0]] = true;
        }
    }
    if let Some(last) = owner_positions.last() {
        keep[*last] = true;
    }
    // Ближайшие точки до и после каждого события с участием владельца.
    for moment in owner_moments {
        let after = owner_positions.partition_point(|index| events[*index].clock < *moment);
        if after > 0 {
            keep[owner_positions[after - 1]] = true;
        }
        if let Some(index) = owner_positions.get(after) {
            keep[*index] = true;
        }
    }

    let mut last_before_death: HashMap<i32, usize> = HashMap::new();
    for index in positions.iter().copied() {
        let event = &events[index];
        let Some(entity_id) = event.entity_id else {
            continue;
        };
        if same_id(Some(entity_id), owner_id) {
            continue;
        }
        let clock = event.clock;
        let first_moment =
            owner_moments.partition_point(|moment| *moment < clock - OWNER_EVENT_WINDOW_SECONDS);
        if owner_moments
            .get(first_moment)
            .is_some_and(|moment| *moment <= clock + OWNER_EVENT_WINDOW_SECONDS)
        {
            keep[index] = true;
        }
        if death_clocks
            .get(&entity_id)
            .is_some_and(|death_clock| clock <= *death_clock)
        {
            last_before_death.insert(entity_id, index);
        }
    }
    for index in last_before_death.into_values() {
        keep[index] = true;
    }
}

fn position_step(clock: f32) -> i64 {
    (clock / POSITION_STEP_SECONDS).floor() as i64
}

/// Треки всех машин для тепловых карт: последняя позиция `0x0A` каждой машины
/// в каждой секунде и последняя позиция машины вообще.
///
/// Точки одной секунды собираются в одно событие `track_positions`, которое
/// ставится сразу после последней из них (ключ — её индекс в `events`).
/// `data.positions` — `[vehicle_id, clock, x, z]`: часы с точностью до
/// миллисекунды, координаты — до 0,1 м.
fn track_position_batches(
    events: &[BattleEvent],
    positions: &[usize],
) -> BTreeMap<usize, BattleEvent> {
    let mut by_vehicle: HashMap<i32, Vec<usize>> = HashMap::new();
    for index in positions.iter().copied() {
        if let Some(entity_id) = events[index].entity_id {
            by_vehicle.entry(entity_id).or_default().push(index);
        }
    }

    let mut by_step: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
    for indices in by_vehicle.values_mut() {
        indices.sort_by(|left, right| {
            events[*left]
                .clock
                .total_cmp(&events[*right].clock)
                .then(left.cmp(right))
        });
        let last_of_steps = indices
            .windows(2)
            .filter(|pair| {
                position_step(events[pair[0]].clock) != position_step(events[pair[1]].clock)
            })
            .map(|pair| pair[0])
            .chain(indices.last().copied());
        for index in last_of_steps {
            by_step
                .entry(position_step(events[index].clock))
                .or_default()
                .push(index);
        }
    }

    by_step
        .into_values()
        .filter_map(|mut indices| {
            indices.sort_unstable();
            let points: Vec<Value> = indices
                .iter()
                .filter_map(|index| {
                    let event = &events[*index];
                    let position = event.data.get("position")?.as_array()?;
                    Some(track_point(
                        event.entity_id?,
                        event.clock,
                        position.first()?.as_f64()?,
                        position.get(2)?.as_f64()?,
                    ))
                })
                .collect();
            let anchor = *indices.last()?;
            let anchor_event = &events[anchor];
            (!points.is_empty()).then(|| {
                let batch = positions_event(
                    "track_positions",
                    anchor_event.packet_index,
                    anchor_event.packet_type,
                    anchor_event.clock,
                    points,
                );
                (anchor, batch)
            })
        })
        .collect()
}

fn track_point(vehicle_id: i32, clock: f32, x: f64, z: f64) -> Value {
    json!([
        vehicle_id,
        (f64::from(clock) * 1000.0).round() / 1000.0,
        (x * 10.0).round() / 10.0,
        (z * 10.0).round() / 10.0,
    ])
}

fn positions_event(
    event_type: &str,
    packet_index: usize,
    packet_type: u32,
    clock: f32,
    points: Vec<Value>,
) -> BattleEvent {
    BattleEvent {
        event_type: event_type.to_string(),
        packet_index,
        packet_type,
        clock,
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
        data: BTreeMap::from([("positions".to_string(), Value::Array(points))]),
    }
}

fn batch_size(event: &BattleEvent) -> usize {
    event
        .data
        .get("positions")
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
}

fn same_id(value: Option<i32>, expected: Option<i32>) -> bool {
    value.is_some() && value == expected
}

/// Машины, известные арене: отсортированные ID из `VEHICLE_LIST` и всех
/// полученных до сих пор `VEHICLE_ADDED`. Индекс в `updatePositions` — номер
/// машины в этом списке на момент пакета.
#[derive(Debug, Default)]
pub(crate) struct ArenaVehicles {
    pub(crate) ids: Vec<i32>,
}

impl ArenaVehicles {
    pub(crate) fn apply(&mut self, update_type: u8, vehicle_ids: Vec<i32>) {
        if update_type == ARENA_UPDATE_VEHICLE_LIST {
            self.ids.clear();
        }
        self.ids.extend(vehicle_ids);
        self.ids.sort_unstable();
        self.ids.dedup();
    }
}

/// События, производные от метода Avatar записавшего игрока: `arena_period`
/// и `minimap_positions`. Обновления списка машин арены событий не дают, а
/// только меняют `arena_vehicles`.
fn avatar_method_event<'p>(
    event: &BattleEvent,
    avatar_id: Option<i32>,
    packet_payload: impl Fn(usize) -> Option<&'p [u8]>,
    arena_vehicles: &mut ArenaVehicles,
    stats: &mut SelectionStats,
) -> Option<BattleEvent> {
    if event.event_type != "entity_method" || !same_id(event.entity_id, avatar_id) {
        return None;
    }
    let method_id = event.method_id?;
    if method_id != AVATAR_UPDATE_ARENA_METHOD && method_id != AVATAR_UPDATE_POSITIONS_METHOD {
        return None;
    }
    let args = packet_payload(event.packet_index)?.get(ENTITY_METHOD_ARGS_OFFSET..)?;

    if method_id == AVATAR_UPDATE_POSITIONS_METHOD {
        let (points, unmapped) = decode_minimap_positions(args, &arena_vehicles.ids)?;
        stats.minimap_positions += points.len();
        stats.minimap_unmapped += unmapped;
        if points.is_empty() {
            return None;
        }
        // Вычитание в f32 даёт хвосты вроде 3.6550002: часы округляются до
        // миллисекунды, как и в точках трека.
        let clock =
            ((f64::from(event.clock) - f64::from(MINIMAP_LAG_SECONDS)) * 1000.0).round() / 1000.0;
        let clock = clock as f32;
        let points = points
            .into_iter()
            .map(|(vehicle_id, x, z)| track_point(vehicle_id, clock, x.into(), z.into()))
            .collect();
        let mut data = event.data.clone();
        data.insert("positions".to_string(), Value::Array(points));
        return Some(BattleEvent {
            event_type: "minimap_positions".to_string(),
            clock,
            data,
            ..event.clone()
        });
    }

    match args.first().copied()? {
        update_type @ (ARENA_UPDATE_VEHICLE_LIST | ARENA_UPDATE_VEHICLE_ADDED) => {
            match decode_arena_vehicles(args) {
                Some(vehicle_ids) => arena_vehicles.apply(update_type, vehicle_ids),
                None => stats.arena_update_errors += 1,
            }
            None
        }
        ARENA_UPDATE_PERIOD => {
            let period = decode_arena_period(args)?;
            stats.arena_periods += 1;
            let mut data = event.data.clone();
            data.insert("arena_update_type".to_string(), json!(ARENA_UPDATE_PERIOD));
            data.insert("period".to_string(), json!(period));
            data.insert(
                "period_name".to_string(),
                json!(ARENA_PERIOD_NAMES[usize::from(period)]),
            );
            Some(BattleEvent {
                event_type: "arena_period".to_string(),
                data,
                ..event.clone()
            })
        }
        _ => None,
    }
}

/// Распаковать `Avatar.updateArena(updateType, argStr)`: тип обновления и
/// pickle из `argStr` (BigWorld STRING с zlib-сжатым pickle). Аргументы должны
/// заканчиваться вместе со строкой, а pickle — опкодом STOP.
fn arena_update_pickle(args: &[u8], max_bytes: usize) -> Option<(u8, Vec<u8>)> {
    let (&update_type, rest) = args.split_first()?;
    let (length, header_size) = bigworld_length(rest)?;
    if header_size.checked_add(length)? != rest.len() {
        return None;
    }
    let mut pickle = Vec::new();
    ZlibDecoder::new(&rest[header_size..])
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut pickle)
        .ok()?;
    if pickle.len() > max_bytes || pickle.last() != Some(&0x2E) {
        return None;
    }
    Some((update_type, pickle))
}

/// Разобрать `Avatar.updateArena(ARENA_UPDATE.PERIOD, argStr)`.
///
/// `argStr` — pickle кортежа `(period, periodEndTime, periodLength,
/// periodAdditionalInfo)`. Нужен только `period`; всё, что не похоже на эту
/// форму целиком, отклоняется.
fn decode_arena_period(args: &[u8]) -> Option<u8> {
    if args.first() != Some(&ARENA_UPDATE_PERIOD) {
        return None;
    }
    let (_, pickle) = arena_update_pickle(args, MAX_ARENA_UPDATE_BYTES)?;

    let mut offset = 0usize;
    if pickle.first() == Some(&0x80) {
        offset += 2; // PROTO <version>
    }
    if pickle.get(offset) != Some(&0x28) {
        return None; // MARK кортежа
    }
    offset += 1;
    let period = match *pickle.get(offset)? {
        0x4B => u32::from(*pickle.get(offset + 1)?),
        0x4D => u32::from(u16::from_le_bytes(
            pickle.get(offset + 1..offset + 3)?.try_into().ok()?,
        )),
        0x4A => u32::try_from(i32::from_le_bytes(
            pickle.get(offset + 1..offset + 5)?.try_into().ok()?,
        ))
        .ok()?,
        _ => return None,
    };
    u8::try_from(period)
        .ok()
        .filter(|period| usize::from(*period) < ARENA_PERIOD_NAMES.len())
}

/// ID машин из `Avatar.updateArena(VEHICLE_LIST | VEHICLE_ADDED, argStr)`.
///
/// `VEHICLE_LIST` — pickle списка кортежей с описанием машин, `VEHICLE_ADDED`
/// — pickle одного такого кортежа; ID машины — первый элемент кортежа.
/// Остальные поля не нужны и не интерпретируются.
pub(crate) fn decode_arena_vehicles(args: &[u8]) -> Option<Vec<i32>> {
    let (update_type, pickle) = arena_update_pickle(args, MAX_ARENA_VEHICLES_BYTES)?;
    let value = load_pickle(&pickle)?;
    match (update_type, value) {
        (ARENA_UPDATE_VEHICLE_LIST, PickleValue::List(items)) => {
            items.iter().map(PickleValue::first_id).collect()
        }
        (ARENA_UPDATE_VEHICLE_ADDED, value) => Some(vec![value.first_id()?]),
        _ => None,
    }
}

/// Разобрать `Avatar.updatePositions(indices: ARRAY<UINT8>, positions: ARRAY<INT16>)`:
/// на каждый индекс — пара `x, z` в метрах. Возвращает `(vehicle_id, x, z)`
/// машин, найденных в списке арены, и число индексов вне списка.
pub(crate) fn decode_minimap_positions(
    args: &[u8],
    arena_ids: &[i32],
) -> Option<(Vec<(i32, i16, i16)>, usize)> {
    let (count, header_size) = bigworld_length(args)?;
    let indices = args.get(header_size..header_size.checked_add(count)?)?;
    let rest = &args[header_size + count..];
    let (values, header_size) = bigworld_length(rest)?;
    if values != count.checked_mul(2)? || header_size + values * 2 != rest.len() {
        return None;
    }
    let coordinates: Vec<i16> = rest[header_size..]
        .chunks_exact(2)
        .map(|bytes| i16::from_le_bytes([bytes[0], bytes[1]]))
        .collect();

    let mut points = Vec::with_capacity(count);
    let mut unmapped = 0usize;
    for (index, pair) in indices.iter().zip(coordinates.chunks_exact(2)) {
        match arena_ids.get(usize::from(*index)) {
            Some(vehicle_id) => points.push((*vehicle_id, pair[0], pair[1])),
            None => unmapped += 1,
        }
    }
    Some((points, unmapped))
}

/// Значение pickle с той точностью, которая нужна для ID машин: целые,
/// кортежи и списки; всё остальное (строки, словари, объекты клиента) —
/// `Other`. Классы не импортируются и не вызываются.
#[derive(Debug, Clone, PartialEq)]
enum PickleValue {
    Int(i64),
    Tuple(Vec<PickleValue>),
    List(Vec<PickleValue>),
    Other,
}

impl PickleValue {
    fn first_id(&self) -> Option<i32> {
        match self {
            PickleValue::Tuple(items) | PickleValue::List(items) => match items.first()? {
                PickleValue::Int(value) => i32::try_from(*value).ok(),
                _ => None,
            },
            _ => None,
        }
    }
}

/// Минимальная машина pickle протоколов 0–4 для обновлений арены.
///
/// Поддерживает бинарные опкоды, которые пишет `cPickle` клиента; на
/// текстовых опкодах и любых неизвестных возвращает `None`. Мемо хранит
/// копии значений: изменения списка после `PUT` в копию не попадают, но
/// верхний уровень, который нужен вызывающему, читается со стека.
fn load_pickle(data: &[u8]) -> Option<PickleValue> {
    fn take<'d>(data: &'d [u8], offset: &mut usize, size: usize) -> Option<&'d [u8]> {
        let bytes = data.get(*offset..offset.checked_add(size)?)?;
        *offset += size;
        Some(bytes)
    }
    fn take_u32(data: &[u8], offset: &mut usize) -> Option<usize> {
        let bytes = take(data, offset, 4)?;
        usize::try_from(u32::from_le_bytes(bytes.try_into().ok()?)).ok()
    }
    fn take_line(data: &[u8], offset: &mut usize) -> Option<()> {
        let length = data
            .get(*offset..)?
            .iter()
            .position(|byte| *byte == b'\n')?;
        *offset += length + 1;
        Some(())
    }
    fn pop_mark(stack: &mut Vec<PickleValue>, marks: &mut Vec<usize>) -> Option<Vec<PickleValue>> {
        let mark = marks.pop()?;
        (mark <= stack.len()).then(|| stack.split_off(mark))
    }

    let mut stack: Vec<PickleValue> = Vec::new();
    let mut marks: Vec<usize> = Vec::new();
    let mut memo: HashMap<usize, PickleValue> = HashMap::new();
    let mut offset = 0usize;
    loop {
        let opcode = *data.get(offset)?;
        offset += 1;
        match opcode {
            0x80 => offset += 1,                                         // PROTO
            0x95 => offset += 8,                                         // FRAME
            0x28 => marks.push(stack.len()),                             // MARK
            0x5D => stack.push(PickleValue::List(Vec::new())),           // EMPTY_LIST
            0x29 => stack.push(PickleValue::Tuple(Vec::new())),          // EMPTY_TUPLE
            0x7D | 0x4E | 0x88 | 0x89 => stack.push(PickleValue::Other), // {} None True False
            0x4A => {
                let bytes = take(data, &mut offset, 4)?;
                stack.push(PickleValue::Int(
                    i32::from_le_bytes(bytes.try_into().ok()?).into(),
                ));
            }
            0x4B => stack.push(PickleValue::Int(take(data, &mut offset, 1)?[0].into())),
            0x4D => {
                let bytes = take(data, &mut offset, 2)?;
                stack.push(PickleValue::Int(
                    u16::from_le_bytes(bytes.try_into().ok()?).into(),
                ));
            }
            0x8A => {
                // LONG1: знаковое little-endian целое из n байт.
                let size = usize::from(take(data, &mut offset, 1)?[0]);
                let bytes = take(data, &mut offset, size)?;
                stack.push(if (1..=8).contains(&size) {
                    let fill = if bytes[size - 1] & 0x80 != 0 { 0xFF } else { 0 };
                    let mut buffer = [fill; 8];
                    buffer[..size].copy_from_slice(bytes);
                    PickleValue::Int(i64::from_le_bytes(buffer))
                } else {
                    PickleValue::Other
                });
            }
            0x47 => {
                take(data, &mut offset, 8)?; // BINFLOAT
                stack.push(PickleValue::Other);
            }
            0x55 | 0x43 | 0x8C => {
                // SHORT_BINSTRING, SHORT_BINBYTES, SHORT_BINUNICODE
                let size = usize::from(take(data, &mut offset, 1)?[0]);
                take(data, &mut offset, size)?;
                stack.push(PickleValue::Other);
            }
            0x54 | 0x42 | 0x58 | 0x8B => {
                // BINSTRING, BINBYTES, BINUNICODE, LONG4
                let size = take_u32(data, &mut offset)?;
                take(data, &mut offset, size)?;
                stack.push(PickleValue::Other);
            }
            0x63 => {
                // GLOBAL module\nname\n
                take_line(data, &mut offset)?;
                take_line(data, &mut offset)?;
                stack.push(PickleValue::Other);
            }
            0x71 => {
                let key = usize::from(take(data, &mut offset, 1)?[0]);
                memo.insert(key, stack.last()?.clone());
            }
            0x72 => {
                let key = take_u32(data, &mut offset)?;
                memo.insert(key, stack.last()?.clone());
            }
            0x94 => {
                memo.insert(memo.len(), stack.last()?.clone()); // MEMOIZE
            }
            0x68 => {
                let key = usize::from(take(data, &mut offset, 1)?[0]);
                stack.push(memo.get(&key)?.clone());
            }
            0x6A => {
                let key = take_u32(data, &mut offset)?;
                stack.push(memo.get(&key)?.clone());
            }
            0x52 | 0x81 => {
                // REDUCE, NEWOBJ: вызов класса не выполняется.
                stack.pop()?;
                stack.pop()?;
                stack.push(PickleValue::Other);
            }
            0x62 | 0x30 => {
                stack.pop()?; // BUILD (состояние), POP
            }
            0x74 => {
                let items = pop_mark(&mut stack, &mut marks)?;
                stack.push(PickleValue::Tuple(items));
            }
            0x85..=0x87 => {
                let size = usize::from(opcode - 0x84);
                let items = stack.split_off(stack.len().checked_sub(size)?);
                stack.push(PickleValue::Tuple(items));
            }
            0x6C => {
                let items = pop_mark(&mut stack, &mut marks)?;
                stack.push(PickleValue::List(items));
            }
            0x64 => {
                pop_mark(&mut stack, &mut marks)?; // DICT
                stack.push(PickleValue::Other);
            }
            0x61 => {
                let item = stack.pop()?;
                if let PickleValue::List(items) = stack.last_mut()? {
                    items.push(item);
                }
            }
            0x65 => {
                let appended = pop_mark(&mut stack, &mut marks)?;
                if let PickleValue::List(items) = stack.last_mut()? {
                    items.extend(appended);
                }
            }
            0x73 => {
                stack.pop()?; // SETITEM
                stack.pop()?;
                stack.last()?;
            }
            0x75 => {
                pop_mark(&mut stack, &mut marks)?; // SETITEMS
                stack.last()?;
            }
            0x31 => {
                pop_mark(&mut stack, &mut marks)?; // POP_MARK
            }
            0x32 => stack.push(stack.last()?.clone()), // DUP
            0x2E => {
                // STOP
                return (stack.len() == 1 && marks.is_empty())
                    .then(|| stack.pop())
                    .flatten();
            }
            _ => return None,
        }
    }
}

fn bigworld_length(data: &[u8]) -> Option<(usize, usize)> {
    match *data.first()? {
        0xFF => {
            let bytes = data.get(1..4)?;
            Some((
                usize::from(bytes[0]) | usize::from(bytes[1]) << 8 | usize::from(bytes[2]) << 16,
                4,
            ))
        }
        length => Some((usize::from(length), 1)),
    }
}

/// Сырые пакеты, для которых нужны схемы протокола разбора.
fn select_packets(
    packet_buffer: &[u8],
    packets: &[PacketRef],
    events: &[BattleEvent],
    owner_id: Option<i32>,
) -> Vec<RawPacketOutput> {
    let method_packets: BTreeSet<usize> = events
        .iter()
        .filter(|event| event.packet_type == PACKET_ENTITY_METHOD)
        .map(|event| event.packet_index)
        .collect();
    packets
        .iter()
        .filter(|packet| {
            let payload = packet.payload(packet_buffer);
            let entity_id = payload
                .get(..4)
                .map(|bytes| i32::from_le_bytes(bytes.try_into().expect("four bytes")));
            match packet.packet_type {
                PACKET_ENTITY_METHOD => method_packets.contains(&packet.index),
                PACKET_CREATE_ENTITY
                | PACKET_NETWORK_OBJECT_CREATE
                | PACKET_NETWORK_OBJECT_MESSAGES => true,
                PACKET_OWNER_STATE => same_id(entity_id, owner_id),
                // Свойства всех машин: Python читает из них снаряжение владельца
                // и положение башни (`gunAnglesPacked`) целей попаданий.
                PACKET_ENTITY_PROPERTY => true,
                _ => false,
            }
        })
        .map(|packet| packet.to_output(packet_buffer))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::write::ZlibEncoder;
    use flate2::Compression;

    use super::*;

    const AVATAR: i32 = 100;
    const OWNER: i32 = 200;
    const ENEMY: i32 = 300;
    const ALLY: i32 = 400;

    fn event(event_type: &str, packet_index: usize, packet_type: u32, clock: f32) -> BattleEvent {
        BattleEvent {
            event_type: event_type.to_string(),
            packet_index,
            packet_type,
            clock,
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
            data: BTreeMap::new(),
        }
    }

    fn method(packet_index: usize, clock: f32, entity_id: i32, method_id: i32) -> BattleEvent {
        BattleEvent {
            entity_id: Some(entity_id),
            entity_type: if entity_id == AVATAR {
                "avatar"
            } else {
                "vehicle"
            }
            .to_string(),
            method_id: Some(method_id),
            ..event("entity_method", packet_index, PACKET_ENTITY_METHOD, clock)
        }
    }

    fn health_changed(
        packet_index: usize,
        clock: f32,
        target: i32,
        attacker: i32,
    ) -> Vec<BattleEvent> {
        let derived = BattleEvent {
            event_type: "health_changed".to_string(),
            target_id: Some(target),
            source_id: Some(attacker),
            damage: Some(100),
            ..method(packet_index, clock, target, 3)
        };
        vec![method(packet_index, clock, target, 3), derived]
    }

    fn position(packet_index: usize, clock: f32, entity_id: i32) -> BattleEvent {
        BattleEvent {
            entity_id: Some(entity_id),
            entity_type: "vehicle".to_string(),
            ..event("position", packet_index, 0x0A, clock)
        }
    }

    fn select(events: Vec<BattleEvent>) -> EventSelection {
        select_events(events, Some(AVATAR), Some(OWNER), |_| None)
    }

    fn kept(selection: &EventSelection) -> Vec<(String, usize)> {
        selection
            .events
            .iter()
            .map(|event| (event.event_type.clone(), event.packet_index))
            .collect()
    }

    #[test]
    fn keeps_owner_methods_and_health_of_all_vehicles() {
        let mut events = vec![method(1, 1.0, AVATAR, 60), method(2, 1.0, OWNER, 1)];
        events.extend(health_changed(3, 2.0, ENEMY, OWNER));
        events.extend(health_changed(4, 3.0, ALLY, ENEMY));
        events.push(method(5, 4.0, ENEMY, 1));
        events.push(BattleEvent {
            entity_id: Some(OWNER),
            ..event("legacy_status", 6, PACKET_ENTITY_PROPERTY, 5.0)
        });
        events.push(event("chat", 7, 0x23, 6.0));
        events.push(event(
            "visibility_or_create_entity",
            8,
            PACKET_CREATE_ENTITY,
            0.0,
        ));

        let selection = select(events);

        assert_eq!(
            kept(&selection),
            vec![
                ("entity_method".to_string(), 1),
                ("entity_method".to_string(), 2),
                ("entity_method".to_string(), 3),
                ("health_changed".to_string(), 3),
                ("health_changed".to_string(), 4),
                ("visibility_or_create_entity".to_string(), 8),
            ]
        );
    }

    #[test]
    fn keeps_shot_hits_between_other_vehicles() {
        let shot = BattleEvent {
            event_type: "show_damage_from_shot".to_string(),
            ..method(5, 4.0, ENEMY, 1)
        };
        let explosion = BattleEvent {
            event_type: "show_damage_from_explosion".to_string(),
            ..method(6, 5.0, ALLY, 2)
        };
        let events = vec![
            method(5, 4.0, ENEMY, 1),
            shot,
            method(6, 5.0, ALLY, 2),
            explosion,
        ];

        let selection = select(events);

        assert_eq!(
            kept(&selection),
            vec![
                ("entity_method".to_string(), 5),
                ("show_damage_from_shot".to_string(), 5),
                ("entity_method".to_string(), 6),
                ("show_damage_from_explosion".to_string(), 6),
            ]
        );
    }

    #[test]
    fn thins_owner_positions_to_one_per_second_plus_event_neighbours() {
        let mut events: Vec<BattleEvent> = (0..30)
            .map(|step| position(step, step as f32 * 0.1, OWNER))
            .collect();
        events.push(method(100, 1.25, OWNER, 1));

        let selection = select(events);
        let clocks: Vec<f32> = selection
            .events
            .iter()
            .filter(|event| event.event_type == "position")
            .map(|event| event.clock)
            .collect();

        // Последние точки секунд 0 и 1, конец записи и соседи события в 1.25 с.
        assert_eq!(clocks.len(), 5);
        for expected in [0.9, 1.2, 1.3, 1.9, 2.9] {
            assert!(
                clocks.iter().any(|clock| (clock - expected).abs() < 1e-4),
                "{expected} not in {clocks:?}"
            );
        }
        assert_eq!(selection.stats.owner_positions, 5);
        assert_eq!(selection.stats.source_positions, 30);
    }

    #[test]
    fn keeps_other_positions_near_owner_events_and_before_death() {
        let mut events = vec![
            position(1, 1.0, ENEMY),
            position(2, 8.5, ENEMY),
            position(3, 15.0, ENEMY),
            position(4, 19.0, ALLY),
            position(5, 21.0, ALLY),
        ];
        events.extend(health_changed(10, 10.0, OWNER, ENEMY));
        let mut kill = health_changed(11, 20.0, ALLY, ENEMY);
        kill.push(BattleEvent {
            event_type: "vehicle_killed".to_string(),
            ..kill[1].clone()
        });
        events.extend(kill);
        events.sort_by_key(|event| event.packet_index);

        let selection = select(events);
        let positions: Vec<usize> = selection
            .events
            .iter()
            .filter(|event| event.event_type == "position")
            .map(|event| event.packet_index)
            .collect();

        // 8.5 с — в окне ±2 с вокруг урона по владельцу в 10 с; 19 с — последняя
        // точка союзника перед смертью; остальные не связаны с владельцем.
        assert_eq!(positions, vec![2, 4]);
    }

    #[test]
    fn unresolved_owner_keeps_only_owner_independent_facts() {
        let mut events = vec![method(1, 1.0, AVATAR, 60), position(2, 1.0, OWNER)];
        events.extend(health_changed(3, 2.0, ENEMY, OWNER));

        let selection = select_events(events, Some(AVATAR), None, |_| None);

        assert_eq!(
            kept(&selection),
            vec![
                ("entity_method".to_string(), 1),
                ("health_changed".to_string(), 3),
            ]
        );
    }

    fn arena_update_args(update_type: u8, pickle: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(pickle).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut args = vec![update_type];
        if compressed.len() < 0xFF {
            args.push(compressed.len() as u8);
        } else {
            args.push(0xFF);
            args.extend(&(compressed.len() as u32).to_le_bytes()[..3]);
        }
        args.extend(compressed);
        args
    }

    // pickle.dumps((3, 57400.3, 600, []), 2) из реплея Lesta 1.45.
    const BATTLE_PERIOD_PICKLE: &str = "8002284b034740ec07099999999a4d58025d7101742e";

    #[test]
    fn decodes_battle_period_from_update_arena() {
        let pickle = hex::decode(BATTLE_PERIOD_PICKLE).unwrap();

        assert_eq!(decode_arena_period(&arena_update_args(3, &pickle)), Some(3));
        assert_eq!(decode_arena_period(&arena_update_args(6, &pickle)), None);
        let mut truncated = arena_update_args(3, &pickle);
        truncated.pop();
        assert_eq!(decode_arena_period(&truncated), None);
        let unknown_period = hex::decode("8002284b094740ec07099999999a4d58025d7101742e").unwrap();
        assert_eq!(
            decode_arena_period(&arena_update_args(3, &unknown_period)),
            None
        );
    }

    #[test]
    fn emits_arena_period_after_its_avatar_method() {
        let mut payload = vec![0u8; ENTITY_METHOD_ARGS_OFFSET];
        payload.extend(arena_update_args(
            3,
            &hex::decode(BATTLE_PERIOD_PICKLE).unwrap(),
        ));
        let events = vec![
            method(7, 33.04, AVATAR, AVATAR_UPDATE_ARENA_METHOD),
            method(8, 33.5, OWNER, AVATAR_UPDATE_ARENA_METHOD),
        ];

        let selection = select_events(events, Some(AVATAR), Some(OWNER), |index| {
            (index == 7).then_some(payload.as_slice())
        });

        assert_eq!(
            kept(&selection),
            vec![
                ("entity_method".to_string(), 7),
                ("arena_period".to_string(), 7),
                ("entity_method".to_string(), 8),
            ]
        );
        let arena = &selection.events[1];
        assert_eq!(arena.method_id, Some(AVATAR_UPDATE_ARENA_METHOD));
        assert_eq!(arena.data["period"], json!(3));
        assert_eq!(arena.data["period_name"], json!("battle"));
        assert_eq!(selection.stats.arena_periods, 1);
    }

    fn located(packet_index: usize, clock: f32, entity_id: i32, x: f64, z: f64) -> BattleEvent {
        let mut event = position(packet_index, clock, entity_id);
        event
            .data
            .insert("position".to_string(), json!([x, 5.0, z]));
        event
    }

    #[test]
    fn batches_last_position_of_every_vehicle_per_second() {
        let events = vec![
            located(1, 0.2, ENEMY, 1.0, 1.0),
            located(2, 0.5, ENEMY, 12.34, -7.06),
            located(3, 0.7, ALLY, 3.0, 4.0),
            located(4, 1.4, ENEMY, 20.0, 21.0),
        ];

        // Треки не зависят от владельца: они есть и без него.
        let selection = select_events(events, Some(AVATAR), None, |_| None);

        assert_eq!(
            kept(&selection),
            vec![
                ("track_positions".to_string(), 3),
                ("track_positions".to_string(), 4),
            ]
        );
        assert_eq!(
            selection.events[0].data["positions"],
            json!([[ENEMY, 0.5, 12.3, -7.1], [ALLY, 0.7, 3.0, 4.0]])
        );
        assert_eq!(
            selection.events[1].data["positions"],
            json!([[ENEMY, 1.4, 20.0, 21.0]])
        );
        assert_eq!(selection.stats.track_positions, 3);
        assert_eq!(selection.stats.positions, 0);
    }

    // pickle.dumps(список кортежей машин 30, 10, 20, 2) с _BWp.Array, словарями,
    // LONG1 и float — та же форма, что VEHICLE_LIST клиента.
    const VEHICLE_LIST_PICKLE: &str = "80025d710028284b1e635f636f646563730a656e636f64650a7101580b0000000102636f6d706465736372710258060000006c6174696e3171038671045271055809000000706c617965725f333071064b0288884b004a33cd5b07580000000071074b004b004b00897d71084b00635f4257700a41727261790a71094de80185710a85710b52710c7d710d4b004b004b0086710e734affffffff8a0600000000000147400c0000000000004e74710f284b0a68055809000000706c617965725f313071104b0188884b004a1fcd5b0768074b004b004b00897d71114b0068094de8018571128571135271147d71154b00680e734affffffff8a0600000000000147400c0000000000004e747116284b1468055809000000706c617965725f323071174b0188884b004a29cd5b0768074b004b004b00897d71184b0068094de80185711985711a52711b7d711c4b00680e734affffffff8a0600000000000147400c0000000000004e74711d652e";
    // pickle.dumps(кортеж машины 15, 2) — VEHICLE_ADDED.
    const VEHICLE_ADDED_PICKLE: &str = "8002284b0f635f636f646563730a656e636f64650a7100580b0000000102636f6d706465736372710158060000006c6174696e3171028671035271045809000000706c617965725f313571054b0288884b004a24cd5b07580000000071064b004b004b00897d71074b00635f4257700a41727261790a71084de80185710985710a52710b7d710c4b004b004b0086710d734affffffff8a0600000000000147400c0000000000004e74710e2e";

    fn method_payload(args: Vec<u8>) -> Vec<u8> {
        let mut payload = vec![0u8; ENTITY_METHOD_ARGS_OFFSET];
        payload.extend(args);
        payload
    }

    fn update_positions_args(points: &[(u8, i16, i16)]) -> Vec<u8> {
        let mut args = vec![points.len() as u8];
        args.extend(points.iter().map(|(index, _, _)| *index));
        args.push((points.len() * 2) as u8);
        for (_, x, z) in points {
            args.extend(x.to_le_bytes());
            args.extend(z.to_le_bytes());
        }
        args
    }

    #[test]
    fn decodes_vehicle_ids_of_arena_updates() {
        let list = hex::decode(VEHICLE_LIST_PICKLE).unwrap();
        let added = hex::decode(VEHICLE_ADDED_PICKLE).unwrap();

        assert_eq!(
            decode_arena_vehicles(&arena_update_args(1, &list)),
            Some(vec![30, 10, 20])
        );
        assert_eq!(
            decode_arena_vehicles(&arena_update_args(2, &added)),
            Some(vec![15])
        );
        // Список вместо одной машины и обрезанный pickle отклоняются.
        assert_eq!(decode_arena_vehicles(&arena_update_args(2, &list)), None);
        assert_eq!(
            decode_arena_vehicles(&arena_update_args(1, &list[..list.len() - 2])),
            None
        );
        // Текстовые опкоды протокола 0 не поддерживаются.
        assert_eq!(load_pickle(b"I15\n."), None);
    }

    #[test]
    fn maps_minimap_indices_through_arena_vehicles() {
        let payloads = BTreeMap::from([
            (1, method_payload(update_positions_args(&[]))),
            (
                2,
                method_payload(arena_update_args(
                    1,
                    &hex::decode(VEHICLE_LIST_PICKLE).unwrap(),
                )),
            ),
            (
                3,
                method_payload(update_positions_args(&[(0, 1, 2), (2, 3, 4), (5, 7, 7)])),
            ),
            (
                4,
                method_payload(arena_update_args(
                    2,
                    &hex::decode(VEHICLE_ADDED_PICKLE).unwrap(),
                )),
            ),
            (5, method_payload(update_positions_args(&[(1, -5, 6)]))),
        ]);
        let events = vec![
            method(1, 2.0, AVATAR, AVATAR_UPDATE_POSITIONS_METHOD),
            method(2, 3.0, AVATAR, AVATAR_UPDATE_ARENA_METHOD),
            method(3, 10.04, AVATAR, AVATAR_UPDATE_POSITIONS_METHOD),
            method(4, 11.0, AVATAR, AVATAR_UPDATE_ARENA_METHOD),
            method(5, 12.0, AVATAR, AVATAR_UPDATE_POSITIONS_METHOD),
        ];

        let selection = select_events(events, Some(AVATAR), Some(OWNER), |index| {
            payloads.get(&index).map(Vec::as_slice)
        });

        // Пустой пакет до списка машин событий не даёт.
        assert_eq!(
            kept(&selection),
            vec![
                ("entity_method".to_string(), 1),
                ("entity_method".to_string(), 2),
                ("entity_method".to_string(), 3),
                ("minimap_positions".to_string(), 3),
                ("entity_method".to_string(), 4),
                ("entity_method".to_string(), 5),
                ("minimap_positions".to_string(), 5),
            ]
        );
        let first = &selection.events[3];
        assert_eq!(first.entity_id, Some(AVATAR));
        assert_eq!(first.method_id, Some(AVATAR_UPDATE_POSITIONS_METHOD));
        assert_eq!(first.clock, 9.04);
        // Список арены отсортирован: 10, 20, 30; индекса 5 в нём нет.
        assert_eq!(
            first.data["positions"],
            json!([[10, 9.04, 1.0, 2.0], [30, 9.04, 3.0, 4.0]])
        );
        // После VEHICLE_ADDED список 10, 15, 20, 30: индекс 1 — новая машина.
        assert_eq!(
            selection.events[6].data["positions"],
            json!([[15, 11.0, -5.0, 6.0]])
        );
        assert_eq!(selection.stats.minimap_positions, 3);
        assert_eq!(selection.stats.minimap_unmapped, 1);
        assert_eq!(selection.stats.arena_vehicles, 4);
        assert_eq!(selection.stats.arena_update_errors, 0);
    }

    #[test]
    fn selects_only_packets_read_by_python() {
        let mut buffer = Vec::new();
        let mut packets = Vec::new();
        for (index, (packet_type, entity_id)) in [
            (PACKET_ENTITY_METHOD, AVATAR),
            (PACKET_ENTITY_METHOD, ENEMY),
            (PACKET_CREATE_ENTITY, ENEMY),
            (super::super::PACKET_AVATAR_STATE, AVATAR),
            (PACKET_NETWORK_OBJECT_CREATE, ENEMY),
            (PACKET_NETWORK_OBJECT_MESSAGES, ENEMY),
            (PACKET_OWNER_STATE, OWNER),
            (PACKET_ENTITY_PROPERTY, OWNER),
            (PACKET_ENTITY_PROPERTY, ENEMY),
            (0x0A, OWNER),
        ]
        .into_iter()
        .enumerate()
        {
            let start = buffer.len();
            buffer.extend(entity_id.to_le_bytes());
            packets.push(PacketRef {
                index,
                packet_type,
                clock: 0.0,
                payload: start..buffer.len(),
            });
        }
        let events = vec![method(0, 0.0, AVATAR, 60)];

        let selected: Vec<usize> = select_packets(&buffer, &packets, &events, Some(OWNER))
            .into_iter()
            .map(|packet| packet.packet_index)
            .collect();

        assert_eq!(selected, vec![0, 2, 4, 5, 6, 7, 8]);
    }
}
