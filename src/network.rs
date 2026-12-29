//! Replay the lifetime of network handles. Select the records against the
//! pre-packet table before applying destroys or property changes.
use crate::{
    registry::{self, word, Component, Types},
    state, wire,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Default)]
struct Stream<'a> {
    entities: HashMap<usize, i32>,
    entity_members: HashMap<usize, usize>,
    live: HashMap<usize, usize>,
    members: HashMap<usize, (usize, usize)>,
    components: Vec<Component<'a>>,
    info: Vec<Value>,
    values: HashMap<(usize, usize), Option<Value>>,
    messages: Vec<Value>,
    message_bytes: usize,
    coverage: BTreeMap<&'static str, usize>,
    loss: BTreeMap<String, usize>,
    by_handle: BTreeMap<usize, usize>,
}
enum Record {
    Destroy(usize),
    Unknown,
    Member(usize, usize, Option<u8>, Value, usize),
}
fn container(b: &[u8], start: usize) -> Option<(usize, usize)> {
    if *b.get(start)? > 2 {
        return None;
    }
    let (n, i) = wire::length(b, start + 1).ok()?;
    let end = i.checked_add(n)?;
    (end <= b.len()).then_some((i, end))
}
impl<'a> Stream<'a> {
    fn inc(&mut self, key: &'static str) {
        *self.coverage.entry(key).or_default() += 1
    }
    fn remove(&mut self, h: usize) {
        if let Some(i) = self.live.remove(&h) {
            for j in 0..self.components[i].count {
                let k = h + 1 + j;
                if self.members.get(&k) == Some(&(i, j)) {
                    self.members.remove(&k);
                }
                self.values.remove(&(i, j));
            }
        }
    }
    fn children(&mut self, h: usize) {
        let children = self
            .live
            .iter()
            .filter(|(_, i)| self.components[**i].parent == h)
            .map(|(k, _)| *k)
            .collect::<Vec<_>>();
        for child in children {
            self.remove(child)
        }
        self.entity_members.retain(|_, v| *v != h);
    }
    fn release(&mut self, h: usize) {
        self.remove(h);
        if self.entities.remove(&h).is_some() {
            self.children(h)
        }
        self.members.remove(&h);
        self.entity_members.remove(&h);
    }
    fn create(&mut self, p: &Value, b: &[u8], types: &Types<'a>) {
        let (entity, cs, complete) = registry::create(b, types);
        if let Some((h, id)) = entity {
            self.release(h);
            self.children(h);
            self.entities.insert(h, id);
        }
        if entity.is_none() && cs.is_empty() {
            self.inc("descriptors_unknown")
        } else if !complete {
            self.inc("descriptors_incomplete")
        }
        for (n, c) in cs.into_iter().enumerate() {
            let parent = self.entities.get(&c.parent).copied();
            let i = self.components.len();
            let h = c.handle;
            for k in h..=h + c.count {
                self.release(k)
            }
            self.live.insert(h, i);
            for j in 0..c.count {
                self.members.insert(h + j + 1, (i, j));
            }
            if entity.is_some() && n == 0 {
                for k in c.parent + 1..h {
                    self.entity_members.insert(k, c.parent);
                }
            }
            if c.ty.is_none() {
                self.inc("components_without_schema")
            }
            self.info.push(json!({
                "packet_index": p["packet_index"],
                "packet_type": 50,
                "clock": p["clock"],
                "name": c.ty.map_or("",|t|t["name"].as_str().unwrap_or_default()),
                "parent_handle": c.parent,
                "instance_name": c.name,
                "handle": h,
                "parent_entity_id": parent,
                "state": c.values,
                "members": c.ty.map(|_|c.members.iter().filter_map(|m|m["name"].as_str()).collect::<Vec<_>>())
            }));
            self.components.push(c)
        }
    }
    fn record(&self, b: &[u8], pos: usize) -> Option<(Record, usize)> {
        let h = word(b, pos)?;
        let start = pos + 2;
        if self.live.contains_key(&h) || self.entities.contains_key(&h) {
            return Some((Record::Destroy(h), start));
        }
        let Some(&(i, j)) = self
            .members
            .get(&h)
            .filter(|(i, _)| self.components[*i].ty.is_some())
        else {
            if !self.members.contains_key(&h) && !self.entity_members.contains_key(&h) {
                return None;
            }
            return Some((Record::Unknown, container(b, start)?.1));
        };
        let member = self.components[i].members.get(j)?;
        if let Some(args) = member["wire_arg_specs"].as_array() {
            let mut vs = vec![];
            let mut end = start;
            for s in args {
                let (v, n) = wire::decode(s, b, end).ok()?;
                vs.push(v);
                end = n
            }
            return Some((Record::Member(i, j, None, Value::Array(vs), start), end));
        }
        let s = &member["wire_spec"];
        if matches!(s["type"].as_str(), Some("ARRAY" | "FIXED_DICT")) {
            let (a, end) = container(b, start)?;
            let op = b[start];
            let v = if op == 0 {
                let (v, n) = wire::decode(s, &b[..end], a).ok()?;
                if n != end {
                    return None;
                }
                v
            } else {
                Value::Null
            };
            return Some((Record::Member(i, j, Some(op), v, a), end));
        }
        let (v, end) = wire::decode(s, b, start).ok()?;
        Some((Record::Member(i, j, Some(0), v, start), end))
    }
    fn property(
        &mut self,
        i: usize,
        j: usize,
        op: Option<u8>,
        value: Value,
        raw: &[u8],
    ) -> (Value, Value) {
        let Some(op) = op else {
            return (value, Value::Null);
        };
        if op == 0 {
            self.values.insert((i, j), Some(value.clone()));
            return (value, Value::Null);
        }
        self.inc("nested_changes");
        let c = &self.components[i];
        let member = c.members[j];
        let name = member["name"].as_str().unwrap();
        let spec = &member["wire_spec"];
        let current = self.values.entry((i, j)).or_insert_with(|| {
            c.values
                .get(name)
                .cloned()
                .or_else(|| wire::default_value(spec).ok())
        });
        let n = c.ty.unwrap()["properties"].as_array().unwrap().len();
        if let Some((value, change)) = current
            .as_ref()
            .filter(|_| self.live.get(&c.handle) == Some(&i))
            .and_then(|v| wire::nested(spec, v, op, raw, n, j).ok())
        {
            *current = Some(value.clone());
            (value, change)
        } else {
            *current = None;
            self.inc("nested_changes_undecoded");
            (Value::Null, Value::Null)
        }
    }

    fn prefix(&self, b: &[u8]) -> (Vec<(Record, usize)>, usize) {
        let mut out = vec![];
        let mut pos = 0;
        let mut first_unknown = None;
        while let Some((r, n)) = self.record(b, pos) {
            if matches!(r, Record::Unknown) {
                first_unknown.get_or_insert((out.len(), pos));
            }
            out.push((r, n));
            pos = n;
        }
        if pos < b.len() {
            if let Some((k, p)) = first_unknown {
                out.truncate(k);
                pos = p
            }
        }
        (out, pos)
    }
    fn apply(
        &mut self,
        p: &Value,
        b: &[u8],
        mut records: Vec<(Record, usize)>,
        stop: usize,
    ) -> Option<()> {
        self.inc("message_packets");
        if stop == b.len() && stop > 0 {
            self.inc("message_packets_parsed")
        } else {
            let mut suffix = HashMap::new();
            let mut resume = b.len();
            for pos in (stop + 1..b.len()).rev() {
                if let Some((r, n)) = self.record(b, pos) {
                    if n == b.len() || suffix.contains_key(&n) {
                        suffix.insert(pos, (r, n));
                        resume = pos
                    }
                }
            }
            *self.coverage.entry("skipped_bytes").or_default() += resume - stop;
            for pair in b[stop..resume].windows(2) {
                if let Some(&(i, _)) = self.members.get(&word(pair, 0).unwrap()) {
                    let c = &self.components[i];
                    if let Some(t) = c.ty {
                        *self
                            .loss
                            .entry(t["name"].as_str().unwrap().into())
                            .or_default() += 1;
                        *self.by_handle.entry(c.handle).or_default() += 1;
                    }
                }
            }
            self.inc(if resume < b.len() {
                "message_packets_resynchronized"
            } else {
                "message_packets_incomplete"
            });
            while let Some((r, n)) = suffix.remove(&resume) {
                records.push((r, n));
                resume = n
            }
        }
        for (r, end) in records {
            match r {
                Record::Destroy(h) => {
                    if self.live.contains_key(&h) {
                        self.remove(h)
                    } else {
                        self.entities.remove(&h);
                        self.children(h)
                    }
                    self.inc("objects_destroyed")
                }
                Record::Unknown => self.inc("records_without_schema"),
                Record::Member(i, j, op, mut value, start) => {
                    let raw = &b[start..end];
                    let name = self.components[i].members[j]["name"].as_str().unwrap();
                    let (next, change) = self.property(i, j, op, value, raw);
                    value = next;
                    let info = &self.info[i];
                    // A small nested update may emit a large copy of the previous array.
                    let message = json!({
                        "packet_index": p["packet_index"],
                        "packet_type": 55,
                        "clock": p["clock"],
                        "component": info["name"],
                        "component_handle": info["handle"],
                        "parent_entity_id": info["parent_entity_id"],
                        "kind": if op.is_some(){"property"}else{"method"},
                        "name": name,
                        "operation": op,
                        "value": value,
                        "raw_hex": hex::encode(raw),
                        "change": change
                    });
                    self.message_bytes += serde_json::to_vec(&message).ok()?.len();
                    if self.message_bytes > 64 << 20 || self.messages.len() >= 500_000 {
                        return None;
                    }
                    self.messages.push(message);
                }
            }
        }
        Some(())
    }
}
pub fn stream(packets: &[Value], schema: &Value) -> Option<Value> {
    let rows = packets
        .iter()
        .filter(|p| matches!(p["packet_type"].as_u64(), Some(50 | 55)))
        .map(|p| {
            let raw =
                hex::decode(p["payload_hex"].as_str().unwrap_or_default()).unwrap_or_default();
            let b = if raw.len() >= 4
                && u32::from_le_bytes(raw[..4].try_into().unwrap()) as usize == raw.len() - 4
            {
                raw[4..].to_vec()
            } else {
                vec![]
            };
            (p, b)
        })
        .collect::<Vec<_>>();
    let ds = rows
        .iter()
        .filter(|(p, _)| p["packet_type"] == 50)
        .map(|(_, b)| b.as_slice())
        .collect::<Vec<_>>();
    let (base, types, extensions) = registry::calibrate(&ds, schema)?;
    let mut s = Stream::default();
    let mut early = BTreeSet::new();
    let mut scanned = 0;
    for (pos, (p, b)) in rows.iter().enumerate() {
        if s.components.len() > 100_000 || b.len() > 1 << 20 {
            return None;
        }
        if p["packet_type"] == 50 {
            if !early.remove(&pos) {
                s.create(p, b, &types)
            }
            continue;
        }
        let mut prefix = s.prefix(b);
        if (prefix.1 != b.len() || b.is_empty()) && scanned <= pos {
            for (j, (q, d)) in rows.iter().enumerate().skip(pos + 1) {
                if p["clock"] != q["clock"] {
                    break;
                }
                scanned = j + 1;
                if q["packet_type"] == 50 {
                    early.insert(j);
                    s.create(q, d, &types);
                    s.inc("descriptors_applied_early")
                }
            }
            prefix = s.prefix(b)
        }
        s.apply(p, b, prefix.0, prefix.1)?
    }
    let mut result = json!({
        "registry_base": base,
        "extension_bases": extensions,
        "coverage": s.coverage,
        "possible_lost_records": s.loss,
        "loss_by_handle": s.by_handle
    });
    result["components"] = Value::Array(s.info);
    result["messages"] = Value::Array(s.messages);
    Some(result)
}
pub(crate) struct PlaybackStream<'a> {
    types: Types<'a>,
    stream: Stream<'a>,
}

impl<'a> PlaybackStream<'a> {
    pub(crate) fn new(descriptors: &[&[u8]], schema: &'a Value) -> Option<Self> {
        let (_, types, _) = registry::calibrate(descriptors, schema)?;
        Some(Self {
            types,
            stream: Stream::default(),
        })
    }

    pub(crate) fn body(payload: &[u8]) -> Option<&[u8]> {
        let b = payload.get(4..)?;
        (b.len() <= 65536 && u32::from_le_bytes(payload[..4].try_into().ok()?) as usize == b.len())
            .then_some(b)
    }

    pub(crate) fn observe(
        &mut self,
        index: usize,
        packet_type: u32,
        clock: f32,
        payload: &[u8],
        mut emit: impl FnMut(i32, &str, &str, Value),
    ) -> Option<()> {
        let b = Self::body(payload)?;
        let s = &mut self.stream;
        if packet_type == 0x32 {
            if s.components.len() >= 100_000 {
                return None;
            }
            let before = s.components.len();
            s.create(&json!({"packet_index":index,"clock":clock}), b, &self.types);
            for i in before..s.components.len() {
                let info = &s.info[i];
                let Some(id) = info["parent_entity_id"].as_i64() else {
                    continue;
                };
                let Some(component) = s.components[i].ty.and_then(|c| c["name"].as_str()) else {
                    continue;
                };
                if let Some(fields) = s.components[i].values.as_object() {
                    for (name, value) in fields {
                        if playback_member(component, name) {
                            emit(id as i32, component, name, value.clone());
                        }
                    }
                }
            }
            return (s.components.len() > before).then_some(());
        }
        let mut pos = 0;
        while let Some((record, end)) = s.record(b, pos) {
            match record {
                Record::Destroy(handle) => s.release(handle),
                Record::Unknown => (),
                Record::Member(i, j, op, value, start) => {
                    let c = &s.components[i];
                    let component = c.ty?["name"].as_str()?;
                    let name = c.members[j]["name"].as_str()?;
                    if playback_member(component, name) {
                        if let Some(id) = s.info[i]["parent_entity_id"].as_i64() {
                            let (value, delta) = s.property(i, j, op, value, &b[start..end]);
                            let value = if name == "vehicleDamageInfoList" {
                                delta.get("values").cloned().unwrap_or(value)
                            } else {
                                value
                            };
                            emit(id as i32, component, name, value);
                        }
                    }
                }
            }
            pos = end;
        }
        // After loss of alignment, registry lifetimes can no longer be assumed.
        // Known records before the gap remain usable, but discard cached handles.
        if pos != b.len() {
            s.live.clear();
            s.members.clear();
            s.entities.clear();
            s.entity_members.clear();
            s.values.clear();
            return None;
        }
        (pos > 0).then_some(())
    }
}

fn playback_member(component: &str, name: &str) -> bool {
    (component == "OwnVehicle"
        && matches!(
            name,
            "vehicleAmmoList"
                | "vehicleSettings"
                | "vehicleGunReloadTime"
                | "vehicleClipReloadTime"
                | "destroyedDevicesIsRepairing"
                | "vehicleDamageInfoList"
                | "vehicleOptionalDeviceStatusList"
                | "vehicleHealthInfo"
                | "onObservedByEnemy"
                | "battleEventsSummary"
                | "onBattleEvents"
        ))
        || (name == "equipmentState" || name == "equipmentStatePublic")
}

pub fn enrich(data: &mut Value, schema: &Value) {
    let ctx = &data["protocol_context"];
    let owner = ctx["player_vehicle_id"].as_i64().unwrap_or_default();
    let Some(packets) = data["packets"].as_array().filter(|_| !schema.is_null()) else {
        data["diagnostics"]["network_objects"] = json!({"status":"component_schema_missing"});
        return;
    };
    if owner <= 0 {
        data["diagnostics"]["network_objects"] = json!({"status":"owner_unresolved"});
        return;
    }
    let Some(s) = stream(packets, schema) else {
        data["diagnostics"]["network_objects"] = json!({"status":"registry_base_unresolved"});
        return;
    };
    let mut names = BTreeSet::new();
    let mut handles = BTreeSet::new();
    let mut nested = 0;
    let common = |name: &Value, h: &Value| {
        json!({
            "protocol_schema_source": "lesta_entity_defs_generated",
            "game_version": ctx["game_version"],
            "player_vehicle_id": owner,
            "component": name,
            "component_handle": h
        })
    };
    let mut added = Vec::new();
    let cs = s["components"].as_array().unwrap();
    for c in cs
        .iter()
        .filter(|c| c["parent_entity_id"] == owner && c["name"] != "")
    {
        names.insert(c["name"].as_str().unwrap());
        handles.insert(c["handle"].to_string());
        // JSON object keys are sorted, descriptor events follow the wire order.
        for key in c["members"].as_array().unwrap() {
            let k = key.as_str().unwrap();
            let Some(v) = c["state"].get(k) else { continue };
            let mut d = common(&c["name"], &c["handle"]);
            d["property_name"] = json!(k);
            d["operation"] = json!(0);
            d["value"] = v.clone();
            d["from_descriptor"] = json!(true);
            let mut e = state::event(c, owner, "component_property", d);
            e["method_name"] = json!(k);
            added.push(e)
        }
    }
    for m in s["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["parent_entity_id"] == owner)
    {
        let mut d = common(&m["component"], &m["component_handle"]);
        let kind = if m["kind"] == "method" {
            d["args"] = m["value"].clone();
            "component_method"
        } else {
            d["property_name"] = m["name"].clone();
            for k in ["operation", "value", "raw_hex"] {
                d[k] = m[k].clone()
            }
            if !m["change"].is_null() {
                d["change"] = m["change"].clone()
            } else if m["operation"] != 0 {
                nested += 1
            }
            "component_property"
        };
        let mut e = state::event(m, owner, kind, d);
        e["method_name"] = m["name"].clone();
        added.push(e)
    }
    let loss = handles
        .iter()
        .filter_map(|h| s["loss_by_handle"][h].as_u64())
        .sum::<u64>();
    if !data["events"].is_array() {
        data["events"] = json!([])
    }
    let events = data["events"].as_array_mut().unwrap();
    events.extend(added);
    events.sort_by_key(|e| e["packet_index"].as_u64().unwrap_or_default());
    let n = events.len();
    data["event_count"] = json!(n);
    data["diagnostics"]["network_objects"] = json!({
        "status": "decoded",
        "registry_base": s["registry_base"],
        "extension_bases": s["extension_bases"],
        "components": cs.len(),
        "owner_components": names,
        "coverage": s["coverage"],
        "possible_lost_owner_records": loss,
        "owner_nested_changes_undecoded": nested,
        "owner_records_complete": loss==0 && nested==0 && names.contains("OwnVehicle"),
        "possible_lost_records": s["possible_lost_records"]
    })
}
