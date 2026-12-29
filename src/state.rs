use crate::{pickle, wire};
use serde_json::{json, Value};
use std::collections::BTreeMap;
const TARGETS: [&str; 4] = [
    "setups",
    "setupsIndexes",
    "vehPostProgression",
    "disabledSwitches",
];

fn semantic(name: &str, v: Value, snapshot: bool) -> Result<Value, String> {
    if let Some(s) = v["python_hex"].as_str() {
        if snapshot {
            return hex::decode(s)
                .ok()
                .and_then(|b| pickle::decode(&b))
                .ok_or("invalid PYTHON property".into());
        }
        return Ok(json!({"serialized_hex":s}));
    }
    if name != "publicInfo" {
        return Ok(v);
    }
    let name = v["name"]
        .as_str()
        .and_then(|s| hex::decode(s).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or("invalid publicInfo.name")?;
    let mut info = json!({
        "name": name,
        "comp_descr_hex": v["compDescr"],
        "outfit_hex": v["outfit"],
        "index": v["index"],
        "team": v["team"],
        "prebattle_id": v["prebattleID"],
        "marks_on_gun": v["marksOnGun"],
        "crew_groups": v["crewGroups"],
        "commander_skin_id": v["commanderSkinID"],
        "max_health": v["maxHealth"]
    });
    match descriptor(&hex::decode(v["compDescr"].as_str().unwrap_or_default()).unwrap_or_default())
    {
        Ok(d) => info["vehicle_descriptor"] = d,
        Err(e) => info["vehicle_descriptor_error"] = json!(e),
    }
    Ok(info)
}
pub(crate) fn decode(b: &[u8], props: &Value, snapshot: bool) -> Result<Value, String> {
    let mut pos = 1;
    let mut fields = json!({});
    let mut indexes = vec![];
    for _ in 0..*b.first().ok_or("empty state")? {
        let i = *b.get(pos).ok_or("truncated property index")?;
        let row = &props[i.to_string()];
        let name = row["name"]
            .as_str()
            .ok_or_else(|| format!("unsupported property index {i}"))?;
        let (v, next) =
            wire::decode(&row["wire_spec"], b, pos + 1).map_err(|e| format!("{name}: {e}"))?;
        pos = next;
        indexes.push(i);
        if !snapshot || TARGETS.contains(&name) {
            fields[name] = semantic(name, v, snapshot)?
        }
    }
    if pos != b.len() {
        return Err(format!("unconsumed state bytes: {}", b.len() - pos));
    }
    Ok(json!({"fields":fields,"field_indexes":indexes}))
}
fn loadout(f: &Value) -> Option<Value> {
    let indexes = f["setupsIndexes"].as_object()?;
    let index = |k: &str| indexes.get(k).map_or(Some(0), Value::as_u64);
    let (a, b) = (index("1")?, index("2")?);
    let group = |k: &str, i: u64| {
        f["setups"][k]
            .get(usize::try_from(i).ok()?)?
            .as_array()?
            .iter()
            .map(Value::as_i64)
            .collect::<Option<Vec<_>>>()
    };
    let ids = |k, i| {
        Some(
            group(k, i)?
                .into_iter()
                .filter(|n| *n > 0)
                .collect::<Vec<_>>(),
        )
    };
    let boosters = ids("boostersSetups", b)?;
    let shells = group("shellsSetups", a)?;
    if boosters.len() > 1
        || shells.len() % 2 != 0
        || shells.chunks_exact(2).any(|p| p[0] <= 0 || p[1] < 0)
    {
        return None;
    }
    Some(json!({
        "equipment_config_index": b,
        "consumables_config_index": a,
        "ammo_config_index": a,
        "equipment_ids": ids("devicesSetups",b)?,
        "consumable_ids": ids("eqsSetups",a)?,
        "ammo_ids": shells.iter().step_by(2).collect::<Vec<_>>(),
        "ammo_counts": shells.iter().skip(1).step_by(2).collect::<Vec<_>>(),
        "directive_id": boosters.first()
    }))
}
pub fn event(p: &Value, id: i64, kind: &str, data: Value) -> Value {
    json!({
        "event_type": kind,
        "packet_index": p["packet_index"],
        "packet_type": p["packet_type"],
        "clock": p.get("clock").cloned().unwrap_or(json!(0.0)),
        "entity_id": id,
        "entity_type": "vehicle",
        "method_id": null,
        "method_name": "",
        "target_id": null,
        "source_id": null,
        "old_health": null,
        "new_health": null,
        "damage": null,
        "attack_reason": null,
        "data": data
    })
}
fn int(b: &[u8]) -> i32 {
    i32::from_le_bytes(b[..4].try_into().unwrap())
}
fn incr(v: &mut Value) {
    *v = json!(v.as_u64().unwrap_or_default() + 1)
}
pub fn apply(data: &mut Value, ty: &str, props: &Value) {
    let ctx = &data["protocol_context"];
    let owner = ctx["player_vehicle_id"].as_i64().unwrap_or_default();
    let avatar = ctx["avatar_id"].as_i64().unwrap_or_default();
    let mut entities = ctx["entities"].clone();
    let mut tank_ids = json!({});
    let mut descriptors = json!({});
    let mut owner_states = vec![];
    let mut matches = 0;
    let mut rejected = 0;
    let mut snapshots = vec![];
    let mut candidates = 0;
    let mut bad = 0;
    let mut targets = vec![];
    let mut counts = json!({});
    let mut sizes = json!({});
    let mut observed = json!({});
    let mut resolved = 0;
    let mut invalid = 0;
    let mut updates = BTreeMap::<i64, Vec<(i64, i64)>>::new();
    let mut properties = vec![];
    for p in data["packets"].as_array().into_iter().flatten() {
        let Some(kind @ 5..=7) = p["packet_type"].as_i64() else {
            continue;
        };
        let b = hex::decode(p["payload_hex"].as_str().unwrap_or_default()).unwrap_or_default();
        let start = match kind {
            5 => 46,
            6 => 8,
            _ => 12,
        };
        if b.len() < start || !p["packet_index"].is_number() {
            match kind {
                5 => rejected += 1,
                6 => bad += 1,
                _ => invalid += 1,
            }
            continue;
        }
        let id = int(&b) as i64;
        let key = id.to_string();
        let body = &b[start..];
        let valid = int(&b[start - 4..]) as usize == body.len();
        match kind {
            5 if owner > 0 && u16::from_le_bytes([b[4], b[5]]).to_string() == ty => {
                if !valid || body.is_empty() {
                    rejected += 1;
                    continue;
                }
                matches += 1;
                let mut r = json!({
                    "packet_index": p["packet_index"],
                    "entity_id": id,
                    "entity_type_id": u16::from_le_bytes([b[4],b[5]]),
                    "state_size": body.len(),
                    "field_count": body[0],
                    "state_hex": hex::encode(body)
                });
                match decode(body, props, false) {
                    Err(e) => {
                        r["status"] = json!("raw_state_confirmed_semantic_decode_rejected");
                        r["decode_error"] = json!(e)
                    }
                    Ok(decoded) => {
                        let fields = &decoded["fields"];
                        let d = &fields["publicInfo"]["vehicle_descriptor"];
                        if d.is_object() && tank_ids[&key].is_null() {
                            tank_ids[&key] = d["tank_id"].clone();
                            descriptors[&key] = d["raw_hex"].clone();
                            entities[&key]["tank_id"] = d["tank_id"].clone();
                            entities[&key]["vehicle_compact_descriptor"] = d.clone()
                        }
                        if fields["gunAnglesPacked"].is_number()
                            && entities[&key]["gun_angles_packed"].is_null()
                        {
                            entities[&key]["gun_angles_packed"] = fields["gunAnglesPacked"].clone()
                        }
                        r["status"] = json!("decoded_exact");
                        r["loadout_properties_present"] = json!(TARGETS[..3]
                            .iter()
                            .filter(|k| fields.get(**k).is_some())
                            .collect::<Vec<_>>());
                        r.as_object_mut()
                            .unwrap()
                            .extend(decoded.as_object().unwrap().clone());
                    }
                }
                if owner == id {
                    owner_states.push(r)
                }
            }
            6 if owner > 0 && avatar > 0 && id == owner => {
                candidates += 1;
                let Some(d) = valid.then(|| decode(body, props, true).ok()).flatten() else {
                    bad += 1;
                    continue;
                };
                let f = &d["fields"];
                let Some(selected) = loadout(f) else {
                    bad += 1;
                    continue;
                };
                targets = f.as_object().unwrap().keys().cloned().collect();
                let mut e = event(
                    p,
                    id,
                    "owner_loadout_snapshot",
                    json!({
                        "protocol_schema_source": "lesta_entity_defs_generated",
                        "protocol_schema_version": 2,
                        "game_version": ctx["game_version"],
                        "player_id": avatar,
                        "player_vehicle_id": owner,
                        "property_indexes": d["field_indexes"],
                        "selected_loadout": selected,
                        "veh_post_progression": f.get("vehPostProgression").cloned().unwrap_or(json!([])),
                        "disabled_switches": f.get("disabledSwitches").cloned().unwrap_or(json!([])),
                        "setups_indexes": f["setupsIndexes"]
                    }),
                );
                e["source_id"] = json!(avatar);
                snapshots.push(e)
            }
            7 => {
                if !valid {
                    invalid += 1;
                    continue;
                }
                let index = int(&b[4..]);
                let k = index.to_string();
                let row = &props[&k];
                let name = row["name"].as_str().unwrap_or_default();
                let value = || {
                    wire::decode(&row["wire_spec"], body, 0)
                        .ok()
                        .filter(|(_, n)| *n == body.len())
                        .and_then(|(v, _)| semantic(name, v, false).ok())
                };
                if name == "gunAnglesPacked" {
                    if let Some(v) = value().and_then(|v| v.as_i64()) {
                        updates
                            .entry(id)
                            .or_default()
                            .push((p["packet_index"].as_i64().unwrap_or_default(), v))
                    }
                }
                if id != owner || owner <= 0 {
                    continue;
                }
                incr(&mut counts[&k]);
                incr(&mut sizes[&k][body.len().to_string()]);
                if row.is_null() {
                    continue;
                }
                resolved += 1;
                if !TARGETS.contains(&name) {
                    continue;
                }
                let Some(v) = value() else {
                    invalid += 1;
                    continue;
                };
                incr(&mut observed[name]);
                properties.push(event(
                    p,
                    id,
                    "entity_property",
                    json!({
                        "protocol_schema_source": "lesta_entity_defs_generated",
                        "protocol_schema_version": 2,
                        "property_index": index,
                        "property_name": name,
                        "property_flags": row["flags"],
                        "property_detail_level": row["detail_level"],
                        "property_wire_spec": row["wire_spec"],
                        "property_value": v,
                        "value_size": body.len()
                    }),
                ))
            }
            _ => {}
        }
    }
    let mut attached = 0;
    for u in updates.values_mut() {
        u.sort_unstable()
    }
    if !data["events"].is_array() {
        data["events"] = json!([])
    }
    let events = data["events"].as_array_mut().unwrap();
    for e in events.iter_mut() {
        let id = e["entity_id"].as_i64().unwrap_or_default();
        let k = id.to_string();
        if tank_ids[&k].is_number() {
            e["data"]["entity_tank_id"] = tank_ids[&k].clone();
            e["data"]["entity_vehicle_descriptor"] =
                entities[&k]["vehicle_compact_descriptor"].clone()
        }
        if e["event_type"] == "show_damage_from_shot" {
            let i = e["packet_index"].as_i64().unwrap_or_default();
            if let Some(angle) = updates
                .get(&id)
                .and_then(|v| v[..v.partition_point(|x| x.0 < i)].last().map(|x| x.1))
                .or_else(|| entities[&k]["gun_angles_packed"].as_i64())
            {
                e["data"]["entity_gun_angles_packed"] = json!(angle);
                attached += 1
            }
        }
    }
    let (ns, np) = (snapshots.len(), properties.len());
    events.extend(snapshots);
    events.extend(properties);
    let n = events.len();
    data["event_count"] = json!(n);
    data["protocol_context"]["entities"] = entities;
    let diag = &mut data["diagnostics"];
    diag["hit_target_gun_angles"] =
        json!({"vehicles_with_updates":updates.len(),"attached":attached});
    if owner <= 0 {
        return;
    }
    diag["owner_create_entity_state"] = if owner_states.len() == 1 {
        owner_states.pop().unwrap()
    } else {
        json!({"player_vehicle_id":owner,"matching_packets":owner_states.len(),"status":"unresolved"})
    };
    diag["vehicle_create_entity_states"] = json!({
        "decoded_entities": tank_ids.as_object().unwrap().len(),
        "matching_packets": matches,
        "entity_tank_ids": tank_ids,
        "entity_descriptors": descriptors
    });
    diag["owner_create_entity_state_rejected"] = json!(rejected);
    if avatar > 0 {
        diag["owner_vehicle_snapshot"] = json!({
            "packet_type": 6,
            "avatar_id": avatar,
            "player_vehicle_id": owner,
            "candidate_packets": candidates,
            "decoded_snapshots": ns,
            "rejected_snapshots": bad,
            "decoded_target_fields": targets,
            "mapping_status": "exact_exposed_property_state"
        })
    }
    diag["entity_properties"] = json!({
        "packet_type": 7,
        "player_vehicle_id": owner,
        "owner_exposed_property_counts": counts,
        "owner_payload_size_counts": sizes,
        "resolved_exposed_properties": resolved,
        "observed_target_properties": observed,
        "emitted_semantic_events": np,
        "rejected_invalid_or_unsupported": invalid,
        "mapping_status": "exact_exposed_property_index"
    });
}
pub fn descriptor(raw: &[u8]) -> Result<Value, String> {
    if raw.len() < 15 {
        return Err("vehicle compact descriptor is too short".into());
    }
    let h = raw[0];
    if ![1, 3].contains(&(h & 15)) {
        return Err("vehicle compact descriptor has an invalid item type".into());
    }
    let nation = (h >> 4) & 15;
    let mut vt = raw[1] as u16;
    let off = if h & 2 != 0 {
        vt |= (raw[2] as u16) << 8;
        3
    } else {
        2
    };
    if off + 12 > raw.len() {
        return Err("vehicle compact descriptor has no active component tuple".into());
    }
    let c = (0..6)
        .map(|i| u16::from_le_bytes([raw[off + i * 2], raw[off + i * 2 + 1]]))
        .collect::<Vec<_>>();
    Ok(json!({
        "raw_hex": hex::encode(raw),
        "nation_id": nation,
        "vehicle_type_id": vt,
        "tank_id": ((vt as u32)<<8)|((nation as u32)<<4)|1,
        "chassis_id": c[0],
        "engine_id": c[1],
        "fuel_tank_id": c[2],
        "radio_id": c[3],
        "turret_id": c[4],
        "gun_id": c[5]
    }))
}

#[test]
fn compact_descriptor_extended_id() {
    let mut bytes = [0; 15];
    bytes[..3].copy_from_slice(&[0x23, 0x01, 0x02]);
    let d = descriptor(&bytes).unwrap();
    assert_eq!(d["tank_id"], 0x020121);
    assert!(descriptor(&bytes[..14]).is_err());
    bytes[0] = 0;
    assert!(descriptor(&bytes).is_err());
}
#[test]
fn loadout_rejects_incomplete_pairs_and_multiple_directives() {
    let mut fields = json!({"setupsIndexes":{},"setups":{"devicesSetups":[[1]],"eqsSetups":[[]],"shellsSetups":[[42,12]],"boostersSetups":[[1,2]]}});
    assert!(loadout(&fields).is_none());
    fields["setups"]["boostersSetups"] = json!([[0, 1]]);
    assert_eq!(loadout(&fields).unwrap()["directive_id"], 1);
    fields["setups"]["shellsSetups"] = json!([[42]]);
    assert!(loadout(&fields).is_none());
}
