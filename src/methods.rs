use serde_json::{json, Map, Value};
use std::collections::HashMap;

const REQS: &[(&str, &[&str])] = &[
    ("health_changed", &["onHealthChanged"]),
    ("vehicle_killed", &["onHealthChanged"]),
    ("show_damage_from_shot", &["showDamageFromShot"]),
    ("show_damage_from_explosion", &["showDamageFromExplosion"]),
    ("show_shooting", &["showShooting"]),
    ("battle_vehicle_killed", &["replayEvent"]),
    ("postbattle_damage_record", &["avatarNotification"]),
    ("arena_period", &["updateArena"]),
    ("minimap_positions", &["updatePositions"]),
];
const NAMES: &[(&str, &[&str])] = &[
    ("showShooting", &["burstCount", "currentGuns"]),
    (
        "onHealthChanged",
        &["newHealth", "oldHealth", "attackerID", "attackReason"],
    ),
    (
        "showDamageFromExplosion",
        &["attackerID", "center", "effectsIndex", "damageFactor"],
    ),
    (
        "showDamageFromShot",
        &[
            "attackerID",
            "points",
            "effectsIndex",
            "damageFactor",
            "lastMaterialIsShield",
        ],
    ),
    ("showShotResults", &["results"]),
    ("onBattleEvents", &["events"]),
    (
        "showTracer",
        &[
            "shooterID",
            "shotID",
            "isRicochet",
            "effectsIndex",
            "refStartPoint",
            "velocity",
            "acceleration",
            "maxShotDist",
            "gunIndex",
        ],
    ),
    ("stopTracer", &["shotID", "endPoint"]),
    (
        "updateVehicleAmmo",
        &[
            "vehicleID",
            "shellCompactDescr",
            "quantity",
            "quantityInClip",
            "maxAmmo",
            "gunIndex",
            "shellIndex",
        ],
    ),
];

fn int(v: Option<&Value>) -> Option<i64> {
    v.and_then(|x| x.as_i64().or_else(|| x.as_u64().map(|n| n as i64)))
}
fn schema_for(schema: &Value, id: i64, mid: i64) -> Option<&Map<String, Value>> {
    schema
        .get("entity_types")?
        .get(id.to_string())?
        .get("methods")?
        .get(mid.to_string())?
        .as_object()
}
fn names(name: &str, vals: &[Value]) -> Option<Map<String, Value>> {
    let ns = NAMES.iter().find(|x| x.0 == name)?.1;
    if ns.len() != vals.len() {
        return None;
    };
    Some(
        ns.iter()
            .zip(vals)
            .map(|(n, v)| ((*n).to_string(), v.clone()))
            .collect(),
    )
}

pub fn relationships(data: &mut Value) {
    let Some(obj) = data.as_object_mut() else {
        return;
    };
    let Some(owner) = int(obj.get("owner_vehicle_id")) else {
        return;
    };
    let Some(ctx) = obj
        .get_mut("protocol_context")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    let Some(avatar) = int(ctx.get("avatar_id")) else {
        return;
    };
    let valid = ctx
        .get("entities")
        .and_then(|e| e.get(owner.to_string()))
        .and_then(Value::as_object)
        .and_then(|e| e.get("semantic_type"))
        .and_then(Value::as_str)
        == Some("vehicle");
    if !valid {
        return;
    };
    ctx.insert("player_vehicle_id".into(), json!(owner));
    if let Some(events) = obj.get_mut("events").and_then(Value::as_array_mut) {
        for e in events {
            if int(e.get("entity_id")) == Some(avatar) {
                if let Some(m) = e.as_object_mut() {
                    m.entry("data").or_insert_with(|| json!({}));
                    if let Some(d) = m.get_mut("data").and_then(Value::as_object_mut) {
                        d.insert("player_vehicle_id".into(), json!(owner));
                    }
                }
            }
        }
    }
    let d = obj
        .entry("diagnostics")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .unwrap();
    d.insert(
        "binary_relationships".into(),
        json!({"avatar_id":avatar,"player_vehicle_id":owner,"source":"rust_avatar_state_packet"}),
    );
}

pub fn apply(data: &mut Value, schema: &Value) {
    let Some(obj) = data.as_object_mut() else {
        return;
    };
    let game = obj
        .get("protocol_context")
        .and_then(|c| c.get("game_version"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let entities = obj
        .get("protocol_context")
        .and_then(|c| c.get("entities"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let source = schema
        .get("source")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let source_kind = source.get("kind").cloned().unwrap_or(Value::Null);
    let packets: HashMap<i64, Vec<u8>> = obj
        .get("packets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|p| {
            Some((
                int(p.get("packet_index"))?,
                hex::decode(p.get("payload_hex")?.as_str()?).ok()?,
            ))
        })
        .collect();
    let mut out = Vec::new();
    let mut resolved = 0;
    let mut fixed = 0;
    let mut container = 0;
    let mut rejected = 0;
    for raw in obj
        .remove("events")
        .and_then(|mut v| v.as_array_mut().map(std::mem::take))
        .unwrap_or_default()
    {
        let Value::Object(mut e) = raw else {
            continue;
        };
        let eid = int(e.get("entity_id"));
        let et = entities.get(&eid.map(|x| x.to_string()).unwrap_or_default());
        if let Some(er) = et.and_then(Value::as_object) {
            if let Some(s) = er.get("semantic_type").and_then(Value::as_str) {
                if !s.is_empty() && s != "unknown" {
                    e.insert("entity_type".into(), json!(s));
                }
            }
        }
        let mid = int(e.get("method_id"));
        let type_id = et
            .and_then(|x| x.get("entity_type_id"))
            .and_then(|x| x.as_i64());
        let ms = match (type_id, mid) {
            (Some(i), Some(m)) => schema_for(schema, i, m),
            _ => None,
        };
        let name = ms
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if e.get("event_type").and_then(Value::as_str) == Some("entity_method") {
            e.insert("method_name".into(), json!(name));
            if !name.is_empty() {
                resolved += 1;
            }
        }
        if let Some((_, allowed)) = REQS
            .iter()
            .find(|x| x.0 == e.get("event_type").and_then(Value::as_str).unwrap_or(""))
        {
            if !allowed.contains(&name) {
                rejected += 1;
                continue;
            }
            e.insert("method_name".into(), json!(name));
        }
        if let Some(ms) = ms {
            let pi = int(e.get("packet_index"));
            let d = e
                .entry("data")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .unwrap();
            d.insert("game_version".into(), json!(game));
            d.insert(
                "protocol_schema_version".into(),
                schema.get("schema_version").cloned().unwrap_or(json!(1)),
            );
            d.insert("protocol_schema_source".into(), source_kind.clone());
            let args = ms
                .get("wire_args")
                .or_else(|| ms.get("args"))
                .and_then(Value::as_array);
            if let Some(a) = args {
                if let Some(args) = ms.get("args") {
                    d.insert("method_arg_types".into(), args.clone());
                }
                d.insert(
                    "method_wire_arg_types".into(),
                    Value::Array(a.iter().map(|x| json!(x.as_str().unwrap_or(""))).collect()),
                );
            }
            if let Some(p) = pi.and_then(|k| packets.get(&k)) {
                if p.len() >= 12
                    && u32::from_le_bytes(p[8..12].try_into().unwrap()) as usize == p.len() - 12
                {
                    let specs = ms.get("wire_arg_specs").and_then(Value::as_array);
                    let fixed_args = if specs.is_none() { args } else { None };
                    let list = specs.or(fixed_args);
                    if let Some(a) = list {
                        let mut vals = Vec::new();
                        let mut off = 0;
                        for spec in a {
                            let spec = if specs.is_none() {
                                json!({"type":spec.as_str().unwrap_or("")})
                            } else {
                                spec.clone()
                            };
                            match crate::wire::decode(&spec, &p[12..], off) {
                                Ok((v, n)) => {
                                    vals.push(v);
                                    off = n
                                }
                                Err(_) => {
                                    vals.clear();
                                    break;
                                }
                            }
                        }
                        if vals.len() == a.len() && off == p.len() - 12 {
                            d.insert("decoded_args".into(), Value::Array(vals.clone()));
                            if let Some(n) = names(name, &vals) {
                                if name == "showDamageFromShot" {
                                    if let Some(attacker) = n
                                        .get("attackerID")
                                        .and_then(|id| entities.get(&id.to_string()))
                                    {
                                        if attacker["tank_id"].as_i64().is_some_and(|v| v > 0) {
                                            d.insert(
                                                "attacker_tank_id".into(),
                                                attacker["tank_id"].clone(),
                                            );
                                        }
                                        if attacker["vehicle_compact_descriptor"].is_object() {
                                            d.insert(
                                                "attacker_vehicle_descriptor".into(),
                                                attacker["vehicle_compact_descriptor"].clone(),
                                            );
                                        }
                                    }
                                }
                                d.insert("named_args".into(), Value::Object(n));
                            }
                            if specs.is_some() {
                                container += 1
                            } else {
                                fixed += 1
                            };
                            if name == "showShotResults" {
                                if let Some(arr) = vals.first().and_then(Value::as_array) {
                                    let rows: Vec<Value> = arr
                                        .iter()
                                        .filter_map(|v| v.as_u64())
                                        .map(|v| {
                                            json!({
                                                "vehicle_id": v&0xffff_ffff,
                                                "flags": (v>>32)&0xffff_ffff
                                            })
                                        })
                                        .collect();
                                    if rows.len() == arr.len() {
                                        d.insert("shot_results".into(), Value::Array(rows));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        out.push(Value::Object(e));
    }
    obj.insert("events".into(), Value::Array(out));
    obj.insert(
        "event_count".into(),
        json!(obj["events"].as_array().unwrap().len()),
    );
    let d = obj
        .entry("diagnostics")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .unwrap();
    d.insert("protocol_schema".into(),json!({
        "game_version": if game.is_empty(){Value::Null}else{json!(game)},
        "loaded": !schema.is_null(),
        "source_kind": if source_kind.is_null(){Value::Null}else{source_kind},
        "fully_generated": schema.get("source").and_then(|x|x.get("kind")).and_then(Value::as_str)==Some("lesta_entity_defs_generated"),
        "source_repository": source.get("repository").filter(|x|*x!="").cloned().unwrap_or(Value::Null),
        "source_branch": source.get("branch").filter(|x|*x!="").cloned().unwrap_or(Value::Null),
        "resolved_methods": resolved,
        "decoded_fixed_argument_sets": fixed,
        "decoded_container_argument_sets": container,
        "rejected_unverified_specialized_events": rejected
    }));
}
