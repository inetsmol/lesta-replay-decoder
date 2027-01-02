use super::*;

#[derive(Default, Serialize)]
pub struct PacketStats {
    pub total: usize,
    pub decoded: usize,
    pub unsupported: BTreeMap<u32, usize>,
    #[serde(rename = "unsupportedOther")]
    pub unsupported_other: usize,
}

pub(super) fn battle(
    kind: &'static str,
    vehicle: Option<i32>,
    source: Option<i32>,
    data: Value,
) -> Change {
    Change::Battle {
        kind,
        vehicle,
        source,
        data,
    }
}

#[derive(Default)]
struct Area {
    center: [f32; 3],
    fields: [Option<Value>; 4],
}

pub(super) struct World<'a> {
    pub(super) vehicle_modules: BTreeMap<i32, CameraModules>,
    methods: [&'a Value; 2],
    vehicle_properties: &'a Value,
    arena: crate::binary::analysis::ArenaVehicles,
    pub(super) minimap: Vec<(i32, i16, i16)>,
    avatar: Option<i32>,
    visible: HashSet<i32>,
    tracers: HashMap<i32, i32>,
    deaths: HashSet<i32>,
    areas: HashMap<i32, Area>,
    destroyed: HashSet<(i32, usize, u16, u8)>,
    area_spec: [Value; 4],
    area_supported: bool,
    feedback: HashMap<(i32, i32, u8, u64, u16), bool>,
    feedback_clock: Option<f32>,
}

impl<'a> World<'a> {
    pub(super) fn new(
        methods: &'a Value,
        vehicle_properties: &'a Value,
        area_supported: bool,
    ) -> Self {
        Self {
            vehicle_modules: BTreeMap::new(),
            methods: [
                &methods["entity_types"]["2"]["methods"],
                &methods["entity_types"]["6"]["methods"],
            ],
            vehicle_properties,
            arena: Default::default(),
            minimap: Vec::new(),
            avatar: None,
            visible: HashSet::new(),
            tracers: HashMap::new(),
            deaths: HashSet::new(),
            areas: HashMap::new(),
            destroyed: HashSet::new(),
            area_spec: [3, 3, 3, 5].map(|size| {
                json!({"type":"ARRAY","of":{"type":"TUPLE","size":size,"of":{"type":"UINT8"}}})
            }),
            area_supported,
            feedback: HashMap::new(),
            feedback_clock: None,
        }
    }

    pub(super) fn packet(
        &mut self,
        p: &PacketView<'_>,
        vehicles: &HashSet<i32>,
        owner: Option<i32>,
        out: &mut Vec<Change>,
    ) -> Option<()> {
        if self.feedback_clock != Some(p.clock) {
            self.feedback.clear();
            self.feedback_clock = Some(p.clock);
        }
        let b = p.payload;
        match p.packet_type {
            0x00 if read_u16(b, 4).ok()? == 2 => self.avatar = Some(read_i32(b, 0).ok()?),
            0x04 if b.len() == 4 => {
                let id = read_i32(b, 0).ok()?;
                if self.visible.remove(&id) {
                    out.push(battle(
                        "visibility",
                        Some(id),
                        None,
                        json!({"visible":false}),
                    ));
                } else {
                    self.areas.remove(&id)?;
                }
            }
            0x05 => {
                let id = read_i32(b, 0).ok()?;
                let ty = read_u16(b, 4).ok()?;
                let body = b.get(46..)?;
                if read_u32(b, 42).ok()? as usize != body.len() {
                    return None;
                }
                match ty {
                    6 => {
                        let decoded = state::decode(body, self.vehicle_properties, false).ok();
                        let hp = decoded
                            .as_ref()
                            .and_then(|v| v["fields"]["health"].as_i64());
                        if hp.is_some_and(|hp| hp > 0) {
                            self.deaths.remove(&id);
                        }
                        if self.visible.insert(id) || hp.is_some() {
                            out.push(battle(
                                "visibility",
                                Some(id),
                                None,
                                json!({"visible":true,"hp":hp}),
                            ));
                        }
                        if let Some(state) = decoded.filter(|_| vehicles.contains(&id)) {
                            let fields = &state["fields"];
                            if let Some(modules) = modules_from_state(fields) {
                                self.vehicle_modules.entry(id).or_insert(modules);
                            }
                            if let Some(packed) = fields["gunAnglesPacked"]
                                .as_u64()
                                .and_then(|v| u16::try_from(v).ok())
                            {
                                out.push(Change::Gun {
                                    vehicle: id,
                                    packed,
                                });
                            }
                        }
                    }
                    7 if self.area_supported => self.create_area(id, b, body, out)?,
                    _ => return None,
                }
            }
            0x08 => {
                let id = read_i32(b, 0).ok()?;
                let method = read_i32(b, 4).ok()?;
                let args = b.get(12..)?;
                if read_u32(b, 8).ok()? as usize != args.len() || args.len() > 256 * 1024 {
                    return None;
                }
                let vehicle = vehicles.contains(&id);
                if !vehicle && self.avatar != Some(id) {
                    return None;
                }
                let def = &self.methods[usize::from(vehicle)][method.to_string()];
                if vehicle
                    && self.methods[1].is_null()
                    && method == MODERN_HEALTH_CHANGED_METHOD
                    && args.len() == 9
                {
                    out.push(Change::Health {
                        vehicle: id,
                        new: i32::from(read_i16(args, 0).ok()?),
                        old: i32::from(read_i16(args, 2).ok()?),
                        source: read_i32(args, 4).ok()?,
                        reason: args[8],
                    });
                } else {
                    self.method(def, args, vehicle.then_some(id), owner, out)?;
                }
            }
            0x23 => {
                let (&current_player, msg) = b.get(4..)?.split_last()?;
                if current_player > 1
                    || msg.len() > 8192
                    || read_u32(b, 0).ok()? as usize != msg.len()
                {
                    return None;
                }
                let text = std::str::from_utf8(msg).ok()?;
                out.push(battle(
                    "chat",
                    None,
                    owner.filter(|_| current_player == 1),
                    json!({"markup":text,"currentPlayer":current_player == 1}),
                ));
            }
            0x24 => self.area_change(b, out)?,
            0x31 if self.area_supported => out.push(tactical(b, vehicles)?),
            _ => return None,
        }
        Some(())
    }

    fn method(
        &mut self,
        def: &Value,
        args: &[u8],
        id: Option<i32>,
        owner: Option<i32>,
        out: &mut Vec<Change>,
    ) -> Option<()> {
        let name = def["name"].as_str()?;
        if name == "updatePositions" {
            let (points, _) =
                crate::binary::analysis::decode_minimap_positions(args, &self.arena.ids)?;
            self.minimap = points;
            return Some(());
        }
        if name == "updateArena" {
            if let Some(&kind @ (1 | 2)) = args.first() {
                self.arena
                    .apply(kind, crate::binary::analysis::decode_arena_vehicles(args)?);
                return Some(());
            }
            let event = arena(args)?;
            if let Change::Battle {
                kind: "vehicle_destroyed",
                vehicle: Some(id),
                ..
            } = &event
            {
                if !self.deaths.insert(*id) {
                    return Some(());
                }
            }
            out.push(event);
            return Some(());
        }
        if !matches!(
            name,
            "onHealthChanged"
                | "showShooting"
                | "showDamageFromShot"
                | "showDamageFromExplosion"
                | "showTracer"
                | "stopTracer"
                | "explodeProjectile"
                | "showShotResults"
                | "updateVehicleHealth"
                | "onVehicleHealthChanged"
                | "updateVehicleAmmo"
                | "showOtherVehicleDamagedDevices"
                | "updateTeamsHealthPercentage"
                | "onDestructibleDestroyed"
                | "onRoundFinished"
                | "onCombatEquipmentShotLaunched"
                | "onBattleEvents"
                | "battleEventsSummary"
        ) {
            return None;
        }
        let mut off = 0;
        let a = def["wire_arg_specs"]
            .as_array()?
            .iter()
            .map(|spec| {
                let (value, end) = wire::decode(spec, args, off).ok()?;
                off = end;
                Some(value)
            })
            .collect::<Option<Vec<_>>>()?;
        if off != args.len() {
            return None;
        }
        let entity = |i: usize| i32::try_from(a.get(i)?.as_i64()?).ok().filter(|&id| id > 0);
        let int = |i: usize| i32::try_from(a.get(i)?.as_i64()?).ok();
        if name == "onBattleEvents" {
            self.battle_feedback(owner, &a[0], false, out);
            return Some(());
        }
        if name == "battleEventsSummary" {
            battle_summary(owner, &a[0], out);
            return Some(());
        }
        let event = match name {
            "onHealthChanged" => Change::Health {
                vehicle: id?,
                old: int(1)?,
                new: int(0)?,
                source: int(2)?,
                reason: int(3)? as u8,
            },
            "updateVehicleHealth" | "onVehicleHealthChanged" => battle(
                "health_observed",
                Some(entity(0)?),
                if name == "onVehicleHealthChanged" {
                    entity(2)
                } else {
                    None
                },
                if name == "onVehicleHealthChanged" {
                    json!({"hp":a[1],"reason":a[3]})
                } else {
                    json!({"hp":a[1],"reason":a[2],"crewActive":a[3],"respawn":a[4]})
                },
            ),
            "showShooting" => battle("shot", id, None, json!({"burst":a[0],"guns":a[1]})),
            "showDamageFromShot" => {
                let segments: Vec<_> = a[1]
                    .as_array()?
                    .iter()
                    .map(|v| {
                        let encoded = v.as_u64()?;
                        Some(format!("{encoded:016x}"))
                    })
                    .collect::<Option<_>>()?;
                let effects = segments
                    .iter()
                    .filter_map(|v| u8::from_str_radix(&v[14..], 16).ok())
                    .collect::<Vec<_>>();
                let outcome = if effects.iter().any(|v| matches!(v, 0 | 4..=6)) {
                    Some("penetration")
                } else if effects.contains(&3) {
                    Some("non_penetration")
                } else if effects.contains(&2) {
                    Some("ricochet")
                } else {
                    None
                };
                battle(
                    "impact",
                    id,
                    entity(0),
                    json!({"segments":segments,"outcome":outcome,
                    "effect":a[2],"damageFactor":a[3],"shield":a[4]}),
                )
            }
            "showDamageFromExplosion" => battle(
                "explosion_hit",
                id,
                entity(0),
                json!({"center":a[1],"effect":a[2],"damageFactor":a[3]}),
            ),
            "showTracer" => {
                let shot = int(1)?;
                if self.tracers.len() >= 65_536 {
                    self.tracers.clear();
                }
                if let Some(shooter) = entity(0) {
                    self.tracers.insert(shot, shooter);
                } else {
                    self.tracers.remove(&shot);
                }
                battle(
                    "tracer_start",
                    None,
                    entity(0),
                    json!({"shot":shot,"ricochet":a[2],"effect":a[3],
                    "start":a[4],"velocity":a[5],"acceleration":a[6],"maxDistance":a[7],"gun":a[8]}),
                )
            }
            "stopTracer" | "explodeProjectile" => {
                let shot = int(0)?;
                let source = self.tracers.remove(&shot);
                if name == "stopTracer" {
                    battle("tracer_stop", None, source, json!({"shot":shot,"end":a[1]}))
                } else {
                    battle(
                        "projectile_explosion",
                        None,
                        source,
                        json!({"shot":shot,"effect":a[1],
                        "material":a[2],"end":a[3],"direction":a[4],"objectHits":a[5]}),
                    )
                }
            }
            "showShotResults" => {
                for result in a[0].as_array()? {
                    let raw = result.as_u64()?;
                    let target = (raw as u32) as i32;
                    if target > 0 {
                        out.push(battle(
                            "shot_result",
                            Some(target),
                            owner,
                            json!({"flags":raw >> 32}),
                        ));
                    }
                }
                return Some(());
            }
            "updateVehicleAmmo" => battle(
                "ammo_update",
                Some(entity(0)?),
                None,
                json!({"item":a[1],"quantity":a[2],"clipOrStage":a[3],"previousStage":a[4],
                    "remainingRaw":a[5],"totalRaw":a[6],"index":a.get(7)}),
            ),
            "showOtherVehicleDamagedDevices" => battle(
                "devices",
                Some(entity(0)?),
                None,
                json!({"damaged":a[1],"destroyed":a[2]}),
            ),
            "updateTeamsHealthPercentage" => battle("teams_health", None, None, json!(a[0])),
            "onDestructibleDestroyed" => battle(
                "destructible_destroyed",
                None,
                entity(1),
                json!({"object":a[0]}),
            ),
            "onRoundFinished" => battle(
                "round_result",
                None,
                None,
                json!({"winner":a[0],"reason":a[1]}),
            ),
            "onCombatEquipmentShotLaunched" => battle(
                "equipment_projectile",
                None,
                None,
                json!({"equipment":a[0],"position":a[1]}),
            ),
            _ => return None,
        };
        out.push(event);
        Some(())
    }

    fn create_area(&mut self, id: i32, b: &[u8], body: &[u8], out: &mut Vec<Change>) -> Option<()> {
        let center = [18, 22, 26].map(|offset| read_f32(b, offset).unwrap_or(f32::NAN));
        if !center.iter().all(|n| n.is_finite()) {
            return None;
        }
        let mut area = Area {
            center,
            ..Area::default()
        };
        let (&count, mut rest) = body.split_first()?;
        for _ in 0..count {
            let (&i, tail) = rest.split_first()?;
            let i = usize::from(i);
            let slot = area.fields.get_mut(i)?;
            if slot.is_some() {
                return None;
            }
            let (value, end) = wire::decode(&self.area_spec[i], tail, 0).ok()?;
            *slot = Some(value);
            rest = tail.get(end..)?;
        }
        if !rest.is_empty() {
            return None;
        }
        for (i, value) in area.fields.iter().enumerate() {
            if let Some(value) = value {
                self.objects(id, center, i, value, out);
            }
        }
        self.areas.insert(id, area);
        Some(())
    }

    fn area_change(&mut self, b: &[u8], out: &mut Vec<Change>) -> Option<()> {
        let id = read_i32(b, 0).ok()?;
        let (op, path) = (*b.get(4)?, b.get(9..)?);
        if read_u32(b, 5).ok()? as usize != path.len() {
            return None;
        }
        let i = usize::from((path.first()? >> 5) & 3);
        let area = self.areas.get_mut(&id)?;
        let (value, delta) =
            match wire::nested(&self.area_spec[i], area.fields[i].as_ref()?, op, path, 4, i) {
                Ok(change) => change,
                Err(_) => {
                    area.fields[i] = None;
                    return None;
                }
            };
        let center = area.center;
        area.fields[i] = Some(value);
        self.objects(id, center, i, &delta["values"], out);
        Some(())
    }

    fn objects(
        &mut self,
        id: i32,
        center: [f32; 3],
        kind: usize,
        values: &Value,
        out: &mut Vec<Change>,
    ) {
        let mut objects = Vec::new();
        for raw in values.as_array().into_iter().flatten() {
            let Some(bytes) = raw.as_array().and_then(|a| {
                a.iter()
                    .map(|x| u8::try_from(x.as_u64()?).ok())
                    .collect::<Option<Vec<_>>>()
            }) else {
                continue;
            };
            let [hi, lo, param, ..] = bytes.as_slice() else {
                continue;
            };
            let object = u16::from_be_bytes([*hi, *lo]);
            let material = if kind == 0 { param >> 1 } else { 0 };
            if self.destroyed.insert((id, kind, object, material)) {
                objects.push(json!({"object":object,"packed":bytes,"material":(kind == 0).then_some(material)}));
            }
        }
        if !objects.is_empty() {
            out.push(battle("objects", None, None,
                json!({"area":id,"center":center,"group":(["structure","fragile","column","tree"][kind]),"objects":objects})));
        }
    }
}

impl World<'_> {
    pub(super) fn component(
        &mut self,
        vehicle: i32,
        component: &str,
        name: &str,
        value: Value,
        out: &mut Vec<Change>,
    ) {
        if name == "onBattleEvents" {
            self.battle_feedback(Some(vehicle), &value[0], true, out);
        } else if name == "battleEventsSummary" {
            battle_summary(Some(vehicle), &value, out);
        } else if name == "vehicleDamageInfoList" {
            for item in value.as_array().into_iter().flatten() {
                let (Some(index), Some(extra)) =
                    (item["damageIndex"].as_u64(), item["extraIndex"].as_u64())
                else {
                    continue;
                };
                let state = match index {
                    0 | 3 | 5 | 9 | 11 | 13 | 15 | 21 | 23 => Some("damaged"),
                    1 | 4 | 6 | 10 | 12 | 14 | 22 | 24 => Some("destroyed"),
                    16 => Some("repaired"),
                    2 | 7 | 17 | 18 => Some("crew_injured"),
                    19 => Some("crew_restored"),
                    _ => None,
                };
                let source = item["entityID"]
                    .as_i64()
                    .and_then(|id| i32::try_from(id).ok())
                    .filter(|&id| id > 0);
                out.push(battle(
                "module",
                Some(vehicle),
                source,
                json!({"extra":extra,"code":index,"state":state,"equipment":item["equipmentID"]}),
            ));
            }
        } else {
            out.push(battle(
                "component",
                Some(vehicle),
                None,
                json!({"component":component,"name":name,"value":value}),
            ));
        }
    }

    fn battle_feedback(
        &mut self,
        owner: Option<i32>,
        values: &Value,
        network: bool,
        out: &mut Vec<Change>,
    ) {
        for item in values.as_array().into_iter().flatten() {
            let (Some(kind), Some(target), Some(details), Some(count)) = (
                item["eventType"].as_u64(),
                item["targetID"].as_i64(),
                item["details"].as_u64(),
                item["count"].as_u64(),
            ) else {
                continue;
            };
            let target = target as i32;
            let recipient = (target > 0).then_some(target);
            let key = (
                owner.unwrap_or(0),
                target,
                kind as u8,
                details,
                count as u16,
            );
            if self
                .feedback
                .get(&key)
                .is_some_and(|&from_network| from_network != network)
            {
                continue;
            }
            let event = match kind as u8 {
                0 | 12 | 22 => battle(
                    "visibility_feedback",
                    recipient,
                    owner,
                    json!({
                        "event":battle_event_type_name(kind as u8),"visible":details & 1 != 0,
                        "direct":details & 2 != 0,"roleAction":details & 4 != 0,"count":count,
                    }),
                ),
                3 | 4 | 20 => battle(
                    "base_feedback",
                    None,
                    owner,
                    json!({
                        "event":battle_event_type_name(kind as u8),"target":target,
                        "points":details.to_string(),"count":count,
                    }),
                ),
                BATTLE_EVENT_TYPE_DAMAGE | BATTLE_EVENT_TYPE_RECEIVED_DAMAGE => {
                    let info = unpack_damage_details(details);
                    let received = kind as u8 == BATTLE_EVENT_TYPE_RECEIVED_DAMAGE;
                    let (vehicle, source) = if received {
                        (owner, recipient)
                    } else {
                        (recipient, owner)
                    };
                    battle(
                        "damage_feedback",
                        vehicle,
                        source,
                        json!({
                            "damage":info.damage,"reason":info.attack_reason,"secondaryReason":info.secondary_attack_reason,
                            "burst":info.is_burst,"gold":info.shell_is_gold,
                            "shell":(info.shell_type_id != 127).then_some(info.shell_type_id),
                            "roleAction":info.is_role_action,"count":count,"received":received,
                        }),
                    )
                }
                BATTLE_EVENT_TYPE_RADIO_ASSIST
                | BATTLE_EVENT_TYPE_TRACK_ASSIST
                | BATTLE_EVENT_TYPE_TANKING
                | BATTLE_EVENT_TYPE_STUN_ASSIST
                | 14 => {
                    let counter = match kind as u8 {
                        BATTLE_EVENT_TYPE_TANKING => "blocked",
                        BATTLE_EVENT_TYPE_STUN_ASSIST => "stun",
                        14 => "damage",
                        _ => "assist",
                    };
                    let amount = if kind == 14 {
                        details
                    } else {
                        unpack_damage_details(details).damage as u64
                    };
                    battle(
                        "efficiency_feedback",
                        recipient,
                        owner,
                        json!({
                            "counter":counter,"amount":amount,"event":battle_event_type_name(kind as u8),
                        }),
                    )
                }
                _ => continue,
            };
            if self.feedback.len() < 65_536 {
                self.feedback.insert(key, network);
            }
            out.push(event);
        }
    }
}

fn battle_summary(owner: Option<i32>, value: &Value, out: &mut Vec<Change>) {
    if let (Some(damage), Some(track), Some(radio), Some(blocked), Some(stun)) = (
        value["damage"].as_u64(),
        value["trackAssist"].as_u64(),
        value["radioAssist"].as_u64(),
        value["tankings"].as_u64(),
        value["stunAssist"].as_u64(),
    ) {
        out.push(battle(
            "efficiency_summary",
            owner,
            None,
            json!({
                "damage":damage,"assist":track + radio,"blocked":blocked,"stun":stun,
            }),
        ));
    }
}

fn tactical(b: &[u8], vehicles: &HashSet<i32>) -> Option<Change> {
    let callback = b"bw_chat2.onActionReceived";
    let len = callback.len();
    if b.len() > 4096 || read_u32(b, 0).ok()? as usize != len || b.get(4..4 + len)? != callback {
        return None;
    }
    let raw = b.get(8 + len..)?;
    if read_u32(b, 4 + len).ok()? as usize != raw.len() || !raw.starts_with(b"\x80\x02") {
        return None;
    }
    // Project the observed FixedDict wrapper to a data-only tuple. The generic
    // pickle reader rejects GLOBAL/REDUCE and never executes a callable.
    let marker = b"c_BWp\nFixedDict\nq\x01";
    let start = raw
        .get(..raw.len().min(32))?
        .windows(marker.len())
        .position(|v| v == marker)?;
    let end = raw.len().checked_sub(9)?;
    let [b'u', 0x85, b'R', b'q', _, 0x87, b'q', _, b'.'] = raw.get(end..)? else {
        return None;
    };
    let mut plain = raw.get(..start)?.to_vec();
    plain.extend_from_slice(raw.get(start + marker.len()..end)?);
    plain.extend_from_slice(b"u\x87.");
    let value = pickle::decode_with_bytes(&plain)?;
    let [action, request, args] = value.as_array()?.as_slice() else {
        return None;
    };
    let command =
        TACTICAL_COMMANDS.get(usize::try_from(action.as_i64()?.checked_sub(24)?).ok()?)?;
    let id = |name| {
        i32::try_from(args[name].as_i64()?)
            .ok()
            .filter(|v| vehicles.contains(v))
    };
    let first = args["int32Arg1"].as_i64()?;
    let sender = args["int64Arg1"].as_i64()?;
    let number = args["floatArg1"].as_f64()?;
    let second = &args["strArg2"];
    let position = if matches!(
        *command,
        "ATTENTION_TO_POSITION"
            | "SPG_AIM_AREA"
            | "PREBATTLE_WAYPOINT"
            | "SHOOTING_POINT"
            | "NAVIGATION_POINT"
            | "FLAG_POINT"
    ) {
        let bytes = second
            .as_str()
            .map(|s| s.as_bytes().to_vec())
            .or_else(|| hex::decode(second["bytesHex"].as_str()?).ok());
        bytes.and_then(|b| {
            let point = [0, 4, 8].map(|i| read_f32(&b, i).unwrap_or(f32::NAN));
            (b.len() == 12 && point.iter().all(|v| v.is_finite())).then_some(point)
        })
    } else {
        None
    };
    let target = matches!(
        *command,
        "ATTACK_ENEMY"
            | "ATTACKING_ENEMY"
            | "ATTACKING_ENEMY_WITH_SPG"
            | "SUPPORTING_ALLY"
            | "HELPME"
            | "TURNBACK"
            | "THANKS"
            | "VEHICLE_SPOTPOINT"
    )
    .then(|| id("int32Arg1"))
    .flatten();
    Some(battle(
        "tactical",
        target,
        id("int64Arg1"),
        json!({
            "command":command,"action":action,"request":request.as_i64()?,
            "argument":first,"number":number,"text":args["strArg1"].as_str(),"text2":second.as_str(),
            "position":position,"sender":sender.to_string()
        }),
    ))
}

const TACTICAL_COMMANDS: &[&str] = &[
    "SOS",
    "POSITIVE",
    "NEGATIVE",
    "AFFIRMATIVE",
    "ATTENTIONTOCELL",
    "ATTENTION_TO_POSITION",
    "REPLY",
    "CANCEL_REPLY",
    "ATTACK_OBJECTIVE",
    "ATTACKING_OBJECTIVE",
    "DEFEND_OBJECTIVE",
    "DEFENDING_OBJECTIVE",
    "ATTACK_BASE",
    "DEFEND_BASE",
    "SPG_AIM_AREA",
    "ATTACKING_ENEMY_WITH_SPG",
    "TURNBACK",
    "HELPME",
    "ATTACK_ENEMY",
    "RELOADINGGUN",
    "THANKS",
    "RELOADING_CASSETE",
    "RELOADING_CASSETE_AUTO_SHOOT",
    "RELOADING_READY",
    "RELOADING_READY_CASSETE",
    "RELOADING_READY_CASSETE_AUTO_SHOOT",
    "RELOADING_UNAVAILABLE",
    "EPIC_GLOBAL_SAVE_TANKS_ATK",
    "GOING_THERE",
    "EPIC_GLOBAL_SAVE_TANKS_DEF",
    "EPIC_GLOBAL_TIME_ATK",
    "EPIC_GLOBAL_TIME_DEF",
    "EPIC_GLOBAL_HQ_ATK",
    "EPIC_GLOBAL_HQ_DEF",
    "EPIC_GLOBAL_WEST",
    "EPIC_GLOBAL_CENTER",
    "EPIC_GLOBAL_EAST",
    "EVENT_CHAT_1",
    "EVENT_CHAT_2",
    "EVENT_CHAT_3",
    "EVENT_CHAT_4",
    "EVENT_CHAT_5",
    "EVENT_CHAT_6",
    "EVENT_CHAT_7",
    "EVENT_CHAT_1_EX",
    "EVENT_CHAT_2_EX",
    "EVENT_CHAT_3_EX",
    "EVENT_CHAT_4_EX",
    "EVENT_CHAT_5_EX",
    "EVENT_CHAT_6_EX",
    "EVENT_CHAT_7_EX",
    "CLEAR_CHAT_COMMANDS",
    "ATTACKING_ENEMY",
    "SUPPORTING_ALLY",
    "DEFENDING_BASE",
    "ATTACKING_BASE",
    "PREBATTLE_WAYPOINT",
    "CONFIRM",
    "VEHICLE_SPOTPOINT",
    "SHOOTING_POINT",
    "NAVIGATION_POINT",
    "FLAG_POINT",
    "OVERHEAT_CANT_SHOOT",
    "ATTACK_SUPPLY",
    "ATTACKING_SUPPLY",
    "DEFEND_SUPPLY",
    "DEFENDING_SUPPLY",
    "SELF_REPAIR_SUPPLY",
    "FOCUS_SUPPLY",
];

fn arena(args: &[u8]) -> Option<Change> {
    let (&kind, body) = args.split_first()?;
    if !matches!(kind, 3..=6 | 8 | 9 | 12) {
        return None;
    }
    let (len, pos) = wire::length(body, 0).ok()?;
    let mut raw = body.get(pos..)?;
    if raw.len() != len || len > 65536 {
        return None;
    }
    let mut inflated = Vec::new();
    if matches!(kind, 3..=5) {
        ZlibDecoder::new(raw)
            .take(65537)
            .read_to_end(&mut inflated)
            .ok()?;
        if inflated.len() > 65536 {
            return None;
        }
        raw = &inflated;
    }
    let value = pickle::decode(raw)?;
    let a = value.as_array()?;
    let int = |i| a.get(i).and_then(Value::as_i64);
    Some(match kind {
        3 if a.len() == 4 && (0..=4).contains(&int(0)?) && a[1].is_number() && a[2].is_number() => {
            battle(
                "period",
                None,
                None,
                json!({"period":a[0],"serverEnd":a[1],"duration":a[2]}),
            )
        }
        4 | 5 => {
            let rows = if kind == 4 {
                a.as_slice()
            } else {
                std::slice::from_ref(&value)
            };
            let scores = rows
                .iter()
                .map(|row| {
                    let [id, frags, team_kills] = row.as_array()?.as_slice() else {
                        return None;
                    };
                    Some([id.as_i64()?, frags.as_i64()?, team_kills.as_i64()?])
                })
                .collect::<Option<Vec<_>>>()?;
            battle(
                "score",
                None,
                None,
                json!({"full":kind == 4,"vehicles":scores}),
            )
        }
        6 if a.len() == 5 => battle(
            "vehicle_destroyed",
            Some(i32::try_from(int(0)?).ok()?),
            i32::try_from(int(1)?).ok().filter(|&v| v > 0),
            json!({"equipment":int(2)?,"reason":int(3)?,"affected":int(4)?}),
        ),
        8 if a.len() == 6
            && a[..5].iter().all(Value::is_number)
            && (a[5].is_boolean() || matches!(int(5), Some(0 | 1))) =>
        {
            battle(
                "base_points",
                None,
                None,
                json!({"team":a[0],"base":a[1],"points":a[2],
                "timeLeft":a[3],"invaders":a[4],"stopped":a[5].as_bool().unwrap_or(int(5)==Some(1))}),
            )
        }
        9 if a.len() == 2 => battle(
            "base_captured",
            None,
            None,
            json!({"team":int(0)?,"base":int(1)?}),
        ),
        12 if a.len() == 2 => battle(
            "equipment_used",
            Some(i32::try_from(int(0)?).ok()?),
            None,
            json!({"equipment":int(1)?}),
        ),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arena_capture_and_equipment_have_strict_shapes() {
        let mut args = vec![8, 17];
        args.extend_from_slice(b"\x80\x02(K\x02K\x01K\x09K\x14K\x01K\x00t.");
        assert!(
            matches!(arena(&args), Some(Change::Battle { kind: "base_points", data, .. })
            if data["team"] == 2 && data["points"] == 9 && data["stopped"] == false)
        );
        args.push(0);
        assert!(arena(&args).is_none());

        let mut args = vec![12, 8];
        args.extend_from_slice(b"\x80\x02K\x03K\x07\x86.");
        assert!(matches!(arena(&args), Some(Change::Battle {
            kind: "equipment_used", vehicle: Some(3), data, ..
        }) if data["equipment"] == 7));
    }

    #[test]
    fn duplicate_object_snapshots_do_not_emit_again() {
        let mut world = World::new(&Value::Null, &Value::Null, true);
        let mut events = Vec::new();
        let entries = json!([[0, 20, 2, 3, 4], [0, 21, 3, 4, 5], [0, 20, 2, 3, 4]]);
        world.objects(1, [0.; 3], 3, &entries, &mut events);
        world.objects(1, [0.; 3], 3, &entries, &mut events);
        assert_eq!(events.len(), 1);
        assert!(
            matches!(&events[0], Change::Battle { kind: "objects", data, .. }
            if data["group"] == "tree" && data["objects"].as_array().unwrap().len() == 2)
        );
    }
}
