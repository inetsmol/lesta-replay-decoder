//! Playback v2. Preserve packet order, including equal timestamps.
use super::*;
use serde::Deserialize;

mod events;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Header {
    pub map_name: Option<String>,
    #[serde(rename = "gameplayID")]
    pub gameplay_id: Option<String>,
    pub map_display_name: Option<String>,
    pub client_version_from_xml: Option<String>,
    pub client_version_from_exe: Option<String>,
    #[serde(default)]
    pub vehicles: BTreeMap<i32, Vehicle>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Vehicle {
    pub team: Option<i32>,
    pub vehicle_type: Option<String>,
    pub max_health: Option<i32>,
}

#[derive(Serialize)]
pub struct Metadata {
    pub schema: u32,
    pub decoder: &'static str,
    pub header: Header,
    pub start: f32,
    pub end: f32,
    pub events: Vec<Event>,
    pub camera: CameraMetadata,
    #[serde(rename = "vehicleModules")]
    pub vehicle_modules: BTreeMap<i32, CameraModules>,
    pub packets: events::PacketStats,
    #[serde(rename = "eventSchema")]
    pub event_schema: Option<&'static str>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CameraMetadata {
    pub owner: Option<i32>,
    pub targets: Vec<CameraTarget>,
    pub markers: Vec<GunMarker>,
    pub gaps: Vec<CameraGap>,
    pub modules: Option<CameraModules>,
}

#[derive(Clone, Copy, Serialize)]
pub struct CameraModules {
    pub chassis: u32,
    pub turret: u32,
    pub gun: u32,
}

fn schema_files(header: &Header) -> Option<(&'static str, [&'static str; 3])> {
    let version = header
        .client_version_from_xml
        .as_deref()?
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .map(|v| v.trim_matches('.'))
        .find(|v| v.matches('.').count() == 3)?;
    SCHEMAS.iter().find(|(v, _)| *v == version).copied()
}

fn modules_from_state(fields: &Value) -> Option<CameraModules> {
    let d = &fields["publicInfo"]["vehicle_descriptor"];
    Some(CameraModules {
        chassis: d["chassis_id"].as_u64()?.try_into().ok()?,
        turret: d["turret_id"].as_u64()?.try_into().ok()?,
        gun: d["gun_id"].as_u64()?.try_into().ok()?,
    })
}

fn gun_update(payload: &[u8], vehicles: &HashSet<i32>, property: Option<i32>) -> Option<Change> {
    let vehicle = read_i32(payload, 0).ok()?;
    if payload.len() != 14
        || !vehicles.contains(&vehicle)
        || read_i32(payload, 4).ok()? != property?
        || read_u32(payload, 8).ok()? != 2
    {
        return None;
    }
    Some(Change::Gun {
        vehicle,
        packed: read_u16(payload, 12).ok()?,
    })
}

#[derive(Serialize)]
pub struct GunMarker {
    pub index: usize,
    pub time: f32,
    pub point: [f32; 3],
    pub diameter: f32,
}

// 0x1a stores a separate camera aim point at 0..12. The gun marker is at 20..32.
fn gun_marker(index: usize, time: f32, payload: &[u8]) -> Option<GunMarker> {
    if payload.len() != 60 {
        return None;
    }
    let float = |i: usize| f32::from_le_bytes(payload[i..i + 4].try_into().unwrap());
    let diameter = float(12);
    let point = [float(20), float(24), float(28)];
    (diameter.is_finite() && diameter > 0. && point.iter().all(|v| v.is_finite())).then_some(
        GunMarker {
            index,
            time,
            point,
            diameter,
        },
    )
}

#[derive(Serialize)]
pub struct CameraTarget {
    pub index: usize,
    pub time: f32,
    pub vehicle: Option<i32>,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CameraIssue {
    Size,
    Values,
    Target,
}

#[derive(Serialize)]
pub struct CameraGap {
    pub index: usize,
    pub time: f32,
    pub issue: CameraIssue,
}

#[derive(Serialize)]
pub struct Event {
    pub index: usize,
    pub time: f32,
    #[serde(flatten)]
    pub kind: Change,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Change {
    Mode {
        mode: String,
    },
    Zoom {
        zoom: f64,
    },
    Health {
        vehicle: i32,
        old: i32,
        new: i32,
        source: i32,
        reason: u8,
    },
    Battle {
        kind: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        vehicle: Option<i32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<i32>,
        data: Value,
    },
    Gun {
        vehicle: i32,
        packed: u16,
    },
}

#[derive(Serialize)]
pub struct Playback {
    pub meta: Metadata,
    /// Packet index and vehicle ID, one pair per pose.
    pub keys: Vec<[i32; 2]>,
    /// Clock, XYZ and hull yaw/pitch/roll.
    pub poses: Vec<[f32; 7]>,
    pub minimap_ids: Vec<i32>,
    pub minimap_points: Vec<[f32; 3]>,
    /// Original packet index, one per camera sample.
    #[serde(rename = "cameraIndices")]
    pub camera_indices: Vec<u32>,
    /// Clock, XYZW, world-axis offset XYZ, vertical FOV, aim clip XY.
    #[serde(rename = "cameraSamples")]
    pub camera_samples: Vec<[f32; 11]>,
}

pub fn decode(data: &[u8], limits: &DecodeLimits) -> Result<Playback, DecodeError> {
    if data.len() > limits.max_input_bytes {
        return Err(DecodeError::InputSizeLimitExceeded {
            actual: data.len(),
            limit: limits.max_input_bytes,
        });
    }
    let blocks = split_replay_container(data)?;
    if blocks.first.len() > 8 * MIB || blocks.second.is_some_and(|b| b.len() > 8 * MIB) {
        return Err(DecodeError::InvalidPlayback("JSON > 8 MiB"));
    }
    if let Some(second) = blocks.second {
        serde_json::from_slice::<serde::de::IgnoredAny>(second)?;
    }
    decode_section(blocks.first, &data[blocks.binary_offset..], limits)
}

pub fn decode_section(header_json: &[u8], section: &[u8], limits: &DecodeLimits) -> Result<Playback, DecodeError> {
    let actual = header_json.len().saturating_add(section.len());
    if actual > limits.max_input_bytes {
        return Err(DecodeError::InputSizeLimitExceeded { actual, limit: limits.max_input_bytes });
    }
    if header_json.len() > 8 * MIB {
        return Err(DecodeError::InvalidPlayback("JSON > 8 MiB"));
    }
    let header: Header = serde_json::from_slice(header_json)?;
    let block = parse_binary_block_with_limits(section, limits)?;
    let buffer = decrypt_and_decompress_with_limits(&block, limits)?;
    drop(block);
    let mut context = DecodeContext::default();
    let version = PacketIter::new(&buffer)
        .take(32)
        .filter_map(Result::ok)
        .find_map(|p| {
            if p.packet_type != 0x18 {
                return None;
            }
            let value = p.payload.get(4..)?;
            (read_u32(p.payload, 0).ok()? as usize == value.len())
                .then(|| std::str::from_utf8(value).ok())
                .flatten()
        });
    let schema = schema_files(&header).filter(|(v, _)| version == Some(*v));
    let methods = schema
        .and_then(|(_, files)| serde_json::from_str::<Value>(files[0]).ok())
        .unwrap_or(Value::Null);
    let properties = schema
        .and_then(|(_, files)| serde_json::from_str::<Value>(files[1]).ok())
        .unwrap_or(Value::Null);
    let props = &properties["entity_types"]["6"]["exposed_properties"];
    let mut world = events::World::new(
        &methods,
        props,
        schema.is_some_and(|(v, _)| v == "1.47.0.0"),
    );
    let component_schema =
        schema.and_then(|(_, files)| serde_json::from_str::<Value>(files[2]).ok());
    let mut stream = component_schema.as_ref().and_then(|schema| {
        let descriptors = PacketIter::new(&buffer)
            .take(limits.max_packets)
            .filter_map(|p| {
                let p = p.ok()?;
                (p.packet_type == 0x32)
                    .then(|| crate::network::PlaybackStream::body(p.payload))
                    .flatten()
            })
            .collect::<Vec<_>>();
        crate::network::PlaybackStream::new(&descriptors, schema)
    });
    let mut effects = Vec::new();
    let gun_property = props.as_object().and_then(|v| {
        v.iter().find_map(|(k, row)| {
            (row["name"] == "gunAnglesPacked" && row["wire_spec"]["type"] == "UINT16")
                .then(|| k.parse::<i32>().ok())
                .flatten()
        })
    });
    context.vehicle_ids.extend(header.vehicles.keys().copied());
    let mut result = Playback {
        meta: Metadata {
            schema: 2,
            packets: events::PacketStats::default(),
            event_schema: schema.map(|(version, _)| version),
            decoder: DECODER_VERSION,
            header,
            start: f32::INFINITY,
            end: f32::NEG_INFINITY,
            events: Vec::new(),
            camera: CameraMetadata::default(),
            vehicle_modules: BTreeMap::new(),
        },
        minimap_ids: Vec::new(),
        minimap_points: Vec::new(),
        keys: Vec::new(),
        poses: Vec::new(),
        camera_indices: Vec::new(),
        camera_samples: Vec::new(),
    };
    for packet in PacketIter::new(&buffer) {
        let p = packet?;
        if p.index >= limits.max_packets {
            return Err(DecodeError::PacketLimitExceeded {
                limit: limits.max_packets,
            });
        }
        if !p.clock.is_finite() {
            return Err(DecodeError::InvalidPlayback("clock"));
        }
        result.meta.start = result.meta.start.min(p.clock);
        result.meta.end = result.meta.end.max(p.clock);
        result.meta.packets.total += 1;
        let event_count = result.meta.events.len();
        let pose_count = result.poses.len();
        let camera_count = result.camera_samples.len()
            + result.meta.camera.targets.len()
            + result.meta.camera.markers.len();
        match p.packet_type {
            0x05 => {
                register_vehicle(&p, &mut context)?;
            }
            0x0a => {
                if let (Some(id), Some([x, y, z]), Some([yaw, pitch, roll])) =
                    position_components(&p)
                {
                    if context.vehicle_ids.contains(&id) {
                        let pose = [p.clock, x, y, z, yaw, pitch, roll];
                        if !pose.iter().all(|f| f.is_finite()) {
                            return Err(DecodeError::InvalidPlayback("pose"));
                        }
                        result.keys.push([p.index as i32, id]);
                        result.poses.push(pose);
                    }
                }
            }
            0x1a => {
                if let Some(marker) = gun_marker(p.index, p.clock, p.payload) {
                    result.meta.camera.markers.push(marker);
                }
            }
            0x26 => match camera_sample(p.clock, p.payload) {
                Ok(sample) => {
                    result.camera_indices.push(p.index as u32);
                    result.camera_samples.push(sample);
                }
                Err(issue) => result.meta.camera.gaps.push(CameraGap {
                    index: p.index,
                    time: p.clock,
                    issue,
                }),
            },
            0x22 => match camera_target(p.payload) {
                Ok(vehicle) => {
                    if result.meta.camera.targets.is_empty() && p.clock == 0. {
                        result.meta.camera.owner = vehicle;
                    }
                    result.meta.camera.targets.push(CameraTarget {
                        index: p.index,
                        time: p.clock,
                        vehicle,
                    })
                }
                Err(issue) => result.meta.camera.gaps.push(CameraGap {
                    index: p.index,
                    time: p.clock,
                    issue,
                }),
            },
            0x07 => {
                if let Some(kind) = gun_update(p.payload, &context.vehicle_ids, gun_property) {
                    result.meta.events.push(Event {
                        index: p.index,
                        time: p.clock,
                        kind,
                    });
                }
            }
            _ => {
                if let Some(kind) = change(&p)? {
                    result.meta.events.push(Event {
                        index: p.index,
                        time: p.clock,
                        kind,
                    });
                }
            }
        }
        let recognized = world
            .packet(
                &p,
                &context.vehicle_ids,
                result.meta.camera.owner,
                &mut effects,
            )
            .is_some();
        for (id, x, z) in world.minimap.drain(..) {
            result.minimap_ids.push(id);
            result.minimap_points.push([p.clock - 1.0, f32::from(x), f32::from(z)]);
        }
        if let Some(stream) = stream
            .as_mut()
            .filter(|_| matches!(p.packet_type, 0x32 | 0x37))
        {
            stream.observe(
                p.index,
                p.packet_type,
                p.clock,
                p.payload,
                |vehicle, component, name, value| {
                    if context.vehicle_ids.contains(&vehicle) {
                        world.component(vehicle, component, name, value, &mut effects);
                    }
                },
            );
        }
        result
            .meta
            .events
            .extend(effects.drain(..).map(|kind| Event {
                index: p.index,
                time: p.clock,
                kind,
            }));
        if recognized
            || event_count != result.meta.events.len()
            || pose_count != result.poses.len()
            || camera_count
                != result.camera_samples.len()
                    + result.meta.camera.targets.len()
                    + result.meta.camera.markers.len()
        {
            result.meta.packets.decoded += 1;
        } else {
            let packets = &mut result.meta.packets;
            if packets.unsupported.len() < 256 || packets.unsupported.contains_key(&p.packet_type) {
                *packets.unsupported.entry(p.packet_type).or_default() += 1;
            } else {
                packets.unsupported_other += 1;
            }
        }
        if result.poses.len()
            + result.minimap_ids.len()
            + result.meta.events.len()
            + result.camera_samples.len()
            + result.meta.camera.targets.len()
            + result.meta.camera.markers.len()
            + result.meta.camera.gaps.len()
            > limits.max_events
        {
            return Err(DecodeError::EventLimitExceeded {
                limit: limits.max_events,
            });
        }
    }
    if result.poses.is_empty() && result.minimap_ids.is_empty() {
        return Err(DecodeError::InvalidPlayback("нет полных поз техники"));
    }
    result.meta.camera.owner = result
        .meta
        .camera
        .targets
        .first()
        .filter(|target| target.time == 0.)
        .and_then(|target| target.vehicle)
        .filter(|id| context.vehicle_ids.contains(id));
    result.meta.vehicle_modules = world.vehicle_modules;
    result.meta.camera.modules = result
        .meta
        .camera
        .owner
        .and_then(|id| result.meta.vehicle_modules.get(&id).copied());
    Ok(result)
}

fn camera_target(payload: &[u8]) -> Result<Option<i32>, CameraIssue> {
    let bytes = payload.try_into().map_err(|_| CameraIssue::Target)?;
    let vehicle = i32::from_le_bytes(bytes);
    match vehicle {
        0 => Ok(None),
        1.. => Ok(Some(vehicle)),
        _ => Err(CameraIssue::Target),
    }
}

fn camera_sample(clock: f32, payload: &[u8]) -> Result<[f32; 11], CameraIssue> {
    if payload.len() != 40 {
        return Err(CameraIssue::Size);
    }
    let mut sample = [0.; 11];
    sample[0] = clock;
    for (value, bytes) in sample[1..].iter_mut().zip(payload.chunks_exact(4)) {
        *value = f32::from_le_bytes(bytes.try_into().unwrap());
    }
    let norm_sq: f32 = sample[1..5].iter().map(|f| f * f).sum();
    let fov = sample[8];
    if !sample.iter().all(|f| f.is_finite())
        || (norm_sq - 1.).abs() > 0.01
        || !(fov > 0. && fov < std::f32::consts::PI)
    {
        return Err(CameraIssue::Values);
    }
    Ok(sample)
}

fn change(p: &PacketView<'_>) -> Result<Option<Change>, DecodeError> {
    let b = p.payload;
    Ok(match p.packet_type {
        0x1b if (5..=68).contains(&b.len())
            && read_u32(b, 0)? as usize == b.len() - 4
            && b[4..].iter().all(u8::is_ascii_graphic) =>
        {
            Some(Change::Mode {
                mode: String::from_utf8_lossy(&b[4..]).into_owned(),
            })
        }
        // Only the exact observed scalar callback. Never evaluate pickle.
        0x31 if b.len() == 32
            && b.starts_with(b"\x09\0\0\0applyZoom\x0f\0\0\0\x80\x02G")
            && b.ends_with(b"\x85q\x01.") =>
        {
            let zoom = f64::from_be_bytes(b[20..28].try_into().unwrap());
            (zoom > 0. && zoom < 1000.).then_some(Change::Zoom { zoom })
        }
        _ => None,
    })
}

impl Playback {
    pub fn metadata_json(&self, limits: &DecodeLimits) -> Result<Vec<u8>, DecodeError> {
        let bytes = std::mem::size_of_val(self.keys.as_slice())
            + std::mem::size_of_val(self.poses.as_slice())
            + std::mem::size_of_val(self.minimap_ids.as_slice())
            + std::mem::size_of_val(self.minimap_points.as_slice())
            + std::mem::size_of_val(self.camera_indices.as_slice())
            + std::mem::size_of_val(self.camera_samples.as_slice());
        to_json_limited(&self.meta, limits.max_output_bytes.saturating_sub(bytes)).map_err(|e| {
            match e {
                DecodeError::OutputLimitExceeded { .. } => DecodeError::OutputLimitExceeded {
                    limit: limits.max_output_bytes,
                },
                other => other,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn section_checks_input_limits_before_parsing() {
        let limits = super::DecodeLimits { max_input_bytes: 3, ..Default::default() };
        assert!(matches!(super::decode_section(b"{}", &[1, 2], &limits),
            Err(super::DecodeError::InputSizeLimitExceeded { actual: 4, limit: 3 })));
    }

    #[test]
    fn gun_angle_requires_exact_packet_and_registered_vehicle() {
        let mut b = [1, 0, 0, 0, 14, 0, 0, 0, 2, 0, 0, 0, 45, 128];
        let vehicles = HashSet::from([1, 3]);
        assert!(matches!(
            gun_update(&b, &vehicles, Some(14)),
            Some(Change::Gun {
                vehicle: 1,
                packed: 32813
            })
        ));
        assert!(gun_update(&b, &HashSet::new(), Some(14)).is_none());
        assert!(gun_update(&b, &vehicles, None).is_none());
        assert!(gun_update(&b[..13], &vehicles, Some(14)).is_none());
        b[8] = 3;
        assert!(gun_update(&b, &vehicles, Some(14)).is_none());
    }

    use super::*;

    #[test]
    fn gun_marker_uses_barrel_point_and_rejects_missing_or_invalid_data() {
        let mut payload = [0; 60];
        assert!(gun_marker(4, 1., &payload).is_none());
        payload[12..16].copy_from_slice(&0.75_f32.to_le_bytes());
        payload[20..24].copy_from_slice(&10_f32.to_le_bytes());
        let marker = gun_marker(4, 1., &payload).unwrap();
        assert_eq!(marker.point, [10., 0., 0.]);
        assert_eq!(marker.diameter, 0.75);
        assert!(gun_marker(4, 1., &payload[..59]).is_none());
        payload[24..28].copy_from_slice(&f32::NAN.to_le_bytes());
        assert!(gun_marker(4, 1., &payload).is_none());
    }

    #[test]
    fn camera_sample_preserves_floats_and_rejects_invalid_packets() {
        let fields = [0.0_f32, -0., 0., 1., -12., 5., 3., 0.9, 0., 0.15];
        let mut payload: Vec<_> = fields.into_iter().flat_map(f32::to_le_bytes).collect();
        let sample = camera_sample(2., &payload).unwrap();
        assert_eq!(
            sample.map(f32::to_bits),
            [2., 0., -0., 0., 1., -12., 5., 3., 0.9, 0., 0.15].map(f32::to_bits)
        );
        assert_eq!(camera_sample(2., &payload[..39]), Err(CameraIssue::Size));
        for (offset, value) in [(0, f32::INFINITY), (12, 0.), (28, 0.), (36, f32::NAN)] {
            let mut bad = payload.clone();
            bad[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert_eq!(camera_sample(2., &bad), Err(CameraIssue::Values));
        }
        payload.push(0);
        assert_eq!(camera_sample(2., &payload), Err(CameraIssue::Size));
    }

    #[test]
    fn camera_target_checks_size_and_preserves_clear() {
        assert_eq!(camera_target(&42_i32.to_le_bytes()), Ok(Some(42)));
        assert_eq!(camera_target(&[0; 4]), Ok(None));
        assert_eq!(camera_target(&[0; 3]), Err(CameraIssue::Target));
        assert_eq!(
            camera_target(&(-1_i32).to_le_bytes()),
            Err(CameraIssue::Target)
        );
    }

    #[test]
    fn zoom_requires_exact_finite_callback() {
        let mut bytes = b"\x09\0\0\0applyZoom\x0f\0\0\0\x80\x02G".to_vec();
        bytes.extend(8f64.to_be_bytes());
        bytes.extend(b"\x85q\x01.");
        let zoom = |payload: &[u8]| {
            let packet = PacketView {
                index: 1,
                _offset: 0,
                _payload_size: payload.len(),
                packet_type: 0x31,
                clock: 1.,
                payload,
                raw: &[],
            };
            change(&packet).unwrap()
        };
        assert!(matches!(zoom(&bytes), Some(Change::Zoom { zoom: 8. })));
        assert!(zoom(&bytes[..31]).is_none());
        bytes[20..28].copy_from_slice(&f64::NAN.to_be_bytes());
        assert!(zoom(&bytes).is_none());
    }
}
