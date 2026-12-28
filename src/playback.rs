//! Playback v1. Preserve packet order, including equal timestamps.
use super::*;
use serde::Deserialize;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Header {
    pub map_name: Option<String>,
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
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CameraMetadata {
    pub owner: Option<i32>,
    pub targets: Vec<CameraTarget>,
    pub gaps: Vec<CameraGap>,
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
    },
}

#[derive(Serialize)]
pub struct Playback {
    pub meta: Metadata,
    /// Packet index and vehicle ID, one pair per pose.
    pub keys: Vec<[i32; 2]>,
    /// Clock, XYZ and hull yaw/pitch/roll.
    pub poses: Vec<[f32; 7]>,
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
    let header: Header = serde_json::from_slice(blocks.first)?;
    if let Some(second) = blocks.second {
        serde_json::from_slice::<serde::de::IgnoredAny>(second)?;
    }
    let block = parse_binary_block_with_limits(&data[blocks.binary_offset..], limits)?;
    let buffer = decrypt_and_decompress_with_limits(&block, limits)?;
    drop(block);
    let mut context = DecodeContext::default();
    context.vehicle_ids.extend(header.vehicles.keys().copied());
    let mut result = Playback {
        meta: Metadata {
            schema: 1,
            decoder: DECODER_VERSION,
            header,
            start: f32::INFINITY,
            end: f32::NEG_INFINITY,
            events: Vec::new(),
            camera: CameraMetadata::default(),
        },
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
        match p.packet_type {
            0x05 => register_vehicle(&p, &mut context)?,
            0x0a => {
                if let (Some(id), Some([x, y, z]), Some([yaw, pitch, roll])) =
                    position_components(&p)
                {
                    if !context.vehicle_ids.contains(&id) {
                        continue;
                    }
                    let pose = [p.clock, x, y, z, yaw, pitch, roll];
                    if !pose.iter().all(|f| f.is_finite()) {
                        return Err(DecodeError::InvalidPlayback("pose"));
                    }
                    result.keys.push([p.index as i32, id]);
                    result.poses.push(pose);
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
                Ok(vehicle) => result.meta.camera.targets.push(CameraTarget {
                    index: p.index,
                    time: p.clock,
                    vehicle,
                }),
                Err(issue) => result.meta.camera.gaps.push(CameraGap {
                    index: p.index,
                    time: p.clock,
                    issue,
                }),
            },
            _ => {
                if let Some(kind) = change(&p, &context)? {
                    result.meta.events.push(Event {
                        index: p.index,
                        time: p.clock,
                        kind,
                    });
                }
            }
        }
        if result.poses.len()
            + result.meta.events.len()
            + result.camera_samples.len()
            + result.meta.camera.targets.len()
            + result.meta.camera.gaps.len()
            > limits.max_events
        {
            return Err(DecodeError::EventLimitExceeded {
                limit: limits.max_events,
            });
        }
    }
    if result.poses.is_empty() {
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

fn change(p: &PacketView<'_>, context: &DecodeContext) -> Result<Option<Change>, DecodeError> {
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
        0x08 if b.len() >= 21
            && read_i32(b, 4)? == MODERN_HEALTH_CHANGED_METHOD
            && read_u32(b, 8)? as usize == b.len() - 12 =>
        {
            decode_entity_method(p, context)
                .into_iter()
                .find(|e| e.event_type == "health_changed")
                .and_then(|e| {
                    Some(Change::Health {
                        vehicle: e.entity_id?,
                        old: e.old_health?,
                        new: e.new_health?,
                        source: e.source_id?,
                    })
                })
        }
        _ => None,
    })
}

impl Playback {
    pub fn metadata_json(&self, limits: &DecodeLimits) -> Result<Vec<u8>, DecodeError> {
        let bytes = std::mem::size_of_val(self.keys.as_slice())
            + std::mem::size_of_val(self.poses.as_slice())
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
    use super::*;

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
            change(&packet, &DecodeContext::default()).unwrap()
        };
        assert!(matches!(zoom(&bytes), Some(Change::Zoom { zoom: 8. })));
        assert!(zoom(&bytes[..31]).is_none());
        bytes[20..28].copy_from_slice(&f64::NAN.to_be_bytes());
        assert!(zoom(&bytes).is_none());
    }
}
