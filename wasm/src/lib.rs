//! One instance per decode. Views remain valid until the next mutating call.
use lesta_replay_decoder::{
    playback::{decode, decode_section, Playback},
    DecodeLimits, DECODER_VERSION,
};
use std::cell::RefCell;

#[derive(Default)]
struct Session {
    bytes: Vec<u8>,
    result: Option<Playback>,
}

thread_local! {
    static SESSION: RefCell<Session> = RefCell::default();
}

#[no_mangle]
pub extern "C" fn version() -> *const u8 {
    DECODER_VERSION.as_ptr()
}

#[no_mangle]
pub extern "C" fn version_len() -> usize {
    DECODER_VERSION.len()
}

#[no_mangle]
pub extern "C" fn prepare(len: usize) -> *mut u8 {
    SESSION.with_borrow_mut(|s| {
        *s = Session::default();
        if len > DecodeLimits::default().max_input_bytes {
            return std::ptr::null_mut();
        }
        s.bytes.resize(len, 0);
        s.bytes.as_mut_ptr()
    })
}

#[no_mangle]
pub extern "C" fn playback() -> bool {
    run_playback(None)
}

#[no_mangle]
pub extern "C" fn playback_section(header_length: usize) -> bool {
    run_playback(Some(header_length))
}

fn run_playback(header_length: Option<usize>) -> bool {
    SESSION.with_borrow_mut(|s| {
        let input = std::mem::take(&mut s.bytes);
        let limits = DecodeLimits::default();
        let result = match header_length {
            None => decode(&input, &limits),
            Some(len) if len <= input.len() => decode_section(&input[..len], &input[len..], &limits),
            Some(_) => Err(lesta_replay_decoder::DecodeError::InvalidPlayback("header length")),
        };
        match result {
            Ok(r) => {
                s.result = Some(r);
                true
            }
            Err(e) => {
                s.bytes = format!("{}: {}", e.code(), e).into_bytes();
                false
            }
        }
    })
}

#[no_mangle]
pub extern "C" fn serialize() -> bool {
    SESSION.with_borrow_mut(|s| {
        match s
            .result
            .as_ref()
            .unwrap()
            .metadata_json(&DecodeLimits::default())
        {
            Ok(json) => {
                s.bytes = json;
                true
            }
            Err(e) => {
                s.bytes = format!("{}: {}", e.code(), e).into_bytes();
                false
            }
        }
    })
}

#[no_mangle]
pub extern "C" fn bytes() -> *const u8 {
    SESSION.with_borrow(|s| s.bytes.as_ptr())
}
#[no_mangle]
pub extern "C" fn length() -> usize {
    SESSION.with_borrow(|s| s.bytes.len())
}
#[no_mangle]
pub extern "C" fn count() -> usize {
    SESSION.with_borrow(|s| s.result.as_ref().unwrap().poses.len())
}
#[no_mangle]
pub extern "C" fn poses() -> *const [f32; 7] {
    SESSION.with_borrow(|s| s.result.as_ref().unwrap().poses.as_ptr())
}
#[no_mangle]
pub extern "C" fn keys() -> *const [i32; 2] {
    SESSION.with_borrow(|s| s.result.as_ref().unwrap().keys.as_ptr())
}

#[no_mangle]
pub extern "C" fn camera_count() -> usize {
    SESSION.with_borrow(|s| s.result.as_ref().unwrap().camera_samples.len())
}
#[no_mangle]
pub extern "C" fn camera_indices() -> *const u32 {
    SESSION.with_borrow(|s| s.result.as_ref().unwrap().camera_indices.as_ptr())
}
#[no_mangle]
pub extern "C" fn camera_samples() -> *const [f32; 11] {
    SESSION.with_borrow(|s| s.result.as_ref().unwrap().camera_samples.as_ptr())
}

#[no_mangle]
pub extern "C" fn minimap_count() -> usize {
    SESSION.with_borrow(|s| s.result.as_ref().unwrap().minimap_ids.len())
}
#[no_mangle]
pub extern "C" fn minimap_ids() -> *const i32 {
    SESSION.with_borrow(|s| s.result.as_ref().unwrap().minimap_ids.as_ptr())
}
#[no_mangle]
pub extern "C" fn minimap_points() -> *const [f32; 3] {
    SESSION.with_borrow(|s| s.result.as_ref().unwrap().minimap_points.as_ptr())
}

/// Resolved analysis envelope as UTF-8 JSON in bytes()/length().
#[no_mangle]
pub extern "C" fn analysis()->bool{
 SESSION.with_borrow_mut(|s|{
 let input=std::mem::take(&mut s.bytes);
 s.result=None;
 match lesta_replay_decoder::analyze_replay(&input,&DecodeLimits::default()){
 Ok(v)=>{s.bytes=v;true},Err(e)=>{s.bytes=e.to_string().into_bytes();false}
 }
 })
}
