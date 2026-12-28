use lesta_replay_decoder::{playback, to_json_limited, DecodeLimits};
use std::{io::Write, time::Instant};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let limits = DecodeLimits::from_env()?;
    let path = std::env::args_os().nth(1).ok_or("expected replay file")?;
    if std::fs::metadata(&path)?.len() > limits.max_input_bytes as u64 {
        return Err("input_size_limit_exceeded".into());
    }
    let bytes = std::fs::read(path)?;
    let start = Instant::now();
    let result = playback::decode(&bytes, &limits).map_err(|e| e.code())?;
    let decode = start.elapsed();
    let start = Instant::now();
    let meta = result.metadata_json(&limits)?;
    let convert = start.elapsed();
    let start = Instant::now();
    let json = to_json_limited(&result, limits.max_output_bytes)?;
    eprintln!(
        "{} {} {} {}",
        decode.as_secs_f64() * 1000.,
        convert.as_secs_f64() * 1000.,
        start.elapsed().as_secs_f64() * 1000.,
        meta.len() + result.poses.len() * 36 + result.camera_samples.len() * 48
    );
    std::io::stdout().write_all(&json)?;
    Ok(())
}
