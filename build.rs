//! Embed exact-version triples in both targets. Never use a replay path for lookup.
use std::{env, fs, path::PathBuf};
fn main() {
    println!("cargo:rerun-if-changed=schemas");
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("schemas");
    let mut versions = vec![];
    for entry in fs::read_dir(&root).unwrap() {
        let file = entry.unwrap().file_name();
        let Some(v) = file.to_str().unwrap().strip_suffix(".properties.json") else {
            continue;
        };
        assert!(
            v.split('.').count() == 4
                && v.split('.')
                    .all(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
        );
        versions.push(v.to_owned());
    }
    versions.sort();
    let mut code = String::from("&[");
    for v in versions {
        code.push_str(&format!("({v:?},["));
        for suffix in [".json", ".properties.json", ".components.json"] {
            let path = root.join(format!("{v}{suffix}"));
            code.push_str(&format!("include_str!({path:?}),"));
        }
        code.push_str("]),");
    }
    code.push(']');
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("schemas.rs"),
        code,
    )
    .unwrap();
}
