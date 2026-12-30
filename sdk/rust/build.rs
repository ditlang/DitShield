use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let sdk_dir = manifest_dir.join("../../build/sdk");
    println!("cargo:rustc-link-search=native={}", sdk_dir.display());
    println!("cargo:rustc-link-lib=static=ditshield");
    println!("cargo:rerun-if-changed={}/libditshield.a", sdk_dir.display());
}
