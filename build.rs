use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=dupfinder.manifest");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    // On x86_64-pc-windows-gnu, Rust already embeds its default longPathAware manifest.
    // On MSVC targets, embed dupfinder.manifest explicitly for parity.
    if target_os == "windows" && target_env == "msvc" {
        let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
        let manifest = manifest_dir.join("dupfinder.manifest");
        println!("cargo:rustc-link-arg-bin=dupfinder=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bin=dupfinder=/MANIFESTINPUT:{}",
            manifest.display()
        );
    }
}
