//! Builds the sign-in for the page of the server.
use std::path::PathBuf;
use std::process::Command;
use std::{env, fs};

const TARGET: &str = "wasm32-unknown-unknown";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out = PathBuf::from(env::var("OUT_DIR")?);
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?).join("../..");
    for path in [
        "crates/web-signin",
        "crates/sync-protocol/src",
        "crates/sync-protocol/Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
    ] {
        println!("cargo::rerun-if-changed={}", root.join(path).display());
    }

    // A build of its own: this one holds the lock of its folder.
    let target = out.join("web");
    let mut cargo = Command::new(env::var("CARGO")?);
    // What was meant for the server and the tools around it, such as clippy.
    for (name, _) in env::vars() {
        let is_ours = ["RUSTFLAGS", "RUSTC", "RUSTDOC"].contains(&name.as_str())
            || name.ends_with("_WRAPPER")
            || name.ends_with("ENCODED_RUSTFLAGS")
            || name.starts_with("CARGO_BUILD_")
            || name.starts_with("CARGO_PROFILE_");
        if is_ours {
            cargo.env_remove(name);
        }
    }
    let status = cargo
        .current_dir(&root)
        .args(["build", "--release", "--locked", "--target", TARGET])
        .args(["--package", "termirust-web-signin", "--target-dir"])
        .arg(&target)
        // What `wasm_bindgen` leaves in there is still needed below.
        .env("CARGO_PROFILE_RELEASE_STRIP", "none")
        .env("CARGO_PROFILE_RELEASE_OPT_LEVEL", "3")
        .status()?;
    if !status.success() {
        return Err(format!(
            "the page of the server could not be built. \
             If the target is missing: rustup target add {TARGET}"
        )
        .into());
    }
    let wasm = target
        .join(TARGET)
        .join("release/termirust_web_signin.wasm");
    let page = out.join("page");
    fs::create_dir_all(&page)?;
    wasm_bindgen_cli_support::Bindgen::new()
        .input_path(wasm)
        .out_name("signin")
        .web(true)?
        .typescript(false)
        .remove_name_section(true)
        .remove_producers_section(true)
        .generate(&page)?;
    Ok(())
}
