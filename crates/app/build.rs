//! Gives the Windows program its icon.

fn main() {
    println!("cargo::rerun-if-changed=termirust.rc");
    println!("cargo::rerun-if-changed=assets/termirust.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // Building on another system still works without a resource compiler.
    embed_resource::compile("termirust.rc", embed_resource::NONE)
        .manifest_optional()
        .expect("the icon can be compiled into the program");
}
