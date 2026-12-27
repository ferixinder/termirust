//! Gives the Windows program its icon.

fn main() {
    println!("cargo::rerun-if-changed=termirust.rc");
    println!("cargo::rerun-if-changed=assets/termirust.ico");
    // Does nothing for other systems.
    embed_resource::compile("termirust.rc", embed_resource::NONE)
        .manifest_required()
        .expect("the icon can be compiled into the program");
}
