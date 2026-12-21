fn main() {
    println!("cargo:rerun-if-changed=packaging/windows/foxray.rc");
    println!("cargo:rerun-if-changed=packaging/windows/foxray.ico");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile("packaging/windows/foxray.rc", embed_resource::NONE)
            .manifest_required()
            .expect("could not embed the Foxray Windows icon");
    }
}
