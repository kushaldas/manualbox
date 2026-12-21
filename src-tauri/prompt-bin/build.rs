fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=prompt.rc");
        embed_resource::compile("prompt.rc", embed_resource::NONE)
            .manifest_required()
            .expect("compile the native permission dialog");
    }
}
