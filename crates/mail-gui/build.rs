include!("../build_identity.rs");

fn main() {
    emit_git_identity();
    println!("cargo:rerun-if-changed=assets/parr-mail.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winresource::WindowsResource::new()
            .set_icon("assets/parr-mail.ico")
            .set("ProductName", "Parr Mail")
            .set("FileDescription", "Parr Mail desktop client")
            .compile_for("lizard-mail-gui")
            .expect("compile the Parr Mail Windows icon and version resource");
    }
}
