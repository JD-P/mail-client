// freetype-sys otherwise silently falls back to its bundled FreeType source.
// Require the maintained OS library selected by the developer's pkg-config.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        // WebRender uses DirectWrite on Windows.
        return;
    }
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=src/macos/renderer.c");
        cc::Build::new()
            .file("src/macos/renderer.c")
            .flag("-fblocks")
            .compile("lizard_macos_renderer");
        println!("cargo:rustc-link-lib=sandbox");
        return;
    }
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_PATH");
    let system = std::process::Command::new("pkg-config")
        .args(["--exists", "freetype2"])
        .status()
        .is_ok_and(|s| s.success());
    assert!(system, "Lizard requires system FreeType via pkg-config; install the FreeType development package. Bundled fallback is deliberately disabled.");
}
