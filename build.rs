// freetype-sys otherwise silently falls back to its bundled FreeType source.
// Require the maintained OS library selected by the developer's pkg-config.
fn main() {
    if matches!(
        std::env::var("CARGO_CFG_TARGET_OS").as_deref(),
        Ok("windows" | "macos")
    ) {
        // WebRender uses the OS glyph rasterizer on these platforms.
        return;
    }
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_PATH");
    let system = std::process::Command::new("pkg-config")
        .args(["--exists", "freetype2"])
        .status()
        .is_ok_and(|s| s.success());
    assert!(system, "Lizard requires system FreeType via pkg-config; install the FreeType development package. Bundled fallback is deliberately disabled.");
}
