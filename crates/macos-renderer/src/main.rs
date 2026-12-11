#[cfg(target_os = "macos")]
fn main() -> std::io::Result<()> {
    lizard_macos_renderer::run_service()
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("The XPC renderer service requires macOS.");
    std::process::exit(1);
}
