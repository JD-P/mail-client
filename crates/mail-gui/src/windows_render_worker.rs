#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--sandbox-probe")) {
        return lizard::runtime::run_renderer_probe();
    }
    macro_rules! font {
        ($file:literal) => {
            include_bytes!(concat!(env!("LIZARD_WINDOWS_FONT_DIR"), "/", $file))
        };
    }
    // Serif, sans and monospace, each in regular, bold, slanted and bold slanted.
    lizard::runtime::run_windows_gui_worker_stdio([
        font!("DejaVuSerif.ttf"),
        font!("DejaVuSerif-Bold.ttf"),
        font!("DejaVuSerif-Italic.ttf"),
        font!("DejaVuSerif-BoldItalic.ttf"),
        font!("DejaVuSans.ttf"),
        font!("DejaVuSans-Bold.ttf"),
        font!("DejaVuSans-Oblique.ttf"),
        font!("DejaVuSans-BoldOblique.ttf"),
        font!("DejaVuSansMono.ttf"),
        font!("DejaVuSansMono-Bold.ttf"),
        font!("DejaVuSansMono-Oblique.ttf"),
        font!("DejaVuSansMono-BoldOblique.ttf"),
    ])
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
