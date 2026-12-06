fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args().nth(1).as_deref() {
        #[cfg(any(target_os = "macos", windows))]
        Some("--renderer-self-test") => {
            renderer_self_test()?;
            #[cfg(target_os = "macos")]
            lizard::runtime::renderer_cancellation_probe()?;
            #[cfg(windows)]
            {
                let file = std::env::args_os()
                    .nth(2)
                    .ok_or("missing private probe file")?;
                lizard::runtime::renderer_probe(std::path::Path::new(&file))?;
            }
            return Ok(());
        }
        #[cfg(windows)]
        Some("--renderer-package-sid") => {
            println!("{}", lizard::runtime::renderer_package_sid()?);
            return Ok(());
        }
        Some("worker-stdio") => return lizard::runtime::run_worker_stdio(),
        Some("--version" | "-V") => {
            println!("lizard-mail-gui {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some("--help" | "-h") => {
            println!(
                "Lizard Mail desktop client\n\nUsage: lizard-mail-gui [--profile PATH]\n       lizard-mail-gui [PATH]"
            );
            return Ok(());
        }
        _ => {}
    }
    lizard_mail_gui::run()?;
    Ok(())
}

#[cfg(any(target_os = "macos", windows))]
fn renderer_self_test() -> Result<(), Box<dyn std::error::Error>> {
    use lizard::runtime::{render_gui_isolated, RenderJob};
    for text in ["First sandboxed job", "Second sandboxed job"] {
        let mut job = RenderJob::new(
            format!("<p><a href='https://example.test/'>{text}</a></p>"),
            320,
            180,
        );
        job.selection_geometry = true;
        let frame = render_gui_isolated(&job)?;
        if !frame.selection_text.contains(text)
            || frame.selection_fragments.is_empty()
            || frame.reader_links.len() != 1
            || frame.reader_links[0].destination != "https://example.test/"
            || !frame
                .rgba
                .chunks_exact(4)
                .any(|rgba| rgba[3] == 255 && rgba[0] < 240)
        {
            return Err("sandboxed renderer returned an unexpected frame".into());
        }
    }
    Ok(())
}
