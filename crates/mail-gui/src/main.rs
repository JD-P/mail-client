fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args().nth(1).as_deref() {
        #[cfg(any(target_os = "macos", windows))]
        Some("--renderer-self-test") => {
            renderer_self_test()?;
            native_image_self_test()?;
            #[cfg(target_os = "macos")]
            {
                lizard::runtime::renderer_cancellation_probe()?;
            }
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
        Some("--backend") => {
            tokio::runtime::Builder::new_multi_thread().enable_all().build()?
                .block_on(lizard_mail_backend::http_api::run_command(std::env::args_os().skip(2)))
                .map_err(|error| error.to_string())?;
            return Ok(());
        }
        Some("--backend-local") => {
            let profile = std::env::args_os().nth(2).ok_or("Missing backend profile")?;
            tokio::runtime::Builder::new_multi_thread().enable_all().build()?
                .block_on(lizard_mail_backend::http_api::run_local(profile.into()))
                .map_err(|error| error.to_string())?;
            return Ok(());
        }
        Some("worker-stdio") => return lizard::runtime::run_worker_stdio(),
        Some("--version" | "-V") => {
            println!("lizard-mail-gui {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some("--help" | "-h") => {
            println!(
                "Lizard Mail desktop client\n\nUsage: lizard-mail-gui [--profile PATH]\n       lizard-mail-gui [PATH]\n       lizard-mail-gui --backend --help"
            );
            return Ok(());
        }
        _ => {}
    }
    lizard_mail_gui::run()?;
    Ok(())
}

#[cfg(any(target_os = "macos", windows))]
fn native_image_self_test() -> Result<(), Box<dyn std::error::Error>> {
    use lizard::runtime::{render_gui_isolated, EncodedRemoteImage, RenderJob};

    // A 1×1 PNG with the opaque color #255ad3. The remote case supplies
    // bytes through the normal renderer protocol without a network request.
    const DATA: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNQjbr8HwAETAJSezQkwgAAAABJRU5ErkJggg==";
    const PNG: &[u8] = &[
        137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6,
        0, 0, 0, 31, 21, 196, 137, 0, 0, 0, 13, 73, 68, 65, 84, 120, 156, 99, 80, 141, 186, 252,
        31, 0, 4, 76, 2, 82, 123, 52, 36, 194, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
    ];
    const REMOTE: &str = "https://example.test/probe.png";
    for (source, remote) in [(DATA, false), (REMOTE, true)] {
        let mut job = RenderJob::new(
            format!("<img src='{source}' width='16' height='16'>"),
            160,
            80,
        );
        job.selection_geometry = true;
        if remote {
            job.remote_images
                .push(EncodedRemoteImage::new(source.into(), PNG));
        }
        let frame = render_gui_isolated(&job)?;
        if frame.remote_images_decoded != usize::from(remote)
            || !frame
                .rgba
                .chunks_exact(4)
                .any(|pixel| pixel == [37, 90, 211, 255])
        {
            return Err(format!(
                "native renderer did not paint the {} image",
                if remote { "supplied remote" } else { "inline" }
            )
            .into());
        }
    }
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
