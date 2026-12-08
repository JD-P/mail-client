use std::io::{Read, Write};
use std::process::{Command, Stdio};

#[test]
fn version_does_not_open_a_window() {
    let output = Command::new(env!("CARGO_BIN_EXE_lizard-mail-gui"))
        .arg("--version")
        .output()
        .expect("read GUI version");
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!("lizard-mail-gui {}", env!("CARGO_PKG_VERSION"))
    );
}

fn run_worker(job: serde_json::Value) -> (Vec<u8>, serde_json::Value) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_lizard-mail-gui"))
        .arg("worker-stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start GUI renderer worker");

    let scale = job["raster_scale"].as_f64().unwrap_or(1.0);
    let width = (job["width"].as_f64().unwrap() * scale).ceil() as usize;
    let height = (job["height"].as_f64().unwrap() * scale).ceil() as usize;
    let compact = job["compact_surface"].as_bool().unwrap_or_default();
    let packet = serde_json::to_vec(&job).expect("encode renderer job");
    let mut input = child.stdin.take().expect("worker stdin");
    input
        .write_all(&(packet.len() as u64).to_le_bytes())
        .expect("job length");
    input.write_all(&packet).expect("job packet");
    drop(input);

    let mut output = child.stdout.take().expect("worker stdout");
    let mut length = [0; 8];
    output.read_exact(&mut length).expect("RGBA length");
    let rgba_length = u64::from_le_bytes(length) as usize;
    if compact {
        assert!((1..=width * height * 4).contains(&rgba_length));
        assert_eq!(rgba_length % (width * 4), 0);
    } else {
        assert_eq!(rgba_length, width * height * 4);
    }
    let mut rgba = vec![0; rgba_length];
    output.read_exact(&mut rgba).expect("RGBA pixels");
    assert!(rgba.iter().any(|channel| *channel != 0));

    output.read_exact(&mut length).expect("metadata length");
    let metadata_length = u64::from_le_bytes(length) as usize;
    assert!(metadata_length > 0);
    let mut metadata = vec![0; metadata_length];
    output.read_exact(&mut metadata).expect("metadata");
    let metadata = String::from_utf8_lossy(&metadata);
    let details = serde_json::from_str(&metadata).expect("decode renderer metadata");
    let result = child.wait_with_output().expect("wait for renderer worker");
    assert!(
        result.status.success(),
        "renderer worker failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    (rgba, details)
}

#[test]
fn scaled_reader_raster_preserves_css_geometry() {
    let mut job = serde_json::json!({
        "html": "<style>body{margin:0} p{margin:0;font:14px sans-serif}</style>
                 <p><a href='https://example.test'>Sphinx of black quartz</a></p>",
        "width": 321,
        "height": 3200,
        "selection_geometry": true,
        "compact_surface": true,
    });
    let (base, geometry) = run_worker(job.clone());
    assert!(!geometry["selection_fragments"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(!geometry["reader_links"].as_array().unwrap().is_empty());
    assert!(base.chunks_exact(4).any(|pixel| pixel[0] < 32));
    for scale in [1.25_f64, 1.5, 2.0] {
        job["raster_scale"] = scale.into();
        let (sharp, scaled_geometry) = run_worker(job.clone());
        assert_eq!(geometry, scaled_geometry);
        let width = (321.0 * scale).ceil() as usize;
        let height = sharp.len() / (width * 4);
        assert_eq!(
            height,
            ((base.len() / (321 * 4)) as f64 * scale).ceil() as usize
        );
        let text_rows =
            (geometry["reader_content_height"].as_f64().unwrap() * scale).ceil() as usize;
        let differs_from_nearest = sharp[..width * text_rows * 4]
            .chunks_exact(4)
            .enumerate()
            .any(|(index, pixel)| {
                let x = ((index % width) as f64 / scale) as usize;
                let y = ((index / width) as f64 / scale) as usize;
                let source = (x.min(320) + y * 321) * 4;
                pixel != &base[source..source + 4]
            });
        assert!(sharp.chunks_exact(4).any(|pixel| pixel[0] < 32));
        assert!(differs_from_nearest, "expected fresh glyph rasterization");
    }
}

#[test]
fn gui_binary_serves_one_disposable_renderer_job() {
    let job = serde_json::json!({
        "html": "<p><a href='https://example.test/path?a=1&amp;b=2'>Hello from the GUI</a></p>\
                 <a href='https://hidden.example.test' style='opacity:0'>Hidden</a>",
        "width": 320,
        "height": 500,
        "selection_geometry": true,
    });
    let (_, details) = run_worker(job);
    assert!(details.to_string().contains("readable_text"));
    assert!(details.to_string().contains("selection_fragments"));
    assert!(details.to_string().contains("Hello"));
    let links = details["reader_links"]
        .as_array()
        .expect("reader link geometry");
    assert_eq!(links.len(), 1, "the invisible link has no hit target");
    assert_eq!(links[0]["destination"], "https://example.test/path?a=1&b=2");
    assert!(!links[0]["rectangles"].as_array().unwrap().is_empty());
    assert!(details["reader_content_height"].as_u64().unwrap() < 500);
}

#[test]
fn compact_reader_keeps_viewport_layout_and_painted_overflow() {
    let mut job = serde_json::json!({
        "html": "<style>html{background:#dfefd6}body{margin:0;padding-top:2vh}</style>\
                 <p style='width:30px;outline:8px solid red;outline-offset:690px'>Hi</p>\
                 <a href='https://example.test'>Link</a>",
        "width": 320,
        "height": 3200,
        "selection_geometry": true,
    });
    let (full, full_metadata) = run_worker(job.clone());
    job["compact_surface"] = true.into();
    let (compact, compact_metadata) = run_worker(job);

    assert!(compact.len() > 690 * 320 * 4);
    assert!(compact.len() < full.len());
    assert!(full_metadata["reader_content_height"].as_u64().unwrap() < 512);
    assert!(compact[690 * 320 * 4..]
        .chunks_exact(4)
        .any(|pixel| pixel == [255, 0, 0, 255]));
    assert!(compact == full[..compact.len()], "retained pixels changed");
    let background = &compact[compact.len() - 4..];
    assert!(full[compact.len()..]
        .chunks_exact(4)
        .all(|pixel| pixel == background));
    assert_eq!(compact_metadata, full_metadata);
    assert!(!compact_metadata["reader_links"][0]["rectangles"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[test]
fn remote_manifest_covers_literal_image_sources_across_media_branches() {
    use base64::Engine as _;
    use lizard::runtime::{EncodedRemoteImage, RenderJob};

    let mut job = RenderJob::new(
        r#"<style>
            @import url("https://example.test/external.css");
            @media (min-width: 1000px) {
                div { background-image: url("https://example.test/large.png") }
            }
            .never-matches { background-image: url("https://example.test/literal.png") }
          </style>
          <img src="https://example.test/image.png" style="width:48px;height:48px">
          <img src="https://example.test/image.png">
          <div style="background-image:url(https://example.test/inline.png)"></div>
          <link rel="stylesheet" href="https://example.test/another.css">
          <script src="https://example.test/script.png"></script>"#,
        320,
        240,
    );
    job.selection_geometry = true;
    let (before, blocked) = run_worker(serde_json::to_value(&job).unwrap());
    assert_eq!(
        blocked["remote_image_sources"],
        serde_json::json!([
            "https://example.test/image.png",
            "https://example.test/large.png",
            "https://example.test/literal.png",
            "https://example.test/inline.png",
        ])
    );
    assert_eq!(blocked["remote_images_decoded"], 0);

    let png = base64::engine::general_purpose::STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAMAAAADCAYAAABWKLW/AAAAFUlEQVR4nGPcKP78PwMUMDEgARQOAGGOArR5w6ffAAAAAElFTkSuQmCC").unwrap();
    job.remote_images.push(EncodedRemoteImage::new(
        "https://example.test/image.png".into(),
        &png,
    ));
    job.remote_images.push(EncodedRemoteImage::new(
        "https://example.test/external.css".into(),
        &png,
    ));
    job.remote_images.push(EncodedRemoteImage::new(
        "https://example.test/inline.png".into(),
        b"<svg/>",
    ));
    let (after, loaded) = run_worker(serde_json::to_value(&job).unwrap());
    assert_eq!(loaded["remote_images_decoded"], 1);
    let color = [177, 23, 231, 255];
    assert!(!before.chunks_exact(4).any(|pixel| pixel == color));
    assert!(after.chunks_exact(4).any(|pixel| pixel == color));
}
