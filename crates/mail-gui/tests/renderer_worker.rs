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

#[test]
fn gui_binary_serves_one_disposable_renderer_job() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_lizard-mail-gui"))
        .arg("worker-stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start GUI renderer worker");

    let packet = serde_json::to_vec(&serde_json::json!({
        "html": "<p><a href='https://example.test/path?a=1&amp;b=2'>Hello from the GUI</a></p>\
                 <a href='https://hidden.example.test' style='opacity:0'>Hidden</a>",
        "width": 320,
        "height": 500,
        "selection_geometry": true,
    }))
    .expect("encode renderer job");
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
    assert_eq!(rgba_length, 320 * 500 * 4);
    let mut rgba = vec![0; rgba_length];
    output.read_exact(&mut rgba).expect("RGBA pixels");
    assert!(rgba.iter().any(|channel| *channel != 0));

    output.read_exact(&mut length).expect("metadata length");
    let metadata_length = u64::from_le_bytes(length) as usize;
    assert!(metadata_length > 0);
    let mut metadata = vec![0; metadata_length];
    output.read_exact(&mut metadata).expect("metadata");
    let metadata = String::from_utf8_lossy(&metadata);
    assert!(metadata.contains("readable_text"));
    assert!(metadata.contains("selection_fragments"));
    assert!(metadata.contains("Hello"));
    let details: serde_json::Value =
        serde_json::from_str(&metadata).expect("decode renderer metadata");
    let links = details["reader_links"]
        .as_array()
        .expect("reader link geometry");
    assert_eq!(links.len(), 1, "the invisible link has no hit target");
    assert_eq!(links[0]["destination"], "https://example.test/path?a=1&b=2");
    assert!(!links[0]["rectangles"].as_array().unwrap().is_empty());
    assert!(details["reader_content_height"].as_u64().unwrap() < 500);

    let result = child.wait_with_output().expect("wait for renderer worker");
    assert!(
        result.status.success(),
        "renderer worker failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}
