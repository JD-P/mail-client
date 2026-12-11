// Temporary Pass-10 probe. Not retained in the product tree; the source is
// copied to adversarial/p10/reader-bidi-probe.rs after the run.
use lizard_mail_tui::{HtmlRenderer, Limits, RenderOptions};

fn page_text(html: &str) -> String {
    let page = HtmlRenderer::new(Limits::default())
        .render(html.as_bytes(), 80, &RenderOptions::default())
        .unwrap();
    page.lines
        .iter()
        .flat_map(|line| line.spans.iter())
        .map(|span| span.content.as_ref())
        .collect()
}

#[test]
fn p10_reader_preserves_directional_marks_but_neutralizes_overrides() {
    let right_to_left_mark = page_text("<p>safe.example\u{200F}/evil.example</p>");
    assert!(
        right_to_left_mark.contains('\u{200F}'),
        "observed: U+200F reaches the rendered page: {right_to_left_mark:?}"
    );
    let left_to_right_mark = page_text("<p>safe.example\u{200E}/evil.example</p>");
    assert!(
        left_to_right_mark.contains('\u{200E}'),
        "observed: U+200E reaches the rendered page: {left_to_right_mark:?}"
    );
    let explicit_override = page_text("<p>a\u{202E}b</p>");
    assert!(
        !explicit_override.contains('\u{202E}'),
        "control: U+202E is replaced by the renderer: {explicit_override:?}"
    );
}
