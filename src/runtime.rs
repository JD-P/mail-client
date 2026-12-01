//! Shared bounded renderer runtime used by command-line and GUI frontends.
//!
//! The host sends one immutable job to a disposable copy of its own executable.
//! The child preloads fonts, enters the platform sandbox, renders exactly one
//! surface, and exits. Frontends never need to parse attacker-authored HTML in
//! their long-lived UI process.

use crate::{
    core::{image_len, px, Budget, Error, Limits, Result},
    dom::Document,
    layout::{Engine, ImageResource},
    text::Fonts,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};

const MAX_JOB_BYTES: u64 = 20_000_000;
const MAX_TRACE_BYTES: usize = 16_777_216;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RenderJob {
    pub html: String,
    #[serde(default = "default_width")]
    pub width: u32,
    #[serde(default = "default_height")]
    pub height: u32,
    #[serde(default)]
    pub scroll: i64,
    #[serde(default)]
    pub resources: Vec<ImageResource>,
    #[serde(default)]
    pub diagnostic_trace: bool,
}

impl RenderJob {
    pub fn new(html: impl Into<String>, width: u32, height: u32) -> Self {
        Self {
            html: html.into(),
            width,
            height,
            scroll: 0,
            resources: Vec::new(),
            diagnostic_trace: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RenderFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
    pub metadata: serde_json::Value,
}

const fn default_width() -> u32 {
    800
}

const fn default_height() -> u32 {
    600
}

pub fn render_job(
    mut job: RenderJob,
    preloaded: Option<Fonts>,
) -> Result<(Vec<u8>, serde_json::Value)> {
    let limits = Limits::default();
    if job.width == 0 || job.height == 0 || job.width > 4096 || job.height > 4096 {
        return Err(Error::Budget("viewport"));
    }
    if job.resources.len() > 256 {
        return Err(Error::Budget("image capabilities"));
    }
    let mut total = 0usize;
    for image in &job.resources {
        if image.width > 16384
            || image.height > 16384
            || image.width as u64 * image.height as u64 > limits.image_pixels
        {
            return Err(Error::Budget("image dimensions"));
        }
        let len = image_len(
            image.width,
            image.height,
            image.width.checked_mul(4).ok_or(Error::Budget("stride"))?,
            limits.decoded_bytes as u64,
        )?;
        if len != image.rgba.len() {
            return Err(Error::Invalid("image length"));
        }
        total = total.checked_add(len).ok_or(Error::Budget("images"))?;
        if total > limits.decoded_bytes {
            return Err(Error::Budget("images"));
        }
    }

    let mut budget = Budget::new(limits.steps);
    let document = Document::parse(job.html.as_bytes(), &limits, &mut budget)?;
    let styles = crate::style::compute(
        &document,
        px(job.width as i64),
        px(job.height as i64),
        &limits,
        &mut budget,
        &[],
    )?;
    crate::resources::collect_data(&document, &styles, &mut job.resources, &limits, &mut budget)?;
    let fonts = match preloaded {
        Some(fonts) => fonts,
        None => Fonts::system_for_text(&job.html)?,
    };
    let scene = Engine::new(
        &document,
        &styles,
        &fonts,
        &job.resources,
        &limits,
        &mut budget,
        px(job.width as i64),
        px(job.height as i64),
    )
    .run()?;
    let rgba = crate::paint::render(
        &scene,
        &fonts,
        &job.resources,
        job.width,
        job.height,
        px(job.scroll),
    )?;
    let metadata = if job.diagnostic_trace {
        serde_json::json!({
            "document": document,
            "styles": styles,
            "scene": scene,
            "limits": limits,
            "verified": false,
        })
    } else {
        serde_json::json!({
            "width": scene.width,
            "height": scene.height,
            "links": scene.links,
            "accessible": scene.accessible,
            "readable_text": scene.readable_text,
            "work_remaining": scene.work_remaining,
            "verified": false,
        })
    };
    Ok((rgba, metadata))
}

/// Render through the same disposable worker boundary used by the CLI.
pub fn render_isolated(job: &RenderJob) -> Result<RenderFrame> {
    let packet = serde_json::to_vec(job)
        .map_err(|error| Error::Resource(format!("serialize render job: {error}")))?;
    let (rgba, metadata) = crate::worker::render(&packet, job.width, job.height)?;
    let metadata = serde_json::from_slice(&metadata)
        .map_err(|error| Error::Resource(format!("decode worker metadata: {error}")))?;
    Ok(RenderFrame {
        width: job.width,
        height: job.height,
        rgba,
        metadata,
    })
}

/// Handle the `worker-stdio` mode before a frontend initializes its UI runtime.
#[doc(hidden)]
pub fn run_worker_stdio() -> std::result::Result<(), Box<dyn std::error::Error>> {
    crate::sandbox::set_limits()?;
    let mut length = [0u8; 8];
    std::io::stdin().read_exact(&mut length)?;
    let size = u64::from_le_bytes(length);
    if size > MAX_JOB_BYTES {
        return Err("job too large".into());
    }
    let mut data = vec![0; size as usize];
    std::io::stdin().read_exact(&mut data)?;
    let job: RenderJob = serde_json::from_slice(&data)?;
    let fonts = Fonts::system_for_text(&job.html)?;
    crate::sandbox::enter()?;
    let (rgba, metadata) = render_job(job, Some(fonts))?;
    let metadata = serde_json::to_vec(&metadata)?;
    if metadata.len() > MAX_TRACE_BYTES {
        return Err("trace too large".into());
    }
    let mut output = std::io::stdout().lock();
    output.write_all(&(rgba.len() as u64).to_le_bytes())?;
    output.write_all(&rgba)?;
    output.write_all(&(metadata.len() as u64).to_le_bytes())?;
    output.write_all(&metadata)?;
    output.flush()?;
    Ok(())
}

pub fn write_png(
    path: &Path,
    rgba: &[u8],
    width: u32,
    height: u32,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let file = fs::File::create(path)?;
    let mut encoder = png::Encoder::new(file, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.write_header()?.write_image_data(rgba)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructor_uses_bounded_empty_capabilities() {
        let job = RenderJob::new("<p>Hello</p>", 640, 480);
        assert_eq!(job.width, 640);
        assert_eq!(job.height, 480);
        assert!(job.resources.is_empty());
        assert_eq!(job.scroll, 0);
        assert!(!job.diagnostic_trace);
    }
}
