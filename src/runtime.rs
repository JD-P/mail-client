//! Shared bounded renderer runtime used by command-line and GUI frontends.
//!
//! The host sends one immutable job to a disposable copy of its own executable.
//! The child preloads fonts, enters the platform sandbox, renders exactly one
//! surface, and exits. Frontends never need to parse attacker-authored HTML in
//! their long-lived UI process.

use crate::{
    core::{image_len, px, Au, Budget, Error, Limits, Rect, Result, PX},
    dom::{Document, Kind, NodeId},
    layout::{Draw, Engine, ImageResource, Scene},
    paint::raster_pixels,
    style::{Display, Style, WhiteSpace},
    text::Fonts,
    worker::{SurfaceRequest, MAX_SURFACE_BYTES},
};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};
use unicode_segmentation::UnicodeSegmentation;

const MAX_JOB_BYTES: u64 = 20_000_000;
const MAX_TRACE_BYTES: usize = 16_777_216;
const MAX_SELECTION_FRAGMENTS: usize = 100_000;
const MAX_SELECTION_TEXT_BYTES: usize = 4 * 1024 * 1024;
const MAX_READER_LINKS: usize = 512;
const MAX_READER_LINK_RECTS: usize = 8_192;
const MAX_READER_DESTINATION_BYTES: usize = 8_192;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct EncodedRemoteImage {
    pub source: String,
    data: String,
}

impl EncodedRemoteImage {
    pub fn new(source: String, bytes: &[u8]) -> Self {
        Self {
            source,
            data: base64::engine::general_purpose::STANDARD.encode(bytes),
        }
    }
}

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_images: Vec<EncodedRemoteImage>,
    #[serde(default)]
    pub diagnostic_trace: bool,
    /// Emit bounded per-grapheme hit geometry for a native selection overlay.
    /// Frontends that only need pixels leave this disabled to avoid paying for
    /// additional worker metadata.
    #[serde(default)]
    pub selection_geometry: bool,
    /// Device pixels per CSS pixel for a compact desktop reader surface.
    #[serde(default = "default_raster_scale")]
    pub raster_scale: f32,
}

impl RenderJob {
    pub fn new(html: impl Into<String>, width: u32, height: u32) -> Self {
        Self {
            html: html.into(),
            width,
            height,
            scroll: 0,
            resources: Vec::new(),
            remote_images: Vec::new(),
            diagnostic_trace: false,
            selection_geometry: false,
            raster_scale: default_raster_scale(),
        }
    }

    fn surface(&self, compact: bool) -> Result<(SurfaceRequest, f32)> {
        if self.width == 0 || self.height == 0 || self.width > 4096 || self.height > 4096 {
            return Err(Error::Budget("viewport"));
        }
        if !self.raster_scale.is_finite() || !(1.0..=4.0).contains(&self.raster_scale) {
            return Err(Error::Invalid("reader raster scale"));
        }
        if self.raster_scale != 1.0
            && !(compact && self.selection_geometry && self.scroll == 0 && !self.diagnostic_trace)
        {
            return Err(Error::Invalid(
                "scaled surface requires a compact reader job",
            ));
        }
        let dimensions = |scale| SurfaceRequest {
            width: raster_pixels(self.width, scale),
            height: raster_pixels(self.height, scale),
            compact,
        };
        let mut scale = self.raster_scale;
        let requested = dimensions(scale);
        const MAX_DIMENSION: u32 = 8192;
        if requested.width > MAX_DIMENSION
            || requested.height > MAX_DIMENSION
            || u64::from(requested.width) * u64::from(requested.height) * 4 > MAX_SURFACE_BYTES
        {
            // Leave room for rounding each raster dimension up to a whole
            // device pixel, while preserving the full CSS viewport.
            let area_limit = (MAX_SURFACE_BYTES as f64
                / (4.0 * f64::from(self.width + 1) * f64::from(self.height + 1)))
            .sqrt();
            let dimension_limit = f64::from(MAX_DIMENSION) / f64::from(self.width.max(self.height));
            let limit = area_limit.min(dimension_limit);
            let rounded = limit as f32;
            scale = if f64::from(rounded) > limit {
                rounded.next_down()
            } else {
                rounded
            }
            .clamp(1.0, scale);
        }
        let surface = dimensions(scale);
        surface.response(&[])?;
        Ok((surface, scale))
    }
}

#[derive(Deserialize, Serialize)]
struct WorkerJob<T> {
    #[serde(flatten)]
    job: T,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    compact_surface: bool,
}

#[derive(Clone, Debug)]
pub struct RenderFrame {
    pub width: u32,
    pub height: u32,
    /// Actual device pixels per CSS pixel after applying surface budgets.
    pub raster_scale: f32,
    pub rgba: Vec<u8>,
    pub metadata: serde_json::Value,
    /// Bounded logical text addressed by every selection fragment. Clipboard
    /// output slices this string instead of concatenating paint primitives.
    pub selection_text: String,
    /// Bounded, worker-produced hit geometry for visible rendered text. The
    /// long-lived frontend must still call [`validate_selection_fragments`]
    /// before using geometry received from any other producer.
    pub selection_fragments: Vec<SelectionFragment>,
    /// False when an unusually large document exceeded the independent text
    /// selection metadata budget. Raster rendering remains available.
    pub selection_complete: bool,
    pub reader_links: Vec<ReaderLink>,
    /// Layout extent before the canvas was extended to fill the viewport.
    pub reader_content_height: Option<u32>,
    pub remote_image_sources: Vec<String>,
    pub remote_images_decoded: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReaderLink {
    pub destination: String,
    pub rectangles: Vec<Rect>,
}

/// One logical selectable cluster in the rendered surface. Geometry is in
/// Lizard app units (1/60 CSS pixel), matching the exact layout that produced
/// the raster without requiring the frontend to parse hostile HTML.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SelectionFragment {
    /// UTF-8 byte range in the frame's validated logical selection text.
    pub logical_start: u32,
    pub logical_end: u32,
    pub x: Au,
    pub y: Au,
    pub width: Au,
    pub height: Au,
    pub rtl: bool,
}

#[derive(Deserialize)]
struct SelectionMetadata {
    #[serde(default)]
    selection_text: String,
    #[serde(default)]
    selection_fragments: Vec<SelectionFragment>,
    #[serde(default)]
    selection_complete: bool,
    #[serde(default)]
    reader_links: Vec<ReaderLink>,
    #[serde(default)]
    reader_content_height: Option<u32>,
    #[serde(default)]
    remote_image_sources: Vec<String>,
    #[serde(default)]
    remote_images_decoded: usize,
}

const fn default_width() -> u32 {
    800
}

const fn default_height() -> u32 {
    600
}

const fn default_raster_scale() -> f32 {
    1.0
}

pub fn render_job(
    job: RenderJob,
    preloaded: Option<Fonts>,
) -> Result<(Vec<u8>, serde_json::Value)> {
    render_job_with_surface(job, preloaded, false)
}

fn render_job_with_surface(
    mut job: RenderJob,
    preloaded: Option<Fonts>,
    compact_surface: bool,
) -> Result<(Vec<u8>, serde_json::Value)> {
    let limits = Limits::default();
    let (_, raster_scale) = job.surface(compact_surface)?;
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
    let remote_image_sources = if job.selection_geometry || !job.remote_images.is_empty() {
        crate::resources::remote_image_sources(&document, &limits)
    } else {
        Vec::new()
    };
    let remote_images_decoded = collect_remote_images(
        &mut job.resources,
        job.remote_images,
        &remote_image_sources,
        &limits,
    );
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
    let viewport = Rect::new(0, 0, px(job.width.into()), px(job.height.into()));
    let (selection_text, selection_fragments, selection_complete) = if job.selection_geometry {
        selection_surface(&document, &styles, &scene, viewport)
    } else {
        (String::new(), Vec::new(), true)
    };
    let reader_geometry = (job.selection_geometry && job.scroll == 0).then(|| {
        let content_height = scene
            .boxes
            .iter()
            .flatten()
            .map(|b| b.border.bottom())
            .max()
            .unwrap_or(0);
        let content_height =
            ((content_height.max(0) + PX - 1) / PX).clamp(1, i64::from(job.height));
        let links = reader_link_surface(&document, &styles, &scene, viewport);
        (content_height, links)
    });
    let rgba = match &reader_geometry {
        Some((content_height, links)) if compact_surface && !job.diagnostic_trace => {
            let minimum = selection_fragments
                .iter()
                .map(|fragment| fragment.y + fragment.height)
                .chain(
                    links
                        .iter()
                        .flat_map(|link| link.rectangles.iter().map(|rect| rect.bottom())),
                )
                .fold(px(*content_height), Au::max);
            crate::paint::render_reader(
                &scene,
                &fonts,
                &job.resources,
                job.width,
                job.height,
                minimum,
                raster_scale,
            )
        }
        _ => crate::paint::render(
            &scene,
            &fonts,
            &job.resources,
            job.width,
            job.height,
            px(job.scroll),
        ),
    }?;
    let mut metadata = if job.diagnostic_trace {
        serde_json::json!({
            "document": document,
            "styles": styles,
            "scene": scene,
            "limits": limits,
            "selection_text": selection_text,
            "selection_fragments": selection_fragments,
            "selection_complete": selection_complete,
            "verified": false,
        })
    } else {
        serde_json::json!({
            "width": scene.width,
            "height": scene.height,
            "links": scene.links,
            "accessible": scene.accessible,
            "readable_text": scene.readable_text,
            "selection_text": selection_text,
            "selection_fragments": selection_fragments,
            "selection_complete": selection_complete,
            "work_remaining": scene.work_remaining,
            "verified": false,
        })
    };
    if let Some((content_height, links)) = reader_geometry {
        metadata["reader_content_height"] = serde_json::json!(content_height);
        metadata["remote_image_sources"] = serde_json::json!(remote_image_sources);
        metadata["remote_images_decoded"] = serde_json::json!(remote_images_decoded);
        metadata["reader_links"] = serde_json::json!(links);
    }
    Ok((rgba, metadata))
}

fn collect_remote_images(
    images: &mut Vec<ImageResource>,
    encoded: Vec<EncodedRemoteImage>,
    sources: &[String],
    limits: &Limits,
) -> usize {
    let mut total_decoded: usize = images.iter().map(|image| image.rgba.len()).sum();
    let mut total_encoded = 0;
    let mut budget = Budget::new(limits.steps);
    let mut added = 0;
    for image in encoded
        .into_iter()
        .take(crate::resources::MAX_REMOTE_IMAGES)
    {
        if images.len() >= crate::resources::MAX_REMOTE_IMAGES
            || !sources.contains(&image.source)
            || images.iter().any(|resource| resource.key == image.source)
            || image.data.len() > limits.image_bytes.div_ceil(3) * 4
        {
            continue;
        }
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(image.data) else {
            continue;
        };
        if bytes.len() > limits.image_bytes - total_encoded {
            continue;
        }
        total_encoded += bytes.len();
        // Invalid or oversized downloads leave a placeholder and preserve the
        // rest of the message. No compressed media is decoded in the parent.
        if let Ok(resource) = crate::resources::decode(image.source, &bytes, limits, &mut budget) {
            if resource.rgba.len() <= limits.decoded_bytes - total_decoded {
                total_decoded += resource.rgba.len();
                added += 1;
                images.push(resource);
            }
        }
    }
    added
}

pub use crate::worker::RenderCancellation;

/// Render through the same disposable worker boundary used by the CLI.
pub fn render_isolated(job: &RenderJob) -> Result<RenderFrame> {
    render_isolated_with(job, None, false, crate::worker::render_surface)
}

/// Render through the desktop client's platform sandbox.
/// Unscrolled reader frames can be shorter than the requested layout viewport.
pub fn render_gui_isolated(job: &RenderJob) -> Result<RenderFrame> {
    render_gui_isolated_with(job, None)
}

/// Render through the desktop client's platform sandbox, with cancellation.
pub fn render_gui_isolated_cancellable(
    job: &RenderJob,
    cancellation: &RenderCancellation,
) -> Result<RenderFrame> {
    render_gui_isolated_with(job, Some(cancellation))
}

fn render_gui_isolated_with(
    job: &RenderJob,
    cancellation: Option<&RenderCancellation>,
) -> Result<RenderFrame> {
    #[cfg(target_os = "macos")]
    use crate::macos_renderer::render;
    #[cfg(windows)]
    use crate::windows_renderer::render;
    #[cfg(not(any(target_os = "macos", windows)))]
    use crate::worker::render_surface as render;

    let compact = job.selection_geometry && job.scroll == 0 && !job.diagnostic_trace;
    render_isolated_with(job, cancellation, compact, render)
}

#[cfg(target_os = "macos")]
#[doc(hidden)]
pub use crate::macos_renderer::renderer_cancellation_probe;

#[cfg(windows)]
#[doc(hidden)]
pub use crate::windows_renderer::{renderer_package_sid, renderer_probe, run_renderer_probe};

fn render_isolated_with(
    job: &RenderJob,
    cancellation: Option<&RenderCancellation>,
    compact: bool,
    render: impl FnOnce(
        &[u8],
        SurfaceRequest,
        Option<&RenderCancellation>,
    ) -> Result<(Vec<u8>, Vec<u8>)>,
) -> Result<RenderFrame> {
    crate::worker::check_cancelled(cancellation)?;
    let (surface, raster_scale) = job.surface(compact)?;
    let packet = serde_json::to_vec(&WorkerJob {
        job,
        compact_surface: compact,
    })
    .map_err(|_| Error::Invalid("render job serialization"))?;
    let (rgba, metadata) = render(&packet, surface, cancellation)?;
    crate::worker::check_cancelled(cancellation)?;
    let height = (rgba.len() / (surface.width as usize * 4)) as u32;
    let css_height = (f64::from(height) / f64::from(raster_scale)).floor() as u32;
    let css_height = css_height.min(job.height);
    let metadata: serde_json::Value =
        serde_json::from_slice(&metadata).map_err(|_| Error::Invalid("worker metadata JSON"))?;
    let selection: SelectionMetadata = serde_json::from_value(metadata.clone())
        .map_err(|_| Error::Invalid("worker text geometry metadata"))?;
    validate_selection_fragments(
        &selection.selection_text,
        &selection.selection_fragments,
        job.width,
        css_height,
    )?;
    validate_reader_links(&selection.reader_links, job.width, css_height)?;
    if selection.remote_image_sources.len() > crate::resources::MAX_REMOTE_IMAGES
        || selection
            .remote_image_sources
            .iter()
            .any(|source| !crate::resources::is_remote_image_source(source))
        || selection.remote_images_decoded > job.remote_images.len()
    {
        return Err(Error::Invalid("remote image metadata"));
    }
    if selection
        .reader_content_height
        .is_some_and(|content_height| content_height == 0 || content_height > css_height)
    {
        return Err(Error::Invalid("reader content height"));
    }
    Ok(RenderFrame {
        width: surface.width,
        height,
        raster_scale,
        rgba,
        metadata,
        selection_text: selection.selection_text,
        selection_fragments: selection.selection_fragments,
        selection_complete: selection.selection_complete,
        reader_links: selection.reader_links,
        reader_content_height: selection.reader_content_height,
        remote_image_sources: selection.remote_image_sources,
        remote_images_decoded: selection.remote_images_decoded,
    })
}

fn reader_link_surface(
    document: &Document,
    styles: &[Style],
    scene: &Scene,
    viewport: Rect,
) -> Vec<ReaderLink> {
    let mut owners = vec![None; document.nodes.len()];
    let mut transparent = vec![false; document.nodes.len()];
    let mut links = Vec::new();
    for link in scene
        .links
        .iter()
        .filter(|link| {
            let target = link.target.trim();
            !target.is_empty() && target.len() <= MAX_READER_DESTINATION_BYTES
        })
        .take(MAX_READER_LINKS)
    {
        owners[link.node] = Some(links.len());
        links.push(ReaderLink {
            destination: link.target.trim().to_owned(),
            rectangles: Vec::new(),
        });
    }
    // The document arena is ordered parents first. A nested anchor never
    // inherits an outer anchor's target if it has no metadata of its own.
    for (id, node) in document.nodes.iter().enumerate() {
        transparent[id] =
            styles[id].opacity == 0 || node.parent.is_some_and(|parent| transparent[parent]);
        if node.tag != "a" {
            owners[id] = node.parent.and_then(|parent| owners[parent]);
        }
    }
    let mut groups = Vec::new();
    let mut transparent_groups = 0;
    let mut count = 0;
    for primitive in &scene.primitives {
        let (node, rect) = match &primitive.draw {
            Draw::BeginOpacity { opacity } => {
                groups.push(*opacity == 0);
                transparent_groups += usize::from(*opacity == 0);
                continue;
            }
            Draw::EndOpacity => {
                transparent_groups -= usize::from(groups.pop().unwrap_or(false));
                continue;
            }
            Draw::Text {
                node,
                x,
                baseline,
                run,
                color,
            } if color & 255 != 0 => (
                *node,
                Rect::new(
                    *x,
                    baseline.saturating_sub(run.ascent),
                    run.width,
                    run.ascent.saturating_add(run.descent),
                ),
            ),
            Draw::Image { node, rect, .. } => (*node, *rect),
            _ => continue,
        };
        if transparent_groups != 0
            || primitive.opacity == 0
            || transparent[node]
            || !styles[node].visible
        {
            continue;
        }
        let Some(link) = owners[node] else {
            continue;
        };
        let visible = rect
            .intersect(primitive.clip)
            .intersect(primitive.fixed_clip.unwrap_or(viewport))
            .intersect(viewport);
        if visible.w > 0 && visible.h > 0 {
            links[link].rectangles.push(visible);
            count += 1;
            if count == MAX_READER_LINK_RECTS {
                break;
            }
        }
    }
    links.retain(|link| !link.rectangles.is_empty());
    links
}

fn validate_reader_links(links: &[ReaderLink], width: u32, height: u32) -> Result<()> {
    if links.len() > MAX_READER_LINKS {
        return Err(Error::Budget("reader links"));
    }
    let mut count = 0usize;
    for link in links {
        count = count.saturating_add(link.rectangles.len());
        if count > MAX_READER_LINK_RECTS {
            return Err(Error::Budget("reader link rectangles"));
        }
        if link.destination.is_empty()
            || link.destination.len() > MAX_READER_DESTINATION_BYTES
            || link.rectangles.is_empty()
            || link.rectangles.iter().any(|r| {
                r.x < 0
                    || r.y < 0
                    || r.w <= 0
                    || r.h <= 0
                    || r.right() > px(width.into())
                    || r.bottom() > px(height.into())
            })
        {
            return Err(Error::Invalid("reader link metadata"));
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct SelectionCandidate {
    node: NodeId,
    paint_order: usize,
    text: String,
    rect: Rect,
    rtl: bool,
}

fn selection_surface(
    document: &Document,
    styles: &[Style],
    scene: &Scene,
    viewport: Rect,
) -> (String, Vec<SelectionFragment>, bool) {
    let mut candidates = Vec::new();
    let mut text_bytes = 0usize;
    let mut complete = true;

    'primitives: for (primitive_order, primitive) in scene.primitives.iter().enumerate() {
        let Draw::Text {
            node,
            x,
            baseline,
            run,
            color,
            ..
        } = &primitive.draw
        else {
            continue;
        };
        if primitive.opacity == 0 || color & 0xff == 0 || run.text.is_empty() {
            continue;
        }

        let grapheme_boundaries = run
            .text
            .grapheme_indices(true)
            .map(|(offset, _)| offset)
            .chain(std::iter::once(run.text.len()))
            .collect::<Vec<_>>();
        let mut boundaries = run
            .glyphs
            .iter()
            .filter_map(|glyph| usize::try_from(glyph.cluster).ok())
            .filter(|offset| {
                *offset <= run.text.len()
                    && run.text.is_char_boundary(*offset)
                    && grapheme_boundaries.binary_search(offset).is_ok()
            })
            .collect::<Vec<_>>();
        boundaries.push(0);
        boundaries.push(run.text.len());
        boundaries.sort_unstable();
        boundaries.dedup();

        let clusters_descend = run
            .glyphs
            .windows(2)
            .filter(|pair| pair[0].cluster != pair[1].cluster)
            .all(|pair| pair[0].cluster > pair[1].cluster);
        let clusters_ascend = run
            .glyphs
            .windows(2)
            .filter(|pair| pair[0].cluster != pair[1].cluster)
            .all(|pair| pair[0].cluster < pair[1].cluster);
        let rtl = !clusters_ascend && clusters_descend;

        for offsets in boundaries.windows(2) {
            let start = offsets[0];
            let end = offsets[1];
            if start == end {
                continue;
            }
            let text = &run.text[start..end];
            let Some(width) = run.contextual_range_width(start, end) else {
                continue;
            };
            let Some(prefix) = run.contextual_range_width(0, start) else {
                continue;
            };
            let offset = if rtl {
                run.width.saturating_sub(prefix).saturating_sub(width)
            } else {
                prefix
            };
            let rect = Rect::new(
                x.saturating_add(offset),
                baseline.saturating_sub(run.ascent),
                width,
                run.ascent.saturating_add(run.descent),
            )
            .intersect(primitive.clip)
            .intersect(primitive.fixed_clip.unwrap_or(viewport))
            .intersect(viewport);
            if rect.w == 0 || rect.h == 0 {
                continue;
            }

            let next_bytes = text_bytes.saturating_add(text.len());
            if candidates.len() >= MAX_SELECTION_FRAGMENTS || next_bytes > MAX_SELECTION_TEXT_BYTES
            {
                complete = false;
                break 'primitives;
            }
            text_bytes = next_bytes;
            candidates.push(SelectionCandidate {
                node: *node,
                paint_order: primitive_order,
                text: text.to_owned(),
                rect,
                rtl,
            });
        }
    }

    // Paint order is deliberately not clipboard order. Positioned descendants,
    // inline backgrounds and stacking contexts may move paint primitives while
    // the logical DOM order remains unchanged. Node IDs are pre-order arena
    // indices; paint order remains the stable order for pieces of one text node.
    candidates.sort_by_key(|candidate| (candidate.node, candidate.paint_order));

    let mut selection_text = String::new();
    let mut fragments = Vec::with_capacity(candidates.len());
    let mut previous: Option<SelectionCandidate> = None;
    let mut pending_tail = String::new();
    let mut index = 0usize;

    'groups: while index < candidates.len() {
        let node = candidates[index].node;
        let mut end = index + 1;
        while end < candidates.len() && candidates[end].node == node {
            end += 1;
        }
        let style = styles.get(node).cloned().unwrap_or_default();
        let source = document
            .nodes
            .get(node)
            .filter(|node| matches!(node.kind, Kind::Text))
            .map(|node| crate::text::transform_text(&node.text, &style))
            .unwrap_or_else(|| {
                candidates[index..end]
                    .iter()
                    .map(|candidate| candidate.text.as_str())
                    .collect()
            });
        let mut source_cursor = 0usize;

        for candidate in &candidates[index..end] {
            let matched = source
                .get(source_cursor..)
                .and_then(|remaining| remaining.find(&candidate.text))
                .map(|relative| source_cursor + relative);
            let gap = matched
                .and_then(|start| source.get(source_cursor..start))
                .unwrap_or("");
            let separator = logical_separator(
                document,
                styles,
                previous.as_ref(),
                candidate,
                &pending_tail,
                gap,
                style.whitespace,
            );
            pending_tail.clear();

            let projected = selection_text
                .len()
                .saturating_add(separator.len())
                .saturating_add(candidate.text.len());
            if projected > MAX_SELECTION_TEXT_BYTES {
                complete = false;
                break 'groups;
            }
            selection_text.push_str(&separator);
            let logical_start = selection_text.len();
            selection_text.push_str(&candidate.text);
            let logical_end = selection_text.len();
            let (Ok(logical_start), Ok(logical_end)) =
                (u32::try_from(logical_start), u32::try_from(logical_end))
            else {
                complete = false;
                break 'groups;
            };
            fragments.push(SelectionFragment {
                logical_start,
                logical_end,
                x: candidate.rect.x,
                y: candidate.rect.y,
                width: candidate.rect.w,
                height: candidate.rect.h,
                rtl: candidate.rtl,
            });
            source_cursor = matched
                .map(|start| start.saturating_add(candidate.text.len()))
                .unwrap_or(source_cursor);
            previous = Some(candidate.clone());
        }
        pending_tail = source
            .get(source_cursor..)
            .filter(|tail| tail.chars().all(char::is_whitespace))
            .unwrap_or("")
            .to_owned();
        index = end;
    }

    (selection_text, fragments, complete)
}

fn logical_separator(
    document: &Document,
    styles: &[Style],
    previous: Option<&SelectionCandidate>,
    current: &SelectionCandidate,
    pending_tail: &str,
    source_gap: &str,
    whitespace: WhiteSpace,
) -> String {
    let Some(previous) = previous else {
        return String::new();
    };
    let hard_break = intervening_hard_break(document, styles, previous.node, current.node);
    let different_blocks =
        block_owner(document, styles, previous.node) != block_owner(document, styles, current.node);
    if hard_break || different_blocks {
        return "\n".into();
    }
    if previous.text.ends_with(char::is_whitespace) || current.text.starts_with(char::is_whitespace)
    {
        return String::new();
    }

    let gap_is_whitespace = (!pending_tail.is_empty()
        && pending_tail.chars().all(char::is_whitespace))
        || (!source_gap.is_empty() && source_gap.chars().all(char::is_whitespace))
        || intervening_whitespace(document, previous.node, current.node);
    if !gap_is_whitespace {
        return String::new();
    }
    match whitespace {
        WhiteSpace::Pre | WhiteSpace::PreWrap => {
            let exact = format!("{pending_tail}{source_gap}").replace("\r\n", "\n");
            exact.replace('\r', "\n")
        }
        WhiteSpace::PreLine
            if pending_tail.contains('\r')
                || pending_tail.contains('\n')
                || source_gap.contains('\r')
                || source_gap.contains('\n') =>
        {
            "\n".into()
        }
        WhiteSpace::Normal | WhiteSpace::Nowrap | WhiteSpace::PreLine => " ".into(),
    }
}

fn intervening_whitespace(document: &Document, left: NodeId, right: NodeId) -> bool {
    if left >= right {
        return false;
    }
    document.nodes[left.saturating_add(1)..right]
        .iter()
        .any(|node| {
            !node.disabled
                && matches!(node.kind, Kind::Text)
                && !node.text.is_empty()
                && node.text.chars().all(char::is_whitespace)
        })
}

fn intervening_hard_break(
    document: &Document,
    styles: &[Style],
    left: NodeId,
    right: NodeId,
) -> bool {
    if left >= right {
        return false;
    }
    document.nodes[left.saturating_add(1)..right]
        .iter()
        .enumerate()
        .any(|(offset, node)| {
            if node.disabled || !matches!(node.kind, Kind::Element) {
                return false;
            }
            let id = left.saturating_add(1).saturating_add(offset);
            node.tag == "br"
                || styles
                    .get(id)
                    .is_some_and(|style| !matches!(style.display, Display::Inline))
        })
}

fn block_owner(document: &Document, styles: &[Style], node: NodeId) -> Option<NodeId> {
    let mut current = Some(node);
    while let Some(id) = current {
        if styles
            .get(id)
            .is_some_and(|style| !matches!(style.display, Display::Inline))
        {
            return Some(id);
        }
        current = document.nodes.get(id).and_then(|node| node.parent);
    }
    None
}

/// Validate all worker-produced selection geometry before it reaches a GUI
/// hit-test or clipboard path.
pub fn validate_selection_fragments(
    selection_text: &str,
    fragments: &[SelectionFragment],
    width: u32,
    height: u32,
) -> Result<()> {
    if selection_text.len() > MAX_SELECTION_TEXT_BYTES {
        return Err(Error::Budget("selection text"));
    }
    if fragments.len() > MAX_SELECTION_FRAGMENTS {
        return Err(Error::Budget("selection fragments"));
    }
    let max_x = px(i64::from(width));
    let max_y = px(i64::from(height));
    let mut previous_end = 0usize;
    for fragment in fragments {
        let start = usize::try_from(fragment.logical_start)
            .map_err(|_| Error::Invalid("selection range"))?;
        let end =
            usize::try_from(fragment.logical_end).map_err(|_| Error::Invalid("selection range"))?;
        if start < previous_end
            || start >= end
            || end > selection_text.len()
            || !selection_text.is_char_boundary(start)
            || !selection_text.is_char_boundary(end)
            || fragment.x < 0
            || fragment.y < 0
            || fragment.width <= 0
            || fragment.height <= 0
            || fragment.x.saturating_add(fragment.width) > max_x
            || fragment.y.saturating_add(fragment.height) > max_y
        {
            return Err(Error::Invalid("selection geometry"));
        }
        previous_end = end;
    }
    Ok(())
}

/// Handle the `worker-stdio` mode before a frontend initializes its UI runtime.
#[doc(hidden)]
#[cfg(unix)]
pub fn run_worker_stdio() -> std::result::Result<(), Box<dyn std::error::Error>> {
    use crate::worker::FailureStage;
    run_worker_stdio_with(|| {
        crate::sandbox::set_limits().map_err(|_| FailureStage::Limits)?;
        Ok(None)
    })
}

#[doc(hidden)]
#[cfg(not(unix))]
pub fn run_worker_stdio() -> std::result::Result<(), Box<dyn std::error::Error>> {
    Err("no standalone renderer sandbox for this platform".into())
}

#[doc(hidden)]
#[cfg(target_os = "macos")]
pub fn run_macos_gui_worker_stdio() -> std::result::Result<(), Box<dyn std::error::Error>> {
    use crate::worker::FailureStage;
    run_worker_stdio_with(|| {
        crate::macos_renderer::set_limits().map_err(|_| FailureStage::Limits)?;
        let fonts = Fonts::system().map_err(|_| FailureStage::Fonts)?;
        crate::macos_renderer::enter().map_err(|_| FailureStage::Sandbox)?;
        Ok(Some(fonts))
    })
}

#[cfg(windows)]
#[doc(hidden)]
pub fn run_windows_gui_worker_stdio(
    font_bytes: [&'static [u8]; 12],
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    use crate::worker::FailureStage;
    run_worker_stdio_with(|| {
        crate::windows_renderer::verify_sandbox().map_err(|_| FailureStage::Sandbox)?;
        let fonts = Fonts::bundled(font_bytes).map_err(|_| FailureStage::Fonts)?;
        Ok(Some(fonts))
    })
}

fn run_worker_stdio_with(
    prepare: impl FnOnce() -> std::result::Result<Option<Fonts>, crate::worker::FailureStage>,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    use crate::worker::FailureStage;
    let frame = (|| {
        let fonts = prepare()?;
        let mut input = std::io::stdin().lock();
        let mut length = [0u8; 8];
        input
            .read_exact(&mut length)
            .map_err(|_| FailureStage::Input)?;
        let size = u64::from_le_bytes(length);
        if size > MAX_JOB_BYTES {
            return Err(FailureStage::Input);
        }
        let mut data = vec![0; size as usize];
        input
            .read_exact(&mut data)
            .map_err(|_| FailureStage::Input)?;
        drop(input);
        let WorkerJob {
            job,
            compact_surface,
        }: WorkerJob<RenderJob> = serde_json::from_slice(&data).map_err(|_| FailureStage::Input)?;
        let fonts = match fonts {
            Some(fonts) => fonts,
            None => {
                let fonts = Fonts::system_for_text(&job.html).map_err(|_| FailureStage::Fonts)?;
                crate::sandbox::enter().map_err(|_| FailureStage::Sandbox)?;
                fonts
            }
        };
        let (rgba, metadata) = render_job_with_surface(job, Some(fonts), compact_surface)
            .map_err(|_| FailureStage::Render)?;
        let metadata = serde_json::to_vec(&metadata).map_err(|_| FailureStage::Metadata)?;
        if metadata.len() > MAX_TRACE_BYTES {
            return Err(FailureStage::Metadata);
        }
        Ok((rgba, metadata))
    })();
    let mut output = std::io::stdout().lock();
    let (rgba, metadata) = match frame {
        Ok(frame) => frame,
        Err(stage) => {
            output.write_all(&stage.header().to_le_bytes())?;
            output.flush()?;
            return Err(stage.message().into());
        }
    };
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

    fn fragment(
        logical_start: u32,
        logical_end: u32,
        x: Au,
        y: Au,
        width: Au,
        height: Au,
    ) -> SelectionFragment {
        SelectionFragment {
            logical_start,
            logical_end,
            x,
            y,
            width,
            height,
            rtl: false,
        }
    }

    #[test]
    fn constructor_uses_bounded_empty_capabilities() {
        let job = RenderJob::new("<p>Hello</p>", 640, 480);
        assert_eq!(job.width, 640);
        assert_eq!(job.height, 480);
        assert!(job.resources.is_empty());
        assert_eq!(job.scroll, 0);
        assert!(!job.diagnostic_trace);
        assert!(!job.selection_geometry);
        assert_eq!(job.raster_scale, 1.0);
    }

    #[test]
    fn reader_scale_is_bounded_without_shrinking_the_css_viewport() {
        let mut job = RenderJob::new("", 860, 3_200);
        job.selection_geometry = true;
        job.raster_scale = 2.0;
        let (surface, scale) = job.surface(true).unwrap();
        assert_eq!((surface.width, surface.height, scale), (1_720, 6_400, 2.0));
        assert!(job.surface(false).is_err());

        job.width = 4_096;
        let (surface, scale) = job.surface(true).unwrap();
        assert!((1.0..2.0).contains(&scale));
        assert_eq!(surface.width, raster_pixels(4_096, scale));
        assert_eq!(surface.height, raster_pixels(3_200, scale));
        assert!(u64::from(surface.width) * u64::from(surface.height) * 4 <= MAX_SURFACE_BYTES);
        job.width = 320;
        job.height = 3_500;
        job.raster_scale = 3.0;
        assert_eq!(job.surface(true).unwrap().0.height, 8_192);
        job.raster_scale = f32::NAN;
        assert!(job.surface(true).is_err());
    }

    #[test]
    fn selection_geometry_accepts_the_viewport_boundary() {
        let fragments = [fragment(0, 4, px(639), px(479), px(1), px(1))];
        validate_selection_fragments("edge", &fragments, 640, 480).expect("boundary is valid");
    }

    #[test]
    fn selection_geometry_rejects_invalid_worker_output() {
        assert!(validate_selection_fragments(
            "outside",
            &[fragment(0, 7, px(639), px(479), px(2), px(1))],
            640,
            480,
        )
        .is_err());
        assert!(validate_selection_fragments(
            "empty",
            &[fragment(0, 0, px(1), px(1), px(1), px(1))],
            640,
            480,
        )
        .is_err());
        assert!(validate_selection_fragments(
            "negative",
            &[fragment(0, 8, -1, px(1), px(1), px(1))],
            640,
            480,
        )
        .is_err());
        assert!(validate_selection_fragments(
            "short",
            &[fragment(0, 6, px(1), px(1), px(1), px(1))],
            640,
            480,
        )
        .is_err());
        assert!(validate_selection_fragments(
            "é",
            &[fragment(0, 1, px(1), px(1), px(1), px(1))],
            640,
            480,
        )
        .is_err());
        assert!(validate_selection_fragments(
            "overlap",
            &[
                fragment(0, 4, px(1), px(1), px(1), px(1)),
                fragment(3, 7, px(2), px(1), px(1), px(1)),
            ],
            640,
            480,
        )
        .is_err());
    }

    #[test]
    fn selection_geometry_allows_unpainted_logical_separators() {
        let fragments = [
            fragment(0, 4, px(1), px(1), px(1), px(1)),
            fragment(5, 10, px(2), px(1), px(1), px(1)),
        ];
        validate_selection_fragments("left right", &fragments, 640, 480)
            .expect("a logical space does not need its own painted fragment");
    }
}
