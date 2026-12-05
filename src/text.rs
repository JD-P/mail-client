#![forbid(unsafe_code)]
//! Font loading and shaping are unverified adapters, outside the integer kernel.
use crate::{core::*, style::*};
use base64::Engine as _;
use serde::Serialize;
use std::{cell::RefCell, collections::HashMap, ops::Range};
use unicode_segmentation::UnicodeSegmentation;

fn capitalize_words(text: &str) -> String {
    text.split_word_bounds()
        .map(|word| {
            let Some((offset, first)) = word.char_indices().find(|(_, c)| c.is_alphabetic()) else {
                return word.to_string();
            };
            let after = offset + first.len_utf8();
            let mut transformed = String::with_capacity(word.len());
            transformed.push_str(&word[..offset]);
            transformed.extend(first.to_uppercase());
            transformed.push_str(&word[after..]);
            transformed
        })
        .collect()
}

pub(crate) fn transform_text(text: &str, style: &Style) -> String {
    match style.transform.as_str() {
        "uppercase" => text.to_uppercase(),
        "lowercase" => text.to_lowercase(),
        "capitalize" => capitalize_words(text),
        _ => text.to_string(),
    }
}
#[derive(Clone)]
pub struct FontData {
    pub bytes: Vec<u8>,
    pub path: String,
    pub index: u32,
}
pub struct Fonts {
    pub fonts: Vec<FontData>,
    marker_font: usize,
    fallback_fonts: Vec<FallbackFont>,
    shape_cache: RefCell<ShapeCache>,
    metrics_cache: RefCell<HashMap<(usize, Au), (Au, Au, Au)>>,
    x_height_cache: RefCell<HashMap<(usize, Au), Au>>,
}
#[derive(Clone, Copy)]
struct FallbackFont {
    regular: usize,
    bold: usize,
}

const MAX_SHAPE_CACHE_ENTRIES: usize = 4_096;
const MAX_SHAPE_CACHE_GLYPHS: usize = 500_000;
const MAX_CACHED_SHAPE_BYTES: usize = 4_096;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct ShapeKey {
    text: String,
    font: usize,
    size: Au,
    base_rtl: bool,
    resolved_rtl: Option<bool>,
    letter_spacing: Au,
    word_spacing: Au,
    kerning: bool,
    pre_context: String,
    post_context: String,
}

#[derive(Clone)]
struct CachedShape {
    run: Run,
    span_charge: u64,
}

#[derive(Default)]
struct ShapeCache {
    entries: HashMap<ShapeKey, CachedShape>,
    glyphs: usize,
}
#[derive(Clone, Debug, Serialize)]
pub struct Glyph {
    /// Font face used for this glyph. `Run::font` remains the primary face
    /// whose CSS family was selected for the run.
    pub font: usize,
    pub index: u32,
    pub x: Au,
    pub y: Au,
    pub cluster: u32,
}
#[derive(Clone, Debug, Serialize)]
pub struct Run {
    pub font: usize,
    pub size: Au,
    pub glyphs: Vec<Glyph>,
    pub width: Au,
    pub ascent: Au,
    pub descent: Au,
    pub text: String,
}
impl Run {
    pub fn ltr_range_width(&self, start: usize, end: usize) -> Option<Au> {
        if start > end || end > self.text.len() {
            return None;
        }
        if self
            .glyphs
            .windows(2)
            .any(|pair| pair[0].cluster > pair[1].cluster)
        {
            return None;
        }
        let boundary = |offset: usize| {
            if offset == 0 {
                Some(0)
            } else if offset == self.text.len() {
                Some(self.width)
            } else {
                self.glyphs
                    .iter()
                    .filter(|glyph| glyph.cluster as usize == offset)
                    .map(|glyph| glyph.x)
                    .min()
            }
        };
        Some(boundary(end)? - boundary(start)?)
    }

    /// Return the advance occupied by a logical byte range when the shaped
    /// clusters are monotonic. HarfBuzz emits increasing clusters for an LTR
    /// run and decreasing clusters for an RTL run. Keeping the measurement in
    /// the original run preserves contextual Arabic shaping and kerning; an
    /// isolated grapheme can be substantially wider than its joined form.
    pub fn contextual_range_width(&self, start: usize, end: usize) -> Option<Au> {
        if let Some(width) = self.ltr_range_width(start, end) {
            return Some(width);
        }
        if start > end || end > self.text.len() || self.glyphs.is_empty() {
            return None;
        }
        if self
            .glyphs
            .windows(2)
            .any(|pair| pair[0].cluster < pair[1].cluster)
        {
            return None;
        }
        let boundary = |offset: usize| {
            if offset == 0 {
                Some(self.width)
            } else {
                self.glyphs
                    .iter()
                    .filter(|glyph| (glyph.cluster as usize) < offset)
                    .map(|glyph| glyph.x)
                    .min()
            }
        };
        Some(boundary(start)? - boundary(end)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capitalize_uses_typographic_word_boundaries() {
        assert_eq!(
            capitalize_words("alpha gamma-delta (epsilon) 42zeta can't"),
            "Alpha Gamma-Delta (Epsilon) 42Zeta Can't"
        );
    }

    #[test]
    fn contextual_range_width_handles_descending_rtl_clusters() {
        let run = Run {
            font: 0,
            size: 960,
            glyphs: vec![
                Glyph {
                    font: 0,
                    index: 3,
                    x: 0,
                    y: 0,
                    cluster: 4,
                },
                Glyph {
                    font: 0,
                    index: 2,
                    x: 300,
                    y: 0,
                    cluster: 2,
                },
                Glyph {
                    font: 0,
                    index: 1,
                    x: 700,
                    y: 0,
                    cluster: 0,
                },
            ],
            width: 1000,
            ascent: 0,
            descent: 0,
            text: "abcde".into(),
        };
        assert_eq!(run.contextual_range_width(0, 2), Some(300));
        assert_eq!(run.contextual_range_width(2, 4), Some(400));
        assert_eq!(run.contextual_range_width(4, 5), Some(300));
        assert_eq!(run.contextual_range_width(0, 5), Some(1000));
    }
}
// Keep the face order used by the family/style indices in Fonts::id.
fn required_dejavu_faces() -> impl Iterator<Item = (String, &'static str)> {
    [
        ("DejaVuSerif", "dejavu-serif-fonts", "Italic"),
        ("DejaVuSans", "dejavu-sans-fonts", "Oblique"),
        ("DejaVuSansMono", "dejavu-sans-mono-fonts", "Oblique"),
    ]
    .into_iter()
    .flat_map(|(family, rpm_directory, slanted)| {
        [
            format!("{family}.ttf"),
            format!("{family}-Bold.ttf"),
            format!("{family}-{slanted}.ttf"),
            format!("{family}-Bold{slanted}.ttf"),
        ]
        .into_iter()
        .map(move |face| (face, rpm_directory))
    })
}

#[cfg(not(target_os = "macos"))]
fn read_dejavu_face(face: &str, rpm_directory: &str) -> Option<FontData> {
    [
        "truetype/dejavu",
        rpm_directory,
        "dejavu",
        "TTF",
        "truetype",
    ]
    .into_iter()
    .find_map(|directory| {
        let path = format!("/usr/share/fonts/{directory}/{face}");
        let bytes = std::fs::read(&path).ok()?;
        Some(FontData {
            bytes,
            path,
            index: 0,
        })
    })
}

#[cfg(target_os = "macos")]
fn read_dejavu_face(face: &str, _: &str) -> Option<FontData> {
    let path = crate::macos_renderer::font_dir()?.join(face);
    Some(FontData {
        bytes: std::fs::read(&path).ok()?,
        path: path.to_string_lossy().into_owned(),
        index: 0,
    })
}

/// Names of required DejaVu faces the renderer cannot read.
pub fn missing_required_system_fonts() -> Vec<String> {
    required_dejavu_faces()
        .filter_map(|(face, rpm_directory)| {
            read_dejavu_face(&face, rpm_directory)
                .is_none()
                .then_some(face)
        })
        .collect()
}

impl Fonts {
    pub fn system() -> Result<Self> {
        Self::system_with_fallbacks(true, true)
    }

    /// Preload only approved fallback faces that the untrusted source can
    /// require. The worker performs this bounded Unicode scan before entering
    /// its filesystem sandbox; shaping still happens only after the sandbox is
    /// active. Numeric character references are decoded just far enough to
    /// classify their scalar, avoiding large unrelated fallback fonts for
    /// ordinary references such as `&#160;` and `&#x2014;`.
    pub fn system_for_text(text: &str) -> Result<Self> {
        let (needs_arabic, needs_cjk) = fallback_requirements(text);
        Self::system_with_fallbacks(needs_arabic, needs_cjk)
    }

    fn system_with_fallbacks(needs_arabic: bool, needs_cjk: bool) -> Result<Self> {
        let mut fonts = vec![];
        for (face, rpm_directory) in required_dejavu_faces() {
            let font =
                read_dejavu_face(&face, rpm_directory).ok_or_else(|| Error::Resource(face))?;
            fonts.push(font);
        }
        Self::with_faces(fonts, needs_arabic, needs_cjk)
    }

    #[cfg(windows)]
    pub(crate) fn bundled(faces: [&'static [u8]; 12]) -> Result<Self> {
        let fonts = required_dejavu_faces()
            .zip(faces)
            .map(|((name, _), bytes)| FontData {
                bytes: bytes.to_vec(),
                path: format!("builtin:{name}"),
                index: 0,
            })
            .collect();
        Self::with_faces(fonts, false, false)
    }

    fn with_faces(mut fonts: Vec<FontData>, needs_arabic: bool, needs_cjk: bool) -> Result<Self> {
        for (family_no, family) in ["LiberationSans", "LiberationSerif", "LiberationMono"]
            .iter()
            .enumerate()
        {
            for (style_no, suffix) in ["Regular", "Bold", "Italic", "BoldItalic"]
                .iter()
                .enumerate()
            {
                match read_liberation_face(family, suffix) {
                    Some(font) => fonts.push(font),
                    None => {
                        let base = match family_no {
                            0 => 1,
                            1 => 0,
                            _ => 2,
                        };
                        fonts.push(fonts[base * 4 + style_no].clone());
                    }
                }
            }
        }
        let marker_bytes = base64::engine::general_purpose::STANDARD
            .decode(
                include_str!("../assets/mozilla-bullet.ttf.b64")
                    .split_whitespace()
                    .collect::<String>(),
            )
            .map_err(|_| Error::Resource("embedded Mozilla Bullet font".into()))?;
        let marker_font = fonts.len();
        fonts.push(FontData {
            bytes: marker_bytes,
            path: "builtin:Mozilla_Bullet.ttf".into(),
            index: 0,
        });
        let mut fallback_fonts = Vec::new();
        if needs_arabic {
            if let Some(fallback) = add_optional_fallback(
                &mut fonts,
                &[
                    "/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
                    "/usr/share/fonts/noto/NotoSansArabic-Regular.ttf",
                    "/usr/share/fonts/google-noto/NotoSansArabic-Regular.ttf",
                ],
                &[
                    "/usr/share/fonts/truetype/noto/NotoSansArabic-Bold.ttf",
                    "/usr/share/fonts/noto/NotoSansArabic-Bold.ttf",
                    "/usr/share/fonts/google-noto/NotoSansArabic-Bold.ttf",
                ],
                0,
            ) {
                fallback_fonts.push(fallback);
            }
        }
        if needs_cjk {
            if let Some(fallback) = add_optional_fallback(
                &mut fonts,
                &[
                    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
                    "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
                    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
                ],
                &[
                    "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
                    "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Bold.ttc",
                    "/usr/share/fonts/noto-cjk/NotoSansCJK-Bold.ttc",
                ],
                0,
            ) {
                fallback_fonts.push(fallback);
            }
        }
        Ok(Self {
            fonts,
            marker_font,
            fallback_fonts,
            shape_cache: RefCell::new(ShapeCache::default()),
            metrics_cache: RefCell::new(HashMap::new()),
            x_height_cache: RefCell::new(HashMap::new()),
        })
    }
    pub fn id(&self, s: &Style) -> usize {
        let family = match s.font {
            Family::Serif => 0,
            Family::Sans => 1,
            Family::Mono => 2,
            Family::Arial => 3,
            Family::Times => 4,
            Family::Courier => 5,
        };
        family * 4 + if s.italic { 2 } else { 0 } + if s.weight >= 600 { 1 } else { 0 }
    }
    pub fn metrics(&self, s: &Style) -> (Au, Au, Au) {
        self.metrics_for(self.id(s), s)
    }
    pub fn marker_metrics(&self, s: &Style) -> (Au, Au, Au) {
        self.metrics_for(self.marker_font, s)
    }
    fn metrics_for(&self, id: usize, s: &Style) -> (Au, Au, Au) {
        let key = (id, s.font_size);
        if let Some(metrics) = self.metrics_cache.borrow().get(&key) {
            return *metrics;
        }
        let face = rustybuzz::Face::from_slice(&self.fonts[id].bytes, 0).unwrap();
        let u = face.units_per_em() as i64;
        let scale = |v: i64| ((v as i128 * s.font_size as i128 + u as i128 / 2) / u as i128) as Au;
        let a = ((scale(face.ascender() as i64) + PX - 1) / PX) * PX;
        let d = ((scale(-(face.descender() as i64)) + PX - 1) / PX) * PX;
        let gap = scale(face.line_gap() as i64);
        let h = ((a + d + gap + PX - 1) / PX) * PX;
        let metrics = (a, d, h);
        if self.metrics_cache.borrow().len() < 1_024 {
            self.metrics_cache.borrow_mut().insert(key, metrics);
        }
        metrics
    }
    pub fn x_height(&self, s: &Style) -> Au {
        let id = self.id(s);
        let key = (id, s.font_size);
        if let Some(height) = self.x_height_cache.borrow().get(&key) {
            return *height;
        }
        let face = rustybuzz::Face::from_slice(&self.fonts[id].bytes, 0).unwrap();
        let parsed = face.as_ref();
        let units = parsed.units_per_em() as i64;
        let height = parsed
            .x_height()
            .or_else(|| {
                parsed
                    .glyph_index('x')
                    .and_then(|glyph| parsed.glyph_bounding_box(glyph))
                    .map(|bounds| bounds.y_max)
            })
            .unwrap_or((units / 2) as i16) as i64;
        let scaled =
            ((height as i128 * s.font_size as i128 + units as i128 / 2) / units as i128) as Au;
        let height = ((scaled + PX / 2) / PX) * PX;
        if self.x_height_cache.borrow().len() < 1_024 {
            self.x_height_cache.borrow_mut().insert(key, height);
        }
        height
    }
    pub fn shape(&self, text: &str, s: &Style, budget: &mut Budget) -> Result<Run> {
        self.shape_with_font(text, s, self.id(s), None, None, budget)
    }
    pub fn shape_marker(&self, text: &str, s: &Style, budget: &mut Budget) -> Result<Run> {
        self.shape_with_font(text, s, self.marker_font, None, None, budget)
    }
    pub fn shape_resolved(
        &self,
        text: &str,
        s: &Style,
        rtl: bool,
        budget: &mut Budget,
    ) -> Result<Run> {
        self.shape_with_font(text, s, self.id(s), Some(rtl), None, budget)
    }
    pub fn shape_resolved_with_context(
        &self,
        text: &str,
        pre_context: &str,
        post_context: &str,
        s: &Style,
        rtl: bool,
        budget: &mut Budget,
    ) -> Result<Run> {
        self.shape_with_font(
            text,
            s,
            self.id(s),
            Some(rtl),
            Some((pre_context, post_context)),
            budget,
        )
    }
    fn shape_with_font(
        &self,
        text: &str,
        s: &Style,
        id: usize,
        resolved_rtl: Option<bool>,
        context: Option<(&str, &str)>,
        budget: &mut Budget,
    ) -> Result<Run> {
        budget.charge(text.len() as u64 + 1)?;
        let text = transform_text(text, s);
        let (pre_context, post_context) = context.unwrap_or(("", ""));
        let cacheable = text
            .len()
            .saturating_add(pre_context.len())
            .saturating_add(post_context.len())
            <= MAX_CACHED_SHAPE_BYTES;
        let cache_key = cacheable.then(|| ShapeKey {
            text: text.clone(),
            font: id,
            size: s.font_size,
            base_rtl: s.direction_rtl,
            resolved_rtl,
            letter_spacing: s.letter_spacing,
            word_spacing: s.word_spacing,
            kerning: s.kerning,
            pre_context: pre_context.into(),
            post_context: post_context.into(),
        });
        if let Some(cached) = cache_key
            .as_ref()
            .and_then(|key| self.shape_cache.borrow().entries.get(key).cloned())
        {
            budget.charge(cached.span_charge)?;
            return Ok(cached.run);
        }
        let candidate_ids = self.fallback_candidates(id, s);
        let candidate_faces: Vec<_> = candidate_ids
            .iter()
            .map(|candidate| {
                let font = &self.fonts[*candidate];
                rustybuzz::Face::from_slice(&font.bytes, font.index)
                    .map(|face| (*candidate, face))
                    .ok_or(Error::Invalid("system font"))
            })
            .collect::<Result<_>>()?;
        let directional_runs = if let Some(rtl) = resolved_rtl {
            vec![(0..text.len(), rtl)]
        } else {
            let bidi = unicode_bidi::BidiInfo::new(
                &text,
                Some(if s.direction_rtl {
                    unicode_bidi::Level::rtl()
                } else {
                    unicode_bidi::Level::ltr()
                }),
            );
            let mut runs = Vec::new();
            for para in &bidi.paragraphs {
                let (_, visual) = bidi.visual_runs(para, para.range.clone());
                runs.extend(visual.into_iter().map(|range| {
                    let rtl = bidi.levels[range.start].is_rtl();
                    (range, rtl)
                }));
            }
            runs
        };
        let mut glyphs = vec![];
        let mut pen = 0i64;
        let mut span_charge = 0u64;
        let (mut ascent, mut descent, _) = self.metrics_for(id, s);
        for (range, rtl) in directional_runs {
            let mut spans = font_spans(&text, range, &candidate_faces);
            if spans.len() > 4096 {
                return Err(Error::Budget("font fallback spans"));
            }
            budget.charge(spans.len() as u64)?;
            span_charge = span_charge.saturating_add(spans.len() as u64);
            // HarfBuzz emits an RTL segment in visual order, but independently
            // shaped font segments are still discovered in logical order.
            // Visit those segments from logical end to start so their global
            // positions remain visual-left-to-right like an unsplit RTL run.
            if rtl {
                spans.reverse();
            }
            for (range, font_id) in spans {
                let font = &self.fonts[font_id];
                let face = rustybuzz::Face::from_slice(&font.bytes, font.index)
                    .ok_or(Error::Invalid("system font"))?;
                let upem = face.units_per_em() as i64;
                let mut buffer = rustybuzz::UnicodeBuffer::new();
                buffer.push_str(&text[range.clone()]);
                buffer.set_direction(if rtl {
                    rustybuzz::Direction::RightToLeft
                } else {
                    rustybuzz::Direction::LeftToRight
                });
                buffer.guess_segment_properties();
                // Context across a CSS emergency line break is needed to retain
                // Arabic and Syriac joining forms. Applying it to Latin text,
                // however, also retains kerning across the artificial boundary;
                // Gecko disables that cross-line kerning when it decides which
                // grapheme fits. Restrict context to the cursive scripts it is
                // intended to preserve.
                if matches!(
                    buffer.script(),
                    rustybuzz::script::ARABIC | rustybuzz::script::SYRIAC
                ) {
                    if context.is_some() {
                        buffer.set_pre_context(pre_context);
                        buffer.set_post_context(post_context);
                    }
                }
                // CSS letter-spacing must not break cursive connections.
                // Gecko therefore leaves Arabic and Syriac glyph advances
                // untouched rather than inserting spacing between the
                // connected glyphs in a shaped run.
                let letter_spacing = if matches!(
                    buffer.script(),
                    rustybuzz::script::ARABIC | rustybuzz::script::SYRIAC
                ) {
                    0
                } else {
                    s.letter_spacing
                };
                let no_kern = "kern=0".parse::<rustybuzz::Feature>().unwrap();
                let features = if s.kerning { vec![] } else { vec![no_kern] };
                let shaped = rustybuzz::shape(&face, &features, buffer);
                let (font_ascent, font_descent, _) = self.metrics_for(font_id, s);
                ascent = ascent.max(font_ascent);
                descent = descent.max(font_descent);
                for (info, pos) in shaped.glyph_infos().iter().zip(shaped.glyph_positions()) {
                    let scale = |n: i32| {
                        ((n as i128 * s.font_size as i128
                            + if n >= 0 {
                                upem as i128 / 2
                            } else {
                                -upem as i128 / 2
                            })
                            / upem as i128) as Au
                    };
                    glyphs.push(Glyph {
                        font: font_id,
                        index: info.glyph_id,
                        // In an RTL run CSS letter spacing occupies the visual
                        // leading (left) side of each character. Keep the same
                        // advance and range width, but shift the glyph origin by
                        // that spacing; otherwise a negatively spaced Hebrew run
                        // is rasterized one pixel to the right of Gecko.
                        x: pen + scale(pos.x_offset) + if rtl { letter_spacing } else { 0 },
                        y: -scale(pos.y_offset),
                        cluster: info.cluster + range.start as u32,
                    });
                    let word_spacing = (text.as_bytes().get(range.start + info.cluster as usize)
                        == Some(&b' '))
                    .then_some(s.word_spacing)
                    .unwrap_or(0);
                    pen = checked_add(pen, scale(pos.x_advance) + letter_spacing + word_spacing)?;
                }
            }
        }
        let run = Run {
            font: id,
            size: s.font_size,
            glyphs,
            width: pen,
            ascent,
            descent,
            text,
        };
        if let Some(key) = cache_key {
            let mut cache = self.shape_cache.borrow_mut();
            if cache.entries.len() < MAX_SHAPE_CACHE_ENTRIES
                && cache.glyphs.saturating_add(run.glyphs.len()) <= MAX_SHAPE_CACHE_GLYPHS
            {
                cache.glyphs += run.glyphs.len();
                cache.entries.insert(
                    key,
                    CachedShape {
                        run: run.clone(),
                        span_charge,
                    },
                );
            }
        }
        Ok(run)
    }

    fn fallback_candidates(&self, primary: usize, style: &Style) -> Vec<usize> {
        if primary == self.marker_font {
            return vec![primary];
        }
        let variant = if primary < 24 {
            primary % 4
        } else {
            usize::from(style.italic) * 2 + usize::from(style.weight >= 600)
        };
        let family = primary / 4;
        let matching_dejavu = match family {
            0 | 4 => variant,
            2 | 5 => 8 + variant,
            _ => 4 + variant,
        };
        let mut candidates = Vec::with_capacity(8);
        for candidate in [primary, matching_dejavu, 4 + variant, variant, 8 + variant] {
            if candidate < self.fonts.len() && !candidates.contains(&candidate) {
                candidates.push(candidate);
            }
        }
        for fallback in &self.fallback_fonts {
            let candidate = if style.weight >= 600 {
                fallback.bold
            } else {
                fallback.regular
            };
            if !candidates.contains(&candidate) {
                candidates.push(candidate);
            }
        }
        candidates
    }
}

#[cfg(not(windows))]
fn read_liberation_face(family: &str, suffix: &str) -> Option<FontData> {
    let a = format!("/usr/share/fonts/truetype/liberation2/{family}-{suffix}.ttf");
    let b = format!("/usr/share/fonts/truetype/liberation/{family}-{suffix}.ttf");
    let path = if std::path::Path::new(&a).is_file() {
        a
    } else {
        b
    };
    Some(FontData {
        bytes: std::fs::read(&path).ok()?,
        path,
        index: 0,
    })
}

#[cfg(windows)]
fn read_liberation_face(_: &str, _: &str) -> Option<FontData> {
    None
}

fn optional_font(paths: &[&str], index: u32) -> Option<FontData> {
    paths.iter().find_map(|path| {
        std::fs::read(path).ok().map(|bytes| FontData {
            bytes,
            path: (*path).into(),
            index,
        })
    })
}

fn add_optional_fallback(
    fonts: &mut Vec<FontData>,
    regular_paths: &[&str],
    bold_paths: &[&str],
    index: u32,
) -> Option<FallbackFont> {
    let regular = optional_font(regular_paths, index)?;
    let regular_id = fonts.len();
    fonts.push(regular);
    let bold_id = if let Some(bold) = optional_font(bold_paths, index) {
        let id = fonts.len();
        fonts.push(bold);
        id
    } else {
        regular_id
    };
    Some(FallbackFont {
        regular: regular_id,
        bold: bold_id,
    })
}

fn character_needs_glyph(character: char) -> bool {
    !character.is_control()
        && !matches!(
            character,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{E0100}'..='\u{E01EF}'
        )
}

fn is_arabic_character(character: char) -> bool {
    matches!(
        character,
        '\u{0600}'..='\u{06FF}'
            | '\u{0750}'..='\u{077F}'
            | '\u{0870}'..='\u{089F}'
            | '\u{08A0}'..='\u{08FF}'
            | '\u{FB50}'..='\u{FDFF}'
            | '\u{FE70}'..='\u{FEFF}'
            | '\u{1EE00}'..='\u{1EEFF}'
    )
}

fn is_cjk_character(character: char) -> bool {
    matches!(
        character,
        '\u{2E80}'..='\u{312F}'
            | '\u{3130}'..='\u{318F}'
            | '\u{31A0}'..='\u{31FF}'
            | '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}'
            | '\u{AC00}'..='\u{D7AF}'
            | '\u{F900}'..='\u{FAFF}'
            | '\u{20000}'..='\u{323AF}'
    )
}

/// Determine which optional script fonts the raw HTML can require without
/// running the HTML parser outside the renderer sandbox. This is deliberately
/// narrower than a general entity decoder: HTML named references do not
/// produce Arabic or CJK scalars, so only numeric references affect this
/// decision.
///
/// The worker input is already bounded, and the numeric-reference pass advances
/// over every byte at most once, keeping the complete check linear. A missing
/// semicolon is accepted because HTML numeric references permit it in text.
/// Values outside Unicode's scalar range do not select a fallback; the HTML
/// parser will replace those values with U+FFFD.
fn fallback_requirements(text: &str) -> (bool, bool) {
    let mut needs_arabic = false;
    let mut needs_cjk = false;
    for character in text.chars() {
        needs_arabic |= is_arabic_character(character);
        needs_cjk |= is_cjk_character(character);
        if needs_arabic && needs_cjk {
            return (true, true);
        }
    }

    let bytes = text.as_bytes();
    let mut offset = 0usize;
    while offset + 2 < bytes.len() {
        if bytes[offset] != b'&' || bytes[offset + 1] != b'#' {
            offset += 1;
            continue;
        }

        let mut cursor = offset + 2;
        let radix = if matches!(bytes.get(cursor), Some(b'x' | b'X')) {
            cursor += 1;
            16u32
        } else {
            10u32
        };
        let digits_start = cursor;
        let mut value = 0u32;
        while let Some(&byte) = bytes.get(cursor) {
            let digit = match byte {
                b'0'..=b'9' => (byte - b'0') as u32,
                b'a'..=b'f' if radix == 16 => (byte - b'a' + 10) as u32,
                b'A'..=b'F' if radix == 16 => (byte - b'A' + 10) as u32,
                _ => break,
            };
            value = value.saturating_mul(radix).saturating_add(digit);
            cursor += 1;
        }
        if cursor == digits_start {
            offset += 1;
            continue;
        }

        if let Some(character) = char::from_u32(value) {
            needs_arabic |= is_arabic_character(character);
            needs_cjk |= is_cjk_character(character);
            if needs_arabic && needs_cjk {
                return (true, true);
            }
        }
        offset = cursor + usize::from(bytes.get(cursor) == Some(&b';'));
    }
    (needs_arabic, needs_cjk)
}

fn font_spans(
    text: &str,
    range: Range<usize>,
    candidates: &[(usize, rustybuzz::Face<'_>)],
) -> Vec<(Range<usize>, usize)> {
    let primary = candidates[0].0;
    let mut spans: Vec<(Range<usize>, usize)> = Vec::new();
    for (offset, grapheme) in text[range.clone()].grapheme_indices(true) {
        let start = range.start + offset;
        let end = start + grapheme.len();
        let font = candidates
            .iter()
            .find(|(_, face)| {
                grapheme
                    .chars()
                    .filter(|character| character_needs_glyph(*character))
                    .all(|character| face.glyph_index(character).is_some())
            })
            .map(|(font, _)| *font)
            .unwrap_or(primary);
        if let Some((previous_range, previous_font)) = spans.last_mut() {
            if *previous_font == font && previous_range.end == start {
                previous_range.end = end;
                continue;
            }
        }
        spans.push((start..end, font));
    }
    if spans.is_empty() {
        spans.push((range, primary));
    }
    spans
}

#[cfg(test)]
mod fallback_tests {
    use super::*;

    #[test]
    fn mixed_scripts_use_real_fallback_glyphs() {
        let fonts = Fonts::system().unwrap();
        let mut style = Style::default();
        style.font = Family::Arial;
        let mut budget = Budget::new(100_000);
        let run = fonts
            .shape("Latin العربية 日本語", &style, &mut budget)
            .unwrap();
        assert!(run.glyphs.iter().all(|glyph| glyph.index != 0));
        assert!(run.glyphs.iter().any(|glyph| glyph.font != run.font));
    }

    #[test]
    fn rtl_fallback_keeps_descending_logical_clusters() {
        let fonts = Fonts::system().unwrap();
        let mut style = Style::default();
        style.font = Family::Times;
        style.direction_rtl = true;
        let mut budget = Budget::new(100_000);
        let run = fonts
            .shape_resolved("حبّي،", &style, true, &mut budget)
            .unwrap();
        assert!(run.glyphs.iter().all(|glyph| glyph.index != 0));
        assert!(run
            .glyphs
            .windows(2)
            .filter(|pair| pair[0].cluster != pair[1].cluster)
            .all(|pair| pair[0].cluster > pair[1].cluster));
    }

    #[test]
    fn preloading_detects_literal_scripts_and_encoded_scalars() {
        assert!(is_arabic_character('ح'));
        assert!(is_cjk_character('秋'));
        assert!(!is_cjk_character('A'));
        assert_eq!(fallback_requirements("plain ASCII"), (false, false));
        assert_eq!(
            fallback_requirements("&amp; &#39; &#160; &#169; &#8212; &#x2026;"),
            (false, false)
        );
        assert_eq!(fallback_requirements("&#x79cb;"), (false, true));
        assert_eq!(fallback_requirements("&#31179"), (false, true));
        assert_eq!(fallback_requirements("&#x62D;"), (true, false));
        assert_eq!(fallback_requirements("&#1581"), (true, false));
        assert_eq!(fallback_requirements("ح and 秋"), (true, true));
        assert_eq!(
            fallback_requirements("&#; &#x; &#xyz; &#xD800; &#x110000;"),
            (false, false)
        );
        assert_eq!(
            Fonts::system_for_text("plain ASCII")
                .unwrap()
                .fallback_fonts
                .len(),
            0
        );
        assert_eq!(
            Fonts::system_for_text("&#169;")
                .unwrap()
                .fallback_fonts
                .len(),
            0
        );
        let cjk = Fonts::system_for_text("&#x79cb;").unwrap();
        assert!(cjk.fonts.iter().any(|font| font.path.contains("CJK")));
        assert!(!cjk.fonts.iter().any(|font| font.path.contains("Arabic")));
        let arabic = Fonts::system_for_text("&#x62D;").unwrap();
        assert!(arabic.fonts.iter().any(|font| font.path.contains("Arabic")));
        assert!(!arabic.fonts.iter().any(|font| font.path.contains("CJK")));
    }

    #[test]
    fn alternating_script_fallback_spans_are_bounded() {
        let fonts = Fonts::system().unwrap();
        let style = Style::default();
        let text = "A秋".repeat(4097);
        let mut budget = Budget::new(100_000);
        assert!(matches!(
            fonts.shape(&text, &style, &mut budget),
            Err(Error::Budget("font fallback spans"))
        ));
    }

    #[test]
    fn shaping_cache_preserves_results_and_style_inputs() {
        let fonts = Fonts::system_for_text("ordinary text").unwrap();
        let mut style = Style::default();
        style.font = Family::Sans;
        let mut first_budget = Budget::new(100_000);
        let first = fonts
            .shape("ordinary text", &style, &mut first_budget)
            .unwrap();
        let first_charge = 100_000 - first_budget.remaining();

        let mut cached_budget = Budget::new(100_000);
        let cached = fonts
            .shape("ordinary text", &style, &mut cached_budget)
            .unwrap();
        assert_eq!(cached.width, first.width);
        assert_eq!(cached.glyphs.len(), first.glyphs.len());
        assert_eq!(100_000 - cached_budget.remaining(), first_charge);
        assert_eq!(fonts.shape_cache.borrow().entries.len(), 1);

        style.letter_spacing = PX;
        let spaced = fonts
            .shape("ordinary text", &style, &mut cached_budget)
            .unwrap();
        assert!(spaced.width > cached.width);
        assert_eq!(fonts.shape_cache.borrow().entries.len(), 2);
    }
}
