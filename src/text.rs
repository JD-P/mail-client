#![forbid(unsafe_code)]
//! Font loading and shaping are unverified adapters, outside the integer kernel.
use crate::{core::*, style::*};
use base64::Engine as _;
use serde::Serialize;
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
#[derive(Clone)]
pub struct FontData {
    pub bytes: Vec<u8>,
    pub path: String,
    pub index: u32,
}
pub struct Fonts {
    pub fonts: Vec<FontData>,
    marker_font: usize,
}
#[derive(Clone, Debug, Serialize)]
pub struct Glyph {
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
                    index: 3,
                    x: 0,
                    y: 0,
                    cluster: 4,
                },
                Glyph {
                    index: 2,
                    x: 300,
                    y: 0,
                    cluster: 2,
                },
                Glyph {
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
impl Fonts {
    pub fn system() -> Result<Self> {
        let mut fonts = vec![];
        for family in ["DejaVuSerif", "DejaVuSans", "DejaVuSansMono"] {
            for suffix in ["", "-Bold", "-Italic", "-BoldItalic"] {
                let suffix = if family != "DejaVuSerif" {
                    suffix.replace("Italic", "Oblique")
                } else {
                    suffix.into()
                };
                let path = format!("/usr/share/fonts/truetype/dejavu/{family}{suffix}.ttf");
                let bytes = std::fs::read(&path).map_err(|_| Error::Resource(path.clone()))?;
                fonts.push(FontData {
                    bytes,
                    path,
                    index: 0,
                });
            }
        }
        for (family_no, family) in ["LiberationSans", "LiberationSerif", "LiberationMono"]
            .iter()
            .enumerate()
        {
            for (style_no, suffix) in ["Regular", "Bold", "Italic", "BoldItalic"]
                .iter()
                .enumerate()
            {
                let a = format!("/usr/share/fonts/truetype/liberation2/{family}-{suffix}.ttf");
                let b = format!("/usr/share/fonts/truetype/liberation/{family}-{suffix}.ttf");
                let path = if std::path::Path::new(&a).is_file() {
                    a
                } else {
                    b
                };
                match std::fs::read(&path) {
                    Ok(bytes) => fonts.push(FontData {
                        bytes,
                        path,
                        index: 0,
                    }),
                    Err(_) => {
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
        Ok(Self { fonts, marker_font })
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
        let face = rustybuzz::Face::from_slice(&self.fonts[id].bytes, 0).unwrap();
        let u = face.units_per_em() as i64;
        let scale = |v: i64| ((v as i128 * s.font_size as i128 + u as i128 / 2) / u as i128) as Au;
        let a = ((scale(face.ascender() as i64) + PX - 1) / PX) * PX;
        let d = ((scale(-(face.descender() as i64)) + PX - 1) / PX) * PX;
        let gap = scale(face.line_gap() as i64);
        let h = ((a + d + gap + PX - 1) / PX) * PX;
        (a, d, h)
    }
    pub fn x_height(&self, s: &Style) -> Au {
        let face = rustybuzz::Face::from_slice(&self.fonts[self.id(s)].bytes, 0).unwrap();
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
        ((scaled + PX / 2) / PX) * PX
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
        let face = rustybuzz::Face::from_slice(&self.fonts[id].bytes, self.fonts[id].index)
            .ok_or(Error::Invalid("system font"))?;
        let text = match s.transform.as_str() {
            "uppercase" => text.to_uppercase(),
            "lowercase" => text.to_lowercase(),
            "capitalize" => capitalize_words(text),
            _ => text.to_string(),
        };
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
        let upem = face.units_per_em() as i64;
        for (range, rtl) in directional_runs {
            let mut buffer = rustybuzz::UnicodeBuffer::new();
            buffer.push_str(&text[range.clone()]);
            buffer.set_direction(if rtl {
                rustybuzz::Direction::RightToLeft
            } else {
                rustybuzz::Direction::LeftToRight
            });
            buffer.guess_segment_properties();
            // Context across a CSS emergency line break is needed to retain
            // Arabic and Syriac joining forms.  Applying it to Latin text,
            // however, also retains kerning across the artificial boundary;
            // Gecko disables that cross-line kerning when it decides which
            // grapheme fits.  Restrict context to the cursive scripts it is
            // intended to preserve.
            if matches!(
                buffer.script(),
                rustybuzz::script::ARABIC | rustybuzz::script::SYRIAC
            ) {
                if let Some((pre_context, post_context)) = context {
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
        let (ascent, descent, _) = self.metrics_for(id, s);
        Ok(Run {
            font: id,
            size: s.font_size,
            glyphs,
            width: pen,
            ascent,
            descent,
            text,
        })
    }
}
