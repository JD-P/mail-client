#![forbid(unsafe_code)]
//! Bounded layout over an indexed document. Fixed-point geometry is kept out of
//! the native renderer. Dependency shaping and decoding are explicit adapters.
use crate::{core::*, dom::*, style::*, text::*};
use serde::{Deserialize, Serialize};
use unicode_segmentation::UnicodeSegmentation;

fn prohibited_soft_line_start(character: char) -> bool {
    matches!(
        character,
        '-' | '\u{2010}'
            | '\u{2011}'
            | '\u{2012}'
            | '\u{2013}'
            | '\u{2014}'
            | '.'
            | ','
            | ';'
            | ':'
            | '!'
            | '?'
            | '%'
            | ')'
            | ']'
            | '}'
            | '\u{00bb}'
            | '\u{2019}'
            | '\u{201d}'
    )
}

fn strong_bidi_direction(character: char) -> Option<bool> {
    match unicode_bidi::bidi_class(character) {
        unicode_bidi::BidiClass::L => Some(false),
        unicode_bidi::BidiClass::R | unicode_bidi::BidiClass::AL => Some(true),
        _ => None,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImageResource {
    pub key: String,
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

struct InkIntercepts {
    band_min: f32,
    band_max: f32,
    current: (f32, f32),
    start: (f32, f32),
    bounds: Option<(f32, f32)>,
}

impl InkIntercepts {
    fn new(band_min: f32, band_max: f32) -> Self {
        Self {
            band_min,
            band_max,
            current: (0.0, 0.0),
            start: (0.0, 0.0),
            bounds: None,
        }
    }

    fn include(&mut self, x: f32) {
        self.bounds = Some(match self.bounds {
            Some((min, max)) => (min.min(x), max.max(x)),
            None => (x, x),
        });
    }

    fn line(&mut self, to: (f32, f32)) {
        let from = self.current;
        if (self.band_min..=self.band_max).contains(&from.1) {
            self.include(from.0);
        }
        if (self.band_min..=self.band_max).contains(&to.1) {
            self.include(to.0);
        }
        let dy = to.1 - from.1;
        if dy != 0.0 {
            for y in [self.band_min, self.band_max] {
                let amount = (y - from.1) / dy;
                if (0.0..=1.0).contains(&amount) {
                    self.include(from.0 + (to.0 - from.0) * amount);
                }
            }
        }
        self.current = to;
    }

    fn quadratic(&mut self, control: (f32, f32), to: (f32, f32)) {
        let from = self.current;
        for step in 1..=32 {
            let t = step as f32 / 32.0;
            let inverse = 1.0 - t;
            self.line((
                inverse * inverse * from.0 + 2.0 * inverse * t * control.0 + t * t * to.0,
                inverse * inverse * from.1 + 2.0 * inverse * t * control.1 + t * t * to.1,
            ));
        }
    }

    fn cubic(&mut self, first: (f32, f32), second: (f32, f32), to: (f32, f32)) {
        let from = self.current;
        for step in 1..=32 {
            let t = step as f32 / 32.0;
            let inverse = 1.0 - t;
            self.line((
                inverse.powi(3) * from.0
                    + 3.0 * inverse * inverse * t * first.0
                    + 3.0 * inverse * t * t * second.0
                    + t.powi(3) * to.0,
                inverse.powi(3) * from.1
                    + 3.0 * inverse * inverse * t * first.1
                    + 3.0 * inverse * t * t * second.1
                    + t.powi(3) * to.1,
            ));
        }
    }
}

impl rustybuzz::ttf_parser::OutlineBuilder for InkIntercepts {
    fn move_to(&mut self, x: f32, y: f32) {
        self.current = (x, y);
        self.start = (x, y);
    }

    fn line_to(&mut self, x: f32, y: f32) {
        self.line((x, y));
    }

    fn quad_to(&mut self, x1: f32, y1: f32, x: f32, y: f32) {
        self.quadratic((x1, y1), (x, y));
    }

    fn curve_to(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) {
        self.cubic((x1, y1), (x2, y2), (x, y));
    }

    fn close(&mut self) {
        self.line(self.start);
    }
}
#[derive(Clone, Debug, Serialize)]
pub enum Draw {
    BeginOpacity {
        opacity: u16,
    },
    EndOpacity,
    Rect {
        rect: Rect,
        color: u32,
        radius: [Au; 4],
    },
    Decoration {
        rect: Rect,
        color: u32,
        adjust_half_pixel_edges: bool,
        adjust_left_half_pixel_edge: bool,
        snap_skip_ink_start: bool,
        snap_skip_ink_end: bool,
    },
    DiscMarker {
        rect: Rect,
        color: u32,
        rtl: bool,
    },
    Text {
        node: NodeId,
        x: Au,
        baseline: Au,
        run: Run,
        color: u32,
    },
    Image {
        #[serde(skip)]
        node: NodeId,
        rect: Rect,
        resource: usize,
        intrinsic_auto_width: bool,
        intrinsic_auto_height: bool,
        object_fit_fill: bool,
        rtl: bool,
    },
    TiledImage {
        rect: Rect,
        resource: usize,
        tile: (Au, Au),
    },
    Gradient {
        rect: Rect,
        gradient: LinearGradient,
        color: u32,
        repeat_x: bool,
        repeat_y: bool,
    },
    Border {
        rect: Rect,
        widths: [Au; 4],
        colors: [u32; 4],
        styles: [String; 4],
        radius: [Au; 4],
    },
}
#[derive(Clone, Debug, Serialize)]
pub struct Primitive {
    pub clip: Rect,
    pub fixed_clip: Option<Rect>,
    pub clip_radius: [Au; 4],
    pub opacity: u16,
    pub draw: Draw,
}
#[derive(Clone, Debug, Serialize)]
pub struct LayoutBox {
    pub node: NodeId,
    pub border: Rect,
    pub content: Rect,
    pub baseline: Au,
}
#[derive(Clone, Debug, Serialize)]
pub struct LineBox {
    pub parent: NodeId,
    pub rect: Rect,
    pub baseline: Au,
}
#[derive(Clone, Debug, Serialize)]
pub struct Link {
    pub node: NodeId,
    pub target: String,
    pub rectangles: Vec<Rect>,
}
#[derive(Clone, Debug, Serialize)]
pub struct AccessibleNode {
    pub node: NodeId,
    pub role: String,
    pub name: String,
    pub lang: Option<String>,
    pub description: String,
    pub hidden: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct Scene {
    pub width: Au,
    pub height: Au,
    pub primitives: Vec<Primitive>,
    pub boxes: Vec<Option<LayoutBox>>,
    pub lines: Vec<LineBox>,
    pub links: Vec<Link>,
    pub accessible: Vec<AccessibleNode>,
    pub readable_text: String,
    pub work_remaining: u64,
}
#[derive(Clone)]
enum Item {
    Text {
        node: NodeId,
        text: String,
        space: bool,
    },
    Break(NodeId),
    Opportunity(NodeId),
    Box(NodeId),
    Block(NodeId),
}

enum ResolvedItem {
    Text { node: NodeId, run: Run, space: bool },
    Break,
    Opportunity,
    Box(NodeId),
    Block(NodeId),
}
#[derive(Clone)]
enum Placed {
    Text {
        node: NodeId,
        run: Run,
        x: Au,
        level: unicode_bidi::Level,
    },
    Box {
        id: NodeId,
        first: usize,
        last: usize,
        lines: (usize, usize),
        x: Au,
        rect: Rect,
        margins: Edges<Au>,
        advance: Au,
        level: unicode_bidi::Level,
    },
}
#[derive(Clone)]
struct Cell {
    id: NodeId,
    row: usize,
    col: usize,
    rs: usize,
    cs: usize,
    // Consecutive non-cell children of a table row are wrapped by one
    // anonymous table cell.  They therefore share a track and stack as block
    // children rather than becoming separate columns.
    anonymous_group: Option<usize>,
}
#[derive(Clone)]
struct Grid {
    rows: Vec<NodeId>,
    captions: Vec<NodeId>,
    cells: Vec<Cell>,
    cols: usize,
}
#[derive(Clone, Copy, Default)]
struct SharedEdge {
    border: Border,
    source: u8,
}
impl SharedEdge {
    fn offer(&mut self, border: Border, source: u8) {
        let rank = |b: Border, source: u8| {
            let style = match b.style {
                BorderStyle::Hidden => 10,
                BorderStyle::Double => 9,
                BorderStyle::Solid => 8,
                BorderStyle::Dashed => 7,
                BorderStyle::Dotted => 6,
                BorderStyle::Ridge => 5,
                BorderStyle::Outset => 4,
                BorderStyle::Groove => 3,
                BorderStyle::Inset => 2,
                BorderStyle::None => 0,
            };
            (
                b.style == BorderStyle::Hidden,
                if style == 0 { 0 } else { b.width },
                style,
                source,
            )
        };
        if rank(border, source) > rank(self.border, self.source) {
            *self = Self { border, source };
        }
    }
    fn width(self) -> Au {
        if matches!(self.border.style, BorderStyle::None | BorderStyle::Hidden) {
            0
        } else {
            self.border.width
        }
    }
}
struct CollapsedGrid {
    horizontal: Vec<SharedEdge>,
    vertical: Vec<SharedEdge>,
    outer: Edges<Au>,
}
#[derive(Clone, Copy)]
struct Floating {
    rect: Rect,
    side: Float,
}
pub struct Engine<'a> {
    pub doc: &'a Document,
    pub styles: &'a [Style],
    pub fonts: &'a Fonts,
    pub images: &'a [ImageResource],
    pub limits: &'a Limits,
    pub budget: &'a mut Budget,
    pub scene: Scene,
    root_font: Au,
    fixed_clip: Option<Rect>,
    inherited_floats: Vec<Floating>,
    intrinsic: Vec<Option<(Au, Au)>>,
    natural_outer_height: Vec<Option<Au>>,
    foreground_start: Vec<Option<usize>>,
    glyphs: usize,
    collapsed: Vec<Option<Edges<Border>>>,
}
impl Scene {
    pub fn validate(&self, fonts: &Fonts, images: &[ImageResource]) -> Result<()> {
        let coordinate = |v: Au| (-MAX_COORD..=MAX_COORD).contains(&v);
        let rectangle = |r: Rect| {
            coordinate(r.x)
                && coordinate(r.y)
                && r.w >= 0
                && r.h >= 0
                && r.w <= MAX_COORD
                && r.h <= MAX_COORD
                && coordinate(r.right())
                && coordinate(r.bottom())
        };
        if self.primitives.len() > 200_000
            || self.width <= 0
            || self.width > MAX_COORD
            || self.height < 0
            || self.height > MAX_COORD
        {
            return Err(Error::Budget("scene"));
        }
        let mut groups = 0usize;
        let mut glyphs = 0usize;
        // Parsing a font face is substantially more expensive than checking
        // a glyph index. A text-heavy message can contain hundreds of runs
        // but only a handful of font faces, so validate each face once rather
        // than reparsing the same font for every glyph.
        let mut font_glyph_counts = vec![None; fonts.fonts.len()];
        for p in &self.primitives {
            if p.fixed_clip.is_some_and(|r| !rectangle(r))
                || !rectangle(p.clip)
                || p.clip_radius
                    .iter()
                    .any(|radius| *radius < 0 || *radius > MAX_COORD)
                || p.opacity > 1000
            {
                return Err(Error::Invalid("paint clip"));
            }
            match &p.draw {
                Draw::BeginOpacity { opacity } => {
                    if *opacity > 1000 || groups >= 128 {
                        return Err(Error::Invalid("opacity nesting"));
                    }
                    groups += 1;
                }
                Draw::EndOpacity => {
                    if groups == 0 {
                        return Err(Error::Invalid("opacity stack underflow"));
                    }
                    groups -= 1;
                }
                Draw::Rect {
                    rect,
                    color: _,
                    radius,
                } => {
                    if !rectangle(*rect)
                        || radius
                            .iter()
                            .any(|radius| *radius < 0 || *radius > MAX_COORD)
                    {
                        return Err(Error::Invalid("paint rectangle"));
                    }
                }
                Draw::Decoration { rect, .. } => {
                    if !rectangle(*rect) {
                        return Err(Error::Invalid("paint decoration"));
                    }
                }
                Draw::DiscMarker { rect, .. } => {
                    if !rectangle(*rect) {
                        return Err(Error::Invalid("paint marker"));
                    }
                }
                Draw::Border {
                    rect,
                    widths,
                    radius,
                    ..
                } => {
                    if !rectangle(*rect)
                        || radius
                            .iter()
                            .any(|radius| *radius < 0 || *radius > MAX_COORD)
                        || widths.iter().any(|v| *v < 0 || *v > MAX_COORD)
                    {
                        return Err(Error::Invalid("paint border"));
                    }
                }
                Draw::TiledImage {
                    rect,
                    resource,
                    tile,
                } => {
                    if !rectangle(*rect)
                        || *resource >= images.len()
                        || tile.0 <= 0
                        || tile.1 <= 0
                        || tile.0 > MAX_COORD
                        || tile.1 > MAX_COORD
                    {
                        return Err(Error::Invalid("paint tiled image"));
                    }
                }
                Draw::Image { rect, resource, .. } => {
                    if !rectangle(*rect) || *resource >= images.len() {
                        return Err(Error::Invalid("paint image"));
                    }
                }
                Draw::Gradient { rect, gradient, .. } => {
                    if !rectangle(*rect)
                        || gradient.stops.len() < 2
                        || gradient.stops.len() > 64
                        || gradient.angle_mdeg < 0
                        || gradient.angle_mdeg > 360000
                    {
                        return Err(Error::Invalid("paint gradient"));
                    }
                }
                Draw::Text {
                    x, baseline, run, ..
                } => {
                    if !coordinate(*x)
                        || !coordinate(*baseline)
                        || run.size <= 0
                        || run.size > 1024 * PX
                        || run.font >= fonts.fonts.len()
                    {
                        return Err(Error::Invalid("paint text"));
                    }
                    glyphs = glyphs
                        .checked_add(run.glyphs.len())
                        .ok_or(Error::Budget("glyphs"))?;
                    if glyphs > 500_000 {
                        return Err(Error::Budget("glyphs"));
                    }
                    for g in &run.glyphs {
                        let font = fonts
                            .fonts
                            .get(g.font)
                            .ok_or(Error::Invalid("paint glyph font"))?;
                        let glyph_count = if let Some(count) = font_glyph_counts[g.font] {
                            count
                        } else {
                            let count = rustybuzz::Face::from_slice(&font.bytes, font.index)
                                .ok_or(Error::Invalid("font"))?
                                .number_of_glyphs() as u32;
                            font_glyph_counts[g.font] = Some(count);
                            count
                        };
                        if g.index >= glyph_count
                            || !coordinate(g.x)
                            || !coordinate(g.y)
                            || checked_add(*x, g.x).is_err()
                            || checked_add(*baseline, g.y).is_err()
                        {
                            return Err(Error::Invalid("paint glyph"));
                        }
                    }
                }
            }
        }
        if groups != 0 {
            return Err(Error::Invalid("unclosed opacity stack"));
        }
        Ok(())
    }
}

fn alphabetic_counter(mut value: i64, uppercase: bool) -> Option<String> {
    if value < 1 || value > 1_000_000 {
        return None;
    }
    let base = if uppercase { b'A' } else { b'a' };
    let mut result = Vec::new();
    while value > 0 {
        value -= 1;
        result.push((base + (value % 26) as u8) as char);
        value /= 26;
    }
    result.reverse();
    Some(result.into_iter().collect())
}

fn roman_counter(mut value: i64, uppercase: bool) -> Option<String> {
    if !(1..=3999).contains(&value) {
        return None;
    }
    let mut result = String::new();
    for (number, digits) in [
        (1000, "M"),
        (900, "CM"),
        (500, "D"),
        (400, "CD"),
        (100, "C"),
        (90, "XC"),
        (50, "L"),
        (40, "XL"),
        (10, "X"),
        (9, "IX"),
        (5, "V"),
        (4, "IV"),
        (1, "I"),
    ] {
        while value >= number {
            result.push_str(digits);
            value -= number;
        }
    }
    Some(if uppercase {
        result
    } else {
        result.to_ascii_lowercase()
    })
}

impl<'a> Engine<'a> {
    pub fn new(
        doc: &'a Document,
        styles: &'a [Style],
        fonts: &'a Fonts,
        images: &'a [ImageResource],
        limits: &'a Limits,
        budget: &'a mut Budget,
        width: Au,
        height: Au,
    ) -> Self {
        let root_font = doc
            .nodes
            .iter()
            .position(|n| n.tag == "html")
            .map(|i| styles[i].font_size)
            .unwrap_or(16 * PX);
        Self {
            doc,
            styles,
            fonts,
            images,
            limits,
            budget,
            scene: Scene {
                width,
                height,
                primitives: vec![],
                boxes: vec![None; doc.nodes.len()],
                lines: vec![],
                links: vec![],
                accessible: vec![],
                readable_text: doc.readable_text(),
                work_remaining: 0,
            },
            root_font,
            fixed_clip: None,
            inherited_floats: vec![],
            intrinsic: vec![None; doc.nodes.len()],
            natural_outer_height: vec![None; doc.nodes.len()],
            foreground_start: vec![None; doc.nodes.len()],
            glyphs: 0,
            collapsed: vec![None; doc.nodes.len()],
        }
    }
    pub fn run(mut self) -> Result<Scene> {
        let clip = Rect::new(0, 0, self.scene.width, MAX_COORD);
        let root = self
            .doc
            .nodes
            .iter()
            .position(|n| n.tag == "html")
            .unwrap_or(0);
        let r = self.block(root, 0, 0, self.scene.width, None, clip, 0)?;
        self.scene.height = self.scene.height.max(r.bottom()).min(MAX_COORD);
        self.semantics()?;
        self.scene.work_remaining = self.budget.remaining();
        Ok(self.scene)
    }
    fn eval(&self, l: Length, basis: Au, s: &Style) -> Au {
        l.eval(
            basis,
            s.font_size,
            self.root_font,
            self.scene.width,
            self.scene.height,
        )
    }
    fn val(&self, z: Size, basis: Au, s: &Style) -> Option<Au> {
        z.eval(
            basis,
            s.font_size,
            self.root_font,
            self.scene.width,
            self.scene.height,
        )
    }
    fn corners(&self, s: &Style, r: Rect) -> [Au; 4] {
        std::array::from_fn(|index| {
            s.radius_percents[index]
                .map(|n| {
                    ((r.w.min(r.h) as i128 * n as i128) / 10000).clamp(0, MAX_COORD as i128) as Au
                })
                .unwrap_or(s.radii[index])
        })
    }
    fn margins(&self, s: &Style, basis: Au) -> Edges<Au> {
        Edges {
            top: self.val(s.margin.top, basis, s).unwrap_or(0),
            right: self.val(s.margin.right, basis, s).unwrap_or(0),
            bottom: self.val(s.margin.bottom, basis, s).unwrap_or(0),
            left: self.val(s.margin.left, basis, s).unwrap_or(0),
        }
    }
    fn vertical_shift(&self, s: &Style) -> Au {
        match s.vertical_align.as_str() {
            // Gecko's UA superscript shift is 0.34em, quantized to app
            // units.  One third of an em is visibly six app units too low at
            // the default 16px size for an otherwise empty inline box.
            "super" => (s.font_size * 34 + 50) / 100,
            "sub" => -s.font_size / 5,
            _ => length(&s.vertical_align)
                .map(|value| self.eval(value, s.line_height, s))
                .unwrap_or(0),
        }
    }
    fn insets(&self, s: &Style, basis: Au) -> Edges<Au> {
        let bw = |b: Border| {
            if matches!(b.style, BorderStyle::None | BorderStyle::Hidden) {
                0
            } else {
                b.width
            }
        };
        Edges {
            top: self.eval(s.padding.top, basis, s) + bw(s.border.top),
            right: self.eval(s.padding.right, basis, s) + bw(s.border.right),
            bottom: self.eval(s.padding.bottom, basis, s) + bw(s.border.bottom),
            left: self.eval(s.padding.left, basis, s) + bw(s.border.left),
        }
    }
    fn emit(&mut self, draw: Draw, clip: Rect, _s: &Style) -> Result<usize> {
        self.budget.charge(1)?;
        if self.scene.primitives.len() >= self.limits.primitives {
            return Err(Error::Budget("primitives"));
        }
        let id = self.scene.primitives.len();
        self.scene.primitives.push(Primitive {
            clip,
            fixed_clip: self.fixed_clip,
            clip_radius: [0; 4],
            opacity: 1000,
            draw,
        });
        Ok(id)
    }
    fn rect(&mut self, r: Rect, c: u32, radius: [Au; 4], clip: Rect, s: &Style) -> Result<()> {
        if c & 255 != 0 && r.w > 0 && r.h > 0 && s.visible && s.opacity > 0 {
            self.emit(
                Draw::Rect {
                    rect: r,
                    color: c,
                    radius,
                },
                clip,
                s,
            )?;
        }
        Ok(())
    }
    fn top_margin(&mut self, id: NodeId, basis: Au, depth: usize) -> Result<Au> {
        self.budget.charge(1)?;
        if depth > self.limits.depth {
            return Err(Error::Budget("margin depth"));
        }
        let s = &self.styles[id];
        let mut m = self.margins(s, basis).top;
        let e = self.insets(s, basis);
        if matches!(s.display, Display::Block | Display::ListItem)
            && e.top == 0
            && !matches!(self.doc.nodes[id].tag.as_str(), "html")
        {
            for c in &self.doc.nodes[id].children {
                let n = &self.doc.nodes[*c];
                if self.styles[*c].display == Display::None
                    || matches!(n.kind, Kind::Comment)
                    || matches!(n.kind, Kind::Text) && n.text.trim().is_empty()
                {
                    continue;
                }
                if self.styles[*c].float != Float::None {
                    continue;
                }
                if self.styles[*c].clear == "none"
                    && matches!(self.styles[*c].display, Display::Block | Display::ListItem)
                {
                    m = collapse_margin(m, self.top_margin(*c, basis, depth + 1)?);
                }
                break;
            }
        }
        Ok(m)
    }
    fn bottom_margin(&mut self, id: NodeId, basis: Au, depth: usize) -> Result<Au> {
        self.budget.charge(1)?;
        if depth > self.limits.depth {
            return Err(Error::Budget("margin depth"));
        }
        let s = &self.styles[id];
        let mut m = self.margins(s, basis).bottom;
        let e = self.insets(s, basis);
        if matches!(s.display, Display::Block | Display::ListItem)
            && e.bottom == 0
            && s.height == Size::Auto
        {
            for c in self.doc.nodes[id].children.iter().rev() {
                let n = &self.doc.nodes[*c];
                if self.styles[*c].display == Display::None
                    || matches!(n.kind, Kind::Comment)
                    || matches!(n.kind, Kind::Text) && n.text.trim().is_empty()
                {
                    continue;
                }
                if self.styles[*c].float != Float::None {
                    continue;
                }
                if matches!(self.styles[*c].display, Display::Block | Display::ListItem) {
                    m = collapse_margin(m, self.bottom_margin(*c, basis, depth + 1)?);
                }
                break;
            }
        }
        Ok(m)
    }
    fn block(
        &mut self,
        id: NodeId,
        x: Au,
        y: Au,
        available: Au,
        forced: Option<Au>,
        clip: Rect,
        depth: usize,
    ) -> Result<Rect> {
        self.budget.charge(1)?;
        if depth > self.limits.depth {
            return Err(Error::Budget("layout depth"));
        }
        let mut s = self.effective(id);
        let empty_cell = s.display == Display::Cell && !s.empty_cells && self.cell_empty(id)?;
        if empty_cell {
            s.background_color = 0;
            s.backgrounds.clear();
        }
        if s.display == Display::None || self.doc.nodes[id].disabled {
            return Ok(Rect::new(x, y, 0, 0));
        }
        if s.display == Display::Table {
            return self.table(id, x, y, available, forced, clip, depth + 1);
        }
        if self.doc.nodes[id].tag == "img" {
            let (w, _, _) = self.image_size(id, available);
            let e = self.insets(&s, available);
            let m = self.margins(&s, available);
            let free = (available - w - e.left - e.right - m.left - m.right).max(0);
            let offset = m.left
                + if s.margin.left == Size::Auto && s.margin.right == Size::Auto {
                    free / 2
                } else if s.margin.left == Size::Auto {
                    free
                } else {
                    0
                };
            return self.image_box(id, x + offset, y, available, clip);
        }
        let m = self.margins(&s, available);
        let edges = self.insets(&s, available);
        let pad = edges.left + edges.right;
        let mut width_is_definite = forced.is_some() || s.width != Size::Auto;
        let mut w = forced.unwrap_or_else(|| {
            self.val(s.width, available, &s)
                .map(|n| if s.border_box { n } else { n + pad })
                .unwrap_or((available - m.left - m.right).max(pad))
        });
        if let Some(max) = self.val(s.max_width, available, &s) {
            let constrained = w.min(if s.border_box { max } else { max + pad });
            width_is_definite |= constrained != w;
            w = constrained;
        }
        if let Some(min) = self.val(s.min_width, available, &s) {
            let constrained = w.max(if s.border_box { min } else { min + pad });
            width_is_definite |= constrained != w;
            w = constrained;
        }
        w = w.max(pad).min(MAX_COORD);
        let remaining = available - w - m.left - m.right;
        let free = remaining.max(0);
        let containing_rtl = self.doc.nodes[id]
            .parent
            .map(|parent| self.styles[parent].direction_rtl)
            .unwrap_or(false);
        let left = m.left
            + if s.float != Float::None {
                0
            } else {
                match (s.margin.left, s.margin.right) {
                    // Auto margins center only while there is free space. If
                    // the box is wider than its containing block, CSS turns
                    // both auto margins into zero and resolves the remaining
                    // over-constraint on the logical start side. In RTL that
                    // means overflowing to the left, not pinning the box to
                    // the track's left edge.
                    (Size::Auto, Size::Auto) if remaining >= 0 && containing_rtl => {
                        // When an odd app unit remains, Gecko assigns it to
                        // the physical-left (logical-end) auto margin in RTL.
                        // Retaining integer-floor centering shifts the block
                        // one app unit toward the start edge.
                        (free + 1) / 2
                    }
                    (Size::Auto, Size::Auto) if remaining >= 0 => free / 2,
                    (Size::Auto, Size::Auto) if containing_rtl => remaining,
                    (Size::Auto, _) => free,
                    (_, _) if containing_rtl && (width_is_definite || remaining < 0) => remaining,
                    _ => 0,
                }
            };
        let bx = x + left;
        let cx = bx + edges.left;
        let cy = y + edges.top;
        let cw = (w - pad).max(0);
        if s.opacity < 1000 {
            self.emit(Draw::BeginOpacity { opacity: s.opacity }, clip, &s)?;
        }
        let first = self.scene.primitives.len();
        let bg = self.emit(
            Draw::Rect {
                rect: Rect::new(bx, y, w, 0),
                color: if s.visible { s.background_color } else { 0 },
                radius: [0; 4],
            },
            clip,
            &s,
        )?;
        let previous_fixed_clip = self.fixed_clip;
        let mut content_clip = clip;
        if s.overflow_hidden {
            let own = Rect::new(
                bx,
                y,
                w,
                self.val(s.height, self.scene.height, &s)
                    .unwrap_or(MAX_COORD - y - edges.top - edges.bottom)
                    + edges.top
                    + edges.bottom,
            );
            if self.fixed_clip.is_some() {
                content_clip = content_clip.intersect(own);
            } else {
                self.fixed_clip = Some(clip);
                content_clip = own;
            }
        }
        let child_ids = self.doc.nodes[id].children.clone();
        let mut cursor = cy;
        let mut previous_margin = 0;
        let mut inline = vec![];
        let mut floats: Vec<Floating> = self.inherited_floats.clone();
        let mut float_layer: Option<(usize, usize)> = None;
        // In-flow block backgrounds and borders form a painting layer below
        // the inline contents in this block formatting context.  Layout is
        // performed in document order, so a later block following an
        // anonymous inline run must move its decorations ahead of that run.
        let mut block_decoration_insert = first + 1;
        let mut first_content = true;
        for child in child_ids {
            let cs = self.styles[child].clone();
            if cs.display == Display::None
                || self.doc.nodes[child].disabled
                || matches!(self.doc.nodes[child].kind, Kind::Comment)
            {
                continue;
            }
            if cs.float != Float::None {
                if !inline.is_empty() {
                    // A block's adjoining margin separates it from a later
                    // anonymous inline box just as it would from an explicit
                    // block.  Deferring this margin until the end of the
                    // parent loses it when a float forces the inline run to
                    // flush first.
                    cursor = checked_add(cursor, previous_margin)?;
                    previous_margin = 0;
                    cursor = self.inline(
                        id,
                        &inline,
                        cx,
                        cursor,
                        cw,
                        content_clip,
                        &floats,
                        depth + 1,
                    )?;
                    inline.clear();
                    first_content = false;
                }
                let (min, max) = self.measure(child, depth + 1)?;
                let margins = self.margins(&cs, cw);
                let edges = self.insets(&cs, cw);
                let available = (cw - margins.left - margins.right).max(PX);
                let desired = if self.doc.nodes[child].tag == "img" {
                    // Replaced elements resolve their min/max constraints as
                    // part of intrinsic sizing. Position the float from that
                    // constrained border box: using its unconstrained author
                    // width here and constraining only in `image_box` shifts a
                    // right float left by exactly the discarded width.
                    let (content_width, _, _) = self.image_size(child, cw);
                    content_width + edges.left + edges.right
                } else {
                    self.val(cs.width, cw, &cs)
                        .map(|value| {
                            if cs.border_box {
                                value
                            } else {
                                value + edges.left + edges.right
                            }
                        })
                        // An auto-width float is shrink-to-fit; a definite width
                        // is not. Keeping the clamp on only the intrinsic branch
                        // lets an explicitly oversized right float overflow to
                        // the left without regressing ordinary auto-width floats.
                        // Shrink-to-fit is
                        // min(max(preferred-min-width, available), preferred-width).
                        // Clamping the preferred width directly to `available`
                        // let a float become narrower than one unbreakable word;
                        // its text then overflowed a border box Gecko kept at
                        // the min-content width.
                        .unwrap_or(max.min(available.max(min)))
                }
                .max(PX);
                let mut fy = checked_add(cursor, margins.top)?;
                let (mut fx, mut fw) = self.line_space(cx, fy, cw, cs.font_size, &floats);
                while fw < desired {
                    if let Some(bottom) = floats
                        .iter()
                        .filter(|f| f.rect.bottom() > fy)
                        .map(|f| f.rect.bottom())
                        .min()
                    {
                        fy = bottom;
                        (fx, fw) = self.line_space(cx, fy, cw, cs.font_size, &floats);
                        self.budget.charge(1)?;
                    } else {
                        break;
                    }
                }
                if cs.float == Float::Right {
                    // `fx` is the margin-box origin passed to `block`, which
                    // adds the left margin before placing the border box. Keep
                    // the entire margin box inside the available line space.
                    fx += fw - desired - margins.left - margins.right;
                }
                let float_first = self.scene.primitives.len();
                let r = self.block(child, fx, fy, cw, Some(desired), content_clip, depth + 1)?;
                let float_last = self.scene.primitives.len();
                float_layer = Some(match float_layer {
                    None => (float_first, float_last),
                    Some((start, end)) => {
                        let new_float: Vec<_> = self
                            .scene
                            .primitives
                            .drain(float_first..float_last)
                            .collect();
                        let count = new_float.len();
                        self.scene.primitives.splice(end..end, new_float);
                        (start, end + count)
                    }
                });
                floats.push(Floating {
                    rect: Rect::new(
                        r.x - margins.left,
                        r.y - margins.top,
                        r.w + margins.left + margins.right,
                        r.h + margins.top + margins.bottom,
                    ),
                    side: cs.float,
                });
                continue;
            }
            if matches!(
                cs.display,
                Display::Block
                    | Display::ListItem
                    | Display::Table
                    | Display::RowGroup
                    | Display::Row
                    | Display::Caption
            ) {
                if !inline.is_empty() {
                    // The pending bottom margin belongs before the anonymous
                    // inline run.  Applying it only in the final-inline path
                    // made a following block pull the run upward by exactly
                    // that margin.
                    cursor = checked_add(cursor, previous_margin)?;
                    previous_margin = 0;
                    cursor = self.inline(
                        id,
                        &inline,
                        cx,
                        cursor,
                        cw,
                        content_clip,
                        &floats,
                        depth + 1,
                    )?;
                    inline.clear();
                    first_content = false;
                }
                let mut cleared = false;
                if cs.clear != "none" {
                    for f in &floats {
                        if cs.clear == "both"
                            || cs.clear == "left" && f.side == Float::Left
                            || cs.clear == "right" && f.side == Float::Right
                        {
                            let next = cursor.max(f.rect.bottom());
                            cleared |= next != cursor;
                            cursor = next;
                        }
                    }
                }
                let top = if cleared {
                    0
                } else {
                    self.top_margin(child, cw, 0)?
                };
                let collapse_first = first_content
                    && edges.top == 0
                    && matches!(s.display, Display::Block | Display::ListItem)
                    && self.doc.nodes[id].tag != "html";
                if !collapse_first {
                    cursor = checked_add(cursor, collapse_margin(previous_margin, top))?;
                }
                let saved = self.inherited_floats.clone();
                self.inherited_floats = floats.clone();
                let child_first = self.scene.primitives.len();
                let r = self.block(child, cx, cursor, cw, None, content_clip, depth + 1)?;
                if cs.opacity == 1000 {
                    if let Some(foreground) = self.foreground_start[child] {
                        if foreground > child_first {
                            let decorations: Vec<_> = self
                                .scene
                                .primitives
                                .drain(child_first..foreground)
                                .collect();
                            let count = decorations.len();
                            self.scene.primitives.splice(
                                block_decoration_insert..block_decoration_insert,
                                decorations,
                            );
                            if let Some((start, end)) = float_layer {
                                float_layer = Some((start + count, end + count));
                            }
                            block_decoration_insert += count;
                        }
                    }
                }
                self.inherited_floats = saved;
                cursor = r.bottom();
                previous_margin = self.bottom_margin(child, cw, 0)?;
                first_content = false;
            } else {
                // Formatting whitespace between block children does not form
                // an anonymous line box and therefore must not sever margin
                // collapsing between those blocks. Keep whitespace once an
                // inline run has begun, where it can separate real content.
                if inline.is_empty()
                    && matches!(self.doc.nodes[child].kind, Kind::Text)
                    && self.doc.nodes[child].text.trim().is_empty()
                    && matches!(cs.whitespace, WhiteSpace::Normal | WhiteSpace::Nowrap)
                {
                    continue;
                }
                inline.push(child);
            }
        }
        if !inline.is_empty() {
            cursor = checked_add(cursor, previous_margin)?;
            cursor = self.inline(
                id,
                &inline,
                cx,
                cursor,
                cw,
                content_clip,
                &floats,
                depth + 1,
            )?;
            previous_margin = 0;
        }
        let collapse_bottom = edges.bottom == 0
            && s.height == Size::Auto
            && matches!(s.display, Display::Block | Display::ListItem)
            && self.doc.nodes[id].tag != "html";
        if !collapse_bottom {
            cursor = checked_add(cursor, previous_margin)?;
        }
        let contains_descendant_floats = self.doc.nodes[id].tag == "html"
            || s.display == Display::Cell
            || s.display == Display::InlineBlock
            || s.float != Float::None
            || s.overflow_hidden;
        if contains_descendant_floats && s.height == Size::Auto {
            for (node, b) in self.scene.boxes.iter().enumerate() {
                self.budget.charge(1)?;
                if self.styles[node].float != Float::None {
                    let mut in_context = self.doc.nodes[id].tag == "html";
                    let mut ancestor = self.doc.nodes[node].parent;
                    while !in_context {
                        self.budget.charge(1)?;
                        let Some(current) = ancestor else { break };
                        if current == id {
                            in_context = true;
                            break;
                        }
                        ancestor = self.doc.nodes[current].parent;
                    }
                    if !in_context {
                        continue;
                    }
                    if let Some(b) = b {
                        let bottom = self.margins(&self.styles[node], cw).bottom;
                        cursor = cursor.max(checked_add(b.border.bottom(), bottom)?);
                    }
                }
            }
        }
        let mut h = (cursor - cy).max(0);
        let empty_outside_marker =
            s.display == Display::ListItem && !s.list_inside && s.list_type != "none" && h == 0;
        if empty_outside_marker && s.height == Size::Auto {
            // An outside marker still creates a principal line box when the
            // list item has no content.  Without that strut, empty `<li>`
            // elements collapsed to half a pixel (the graphical marker's
            // overflow adjustment below) instead of occupying one line.
            let (_, _, normal) = self.fonts.metrics(&s);
            let line_height = if s.normal_line_height {
                normal
            } else {
                s.line_height
            };
            let (above, below) = self.marker_line_metrics(&s, line_height);
            h = above + below;
        }
        self.natural_outer_height[id] = Some(checked_add(h, edges.top + edges.bottom)?);
        if let Some(value) = self.val(s.height, self.scene.height, &s) {
            let specified = if s.border_box {
                (value - edges.top - edges.bottom).max(0)
            } else {
                value.max(0)
            };
            // CSS table-cell height contributes a minimum to the row. Cell
            // contents are not clipped down to the declared height.
            h = if s.display == Display::Cell {
                h.max(specified)
            } else {
                specified
            };
        }
        if let Some(max) = self.val(s.max_height, self.scene.height, &s) {
            h = h.min(max);
        }
        if let Some(min) = self.val(s.min_height, self.scene.height, &s) {
            h = h.max(min);
        }
        let r = Rect::new(bx, y, w, checked_add(h, edges.top + edges.bottom)?);
        if r.right().abs() > MAX_COORD || r.bottom().abs() > MAX_COORD {
            return Err(Error::Budget("document geometry"));
        }
        let actual_radius = self.corners(&s, r);
        let borders = [s.border.top, s.border.right, s.border.bottom, s.border.left];
        let opaque_uniform_rounded_border = actual_radius.iter().any(|radius| *radius > 0)
            && s.background_clip == "border-box"
            && borders.iter().all(|border| {
                border.style == BorderStyle::Solid
                    && border.width == borders[0].width
                    && border.color & 255 == 255
            });
        let mut color_area = self.area(&s, r, Rect::new(cx, cy, cw, h), &s.background_clip);
        if self.doc.nodes[id].tag == "html" && s.background_color & 255 != 0 {
            // The root element's background is the canvas background. Its box
            // retains content geometry, but the painted color covers at least
            // the viewport when the document is shorter than the screen.
            color_area = Rect::new(0, 0, self.scene.width, self.scene.height.max(r.bottom()));
        }
        let color_radius = if color_area == r {
            actual_radius
        } else if color_area.x <= r.x
            && color_area.y <= r.y
            && color_area.right() >= r.right()
            && color_area.bottom() >= r.bottom()
        {
            // The root background is propagated to the canvas. Its original
            // element corners no longer clip the viewport-sized paint area.
            [0; 4]
        } else {
            let top = (color_area.y - r.y).max(0);
            let right = (r.right() - color_area.right()).max(0);
            let bottom = (r.bottom() - color_area.bottom()).max(0);
            let left = (color_area.x - r.x).max(0);
            [
                (actual_radius[0] - top.max(left)).max(0),
                (actual_radius[1] - top.max(right)).max(0),
                (actual_radius[2] - bottom.max(right)).max(0),
                (actual_radius[3] - bottom.max(left)).max(0),
            ]
        };
        if let Draw::Rect { rect, radius, .. } = &mut self.scene.primitives[bg].draw {
            if opaque_uniform_rounded_border {
                // Gecko leaves a one-device-pixel overlap between an opaque
                // rounded border and its background to avoid an AA seam.
                let inset = (borders[0].width - PX).max(0);
                *rect = Rect::new(r.x + inset, r.y + inset, r.w - 2 * inset, r.h - 2 * inset);
                *radius = actual_radius.map(|value| (value - inset).max(0));
            } else {
                *rect = color_area;
                *radius = color_radius;
            }
        }
        self.fixed_clip = previous_fixed_clip;
        let baseline = self
            .scene
            .lines
            .iter()
            .rev()
            .find(|l| l.parent >= id)
            .map(|l| l.baseline)
            .unwrap_or_else(|| {
                if empty_outside_marker {
                    let (_, _, normal) = self.fonts.metrics(&s);
                    let line_height = if s.normal_line_height {
                        normal
                    } else {
                        s.line_height
                    };
                    cy + self.marker_line_metrics(&s, line_height).0
                } else {
                    r.bottom()
                }
            });
        self.scene.boxes[id] = Some(LayoutBox {
            node: id,
            border: r,
            content: Rect::new(cx, cy, cw, h),
            baseline,
        });
        let mut border_insert = first + 1;
        if !s.backgrounds.is_empty() {
            let before = self.scene.primitives.len();
            let after = self.scene.primitives.split_off(first + 1);
            self.backgrounds(&s, r, Rect::new(cx, cy, cw, h), content_clip)?;
            self.scene.primitives.extend(after);
            border_insert += self.scene.primitives.len() - before;
        }
        let mut foreground_start = border_insert;
        if self.collapsed[id].is_none() && !empty_cell {
            let border_start = self.scene.primitives.len();
            self.borders(&s, r, clip)?;
            if self.scene.primitives.get(border_start).is_some_and(
                |primitive| matches!(&primitive.draw, Draw::Border { rect, .. } if *rect == r),
            ) {
                // A box's border shares its background layer and must be
                // below overflowing descendants. Outlines remain in the
                // foreground, so move only the actual border primitive.
                let border = self.scene.primitives.remove(border_start);
                self.scene.primitives.insert(border_insert, border);
                foreground_start += 1;
            }
        }
        self.foreground_start[id] = Some(foreground_start);
        if s.display == Display::ListItem && !s.list_inside && s.list_type != "none" {
            let marker_first = self.scene.primitives.len();
            let in_subtree = |mut node: NodeId| loop {
                if node == id {
                    return true;
                }
                let Some(parent) = self.doc.nodes[node].parent else {
                    return false;
                };
                node = parent;
            };
            // A list item may begin with a block that owns the first inline
            // line. Looking only for a line whose direct parent is the `<li>`
            // then falls back to the block's *last* baseline and puts the
            // marker beside the final wrapped line. Select the topmost
            // descendant inline fragment instead, including replaced and
            // inline-block boxes for image-only first lines.
            let mut fragments: Vec<(Au, Au, Au)> = Vec::new();
            for primitive in &self.scene.primitives[first..] {
                if let Draw::Text {
                    node,
                    baseline,
                    run,
                    ..
                } = &primitive.draw
                {
                    if in_subtree(*node) {
                        fragments.push((
                            *baseline - run.ascent,
                            *baseline + run.descent,
                            *baseline,
                        ));
                    }
                }
            }
            for (node, layout) in self.scene.boxes.iter().enumerate() {
                if !in_subtree(node)
                    || !(self.doc.nodes[node].tag == "img"
                        || self.styles[node].display == Display::InlineBlock)
                    || self.styles[node].float != Float::None
                {
                    continue;
                }
                if let Some(layout) = layout {
                    fragments.push((layout.border.y, layout.border.bottom(), layout.baseline));
                }
            }
            fragments.sort_unstable();
            let first_fragment_baseline = fragments.first().map(|first| {
                let mut line_bottom = first.1;
                let mut line_baseline = first.2;
                for &(top, bottom, fragment_baseline) in fragments.iter().skip(1) {
                    if top >= line_bottom {
                        break;
                    }
                    line_bottom = line_bottom.max(bottom);
                    line_baseline = line_baseline.max(fragment_baseline);
                }
                line_baseline
            });
            // When the list item itself owns a line box, that line's
            // baseline is authoritative.  Empty/subscript inline-blocks can
            // have a later private baseline but do not move the marker.  The
            // descendant-fragment fallback is only for a leading block child,
            // where the `<li>` has no line box of its own.
            let own_line_baseline = self
                .scene
                .lines
                .iter()
                .find(|line| line.parent == id)
                .map(|line| line.baseline);
            let leading_child = self.doc.nodes[id].children.iter().copied().find(|child| {
                let node = &self.doc.nodes[*child];
                if node.disabled || self.styles[*child].display == Display::None {
                    return false;
                }
                match node.kind {
                    Kind::Comment => false,
                    Kind::Text => !node.text.trim().is_empty(),
                    _ => true,
                }
            });
            let leading_table =
                leading_child.filter(|child| self.styles[*child].display == Display::Table);
            let graphical_marker = matches!(s.list_type.as_str(), "disc" | "circle" | "square");
            let table_row_baseline = leading_table
                .filter(|_| own_line_baseline.is_none())
                .and_then(|table| {
                    let rows: Vec<_> = ((table + 1)..self.doc.nodes.len())
                        .take_while(|node| {
                            self.doc.nodes[*node].depth > self.doc.nodes[table].depth
                        })
                        .filter(|node| self.styles[*node].display == Display::Row)
                        .collect();
                    let span = rows
                        .first()
                        .map(|row| {
                            self.doc.nodes[*row]
                                .children
                                .iter()
                                .filter_map(|cell| {
                                    self.doc.nodes[*cell]
                                        .attr("rowspan")
                                        .and_then(|value| value.parse::<usize>().ok())
                                })
                                .max()
                                .unwrap_or(1)
                        })
                        .unwrap_or(1);
                    // A leading block table has no line box in the list
                    // item. Gecko positions an outside graphical marker one
                    // device pixel above the selected row's border bottom.
                    rows.get(span.saturating_sub(1).min(rows.len().saturating_sub(1)))
                        .and_then(|row| self.scene.boxes[*row].as_ref())
                        .map(|row| row.border.bottom() - 6 * PX)
                });
            // A non-table block child that produces no line leaves the marker
            // in a following anonymous marker line. Its baseline advances by
            // two thirds of an em beyond the block fallback. A genuinely
            // empty list item instead owns the ordinary fallback line.
            let marker_baseline = own_line_baseline
                .or(table_row_baseline)
                .or(first_fragment_baseline)
                .unwrap_or_else(|| {
                    if leading_child.is_some() {
                        baseline + s.font_size * 2 / 3
                    } else {
                        baseline
                    }
                });
            {
                if graphical_marker {
                    let run = self
                        .fonts
                        .shape_marker(&(self.marker(id) + " "), &s, self.budget)?;
                    let marker_x = if s.direction_rtl {
                        r.right()
                    } else {
                        bx - run.width
                    };
                    let mut marker_style = s.clone();
                    marker_style.decoration = 0;
                    self.text(id, marker_x, marker_baseline, run, clip, &marker_style)?;
                } else {
                    let marker = self.marker(id);
                    let run = self.fonts.shape(&marker, &s, self.budget)?;
                    let space = self.fonts.shape(" ", &s, self.budget)?.width;
                    let mx = if s.direction_rtl {
                        r.right() + space
                    } else {
                        bx - run.width - space
                    };
                    self.text(id, mx, marker_baseline, run, clip, &s)?;
                }
                // The outside marker is the list item's first generated
                // child. Its position depends on descendant line geometry,
                // so construct it after layout, then restore paint order.
                let marker_last = self.scene.primitives.len();
                if marker_last > marker_first {
                    let marker: Vec<_> = self
                        .scene
                        .primitives
                        .drain(marker_first..marker_last)
                        .collect();
                    self.scene
                        .primitives
                        .splice(foreground_start..foreground_start, marker);
                }
            }
        }
        if s.opacity < 1000 {
            self.emit(Draw::EndOpacity, clip, &s)?;
        }
        Ok(r)
    }
    fn cell_empty(&mut self, id: NodeId) -> Result<bool> {
        let mut stack = self.doc.nodes[id].children.clone();
        while let Some(i) = stack.pop() {
            self.budget.charge(1)?;
            let n = &self.doc.nodes[i];
            if n.disabled || self.styles[i].display == Display::None {
                continue;
            }
            if matches!(n.kind, Kind::Text)
                && !n
                    .text
                    .chars()
                    .all(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '\x0c'))
            {
                return Ok(false);
            }
            if matches!(n.tag.as_str(), "img" | "br" | "hr") {
                return Ok(false);
            }
            stack.extend(&n.children);
        }
        Ok(true)
    }
    fn line_space(&self, x: Au, y: Au, w: Au, h: Au, floats: &[Floating]) -> (Au, Au) {
        let mut left = x;
        let mut right = x + w;
        for f in floats {
            if f.rect.y < y + h && f.rect.bottom() > y {
                if f.side == Float::Left {
                    left = left.max(f.rect.right());
                } else {
                    right = right.min(f.rect.x);
                }
            }
        }
        (left, (right - left).max(0))
    }
    fn marker_line_metrics(&self, s: &Style, line_height: Au) -> (Au, Au) {
        let (ascent, descent, _) = self.fonts.metrics(s);
        let extra = line_height - ascent - descent;
        let leading_above = extra.div_euclid(2);
        let leading_below = extra - leading_above;
        let mut above = ascent + leading_above;
        let mut below = descent + leading_below;
        if s.display == Display::ListItem
            && !s.list_inside
            && matches!(s.list_type.as_str(), "disc" | "circle" | "square")
        {
            // Gecko renders graphical markers with its small Mozilla Bullet
            // font. Its metrics participate in the first line even though the
            // visible glyph is only about one third of an em wide.
            let (marker_ascent, marker_descent, _) = self.fonts.marker_metrics(s);
            let marker_extra = line_height - marker_ascent - marker_descent;
            let marker_above = marker_extra.div_euclid(2);
            let marker_below = marker_extra - marker_above;
            above = above.max(marker_ascent + marker_above);
            below = below.max(marker_descent + marker_below);
        }
        (above, below)
    }
    fn marker(&self, id: NodeId) -> String {
        let s = &self.styles[id];
        if matches!(s.list_type.as_str(), "disc" | "circle" | "square") {
            return match s.list_type.as_str() {
                "circle" => "◦",
                "square" => "▪",
                _ => "•",
            }
            .into();
        }
        let mut n = 1i64;
        if let Some(p) = self.doc.nodes[id].parent {
            n = self.doc.nodes[p]
                .attr("start")
                .and_then(|x| x.parse::<i64>().ok())
                .unwrap_or(1);
            for c in &self.doc.nodes[p].children {
                if *c == id {
                    break;
                }
                if self.doc.nodes[*c].tag == "li" {
                    n = n.saturating_add(1);
                }
            }
        }
        if let Some(v) = self.doc.nodes[id]
            .attr("value")
            .and_then(|x| x.parse::<i64>().ok())
        {
            n = v;
        }
        match s.list_type.as_str() {
            "lower-alpha" | "lower-latin" => alphabetic_counter(n, false)
                .map(|value| format!("{value}."))
                .unwrap_or_else(|| format!("{n}.")),
            "upper-alpha" | "upper-latin" => alphabetic_counter(n, true)
                .map(|value| format!("{value}."))
                .unwrap_or_else(|| format!("{n}.")),
            "lower-roman" => roman_counter(n, false)
                .map(|value| format!("{value}."))
                .unwrap_or_else(|| format!("{n}.")),
            "upper-roman" => roman_counter(n, true)
                .map(|value| format!("{value}."))
                .unwrap_or_else(|| format!("{n}.")),
            _ => format!("{n}."),
        }
    }
    fn text_items(
        &mut self,
        id: NodeId,
        text: &str,
        s: &Style,
        space: bool,
        items: &mut Vec<Item>,
    ) -> Result<()> {
        if !space
            && !matches!(s.whitespace, WhiteSpace::Pre | WhiteSpace::Nowrap)
            && s.word_break != "keep-all"
        {
            let mut from = 0;
            for (to, _) in unicode_linebreak::linebreaks(text) {
                if to > from {
                    let source = &text[from..to];
                    self.budget.charge(source.len() as u64 + 1)?;
                    items.push(Item::Text {
                        node: id,
                        text: crate::text::transform_text(source, s),
                        space: false,
                    });
                    from = to;
                }
            }
        } else {
            self.budget.charge(text.len() as u64 + 1)?;
            items.push(Item::Text {
                node: id,
                text: crate::text::transform_text(text, s),
                space,
            });
        }
        Ok(())
    }
    fn collect(&mut self, id: NodeId, items: &mut Vec<Item>, depth: usize) -> Result<()> {
        self.budget.charge(1)?;
        if depth > self.limits.depth {
            return Err(Error::Budget("inline depth"));
        }
        let node = &self.doc.nodes[id];
        let s = self.styles[id].clone();
        if s.display == Display::None || node.disabled {
            return Ok(());
        }
        if node.tag == "br" {
            items.push(Item::Break(id));
            return Ok(());
        }
        if node.tag == "wbr" {
            items.push(Item::Opportunity(id));
            return Ok(());
        }
        if matches!(
            s.display,
            Display::Block
                | Display::ListItem
                | Display::Table
                | Display::RowGroup
                | Display::Row
                | Display::Caption
        ) {
            items.push(Item::Block(id));
            return Ok(());
        }
        if node.tag == "img" || s.display == Display::InlineBlock {
            items.push(Item::Box(id));
            return Ok(());
        }
        if matches!(node.kind, Kind::Text) {
            let text = node.text.clone();
            let preserve = matches!(s.whitespace, WhiteSpace::Pre | WhiteSpace::PreWrap);
            let mut part = String::new();
            let mut is_space = None;
            for c in text.chars() {
                if c == '\n' && (preserve || s.whitespace == WhiteSpace::PreLine) {
                    if !part.is_empty() {
                        self.text_items(id, &part, &s, is_space == Some(true), items)?;
                        part.clear();
                    }
                    items.push(Item::Break(id));
                    is_space = None;
                    continue;
                }
                let whitespace = matches!(c, ' ' | '\n' | '\r' | '\t' | '\x0c');
                if is_space.is_some() && is_space != Some(whitespace) {
                    self.text_items(id, &part, &s, is_space == Some(true), items)?;
                    part.clear();
                }
                is_space = Some(whitespace);
                if whitespace && !preserve {
                    if part.is_empty() {
                        part.push(' ');
                    }
                } else if c == '\t' {
                    part.push_str("        ");
                } else {
                    part.push(c);
                }
            }
            if !part.is_empty() {
                self.text_items(id, &part, &s, is_space == Some(true), items)?;
            }
            return Ok(());
        }
        let item_start = items.len();
        for child in node.children.clone() {
            self.collect(child, items, depth + 1)?;
        }
        if items.len() == item_start
            && s.display == Display::Inline
            && matches!(node.kind, Kind::Element)
        {
            // Empty inline boxes still contribute their font metrics and
            // vertical-align to the line box.  Represent the otherwise
            // invisible box with a zero-advance run so the ordinary inline
            // metric path accounts for it without manufacturing painted
            // content.
            items.push(Item::Text {
                node: id,
                text: {
                    self.budget.charge(1)?;
                    String::new()
                },
                space: false,
            });
        }
        Ok(())
    }
    fn bidi_fragments(
        &mut self,
        parent: NodeId,
        items: &[Item],
    ) -> Result<Vec<Vec<(std::ops::Range<usize>, unicode_bidi::Level)>>> {
        let mut paragraph = String::new();
        let mut starts = Vec::with_capacity(items.len());
        let mut active_isolates: Vec<(NodeId, bool)> = vec![];
        for item in items {
            let node = match item {
                Item::Text { node, .. }
                | Item::Break(node)
                | Item::Opportunity(node)
                | Item::Box(node)
                | Item::Block(node) => *node,
            };
            let mut isolates = vec![];
            let mut ancestor = Some(node);
            while let Some(id) = ancestor {
                self.budget.charge(1)?;
                if id == parent {
                    break;
                }
                if let Some(value) = self.doc.nodes[id].attr("dir") {
                    if value.eq_ignore_ascii_case("ltr") || value.eq_ignore_ascii_case("rtl") {
                        isolates.push((id, value.eq_ignore_ascii_case("rtl")));
                    }
                }
                ancestor = self.doc.nodes[id].parent;
            }
            isolates.reverse();
            let shared = active_isolates
                .iter()
                .zip(&isolates)
                .take_while(|(left, right)| left == right)
                .count();
            for _ in shared..active_isolates.len() {
                paragraph.push('\u{2069}'); // PDI
            }
            for (_, rtl) in &isolates[shared..] {
                paragraph.push(if *rtl { '\u{2067}' } else { '\u{2066}' }); // RLI/LRI
            }
            active_isolates = isolates;
            starts.push(paragraph.len());
            match item {
                Item::Text { text, .. } => paragraph.push_str(text),
                Item::Break(_) => paragraph.push('\n'),
                Item::Opportunity(_) => paragraph.push('\u{200b}'),
                Item::Box(_) => paragraph.push('\u{fffc}'),
                Item::Block(_) => paragraph.push('\u{2029}'),
            }
        }
        for _ in 0..active_isolates.len() {
            paragraph.push('\u{2069}'); // PDI
        }
        let base = if self.styles[parent].direction_rtl {
            unicode_bidi::Level::rtl()
        } else {
            unicode_bidi::Level::ltr()
        };
        let bidi = unicode_bidi::BidiInfo::new(&paragraph, Some(base));
        let mut fragments = Vec::with_capacity(items.len());
        for (item, start) in items.iter().zip(starts) {
            let Item::Text { text, .. } = item else {
                fragments.push(vec![(
                    0..0,
                    bidi.levels.get(start).copied().unwrap_or(base),
                )]);
                continue;
            };
            if text.is_empty() {
                fragments.push(vec![(0..0, base)]);
                continue;
            }
            let mut item_fragments = Vec::new();
            let mut fragment_start = 0;
            let mut fragment_level = bidi.levels.get(start).copied().unwrap_or(base);
            for (offset, _) in text.char_indices().skip(1) {
                let level = bidi
                    .levels
                    .get(start + offset)
                    .copied()
                    .unwrap_or(fragment_level);
                if level != fragment_level {
                    item_fragments.push((fragment_start..offset, fragment_level));
                    fragment_start = offset;
                    fragment_level = level;
                }
            }
            item_fragments.push((fragment_start..text.len(), fragment_level));
            fragments.push(item_fragments);
        }
        Ok(fragments)
    }
    fn inline(
        &mut self,
        parent: NodeId,
        nodes: &[NodeId],
        x: Au,
        start: Au,
        width: Au,
        clip: Rect,
        floats: &[Floating],
        depth: usize,
    ) -> Result<Au> {
        let mut items = vec![];
        for id in nodes {
            self.collect(*id, &mut items, depth + 1)?;
        }
        if self.styles[parent].display == Display::ListItem && self.styles[parent].list_inside {
            let s = &self.styles[parent];
            let marker = self.marker(parent) + " ";
            self.budget.charge(marker.len() as u64 + 1)?;
            items.insert(
                0,
                Item::Text {
                    node: parent,
                    text: crate::text::transform_text(&marker, s),
                    space: false,
                },
            );
        }
        // Resolve the Unicode bidi paragraph before wrapping. Recomputing it
        // for each visual line loses the context that determines neutral and
        // isolate levels, so a wrapped `dir` subtree can otherwise jump to the
        // opposite side of its following text.
        let item_fragments = self.bidi_fragments(parent, &items)?;
        let mut resolved_items = Vec::with_capacity(items.len());
        for (item, fragments) in items.into_iter().zip(item_fragments) {
            match item {
                Item::Text { node, text, space } => {
                    let mut shaping_style = self.styles[node].clone();
                    shaping_style.transform = "none".into();
                    let mut shaped_fragments = Vec::with_capacity(fragments.len());
                    for (range, level) in fragments {
                        let graphical_inside_marker = node == parent
                            && self.styles[parent].display == Display::ListItem
                            && self.styles[parent].list_inside
                            && matches!(
                                self.styles[parent].list_type.as_str(),
                                "disc" | "circle" | "square"
                            );
                        let fragment = if graphical_inside_marker {
                            self.fonts
                                .shape_marker(&text[range], &shaping_style, self.budget)?
                        } else {
                            self.fonts.shape_resolved(
                                &text[range],
                                &shaping_style,
                                level.is_rtl(),
                                self.budget,
                            )?
                        };
                        shaped_fragments.push((fragment, level));
                    }
                    let logical_width = shaped_fragments
                        .iter()
                        .map(|(fragment, _)| fragment.width)
                        .sum();
                    for (fragment_index, (fragment, level)) in
                        shaped_fragments.into_iter().enumerate()
                    {
                        let fit_width = if fragment_index == 0 {
                            logical_width
                        } else {
                            fragment.width
                        };
                        resolved_items.push((
                            ResolvedItem::Text {
                                node,
                                run: fragment,
                                space,
                            },
                            level,
                            fragment_index != 0,
                            fit_width,
                        ));
                    }
                }
                Item::Break(_) => {
                    let level = fragments
                        .first()
                        .map(|(_, level)| *level)
                        .unwrap_or_else(unicode_bidi::Level::ltr);
                    resolved_items.push((ResolvedItem::Break, level, false, 0));
                }
                Item::Opportunity(_) => {
                    let level = fragments
                        .first()
                        .map(|(_, level)| *level)
                        .unwrap_or_else(unicode_bidi::Level::ltr);
                    resolved_items.push((ResolvedItem::Opportunity, level, false, 0));
                }
                Item::Box(node) => {
                    let level = fragments
                        .first()
                        .map(|(_, level)| *level)
                        .unwrap_or_else(unicode_bidi::Level::ltr);
                    resolved_items.push((ResolvedItem::Box(node), level, false, 0));
                }
                Item::Block(node) => {
                    let level = fragments
                        .first()
                        .map(|(_, level)| *level)
                        .unwrap_or_else(unicode_bidi::Level::ltr);
                    resolved_items.push((ResolvedItem::Block(node), level, false, 0));
                }
            }
        }
        let ps = self.styles[parent].clone();
        let (_, _, normal) = self.fonts.metrics(&ps);
        let default_height = if !ps.normal_line_height {
            ps.line_height
        } else {
            normal
        };
        let mut y = start;
        let (mut lx, mut lw) = self.line_space(x, y, width, default_height, floats);
        let mut pen = 0;
        let mut line: Vec<Placed> = vec![];
        let mut line_starts_with_emergency_continuation = false;
        let suppress_single_run_bidi_justification =
            |line: &[Placed],
             pending_space: &Option<(NodeId, Run, unicode_bidi::Level)>,
             next_level: unicode_bidi::Level,
             emergency_continuation: bool| {
                pending_space
                    .as_ref()
                    .is_some_and(|(_, _, separator_level)| {
                        *separator_level != next_level
                            && line.last().is_some_and(|item| match item {
                                Placed::Text { level, .. } | Placed::Box { level, .. } => {
                                    level == separator_level
                                }
                            })
                            && !emergency_continuation
                            && line.iter().all(|item| match item {
                                Placed::Text { run, .. } => {
                                    !run.text.chars().any(char::is_whitespace)
                                }
                                Placed::Box { .. } => false,
                            })
                    })
            };
        let (strut_a, strut_d, _) = self.fonts.metrics(&ps);
        let strut_above = strut_a + (default_height - strut_a - strut_d).div_euclid(2);
        let (mut line_ascent, marker_below) = self.marker_line_metrics(&ps, default_height);
        let mut line_height = line_ascent + marker_below;
        let mut pending_space: Option<(NodeId, Run, unicode_bidi::Level)> = None;
        let mut first = true;
        for (item, bidi_level, unbreakable_continuation, fit_width) in resolved_items {
            self.budget.charge(1)?;
            match item {
                ResolvedItem::Break => {
                    self.finish_line(
                        parent,
                        &line,
                        lx,
                        y,
                        lw,
                        pen,
                        line_height,
                        line_ascent,
                        false,
                        clip,
                    )?;
                    y = checked_add(y, line_height)?;
                    line.clear();
                    line_starts_with_emergency_continuation = false;
                    pen = 0;
                    line_height = default_height;
                    line_ascent = strut_above;
                    pending_space = None;
                    first = false;
                    (lx, lw) = self.line_space(x, y, width, default_height, floats);
                }
                ResolvedItem::Opportunity => {}
                ResolvedItem::Text { node, run, space } => {
                    let s = self.styles[node].clone();
                    let preserve = matches!(s.whitespace, WhiteSpace::Pre | WhiteSpace::PreWrap);
                    if run.text.is_empty() {
                        // An empty inline participates in vertical metrics,
                        // but it does not interrupt whitespace collapsing.
                        // In particular, the spaces on either side of
                        // `text <span></span> text` collapse into one.
                        let (_, _, font_height) = self.fonts.metrics(&s);
                        let used = if !s.normal_line_height {
                            s.line_height
                        } else {
                            font_height
                        };
                        let extra = used - run.ascent - run.descent;
                        let leading_above = extra.div_euclid(2);
                        let leading_below = extra - leading_above;
                        let vertical_shift = self.vertical_shift(&s);
                        let below = (line_height - line_ascent)
                            .max(run.descent + leading_below - vertical_shift);
                        line_ascent = line_ascent.max(run.ascent + leading_above + vertical_shift);
                        line_height = line_ascent + below;
                        if first && line.is_empty() {
                            pen += self.eval(ps.indent, width, &ps);
                        }
                        let empty_x = checked_add(
                            pen,
                            pending_space
                                .as_ref()
                                .map(|(_, run, _)| run.width)
                                .unwrap_or(0),
                        )?;
                        line.push(Placed::Text {
                            node,
                            run,
                            x: empty_x,
                            level: bidi_level,
                        });
                        continue;
                    }
                    if space && !preserve {
                        if !line.is_empty() && pending_space.is_none() {
                            pending_space = Some((node, run, bidi_level));
                        }
                        continue;
                    }
                    let sw = pending_space.as_ref().map(|(_, r, _)| r.width).unwrap_or(0);
                    let wrapping = !matches!(s.whitespace, WhiteSpace::Pre | WhiteSpace::Nowrap);
                    if wrapping
                        && line.is_empty()
                        && pen + sw + fit_width > lw
                        && (lw < width || width == 0)
                    {
                        if let Some(bottom) = floats
                            .iter()
                            .filter(|floating| {
                                floating.rect.y < y + default_height && floating.rect.bottom() > y
                            })
                            .map(|floating| floating.rect.bottom())
                            .min()
                        {
                            let (next_x, next_width) =
                                self.line_space(x, bottom, width, default_height, floats);
                            // A zero-width block still has to advance past an
                            // overlapping float before laying out overflowing
                            // inline content. The available width cannot grow
                            // in that degenerate containing block, but Gecko
                            // nevertheless applies the float's vertical
                            // exclusion and starts the line at its bottom.
                            if next_width > lw || width == 0 {
                                y = bottom;
                                lx = next_x;
                                lw = next_width;
                            }
                        }
                    }
                    let first_line_indent = if first && line.is_empty() {
                        self.eval(ps.indent, width, &ps)
                    } else {
                        0
                    };
                    let split_run = wrapping
                        && !(space && preserve)
                        && (s.word_break == "break-all"
                            || ((s.word_break == "break-word" || s.overflow_wrap != "normal")
                                && (run.width > lw
                                    || run.width > (lw - first_line_indent).max(0))));
                    let preserved_preferred_break = preserve
                        && matches!(line.last(), Some(Placed::Text { run, .. }) if run.text.ends_with(char::is_whitespace));
                    if split_run
                        && (pending_space.is_some() || preserved_preferred_break)
                        && !line.is_empty()
                        && bidi_level.is_rtl()
                        && pen + sw + run.width > lw
                    {
                        // A preceding space is a preferred break. Gecko takes
                        // it before emergency break-all opportunities inside
                        // the following RTL word, even when one more grapheme
                        // would fit on the current line. This applies to both
                        // collapsible and pre-wrap-preserved separators.
                        let suppress_justification = suppress_single_run_bidi_justification(
                            &line,
                            &pending_space,
                            bidi_level,
                            line_starts_with_emergency_continuation,
                        );
                        if ps.align == Align::Justify && !suppress_justification {
                            if let Some((n, r, level)) = pending_space.take() {
                                line.push(Placed::Text {
                                    node: n,
                                    run: r.clone(),
                                    x: pen,
                                    level,
                                });
                                pen = checked_add(pen, r.width)?;
                            }
                        }
                        self.finish_line(
                            parent,
                            &line,
                            lx,
                            y,
                            lw,
                            pen,
                            line_height,
                            line_ascent,
                            !suppress_justification,
                            clip,
                        )?;
                        y = checked_add(y, line_height)?;
                        line.clear();
                        line_starts_with_emergency_continuation = false;
                        pen = 0;
                        line_height = default_height;
                        line_ascent = strut_above;
                        pending_space = None;
                        first = false;
                        (lx, lw) = self.line_space(x, y, width, default_height, floats);
                    }
                    if wrapping
                        && !(space && preserve)
                        && s.word_break != "break-all"
                        && (!unbreakable_continuation
                            || s.word_break == "break-word"
                            || s.overflow_wrap != "normal")
                        && pen + sw + fit_width > lw
                        && !line.is_empty()
                    {
                        // Bidi resolution can split trailing neutral
                        // punctuation into a continuation fragment. Keep
                        // that fragment attached for ordinary wrapping, but
                        // `overflow-wrap` is explicitly allowed to break at
                        // every grapheme when the complete item cannot fit.
                        //
                        // A collapsible space at a justified soft wrap still
                        // belongs to Gecko's text range.  It is the expansion
                        // opportunity which makes a one-word intermediate
                        // line cover the full line box.  Preserve it for
                        // finish_line's justification pass instead of
                        // discarding it with the pending separator.
                        // When the next word changes bidi level, a separator
                        // that resolved with the sole preceding word is not a
                        // visible inter-word opportunity on that line. Gecko
                        // leaves that word and its natural trailing range
                        // unexpanded. Earlier same-line separators remain
                        // ordinary opportunities, so multi-word lines still
                        // justify normally.
                        let suppress_single_run_bidi_justification =
                            suppress_single_run_bidi_justification(
                                &line,
                                &pending_space,
                                bidi_level,
                                line_starts_with_emergency_continuation,
                            );
                        if ps.align == Align::Justify && !suppress_single_run_bidi_justification {
                            if let Some((n, r, level)) = pending_space.take() {
                                line.push(Placed::Text {
                                    node: n,
                                    run: r.clone(),
                                    x: pen,
                                    level,
                                });
                                pen = checked_add(pen, r.width)?;
                            }
                        }
                        self.finish_line(
                            parent,
                            &line,
                            lx,
                            y,
                            lw,
                            pen,
                            line_height,
                            line_ascent,
                            !suppress_single_run_bidi_justification,
                            clip,
                        )?;
                        y = checked_add(y, line_height)?;
                        line.clear();
                        line_starts_with_emergency_continuation = false;
                        pen = 0;
                        line_height = default_height;
                        line_ascent = strut_above;
                        pending_space = None;
                        first = false;
                        (lx, lw) = self.line_space(x, y, width, default_height, floats);
                    }
                    // The preceding item may have filled the reduced line
                    // beside a float.  Once it wraps, reconsider the new,
                    // empty line before placing an unbreakable run there.
                    // Gecko moves that run below the float when the full
                    // containing-block width can accommodate it; otherwise
                    // it would needlessly overflow several float-narrowed
                    // lines first.
                    if wrapping && line.is_empty() && fit_width > lw && lw < width {
                        if let Some(bottom) = floats
                            .iter()
                            .filter(|floating| {
                                floating.rect.y < y + default_height && floating.rect.bottom() > y
                            })
                            .map(|floating| floating.rect.bottom())
                            .min()
                        {
                            let (next_x, next_width) =
                                self.line_space(x, bottom, width, default_height, floats);
                            if next_width > lw && fit_width <= next_width {
                                y = bottom;
                                lx = next_x;
                                lw = next_width;
                            }
                        }
                    }
                    if let Some((n, r, level)) = pending_space.take() {
                        line.push(Placed::Text {
                            node: n,
                            run: r.clone(),
                            x: pen,
                            level,
                        });
                        pen += r.width;
                    }
                    if first && line.is_empty() {
                        pen += self.eval(ps.indent, width, &ps);
                    }
                    if split_run {
                        let mut shaping_style = s.clone();
                        shaping_style.transform = "none".into();
                        let mut offset = 0;
                        while offset < run.text.len() {
                            let ends: Vec<_> = run.text[offset..]
                                .grapheme_indices(true)
                                .map(|(index, grapheme)| offset + index + grapheme.len())
                                .collect();
                            let room = (lw - pen).max(0);
                            let (mut lo, mut hi) = (0usize, ends.len());
                            while lo < hi {
                                self.budget.charge(1)?;
                                let mid = lo + (hi - lo).div_ceil(2);
                                let candidate = self.fonts.shape_resolved_with_context(
                                    &run.text[offset..ends[mid - 1]],
                                    &run.text[..offset],
                                    &run.text[ends[mid - 1]..],
                                    &shaping_style,
                                    bidi_level.is_rtl(),
                                    self.budget,
                                )?;
                                // Gecko chooses emergency breaks from the
                                // already-shaped word.  That preserves the
                                // advance adjustment at the following glyph
                                // (for example `ke`) even though it lands on
                                // the next line.  Re-shaping each candidate
                                // independently can overestimate the final
                                // glyph and wrap one character too early.
                                let measured = if bidi_level.is_rtl() {
                                    candidate.width
                                } else {
                                    run.ltr_range_width(offset, ends[mid - 1])
                                        .unwrap_or(candidate.width)
                                };
                                // Negative letter spacing participates in
                                // Gecko's fit decision for both `break-all`
                                // and emergency overflow wrapping.  Do not add
                                // the terminal adjustment back here: doing so
                                // strands a grapheme that the painted advance
                                // still fits on this line.
                                let fit_measure = measured;
                                if fit_measure <= room {
                                    lo = mid;
                                } else {
                                    hi = mid - 1;
                                }
                            }
                            if s.word_break == "break-all" && lo > 1 {
                                let boundary = ends[lo - 1];
                                if run.text[boundary..]
                                    .chars()
                                    .next()
                                    .is_some_and(prohibited_soft_line_start)
                                {
                                    // `break-all` adds emergency
                                    // opportunities between letters, but it
                                    // does not discard the ordinary ban on a
                                    // leading hyphen or closing punctuation.
                                    // Keep one preceding grapheme with that
                                    // punctuation instead of stranding the
                                    // punctuation at the next line's start.
                                    lo -= 1;
                                }
                            }
                            if lo == 0 && !line.is_empty() {
                                if !preserve
                                    && matches!(line.last(), Some(Placed::Text { run, .. }) if run.text.chars().all(char::is_whitespace))
                                {
                                    if let Some(Placed::Text { run, .. }) = line.pop() {
                                        pen -= run.width;
                                    }
                                }
                                self.finish_line(
                                    parent,
                                    &line,
                                    lx,
                                    y,
                                    lw,
                                    pen,
                                    line_height,
                                    line_ascent,
                                    true,
                                    clip,
                                )?;
                                y = checked_add(y, line_height)?;
                                line.clear();
                                line_starts_with_emergency_continuation = false;
                                pen = 0;
                                line_height = default_height;
                                line_ascent = strut_above;
                                first = false;
                                (lx, lw) = self.line_space(x, y, width, default_height, floats);
                                continue;
                            }
                            let end = ends[lo.saturating_sub(1)];
                            let end = if lo == 0 { ends[0] } else { end };
                            let mut piece = self.fonts.shape_resolved_with_context(
                                &run.text[offset..end],
                                &run.text[..offset],
                                &run.text[end..],
                                &shaping_style,
                                bidi_level.is_rtl(),
                                self.budget,
                            )?;
                            if !bidi_level.is_rtl() {
                                if let Some(boundary_width) = run.ltr_range_width(offset, end) {
                                    // Keep the already-shaped advance as well
                                    // as using it for the fit decision. A
                                    // break between `T` and `w`, for example,
                                    // retains Gecko's cross-boundary kerning
                                    // on the terminal `T` even though the
                                    // following glyph paints on the next line.
                                    piece.width = boundary_width;
                                }
                            }
                            let (_, _, font_height) = self.fonts.metrics(&s);
                            let used = if !s.normal_line_height {
                                s.line_height
                            } else {
                                font_height
                            };
                            let extra = used - piece.ascent - piece.descent;
                            let leading_above = extra.div_euclid(2);
                            let leading_below = extra - leading_above;
                            let below =
                                (line_height - line_ascent).max(piece.descent + leading_below);
                            line_ascent = line_ascent.max(piece.ascent + leading_above);
                            line_height = line_ascent + below;
                            line.push(Placed::Text {
                                node,
                                run: piece.clone(),
                                x: pen,
                                level: bidi_level,
                            });
                            if line.len() == 1 && offset > 0 {
                                line_starts_with_emergency_continuation = true;
                            }
                            pen = checked_add(pen, piece.width)?;
                            offset = end;
                            if offset < run.text.len() {
                                self.finish_line(
                                    parent,
                                    &line,
                                    lx,
                                    y,
                                    lw,
                                    pen,
                                    line_height,
                                    line_ascent,
                                    true,
                                    clip,
                                )?;
                                y = checked_add(y, line_height)?;
                                line.clear();
                                line_starts_with_emergency_continuation = false;
                                pen = 0;
                                line_height = default_height;
                                line_ascent = strut_above;
                                first = false;
                                (lx, lw) = self.line_space(x, y, width, default_height, floats);
                            }
                        }
                    } else {
                        let (_, _, h) = self.fonts.metrics(&s);
                        let used = if !s.normal_line_height {
                            s.line_height
                        } else {
                            h
                        };
                        let extra = used - run.ascent - run.descent;
                        let leading_above = extra.div_euclid(2);
                        let leading_below = extra - leading_above;
                        let vertical_shift = self.vertical_shift(&s);
                        let below = (line_height - line_ascent)
                            .max(run.descent + leading_below - vertical_shift);
                        line_ascent = line_ascent.max(run.ascent + leading_above + vertical_shift);
                        line_height = line_ascent + below;
                        pen = checked_add(pen, run.width)?;
                        let xx = pen - run.width;
                        line.push(Placed::Text {
                            node,
                            run,
                            x: xx,
                            level: bidi_level,
                        });
                    }
                }
                ResolvedItem::Block(id) => {
                    if !line.is_empty() {
                        let has_content = line.iter().any(|item| match item {
                            Placed::Text { run, .. } => !run.text.is_empty(),
                            Placed::Box { .. } => true,
                        });
                        if has_content {
                            self.finish_line(
                                parent,
                                &line,
                                lx,
                                y,
                                lw,
                                pen,
                                line_height,
                                line_ascent,
                                false,
                                clip,
                            )?;
                            y = checked_add(y, line_height)?;
                        }
                        line.clear();
                        line_starts_with_emergency_continuation = false;
                    }
                    let s = self.styles[id].clone();
                    let margins = self.margins(&s, width);
                    y = checked_add(y, margins.top)?;
                    let r = self.block(id, x, y, width, None, clip, depth + 1)?;
                    y = checked_add(r.bottom(), margins.bottom)?;
                    pending_space = None;
                    pen = 0;
                    line_height = default_height;
                    line_ascent = strut_above;
                    first = false;
                    (lx, lw) = self.line_space(x, y, width, default_height, floats);
                }
                ResolvedItem::Box(id) => {
                    let s = self.styles[id].clone();
                    let margins = self.margins(&s, width);
                    let a = self.scene.primitives.len();
                    let ln = self.scene.lines.len();
                    let r = if self.doc.nodes[id].tag == "img" {
                        self.image_box(id, 0, 0, width, clip)?
                    } else {
                        let (min, max) = self.measure(id, depth + 1)?;
                        let e = self.insets(&s, width);
                        let shrink_available = (width - margins.left - margins.right).max(0);
                        let w = self
                            .val(s.width, width, &s)
                            .map(|n| {
                                if s.border_box {
                                    n
                                } else {
                                    n + e.left + e.right
                                }
                            })
                            .unwrap_or(max.min(shrink_available).max(min));
                        // Percentage padding and min/max constraints remain
                        // relative to the containing block, not the resolved
                        // shrink-to-fit width passed through `forced`.
                        self.block(id, 0, 0, width, Some(w), clip, depth + 1)?
                    };
                    let b = self.scene.primitives.len();
                    // Preserve only the inline-block's private lines. If the
                    // box causes the current outer line to wrap, finish_line
                    // appends that preceding line before this box is placed;
                    // taking the end index later would translate the already
                    // finished outer line together with the inline-block.
                    let line_end = self.scene.lines.len();
                    let advance = margins.left + r.w + margins.right;
                    let sw = pending_space.as_ref().map(|(_, r, _)| r.width).unwrap_or(0);
                    if pen + sw + advance > lw
                        && !line.is_empty()
                        && !matches!(ps.whitespace, WhiteSpace::Nowrap | WhiteSpace::Pre)
                    {
                        self.finish_line(
                            parent,
                            &line,
                            lx,
                            y,
                            lw,
                            pen,
                            line_height,
                            line_ascent,
                            true,
                            clip,
                        )?;
                        y = checked_add(y, line_height)?;
                        line.clear();
                        line_starts_with_emergency_continuation = false;
                        pen = 0;
                        line_height = default_height;
                        line_ascent = strut_above;
                        pending_space = None;
                        (lx, lw) = self.line_space(x, y, width, default_height, floats);
                    }
                    if line.is_empty()
                        && advance > lw
                        && lw < width
                        && !matches!(ps.whitespace, WhiteSpace::Nowrap | WhiteSpace::Pre)
                    {
                        if let Some(bottom) = floats
                            .iter()
                            .filter(|floating| {
                                floating.rect.y < y + default_height && floating.rect.bottom() > y
                            })
                            .map(|floating| floating.rect.bottom())
                            .min()
                        {
                            let (next_x, next_width) =
                                self.line_space(x, bottom, width, default_height, floats);
                            if next_width > lw {
                                y = bottom;
                                lx = next_x;
                                lw = next_width;
                            }
                        }
                    }
                    if let Some((n, run, level)) = pending_space.take() {
                        pen += run.width;
                        line.push(Placed::Text {
                            node: n,
                            x: pen - run.width,
                            run,
                            level,
                        });
                    }
                    let below = (line_height - line_ascent).max(0);
                    match s.vertical_align.as_str() {
                        "bottom" => {
                            // A bottom-aligned tall box grows the line upward:
                            // preserve the strut's below-baseline extent and
                            // move the baseline down by the added height.
                            let completed = line_height.max(margins.top + r.h + margins.bottom);
                            line_ascent += completed - line_height;
                            line_height = completed;
                        }
                        "top" | "text-top" | "text-bottom" => {
                            // These alignments position the margin box against
                            // the completed line. A box shorter than the strut
                            // does not enlarge that line merely because its
                            // top would sit above the text baseline.
                            line_height = line_height.max(margins.top + r.h + margins.bottom);
                        }
                        "middle" => {
                            // The margin-box midpoint sits one half x-height
                            // above the parent baseline. Account for both
                            // extents while constructing the line box; merely
                            // increasing its total height leaves a tall middle
                            // box protruding above the line in Gecko.
                            let margin_height = margins.top + r.h + margins.bottom;
                            let above = margin_height / 2 + self.fonts.x_height(&ps) / 2;
                            let below_box = margin_height - above;
                            line_ascent = line_ascent.max(above);
                            line_height = line_ascent + below.max(below_box);
                        }
                        _ => {
                            // An inline-block participates with the baseline
                            // of its last in-flow line. Replaced elements use
                            // their bottom edge, as recorded by image_box.
                            let box_baseline = self.scene.boxes[id]
                                .as_ref()
                                .map(|layout| (layout.baseline - r.y).clamp(0, r.h))
                                .unwrap_or(r.h);
                            let shift = self.vertical_shift(&s);
                            line_ascent = line_ascent.max(margins.top + box_baseline + shift);
                            line_height = line_ascent
                                + below.max(margins.bottom + r.h - box_baseline - shift);
                        }
                    }
                    line.push(Placed::Box {
                        id,
                        first: a,
                        last: b,
                        lines: (ln, line_end),
                        x: pen,
                        rect: r,
                        margins,
                        advance,
                        level: bidi_level,
                    });
                    pen = checked_add(pen, advance)?;
                }
            }
        }
        if line.iter().any(|item| match item {
            Placed::Text { run, .. } => !run.text.is_empty(),
            Placed::Box { .. } => true,
        }) {
            self.finish_line(
                parent,
                &line,
                lx,
                y,
                lw,
                pen,
                line_height,
                line_ascent,
                false,
                clip,
            )?;
            y = checked_add(y, line_height)?;
        }
        Ok(y)
    }
    fn finish_line(
        &mut self,
        parent: NodeId,
        line: &[Placed],
        x: Au,
        y: Au,
        width: Au,
        used: Au,
        h: Au,
        ascent: Au,
        justify_line: bool,
        clip: Rect,
    ) -> Result<()> {
        let ps = self.styles[parent].clone();
        // Keep a collapsible space in the same shaped run as its adjoining
        // text when both belong to one DOM node and one bidi level. Gecko's
        // text-run itemizer does this before handing glyphs to WebRender. In
        // addition to preserving contextual shaping, it prevents the two
        // runs from acquiring different floating-point origins during
        // rasterization. Do not coalesce across nodes: those boundaries carry
        // link, decoration, language and accessibility semantics.
        let mut coalesced: Vec<Placed> = Vec::with_capacity(line.len());
        let coalescible = |left: &Placed, right: &Placed| match (left, right) {
            (
                Placed::Text {
                    node: left_node,
                    run: left_run,
                    x: left_x,
                    level: left_level,
                },
                Placed::Text {
                    node: right_node,
                    run: right_run,
                    x: right_x,
                    level: right_level,
                },
            ) => {
                let whitespace_boundary = left_run
                    .text
                    .chars()
                    .next_back()
                    .is_some_and(char::is_whitespace)
                    || right_run
                        .text
                        .chars()
                        .next()
                        .is_some_and(char::is_whitespace);
                left_node == right_node
                    && left_level == right_level
                    && !self.styles[*left_node].direction_rtl
                    && *left_x + left_run.width == *right_x
                    && whitespace_boundary
            }
            _ => false,
        };
        let mut start = 0;
        while start < line.len() {
            let mut end = start + 1;
            while end < line.len() && coalescible(&line[end - 1], &line[end]) {
                end += 1;
            }
            if end - start > 1 {
                let Placed::Text { node, x, level, .. } = &line[start] else {
                    unreachable!();
                };
                let mut expected_width = 0;
                let mut combined = String::new();
                for item in &line[start..end] {
                    let Placed::Text { run, .. } = item else {
                        unreachable!();
                    };
                    expected_width = checked_add(expected_width, run.width)?;
                    combined.push_str(&run.text);
                }
                let shaped = self
                    .fonts
                    .shape(&combined, &self.styles[*node], self.budget)?;
                if shaped.width == expected_width {
                    coalesced.push(Placed::Text {
                        node: *node,
                        run: shaped,
                        x: *x,
                        level: *level,
                    });
                } else {
                    // Rare contextual-width mismatch: retain the former
                    // pairwise behavior exactly instead of changing line
                    // geometry merely for the fast path.
                    for item in &line[start..end] {
                        let mut merged = false;
                        if let (
                            Some(Placed::Text {
                                node: previous_node,
                                run: previous_run,
                                x: previous_x,
                                level: previous_level,
                            }),
                            Placed::Text {
                                node,
                                run,
                                x: current_x,
                                level,
                            },
                        ) = (coalesced.last_mut(), item)
                        {
                            let whitespace_boundary = previous_run
                                .text
                                .chars()
                                .next_back()
                                .is_some_and(char::is_whitespace)
                                || run.text.chars().next().is_some_and(char::is_whitespace);
                            if previous_node == node
                                && previous_level == level
                                && !self.styles[*node].direction_rtl
                                && *previous_x + previous_run.width == *current_x
                                && whitespace_boundary
                            {
                                let expected_width = previous_run.width + run.width;
                                let combined = format!("{}{}", previous_run.text, run.text);
                                let shaped = self.fonts.shape(
                                    &combined,
                                    &self.styles[*node],
                                    self.budget,
                                )?;
                                if shaped.width == expected_width {
                                    *previous_run = shaped;
                                    merged = true;
                                }
                            }
                        }
                        if !merged {
                            coalesced.push(item.clone());
                        }
                    }
                }
            } else {
                coalesced.push(line[start].clone());
            }
            start = end;
        }
        if ps.direction_rtl {
            // `text-indent` is measured from the logical start edge.  The
            // indent contributes to the first line's used width, but in RTL
            // it must not also remain in every item's physical x coordinate:
            // doing both cancels the indent when start alignment computes its
            // right-edge offset.
            let origin = coalesced.first().map(|item| match item {
                Placed::Text { x, .. } | Placed::Box { x, .. } => *x,
            });
            if let Some(origin) = origin.filter(|origin| *origin != 0) {
                for item in &mut coalesced {
                    match item {
                        Placed::Text { x, .. } | Placed::Box { x, .. } => {
                            *x = checked_add(*x, -origin)?;
                        }
                    }
                }
            }
        }
        let mut used = used;
        let mut clipped_preserved_hanging_advance = None;
        let mut expanded_trailing_soft_wrap_only = false;
        if used > width && !(ps.whitespace == WhiteSpace::PreWrap && ps.align == Align::Justify) {
            if let Some(Placed::Text { run, .. }) = coalesced.last_mut() {
                let cutoff = run.text.trim_end_matches(char::is_whitespace).len();
                if cutoff < run.text.len() {
                    if let Some(trailing) = run.contextual_range_width(cutoff, run.text.len()) {
                        // A non-justified pre-wrap line may place a preserved
                        // separator after its last visible word even when the
                        // separator's natural advance crosses the line edge.
                        // Gecko's range geometry clips that invisible hanging
                        // advance at the edge; do the same without touching
                        // any painted glyph.
                        let clipped = (used - width).min(trailing);
                        run.width -= clipped;
                        used -= clipped;
                    }
                }
            }
        }
        if justify_line && ps.align == Align::Justify {
            if matches!(ps.whitespace, WhiteSpace::Normal | WhiteSpace::PreLine) {
                let mut trimming_trailing_space = true;
                for item in coalesced.iter_mut().rev() {
                    match item {
                        Placed::Text { run, .. } if trimming_trailing_space => {
                            let cutoff = run.text.trim_end_matches(char::is_whitespace).len();
                            if cutoff < run.text.len() {
                                let trailing = run
                                    .contextual_range_width(cutoff, run.text.len())
                                    .unwrap_or(0);
                                // A collapsible separator retained at a soft
                                // wrap has zero natural advance for
                                // justification. It may receive expansion as
                                // the sole opportunity on a one-word line,
                                // but it must not steal width from an earlier
                                // visible inter-word gap.
                                run.width -= trailing;
                                used -= trailing;
                            }
                            trimming_trailing_space = cutoff == 0;
                        }
                        Placed::Text { .. } => {}
                        Placed::Box { .. } => trimming_trailing_space = false,
                    }
                }
            }
            let mut justification_cutoffs = coalesced
                .iter()
                .map(|item| match item {
                    Placed::Text { run, .. } => run.text.len(),
                    Placed::Box { .. } => 0,
                })
                .collect::<Vec<_>>();
            if ps.whitespace == WhiteSpace::PreWrap {
                let mut trimming_hanging_space = true;
                for (item, cutoff) in coalesced.iter().zip(&mut justification_cutoffs).rev() {
                    match item {
                        Placed::Text { run, .. } if trimming_hanging_space => {
                            *cutoff = run.text.trim_end_matches(char::is_whitespace).len();
                            trimming_hanging_space = *cutoff == 0;
                        }
                        Placed::Text { .. } => {}
                        Placed::Box { .. } => trimming_hanging_space = false,
                    }
                }
            }
            let hanging_advance = if ps.whitespace == WhiteSpace::PreWrap {
                coalesced
                    .iter()
                    .zip(&justification_cutoffs)
                    .map(|(item, cutoff)| match item {
                        Placed::Text { run, .. } if *cutoff < run.text.len() => run
                            .contextual_range_width(*cutoff, run.text.len())
                            .unwrap_or(0),
                        _ => 0,
                    })
                    .sum()
            } else {
                0
            };
            let justification_used = used - hanging_advance;
            let mut hanging_opportunities = 0usize;
            let justification_ends = if ps.whitespace == WhiteSpace::PreWrap {
                let mut seen_non_whitespace = false;
                coalesced
                    .iter()
                    .zip(&justification_cutoffs)
                    .enumerate()
                    .map(|(item_index, (item, cutoff))| match item {
                        Placed::Text { run, .. } => {
                            let mut ends = Vec::new();
                            let characters = run.text.char_indices().collect::<Vec<_>>();
                            for (index, (offset, character)) in
                                characters.iter().copied().enumerate()
                            {
                                let end = offset + character.len_utf8();
                                if character.is_whitespace() {
                                    let trailing = end > *cutoff;
                                    // A sequence of N internal preserved
                                    // spaces has N+1 expansion opportunities:
                                    // one between each pair plus one at both
                                    // outer edges. Leading and hanging
                                    // trailing sequences have only N because
                                    // their outside edge cannot justify.
                                    // Attach the internal sequence's extra
                                    // opportunity to its last space; spaces
                                    // carry no ink, so this preserves the
                                    // painted positions while expressing the
                                    // correct total weight.
                                    let next_is_non_whitespace = characters
                                        .get(index + 1)
                                        .is_some_and(|(_, next)| !next.is_whitespace())
                                        || (index + 1 == characters.len()
                                            && coalesced[item_index + 1..]
                                                .iter()
                                                .find_map(|following| match following {
                                                    Placed::Text { run, .. }
                                                        if run.text.is_empty() =>
                                                    {
                                                        None
                                                    }
                                                    Placed::Text { run, .. } => run
                                                        .text
                                                        .chars()
                                                        .next()
                                                        .map(|next| !next.is_whitespace()),
                                                    Placed::Box { .. } => Some(true),
                                                })
                                                .unwrap_or(false));
                                    let weight = 1 + usize::from(
                                        !trailing && seen_non_whitespace && next_is_non_whitespace,
                                    );
                                    ends.extend(std::iter::repeat_n(end, weight));
                                    if trailing {
                                        hanging_opportunities += weight;
                                    }
                                } else {
                                    seen_non_whitespace = true;
                                }
                            }
                            ends
                        }
                        Placed::Box { .. } => {
                            seen_non_whitespace = true;
                            Vec::new()
                        }
                    })
                    .collect::<Vec<_>>()
            } else {
                let mut cutoffs = coalesced
                    .iter()
                    .map(|item| match item {
                        Placed::Text { run, .. } => run.text.len(),
                        Placed::Box { .. } => 0,
                    })
                    .collect::<Vec<_>>();
                let mut trimming_trailing_space = true;
                for (item, cutoff) in coalesced.iter().zip(&mut cutoffs).rev() {
                    match item {
                        Placed::Text { run, .. } if trimming_trailing_space => {
                            *cutoff = run.text.trim_end_matches(char::is_whitespace).len();
                            trimming_trailing_space = *cutoff == 0;
                        }
                        Placed::Text { .. } => {}
                        Placed::Box { .. } => trimming_trailing_space = false,
                    }
                }
                let visible = coalesced
                    .iter()
                    .zip(&cutoffs)
                    .map(|(item, cutoff)| match item {
                        Placed::Text { run, .. } => run
                            .text
                            .char_indices()
                            .filter_map(|(offset, character)| {
                                let end = offset + character.len_utf8();
                                (character.is_whitespace() && end <= *cutoff).then_some(end)
                            })
                            .collect::<Vec<_>>(),
                        Placed::Box { .. } => Vec::new(),
                    })
                    .collect::<Vec<_>>();
                if visible.iter().any(|ends| !ends.is_empty()) {
                    visible
                } else {
                    // A single-word intermediate line has no internal gap.
                    // Gecko expands its retained soft-wrap separator so the
                    // text range still covers the justified line box.
                    expanded_trailing_soft_wrap_only = true;
                    coalesced
                        .iter()
                        .map(|item| match item {
                            Placed::Text { run, .. } => run
                                .text
                                .char_indices()
                                .filter_map(|(offset, character)| {
                                    let end = offset + character.len_utf8();
                                    character.is_whitespace().then_some(end)
                                })
                                .collect::<Vec<_>>(),
                            Placed::Box { .. } => Vec::new(),
                        })
                        .collect::<Vec<_>>()
                }
            };
            let opportunities = justification_ends.iter().map(Vec::len).sum::<usize>();
            let visible_opportunities = opportunities - hanging_opportunities;
            if visible_opportunities == 0 && used > width {
                if let Some(Placed::Text { run, .. }) = coalesced.last_mut() {
                    let cutoff = run.text.trim_end_matches(char::is_whitespace).len();
                    if cutoff < run.text.len() {
                        if let Some(trailing) = run.contextual_range_width(cutoff, run.text.len()) {
                            // A line containing only a trailing preserved
                            // separator has nothing Gecko can justify.  The
                            // separator still hangs for alignment, but range
                            // geometry is clipped when its natural advance
                            // alone crosses the line edge.  Lines with a real
                            // (visible) opportunity take the expansion path
                            // below and retain their expanded hanging space.
                            let clipped = (used - width).min(trailing);
                            clipped_preserved_hanging_advance = Some(trailing);
                            run.width -= clipped;
                            used -= clipped;
                        }
                    }
                }
            }
            if visible_opportunities > 0 && justification_used < width {
                // Pre-wrap trailing spaces hang outside the line box. They
                // are excluded from both the expansion opportunities and
                // the occupied width: Gecko first justifies the visible
                // content to the edge, then leaves the trailing advance
                // protruding beyond it.
                let visible_extra = width - justification_used;
                let extra = visible_extra * opportunities as Au / visible_opportunities as Au;
                let allocations: Vec<Au> = (0..opportunities)
                    .map(|index| {
                        // Gecko consumes justification width cumulatively:
                        // floor(extra * handled / opportunities).  Taking
                        // adjacent differences spreads indivisible app units
                        // through the line instead of front-loading every
                        // remainder unit into its first spaces.
                        let before = extra * index as Au / opportunities as Au;
                        let after = extra * (index + 1) as Au / opportunities as Au;
                        after - before
                    })
                    .collect();
                let mut opportunity = 0usize;
                let mut preceding = 0;
                for (item, whitespace_ends) in coalesced.iter_mut().zip(justification_ends) {
                    match item {
                        Placed::Text { run, x, .. } => {
                            *x = checked_add(*x, preceding)?;
                            let run_extra: Au = allocations
                                [opportunity..opportunity + whitespace_ends.len()]
                                .iter()
                                .sum();
                            for glyph in &mut run.glyphs {
                                let passed = whitespace_ends
                                    .iter()
                                    .take_while(|end| **end <= glyph.cluster as usize)
                                    .count();
                                glyph.x = checked_add(
                                    glyph.x,
                                    allocations[opportunity..opportunity + passed].iter().sum(),
                                )?;
                            }
                            run.width = checked_add(run.width, run_extra)?;
                            preceding = checked_add(preceding, run_extra)?;
                            opportunity += whitespace_ends.len();
                        }
                        Placed::Box { x, .. } => {
                            *x = checked_add(*x, preceding)?;
                        }
                    }
                }
                used = checked_add(used, extra)?;
            }
        }
        let line = coalesced.as_slice();
        let mut shortened = vec![];
        let ellipsis = ps.overflow_hidden
            && ps.text_overflow == "ellipsis"
            && used > width
            && !ps.direction_rtl
            && matches!(ps.align, Align::Start | Align::Left);
        if ellipsis {
            let mark = self.fonts.shape("…", &ps, self.budget)?;
            let room = (width - mark.width).max(0);
            for item in line {
                match item {
                    Placed::Text {
                        node,
                        run,
                        x: xx,
                        level,
                    } => {
                        if *xx >= room {
                            continue;
                        }
                        if *xx + run.width <= room {
                            shortened.push(item.clone());
                            continue;
                        }
                        let mut boundaries: Vec<_> =
                            run.text.grapheme_indices(true).map(|(i, _)| i).collect();
                        boundaries.push(run.text.len());
                        let (mut lo, mut hi) = (0, boundaries.len());
                        while lo + 1 < hi {
                            self.budget.charge(1)?;
                            let mid = lo + (hi - lo) / 2;
                            let candidate = self.fonts.shape(
                                &run.text[..boundaries[mid]],
                                &self.styles[*node],
                                self.budget,
                            )?;
                            if candidate.width <= room - *xx {
                                lo = mid;
                            } else {
                                hi = mid;
                            }
                        }
                        if boundaries[lo] > 0 {
                            let prefix = self.fonts.shape(
                                &run.text[..boundaries[lo]],
                                &self.styles[*node],
                                self.budget,
                            )?;
                            shortened.push(Placed::Text {
                                node: *node,
                                run: prefix,
                                x: *xx,
                                level: *level,
                            });
                        }
                    }
                    Placed::Box {
                        first,
                        last,
                        x: xx,
                        advance,
                        ..
                    } => {
                        if *xx + advance <= room {
                            shortened.push(item.clone());
                        } else {
                            for p in &mut self.scene.primitives[*first..*last] {
                                p.clip = Rect::default();
                            }
                        }
                    }
                }
            }
            let end = shortened
                .iter()
                .map(|p| match p {
                    Placed::Text { x, run, .. } => x + run.width,
                    Placed::Box { x, advance, .. } => x + advance,
                })
                .max()
                .unwrap_or(0);
            shortened.push(Placed::Text {
                node: parent,
                // Gecko rasterizes the marker at the zero subpixel phase for
                // this trailing half-pixel advance.
                x: (end - PX / 2).max(0),
                run: mark,
                level: unicode_bidi::Level::ltr(),
            });
        }
        let line = if ellipsis { shortened.as_slice() } else { line };
        let hanging = if matches!(
            ps.whitespace,
            WhiteSpace::Normal | WhiteSpace::PreLine | WhiteSpace::PreWrap
        ) {
            // Collapsible whitespace at a soft line break has no advance for
            // alignment. It can remain in the shaped line (its glyph has no
            // ink), but including its width shifts right/start-aligned RTL
            // lines left by roughly one space. Pre-wrap also hangs trailing
            // spaces rather than using them to align the line.
            let mut hanging = 0;
            for item in line.iter().rev() {
                let Placed::Text { run, .. } = item else {
                    break;
                };
                let cutoff = run.text.trim_end_matches(char::is_whitespace).len();
                if cutoff == run.text.len() {
                    break;
                }
                hanging += run
                    .contextual_range_width(cutoff, run.text.len())
                    .unwrap_or(0);
                if cutoff != 0 {
                    break;
                }
            }
            hanging
        } else {
            0
        };
        // Clipping a preserved trailing run changes its reported range width,
        // not the logical advance that Gecko excludes when aligning RTL text.
        // Retain that pre-clip advance so a negative or positive text-indent
        // changes the first-line extent without moving its aligned origin.
        let hanging = clipped_preserved_hanging_advance.unwrap_or(hanging);
        let aligned_used = used - hanging;
        // An overflowing line follows the paragraph's base direction rather
        // than its alignment keyword. Gecko lets every overlong RTL line
        // overflow to the physical left (and every LTR line to the right),
        // including `text-align: end`, `left`, and `center`.
        let offset = if aligned_used > width {
            if ps.direction_rtl {
                width - aligned_used
            } else {
                0
            }
        } else {
            match ps.align {
                Align::Center => {
                    let free = width - aligned_used;
                    // A half app-unit left over from centering is assigned to the
                    // logical end edge: LTR starts at the lower coordinate, while
                    // RTL starts one app-unit farther right.
                    if free > 0 && ps.direction_rtl {
                        (free + 1) / 2
                    } else if free > 0 {
                        free / 2
                    } else {
                        0
                    }
                }
                Align::Right if ps.direction_rtl => width - aligned_used,
                Align::Right => width - aligned_used,
                Align::Start | Align::Justify if ps.direction_rtl => width - aligned_used,
                Align::End if ps.direction_rtl => 0,
                Align::End => width - aligned_used,
                _ => 0,
            }
        };
        let baseline = y + ascent;
        self.scene.lines.push(LineBox {
            parent,
            rect: Rect::new(x, y, width, h),
            baseline,
        });
        let levels: Vec<_> = line
            .iter()
            .map(|item| match item {
                Placed::Text { level, .. } | Placed::Box { level, .. } => *level,
            })
            .collect();
        let visual = unicode_bidi::BidiInfo::reorder_visual(&levels);
        let mut positions = vec![0i64; line.len()];
        let mut advance = 0;
        let reorder = visual.iter().enumerate().any(|(i, j)| i != *j);
        for index in visual {
            positions[index] = advance;
            advance += match &line[index] {
                Placed::Text { run, .. } => run.width,
                Placed::Box { advance, .. } => *advance,
            };
        }
        let logical_leading_whitespace = matches!(
            line.first(),
            Some(Placed::Text { run, .. }) if run.text.starts_with(char::is_whitespace)
        );
        let rtl_leading_hanging = ps.direction_rtl && hanging > 0 && !logical_leading_whitespace;
        let explicit_rtl_hanging =
            rtl_leading_hanging && !reorder && expanded_trailing_soft_wrap_only;
        if (reorder && rtl_leading_hanging) || explicit_rtl_hanging {
            // Logical trailing whitespace is visually leading in an RTL
            // line. Alignment excludes the hanging advance, so it must extend
            // before the aligned content rather than displacing that content
            // to the right. Bidi reordering normally supplies the visual
            // order, but an all-Latin run and its neutral separator can have
            // equal resolved levels; in that case reorder_visual is the
            // identity and the hanging suffix must be placed explicitly.
            for position in &mut positions {
                *position -= hanging;
            }
        }
        let use_visual_positions = reorder || explicit_rtl_hanging;
        let mut inline_backgrounds: Vec<(NodeId, Rect)> = vec![];
        for (index, p) in line.iter().enumerate() {
            if let Placed::Text {
                node, run, x: xx, ..
            } = p
            {
                let xx = if use_visual_positions {
                    positions[index]
                } else {
                    *xx
                };
                let r = Rect::new(
                    x + offset + xx,
                    baseline - run.ascent,
                    run.width,
                    run.ascent + run.descent,
                );
                let mut ancestor = self.doc.nodes[*node].parent;
                while let Some(id) = ancestor {
                    self.budget.charge(1)?;
                    if self.styles[id].display != Display::Inline {
                        break;
                    }
                    if self.styles[id].background_color & 255 != 0 {
                        if let Some((_, bounds)) =
                            inline_backgrounds.iter_mut().find(|(i, _)| *i == id)
                        {
                            let left = bounds.x.min(r.x);
                            let top = bounds.y.min(r.y);
                            *bounds = Rect::new(
                                left,
                                top,
                                bounds.right().max(r.right()) - left,
                                bounds.bottom().max(r.bottom()) - top,
                            );
                        } else {
                            inline_backgrounds.push((id, r));
                        }
                    }
                    ancestor = self.doc.nodes[id].parent;
                }
            }
        }
        inline_backgrounds.sort_by_key(|(id, _)| self.doc.nodes[*id].depth);
        for (id, r) in inline_backgrounds {
            let s = self.styles[id].clone();
            self.rect(r, s.background_color, self.corners(&s, r), clip, &s)?;
        }
        for (index, p) in line.iter().enumerate() {
            let bidi_x = positions[index];
            match p {
                Placed::Text {
                    node,
                    run,
                    x: original_x,
                    ..
                } => {
                    let xx = if use_visual_positions {
                        &bidi_x
                    } else {
                        original_x
                    };
                    let s = self.styles[*node].clone();
                    let yy = baseline - self.vertical_shift(&s);
                    let r = Rect::new(
                        x + offset + xx,
                        yy - run.ascent,
                        run.width,
                        run.ascent + run.descent,
                    );
                    self.rect(r, s.background_color, self.corners(&s, r), clip, &s)?;
                    self.text(*node, x + offset + xx, yy, run.clone(), clip, &s)?;
                    self.extend_box(*node, r, yy);
                }
                Placed::Box {
                    id,
                    first,
                    last,
                    lines,
                    x: original_x,
                    rect: r,
                    margins,
                    ..
                } => {
                    let xx = if reorder { &bidi_x } else { original_x };
                    let box_baseline = self.scene.boxes[*id]
                        .as_ref()
                        .map(|layout| (layout.baseline - r.y).clamp(0, r.h))
                        .unwrap_or(r.h);
                    let empty_graphical_marker_box = self.styles[parent].display
                        == Display::ListItem
                        && matches!(
                            self.styles[parent].list_type.as_str(),
                            "disc" | "circle" | "square"
                        )
                        // Images are DOM leaves, not empty inline-blocks. The
                        // empty-box snap would otherwise move a replaced image
                        // down by half a pixel on a half-pixel line baseline.
                        && self.doc.nodes[*id].tag != "img"
                        && self.cell_empty(*id)?;
                    let dy = match self.styles[*id].vertical_align.as_str() {
                        "top" | "text-top" => y + margins.top,
                        "bottom" => y + h - margins.bottom - r.h,
                        "middle" => {
                            baseline
                                - (margins.top + r.h + margins.bottom) / 2
                                - self.fonts.x_height(&ps) / 2
                                + margins.top
                        }
                        _ => {
                            let shift = self.vertical_shift(&self.styles[*id]);
                            let baseline_edge = baseline - box_baseline;
                            let snap_empty_baseline = empty_graphical_marker_box
                                // A tall box establishes the completed line's
                                // baseline directly; Gecko retains that
                                // half-device-pixel position.  Only a short
                                // empty box riding the graphical marker's
                                // strut receives the device-pixel snap.
                                && margins.top + box_baseline + shift < ascent
                                && !(matches!(
                                    self.styles[*id].vertical_align.as_str(),
                                    "sub" | "super"
                                ) && self.styles[*id].height != Size::Auto);
                            if snap_empty_baseline {
                                // Gecko snaps the baseline edge of an empty
                                // inline-block in a graphical-marker line to a
                                // device-pixel boundary before applying its
                                // vertical-align shift.
                                baseline_edge.div_euclid(PX) * PX
                                    + if baseline_edge.rem_euclid(PX) == 0 {
                                        0
                                    } else {
                                        PX
                                    }
                                    - shift
                            } else {
                                baseline_edge - shift
                            }
                        }
                    };
                    let dy = if r.h == 0
                        && self.styles[parent].display == Display::ListItem
                        && matches!(
                            self.styles[parent].list_type.as_str(),
                            "disc" | "circle" | "square"
                        )
                        && matches!(self.styles[*id].vertical_align.as_str(), "bottom")
                    {
                        dy + PX / 2
                    } else {
                        dy
                    };
                    self.translate(
                        *id,
                        *first,
                        *last,
                        *lines,
                        x + offset + xx + margins.left - r.x,
                        dy - r.y,
                    );
                }
            }
        }
        Ok(())
    }
    fn underline_segments(&self, x: Au, run: &Run, thickness: Au) -> Vec<(Au, Au)> {
        if run.size <= 0 {
            return vec![(x, run.width)];
        }
        // Keep skip-ink interception on the same vertical band that is
        // actually painted below. The old font-metric fallback put small-font
        // interception a quarter pixel above the one-pixel underline and
        // missed the descending shoulder of joined Arabic glyphs.
        let offset = thickness as f32;
        let padding = thickness.max(PX).min(run.size / 5).max(0) as f32;
        // Gecko expands the leading interception edge by an additional
        // one-eighth pixel before snapping. Its trailing edge retains the
        // ordinary one-pixel dilation; expanding both sides removes a valid
        // terminal underline pixel on wrapped Latin links.
        let leading_padding = padding + PX as f32 / 8.0;
        let snap = |value: f32| ((value / PX as f32 + 0.5).floor() as Au) * PX;
        let mut gaps = Vec::new();
        for glyph in &run.glyphs {
            let Some(font) = self.fonts.fonts.get(glyph.font) else {
                continue;
            };
            let Some(face) = rustybuzz::Face::from_slice(&font.bytes, font.index) else {
                continue;
            };
            let units = face.units_per_em() as f32;
            if units <= 0.0 {
                continue;
            }
            let band_min = -(offset + thickness as f32) * units / run.size as f32;
            let band_max = -offset * units / run.size as f32;
            let Ok(index) = u16::try_from(glyph.index) else {
                continue;
            };
            let mut intercepts = InkIntercepts::new(band_min, band_max);
            if face
                .outline_glyph(rustybuzz::ttf_parser::GlyphId(index), &mut intercepts)
                .is_none()
            {
                continue;
            }
            if let Some((left, right)) = intercepts.bounds {
                let origin = (x + glyph.x) as f32;
                let scale = run.size as f32 / units;
                let start = snap(origin + left * scale - leading_padding).max(x);
                let end = snap(origin + right * scale + padding).min(x + run.width);
                if end > start {
                    gaps.push((start, end));
                }
            }
        }
        gaps.sort_unstable();
        let mut merged: Vec<(Au, Au)> = Vec::with_capacity(gaps.len());
        for (start, end) in gaps {
            if let Some(previous) = merged.last_mut() {
                if start <= previous.1 {
                    previous.1 = previous.1.max(end);
                    continue;
                }
            }
            merged.push((start, end));
        }
        let mut segments = Vec::with_capacity(merged.len() + 1);
        let mut start = x;
        for (gap_start, gap_end) in merged {
            let omitted_one_pixel_lead = gap_start - start == PX;
            if gap_start - start > PX {
                segments.push((start, gap_start - start));
            }
            start = start.max(gap_end);
            let phase = start.rem_euclid(PX);
            if omitted_one_pixel_lead && phase == 0 {
                start += PX;
            } else if phase > 0 && phase < PX / 2 {
                start += PX - phase;
            }
        }
        if x + run.width - start >= PX {
            segments.push((start, x + run.width - start));
        }
        segments
    }

    fn decoration_rect(
        &mut self,
        rect: Rect,
        color: u32,
        adjust_half_pixel_edges: bool,
        snap_skip_ink_start: bool,
        clip: Rect,
        style: &Style,
    ) -> Result<()> {
        if color & 255 != 0 && rect.w > 0 && rect.h > 0 && style.visible && style.opacity > 0 {
            self.emit(
                Draw::Decoration {
                    rect,
                    color,
                    adjust_half_pixel_edges,
                    adjust_left_half_pixel_edge: style.direction_rtl,
                    snap_skip_ink_start,
                    snap_skip_ink_end: false,
                },
                clip,
                style,
            )?;
        }
        Ok(())
    }

    fn decoration_line(
        &mut self,
        rect: Rect,
        color: u32,
        adjust_half_pixel_edges: bool,
        clip: Rect,
        style: &Style,
    ) -> Result<()> {
        self.decoration_line_with_phase(rect, color, adjust_half_pixel_edges, clip, style, None)
    }

    fn decoration_line_with_phase(
        &mut self,
        rect: Rect,
        color: u32,
        adjust_half_pixel_edges: bool,
        clip: Rect,
        style: &Style,
        dotted_phase: Option<Au>,
    ) -> Result<()> {
        let snap_skip_ink_start =
            dotted_phase.is_some() && style.decoration_style != "dotted" && !style.direction_rtl;
        if style.decoration_style == "double" {
            self.decoration_rect(
                rect,
                color,
                adjust_half_pixel_edges,
                snap_skip_ink_start,
                clip,
                style,
            )?;
            let second_y = rect.y + rect.h * 2;
            let second_y = if adjust_half_pixel_edges && rect.h % PX != 0 {
                second_y.div_euclid(PX) * PX
            } else {
                second_y
            };
            return self.decoration_rect(
                Rect::new(rect.x, second_y, rect.w, rect.h),
                color,
                adjust_half_pixel_edges,
                snap_skip_ink_start,
                clip,
                style,
            );
        }
        if style.decoration_style != "dotted" {
            return self.decoration_rect(
                rect,
                color,
                adjust_half_pixel_edges,
                snap_skip_ink_start,
                clip,
                style,
            );
        }
        // Gecko snaps automatic text-decoration thickness to the nearest
        // device pixel before constructing the dotted path. Keeping the
        // fractional app-unit thickness in the horizontal period makes a
        // 19px font drift through an irregular 2/3px cadence.
        let dot = (((rect.h + PX / 2) / PX) * PX).max(PX);
        let period = dot * 2;
        // Dotted text decorations keep one device-space phase across shaped
        // runs (and across bidi fragments). Restarting the pattern at every
        // run visibly flips it after a run whose width is an odd number of
        // pixels. Clip the shared device-space pattern to this fragment.
        let mut x = dotted_phase.unwrap_or_else(|| rect.x.div_euclid(period) * period);
        let end = rect.right();
        while x < end {
            let left = x.max(rect.x);
            let right = checked_add(x, dot)?.min(end);
            if right > left {
                self.decoration_rect(
                    Rect::new(left, rect.y, right - left, rect.h),
                    color,
                    false,
                    false,
                    clip,
                    style,
                )?;
            }
            x = checked_add(x, period)?;
        }
        Ok(())
    }

    fn text(
        &mut self,
        node: NodeId,
        x: Au,
        baseline: Au,
        run: Run,
        clip: Rect,
        s: &Style,
    ) -> Result<()> {
        self.glyphs += run.glyphs.len();
        if self.glyphs > self.limits.glyphs {
            return Err(Error::Budget("glyphs"));
        }
        if !s.visible || s.opacity == 0 || s.font_size == 0 {
            return Ok(());
        }
        let w = run.width;
        let ascent = run.ascent;
        let t = (s.font_size / 16).max(PX);
        let underline_segments = if s.decoration & 1 != 0 {
            self.underline_segments(x, &run, t)
        } else {
            Vec::new()
        };
        let (has_distinct_clusters, clusters_descend) = run
            .glyphs
            .windows(2)
            .filter(|pair| pair[0].cluster != pair[1].cluster)
            .fold((false, true), |(_, descending), pair| {
                (true, descending && pair[0].cluster > pair[1].cluster)
            });
        let rtl_run = has_distinct_clusters && clusters_descend;
        let c = if s.decoration_color == 0 {
            s.color
        } else {
            s.decoration_color
        };
        if s.decoration & 1 != 0 {
            let segment_count = underline_segments.len();
            for (index, (segment_x, segment_width)) in underline_segments.into_iter().enumerate() {
                let painted_x = segment_x;
                let mut painted_width = segment_width;
                let segment_end = segment_x + segment_width;
                if index == 0
                    && run.size < 16 * PX
                    && !s.direction_rtl
                    && segment_x == x
                    && segment_end.rem_euclid(PX) == 0
                {
                    // Skia's leading skip-ink edge uses phase-bucketed local
                    // coverage. Integral starts remain half-open; an early
                    // subpixel start includes the full terminal pixel, while
                    // the final quarter-pixel bucket retains one AA sample.
                    // RTL paints the same edge from the opposite side and
                    // consequently includes the full terminal pixel.
                    let phase = segment_x.rem_euclid(PX);
                    painted_width += if phase == 0 {
                        0
                    } else if phase >= PX * 2 / 5 {
                        PX / 4
                    } else {
                        PX
                    };
                } else if index == 0
                    && run.size <= 16 * PX
                    && s.direction_rtl
                    && segment_x == x
                    && segment_end.rem_euclid(PX) == 0
                    && segment_x.rem_euclid(PX) >= PX * 3 / 4
                    && segment_x.rem_euclid(PX) < PX * 9 / 10
                    && segment_count > 1
                {
                    painted_width += PX;
                } else if index == 0
                    && run.size == 16 * PX
                    && !s.direction_rtl
                    && segment_x == x
                    && segment_end.rem_euclid(PX) == 0
                    && segment_count > 1
                    && segment_width >= 100 * PX
                {
                    painted_width += PX;
                }
                let underline_y = if t % PX == 0 {
                    baseline + t
                } else {
                    // Gecko snaps the automatic underline position for a
                    // fractional device-pixel thickness before constructing
                    // the decoration path. WebRender otherwise rounds the
                    // 19px-font underline down onto the following scanline.
                    let position = baseline + t;
                    if position.rem_euclid(PX) > PX * 2 / 3 {
                        (position.div_euclid(PX) + 1) * PX
                    } else {
                        position.div_euclid(PX) * PX
                    }
                };
                let first_decoration = self.scene.primitives.len();
                self.decoration_line_with_phase(
                    Rect::new(painted_x, underline_y, painted_width, t),
                    c,
                    true,
                    clip,
                    s,
                    (index > 0 || painted_x > x).then_some(
                        painted_x
                            + if s.decoration_style == "dotted"
                                && !rtl_run
                                && (index > 0 || x.rem_euclid(PX) != 0)
                            {
                                t
                            } else {
                                0
                            },
                    ),
                )?;
                if index + 1 < segment_count {
                    let decorations = &mut self.scene.primitives[first_decoration..];
                    if s.decoration_style == "dotted" {
                        if let Some(primitive) = decorations
                            .iter_mut()
                            .rev()
                            .find(|primitive| matches!(primitive.draw, Draw::Decoration { .. }))
                        {
                            if let Draw::Decoration {
                                snap_skip_ink_end, ..
                            } = &mut primitive.draw
                            {
                                *snap_skip_ink_end = true;
                            }
                        }
                    } else {
                        for primitive in decorations {
                            if let Draw::Decoration {
                                snap_skip_ink_end, ..
                            } = &mut primitive.draw
                            {
                                *snap_skip_ink_end = true;
                            }
                        }
                    }
                }
            }
        }
        if s.decoration & 2 != 0 {
            let double_offset = if s.decoration_style == "double" {
                2 * t
            } else {
                0
            };
            self.decoration_line(
                Rect::new(x, baseline - ascent - double_offset, w, t),
                c,
                false,
                clip,
                s,
            )?;
        }
        self.emit(
            Draw::Text {
                node,
                x,
                baseline,
                run,
                color: s.color,
            },
            clip,
            s,
        )?;
        if s.decoration & 4 != 0 {
            let font = &self.fonts.fonts[self.fonts.id(s)];
            let face = rustybuzz::Face::from_slice(&font.bytes, font.index)
                .ok_or(Error::Invalid("font metrics"))?;
            let offset = face
                .strikeout_metrics()
                .map(|m| m.position as Au * s.font_size / face.units_per_em() as Au)
                .unwrap_or(s.font_size / 3);
            let strike_y = ((baseline + PX / 2) / PX) * PX
                - ((offset + PX / 2) / PX) * PX
                - if s.decoration_style == "double" { t } else { 0 };
            self.decoration_line(Rect::new(x, strike_y, w, t), c, false, clip, s)?;
        }
        Ok(())
    }
    fn extend_box(&mut self, id: NodeId, r: Rect, baseline: Au) {
        let mut n = Some(id);
        while let Some(i) = n {
            if !matches!(self.styles[i].display, Display::Inline) {
                break;
            }
            if let Some(b) = self.scene.boxes[i].as_mut() {
                let x = b.border.x.min(r.x);
                let y = b.border.y.min(r.y);
                b.border = Rect::new(
                    x,
                    y,
                    b.border.right().max(r.right()) - x,
                    b.border.bottom().max(r.bottom()) - y,
                );
                b.content = b.border;
            } else {
                self.scene.boxes[i] = Some(LayoutBox {
                    node: i,
                    border: r,
                    content: r,
                    baseline,
                });
            }
            n = self.doc.nodes[i].parent;
        }
    }
    fn translate(
        &mut self,
        id: NodeId,
        first: usize,
        last: usize,
        lines: (usize, usize),
        dx: Au,
        dy: Au,
    ) {
        for p in &mut self.scene.primitives[first..last] {
            if p.fixed_clip.is_some() {
                p.clip.x += dx;
                p.clip.y += dy;
            }
            match &mut p.draw {
                Draw::BeginOpacity { .. } | Draw::EndOpacity => {}
                Draw::Rect { rect, .. }
                | Draw::Decoration { rect, .. }
                | Draw::DiscMarker { rect, .. }
                | Draw::Image { rect, .. }
                | Draw::TiledImage { rect, .. }
                | Draw::Gradient { rect, .. }
                | Draw::Border { rect, .. } => {
                    rect.x += dx;
                    rect.y += dy;
                }
                Draw::Text { x, baseline, .. } => {
                    *x += dx;
                    *baseline += dy;
                }
            }
        }
        for i in id..self.doc.nodes.len() {
            if i > id && self.doc.nodes[i].depth <= self.doc.nodes[id].depth {
                break;
            }
            if let Some(b) = self.scene.boxes[i].as_mut() {
                b.border.x += dx;
                b.border.y += dy;
                b.content.x += dx;
                b.content.y += dy;
                b.baseline += dy;
            }
        }
        for l in &mut self.scene.lines[lines.0..lines.1] {
            l.rect.x += dx;
            l.rect.y += dy;
            l.baseline += dy;
        }
    }
    fn image_size(&self, id: NodeId, width: Au) -> (Au, Au, Option<usize>) {
        let n = &self.doc.nodes[id];
        let s = &self.styles[id];
        let edges = self.insets(s, width);
        let horizontal_edges = edges.left + edges.right;
        let vertical_edges = edges.top + edges.bottom;
        let content_dimension = |value: Au, edges: Au| {
            if s.border_box {
                (value - edges).max(0)
            } else {
                value
            }
        };
        let image = n
            .attr("src")
            .and_then(|key| self.images.iter().position(|i| i.key == key));
        let (iw, ih) = image
            .map(|i| {
                (
                    self.images[i].width as Au * PX,
                    self.images[i].height as Au * PX,
                )
            })
            .unwrap_or((16 * PX, 16 * PX));
        let w = self
            .val(s.width, width, s)
            .map(|value| content_dimension(value, horizontal_edges));
        let h = self
            .val(s.height, self.scene.height, s)
            .map(|value| content_dimension(value, vertical_edges));
        let height_auto = h.is_none();
        let (mut w, mut h) = match (w, h) {
            (Some(w), Some(h)) => (w, h),
            (Some(w), None) => (w, if iw > 0 { ih * w / iw } else { 0 }),
            (None, Some(h)) => (if ih > 0 { iw * h / ih } else { 0 }, h),
            _ => (iw, ih),
        };
        if let Some(max) = self
            .val(s.max_width, width, s)
            .map(|value| content_dimension(value, horizontal_edges))
        {
            if w > max && w > 0 {
                if height_auto {
                    h = h * max / w;
                }
                w = max;
            }
        }
        if let Some(min) = self
            .val(s.min_width, width, s)
            .map(|value| content_dimension(value, horizontal_edges))
        {
            if w < min && w > 0 {
                if height_auto {
                    h = h * min / w;
                }
                w = min;
            }
        }
        (w.max(0), h.max(0), image)
    }
    fn image_box(&mut self, id: NodeId, x: Au, y: Au, width: Au, clip: Rect) -> Result<Rect> {
        let s = self.styles[id].clone();
        if s.opacity < 1000 {
            self.emit(Draw::BeginOpacity { opacity: s.opacity }, clip, &s)?;
        }
        let (w, h, image) = self.image_size(id, width);
        let intrinsic_auto_width = self.val(s.width, width, &s).is_none();
        let intrinsic_auto_height = self.val(s.height, self.scene.height, &s).is_none();
        let e = self.insets(&s, width);
        let r = Rect::new(x, y, w + e.left + e.right, h + e.top + e.bottom);
        let content = Rect::new(x + e.left, y + e.top, w, h);
        self.rect(r, s.background_color, self.corners(&s, r), clip, &s)?;
        if let Some(resource) = image {
            if s.visible {
                let image = &self.images[resource];
                let (iw, ih) = (image.width as Au * PX, image.height as Au * PX);
                let (dw, dh) = self.fitted(&s.object_fit, iw, ih, w, h);
                let (dx, dy) = self.position_pair(&s.object_position, w - dw, h - dh, &s);
                let p = self.emit(
                    Draw::Image {
                        node: id,
                        rect: Rect::new(content.x + dx, content.y + dy, dw, dh),
                        resource,
                        intrinsic_auto_width,
                        intrinsic_auto_height,
                        object_fit_fill: s.object_fit == "fill",
                        rtl: s.direction_rtl,
                    },
                    if self.fixed_clip.is_some() {
                        clip.intersect(content)
                    } else {
                        content
                    },
                    &s,
                )?;
                self.scene.primitives[p].fixed_clip = self.fixed_clip.or(Some(clip));
                self.scene.primitives[p].clip_radius = self
                    .corners(&s, r)
                    .map(|radius| (radius - e.left.min(e.top)).max(0));
            }
        } else {
            self.rect(content, 0xeeeeeeff, [0; 4], clip, &s)?;
            if let Some(alt) = self.doc.nodes[id].attr("alt") {
                let run = self.fonts.shape(alt, &s, self.budget)?;
                self.text(
                    id,
                    content.x,
                    content.y + run.ascent,
                    run,
                    clip.intersect(content),
                    &s,
                )?;
            }
        }
        self.borders(&s, r, clip)?;
        self.scene.boxes[id] = Some(LayoutBox {
            node: id,
            border: r,
            content,
            baseline: r.bottom(),
        });
        if s.opacity < 1000 {
            self.emit(Draw::EndOpacity, clip, &s)?;
        }
        Ok(r)
    }

    fn first_intrinsic_strong_direction(&self, id: NodeId) -> (Option<bool>, bool) {
        let node = &self.doc.nodes[id];
        if matches!(node.kind, Kind::Text) {
            return (node.text.chars().find_map(strong_bidi_direction), false);
        }
        if !node.element() {
            return (None, false);
        }
        let style = &self.styles[id];
        if style.display == Display::None
            || style.display == Display::InlineBlock
            || style.float != Float::None
            || node.attr("dir").is_some()
        {
            // Atomic inline boxes, floats, and directionality isolates do not
            // supply surrounding strong characters to the parent's bidi run.
            return (None, false);
        }
        if node.tag == "br" || style.display != Display::Inline {
            return (None, true);
        }
        for child in &node.children {
            let (direction, stops) = self.first_intrinsic_strong_direction(*child);
            if direction.is_some() || stops {
                return (direction, stops);
            }
        }
        (None, false)
    }

    fn next_intrinsic_strong_direction(&self, id: NodeId) -> Option<bool> {
        let mut current = id;
        while let Some(parent) = self.doc.nodes[current].parent {
            let siblings = &self.doc.nodes[parent].children;
            if let Some(index) = siblings.iter().position(|sibling| *sibling == current) {
                for sibling in &siblings[index + 1..] {
                    let (direction, stops) = self.first_intrinsic_strong_direction(*sibling);
                    if direction.is_some() {
                        return direction;
                    }
                    if stops {
                        return None;
                    }
                }
            }
            let parent_node = &self.doc.nodes[parent];
            if parent_node.attr("dir").is_some() || self.styles[parent].display != Display::Inline {
                break;
            }
            current = parent;
        }
        None
    }

    fn measure(&mut self, id: NodeId, depth: usize) -> Result<(Au, Au)> {
        self.budget.charge(1)?;
        if depth > self.limits.depth {
            return Err(Error::Budget("intrinsic depth"));
        }
        if let Some(v) = self.intrinsic[id] {
            return Ok(v);
        }
        let owned = self.effective(id);
        let s = &owned;
        let n = &self.doc.nodes[id];
        if s.display == Display::None {
            return Ok((0, 0));
        }
        let mut min = 0;
        let mut max = 0;
        let mut inline = 0;
        let mut intrinsic_edges = None;
        if s.display == Display::Table {
            let grid = self.grid(id)?;
            if s.border_collapse {
                // Intrinsic measurement must use the same conflict-resolved
                // half borders as final table layout.  Measuring descendants
                // first with their full author borders leaves the table's
                // cached min-content width too large; nested auto tables then
                // receive a wider column and wrap several lines too early.
                intrinsic_edges = Some(self.collapsed_grid(id, &grid)?.outer);
            }
            let mut a = vec![0; grid.cols];
            let mut b = vec![0; grid.cols];
            let definite_fixed = s.table_fixed && s.width != Size::Auto;
            if !definite_fixed {
                for cell in &grid.cells {
                    let (c, d) = self.measure(cell.id, depth + 1)?;
                    if cell.cs == 1 {
                        a[cell.col] = a[cell.col].max(c);
                        b[cell.col] = b[cell.col].max(d);
                    }
                }
                for cell in &grid.cells {
                    if cell.cs > 1 {
                        let (c, d) = self.measure(cell.id, depth + 1)?;
                        let have_a: Au = a[cell.col..cell.col + cell.cs].iter().sum();
                        let have_b: Au = b[cell.col..cell.col + cell.cs].iter().sum();
                        for i in cell.col..cell.col + cell.cs {
                            a[i] += (c - have_a).max(0) / cell.cs as i64;
                            b[i] += (d - have_b).max(0) / cell.cs as i64;
                        }
                    }
                }
            }
            // A fixed-layout table with a definite (including percentage)
            // width derives its columns from that width and its first row.
            // Cell contents may overflow or wrap, but they do not contribute
            // a min-content demand that widens ancestor auto-layout tables.
            let spacing = if s.border_collapse {
                0
            } else {
                s.border_spacing.0 * (grid.cols as i64 + 1)
            };
            min = a.iter().sum::<Au>() + spacing;
            max = b.iter().sum::<Au>() + spacing;
            for cell in &grid.cells {
                if cell.cs != 1 {
                    continue;
                }
                let Size::Length(length) = self.styles[cell.id].width else {
                    continue;
                };
                if length.unit != Unit::Percent || !(1..10_000).contains(&length.n) {
                    continue;
                }
                // A percentage column must be large enough for its
                // min-content floor, but it need not keep every cell in that
                // column at max-content width. Scaling from `b` here made a
                // later ordinary text cell force the entire auto table wider
                // just because an earlier cell in the same track declared a
                // percentage. Gecko instead permits that text to wrap.
                let required = a[cell.col] * 10_000 / length.n;
                max = max.max(required + spacing);
            }
        } else if matches!(n.kind, Kind::Text) {
            let normalized = n.text.replace(['\n', '\t', '\r'], " ");
            let run = self.fonts.shape(&normalized, s, self.budget)?;
            max = run.width;
            if matches!(s.whitespace, WhiteSpace::Nowrap | WhiteSpace::Pre) {
                min = max;
            } else if s.word_break == "break-all" || s.overflow_wrap == "anywhere" {
                let mut shaping_style = s.clone();
                shaping_style.transform = "none".into();
                // Inline itemization shapes each whitespace-delimited word
                // independently. Do the same for min-content measurement:
                // taking cluster origins from one sentence-wide run includes
                // offset changes across a preceding space and can overstate a
                // later grapheme (notably the `w` in `review.`).
                let mut search_from = 0;
                for word in normalized.split_whitespace() {
                    let word_from = normalized[search_from..]
                        .find(word)
                        .map(|offset| search_from + offset)
                        .unwrap_or(search_from);
                    let word_to = word_from + word.len();
                    search_from = word_to;
                    let mut strong_direction = None;
                    let mut mixed_direction = false;
                    for character in word.chars() {
                        let direction = strong_bidi_direction(character);
                        if let Some(direction) = direction {
                            if strong_direction.is_some_and(|seen| seen != direction) {
                                mixed_direction = true;
                                break;
                            }
                            strong_direction = Some(direction);
                        }
                    }
                    let trailing_neutral = word
                        .chars()
                        .next_back()
                        .is_some_and(|character| strong_bidi_direction(character).is_none());
                    let following_direction = normalized[word_to..]
                        .chars()
                        .find_map(strong_bidi_direction)
                        .or_else(|| self.next_intrinsic_strong_direction(id));
                    let trailing_resolves_with_word = !trailing_neutral
                        || strong_direction.is_some_and(|direction| {
                            following_direction == Some(direction)
                                || (following_direction.is_none() && direction == s.direction_rtl)
                        });
                    let word_run = if mixed_direction || !trailing_resolves_with_word {
                        self.fonts.shape(word, s, self.budget)?
                    } else {
                        self.fonts.shape_resolved(
                            word,
                            s,
                            strong_direction.unwrap_or(s.direction_rtl),
                            self.budget,
                        )?
                    };
                    for (from, grapheme) in word_run.text.grapheme_indices(true) {
                        let to = from + grapheme.len();
                        let width = if let Some(width) = word_run.contextual_range_width(from, to) {
                            width
                        } else {
                            // Descending or non-monotonic clusters need an
                            // explicit emergency fragment. Latin kerning is
                            // reset at that synthetic boundary; cursive
                            // scripts retain joining context.
                            self.fonts
                                .shape_resolved_with_context(
                                    grapheme,
                                    &word_run.text[..from],
                                    &word_run.text[to..],
                                    &shaping_style,
                                    s.direction_rtl,
                                    self.budget,
                                )?
                                .width
                        };
                        min = min.max(width);
                    }
                }
            } else if s.word_break == "keep-all" {
                for word in normalized.split_whitespace() {
                    min = min.max(self.fonts.shape(word, s, self.budget)?.width);
                }
            } else {
                // Min-content width follows the same Unicode line-break
                // opportunities used by inline layout. In particular, a
                // hyphen is a legal break: treating `gamma-delta` as one
                // indivisible word makes auto-layout tables much too wide.
                let mut from = 0;
                for (to, _) in unicode_linebreak::linebreaks(&normalized) {
                    let piece = normalized[from..to].trim_matches(char::is_whitespace);
                    if !piece.is_empty() {
                        let mut strong_direction = None;
                        let mut mixed_direction = false;
                        for character in piece.chars() {
                            let direction = strong_bidi_direction(character);
                            if let Some(direction) = direction {
                                if strong_direction.is_some_and(|seen| seen != direction) {
                                    mixed_direction = true;
                                    break;
                                }
                                strong_direction = Some(direction);
                            }
                        }
                        let trailing_neutral = piece
                            .chars()
                            .next_back()
                            .is_some_and(|character| strong_bidi_direction(character).is_none());
                        let following_direction = normalized[to..]
                            .chars()
                            .find_map(strong_bidi_direction)
                            .or_else(|| self.next_intrinsic_strong_direction(id));
                        let trailing_resolves_with_word = !trailing_neutral
                            || strong_direction.is_some_and(|direction| {
                                following_direction == Some(direction)
                                    || (following_direction.is_none()
                                        && direction == s.direction_rtl)
                            });
                        let run = if mixed_direction || !trailing_resolves_with_word {
                            self.fonts.shape(piece, s, self.budget)?
                        } else {
                            self.fonts.shape_resolved(
                                piece,
                                s,
                                strong_direction.unwrap_or(s.direction_rtl),
                                self.budget,
                            )?
                        };
                        min = min.max(run.width);
                    }
                    from = to;
                }
            }
        } else if n.tag == "img" {
            let (w, _, _) = self.image_size(id, self.scene.width);
            // A percentage max-width is resolved against the eventual
            // containing block. It therefore does not impose the image's
            // intrinsic width as a min-content floor: Gecko can shrink a
            // common `img { max-width:100% }` down to a text-determined
            // auto-table track while retaining the intrinsic max-content
            // contribution.
            min = if matches!(
                s.max_width,
                Size::Length(length)
                    if length.unit == Unit::Percent || length.extra[1] != 0
            ) {
                0
            } else {
                w
            };
            max = w;
        } else {
            for child in n.children.clone() {
                if self.doc.nodes[child].tag == "br" {
                    // A forced line break terminates the current max-content
                    // line.  Treating `<br>` like a zero-width inline keeps
                    // accumulating the following run and overstates the
                    // intrinsic width of shrink-to-fit table wrappers.
                    max = max.max(inline);
                    inline = 0;
                    continue;
                }
                let (mut a, mut b) = self.measure(child, depth + 1)?;
                if self.styles[child].float != Float::None {
                    // A float's margin box contributes to its containing
                    // block's shrink-to-fit width. Omitting these margins can
                    // make an auto-width email table narrower than the float
                    // it contains, even though final float placement already
                    // reserves the same space.
                    let margins = self.margins(&self.styles[child], self.scene.width);
                    let horizontal = margins.left + margins.right;
                    a = checked_add(a, horizontal)?;
                    b = checked_add(b, horizontal)?;
                }
                min = min.max(a);
                if matches!(
                    self.styles[child].display,
                    Display::Inline | Display::InlineBlock
                ) {
                    inline += b;
                    max = max.max(inline);
                } else {
                    max = max.max(b);
                    inline = 0;
                }
            }
        }
        let e = intrinsic_edges.unwrap_or_else(|| self.insets(s, self.scene.width));
        min += e.left + e.right;
        max += e.left + e.right;
        if s.display == Display::Table && s.table_fixed {
            if let Size::Length(length) = s.width {
                if length.unit == Unit::Percent || length.extra[1] != 0 {
                    // Percentage-width email tables carry a preferred-width
                    // contribution through auto-sized wrapper tables. In
                    // particular, a nested fixed `width:100%` table makes the
                    // wrapper consume the available inline size; treating it
                    // as zero collapses every enclosing auto table.
                    max = max.max(self.eval(length, self.scene.width, s));
                }
            }
        }
        if let Size::Length(l) = s.width {
            if l.unit != Unit::Percent && l.extra[1] == 0 {
                let value = self.eval(l, self.scene.width, s);
                let mut w = if s.border_box {
                    value
                } else {
                    value + e.left + e.right
                };
                // Intrinsic table sizing must use the constrained preferred
                // width. A common email pattern combines a presentational
                // `width="600"` attribute with `max-width:320px`; treating
                // the raw width as the anonymous cell's max-content demand
                // widens the entire table even though the block itself is
                // clamped during final layout.
                if let Size::Length(maximum) = s.max_width {
                    if maximum.unit != Unit::Percent && maximum.extra[1] == 0 {
                        let value = self.eval(maximum, self.scene.width, s);
                        let outer = if s.border_box {
                            value
                        } else {
                            value + e.left + e.right
                        };
                        w = w.min(outer);
                    }
                }
                if let Size::Length(minimum) = s.min_width {
                    if minimum.unit != Unit::Percent && minimum.extra[1] == 0 {
                        let value = self.eval(minimum, self.scene.width, s);
                        let outer = if s.border_box {
                            value
                        } else {
                            value + e.left + e.right
                        };
                        w = w.max(outer);
                    }
                }
                let percentage_max_image = n.tag == "img"
                    && matches!(
                        s.max_width,
                        Size::Length(length)
                            if length.unit == Unit::Percent || length.extra[1] != 0
                    );
                if !percentage_max_image && s.display != Display::Cell {
                    min = min.max(w);
                }
                // In automatic table layout a cell's definite width is a
                // preferred column width, not intrinsic content. A definite
                // table may squeeze that preference to satisfy its own width,
                // while the cell's real min-content contribution remains a
                // hard floor. The table algorithm consumes `max` below and
                // performs that constrained shrink explicitly.
                max = max.max(w);
            }
        }
        let result = (min.min(MAX_COORD), max.max(min).min(MAX_COORD));
        self.intrinsic[id] = Some(result);
        Ok(result)
    }

    fn percentage_track_can_underflow_min_content(&mut self, id: NodeId) -> Result<bool> {
        let mut pending = vec![id];
        let mut found_soft_contributor = false;
        while let Some(node) = pending.pop() {
            self.budget.charge(1)?;
            if self.doc.nodes[node].disabled || self.styles[node].display == Display::None {
                continue;
            }
            let style = &self.styles[node];
            if node != id && self.doc.nodes[node].element() {
                let edges = self.insets(style, self.scene.width);
                if edges.left + edges.right > 0 {
                    // `overflow-wrap:anywhere` can collapse text to one
                    // grapheme, but it cannot collapse the padding or border
                    // of a descendant box. Keep that hard minimum when
                    // deciding whether a percentage table track may underflow
                    // its measured min-content contribution; nested tables
                    // with padded cells are a common email example.
                    return Ok(false);
                }
            }
            if matches!(self.doc.nodes[node].kind, Kind::Text)
                && !self.doc.nodes[node].text.trim().is_empty()
            {
                if style.word_break == "break-all" || style.overflow_wrap == "anywhere" {
                    found_soft_contributor = true;
                } else {
                    // One ordinary word is enough to establish a real
                    // min-content floor. A later percentage-capped image must
                    // not make the entire cell eligible to underflow it.
                    return Ok(false);
                }
            }
            if self.doc.nodes[node].tag == "img" {
                if matches!(
                    style.max_width,
                    Size::Length(length)
                        if length.unit == Unit::Percent || length.extra[1] != 0
                ) {
                    found_soft_contributor = true;
                } else {
                    return Ok(false);
                }
            }
            pending.extend(self.doc.nodes[node].children.iter().copied());
        }
        Ok(found_soft_contributor)
    }

    fn borders(&mut self, s: &Style, r: Rect, clip: Rect) -> Result<()> {
        let b = [s.border.top, s.border.right, s.border.bottom, s.border.left];
        let has_border = b
            .iter()
            .any(|b| b.width > 0 && !matches!(b.style, BorderStyle::None | BorderStyle::Hidden));
        let widths = b.map(|b| {
            if matches!(b.style, BorderStyle::None | BorderStyle::Hidden) {
                0
            } else {
                b.width
            }
        });
        let colors = b.map(|b| b.color);
        let styles = b.map(|b| format!("{:?}", b.style));
        if has_border {
            self.emit(
                Draw::Border {
                    rect: r,
                    widths,
                    colors,
                    styles,
                    radius: self.corners(s, r),
                },
                clip,
                s,
            )?;
        }
        if s.outline.width > 0
            && !matches!(s.outline.style, BorderStyle::None | BorderStyle::Hidden)
        {
            let edge = s.outline.width + s.outline_offset;
            let outline = Rect::new(r.x - edge, r.y - edge, r.w + 2 * edge, r.h + 2 * edge);
            let corners = self.corners(s, r);
            let outline_radius = if corners.iter().any(|radius| *radius > 0) {
                corners.map(|radius| (radius + edge).max(0))
            } else {
                [0; 4]
            };
            self.emit(
                Draw::Border {
                    rect: outline,
                    widths: [s.outline.width; 4],
                    colors: [s.outline.color; 4],
                    styles: std::array::from_fn(|_| format!("{:?}", s.outline.style)),
                    radius: outline_radius,
                },
                clip,
                s,
            )?;
        }
        Ok(())
    }

    fn area(&self, s: &Style, r: Rect, content: Rect, which: &str) -> Rect {
        if which == "content-box" {
            return content;
        }
        if which == "padding-box" {
            let bw = |b: Border| {
                if matches!(b.style, BorderStyle::None | BorderStyle::Hidden) {
                    0
                } else {
                    b.width
                }
            };
            let l = bw(s.border.left);
            let t = bw(s.border.top);
            return Rect::new(
                r.x + l,
                r.y + t,
                r.w - l - bw(s.border.right),
                r.h - t - bw(s.border.bottom),
            );
        }
        r
    }
    fn position(&self, value: &str, free: Au, axis: bool, s: &Style) -> Au {
        match value {
            "left" | "top" => 0,
            "center" => free / 2,
            "right" | "bottom" => free,
            _ => length(value)
                .map(|l| self.eval(l, free, s))
                .unwrap_or(if axis { 0 } else { free / 2 }),
        }
    }
    fn position_pair(&self, value: &str, free_x: Au, free_y: Au, s: &Style) -> (Au, Au) {
        let mut words = simple_words(value);
        if words.is_empty() {
            words.push("0%".into());
        }
        if words.len() == 1 {
            if words[0] == "top" || words[0] == "bottom" {
                words.insert(0, "center".into());
            } else {
                words.push("center".into());
            }
        }
        if words[0] == "top" || words[0] == "bottom" {
            words.swap(0, 1);
        }
        (
            self.position(&words[0], free_x, true, s),
            self.position(&words[1], free_y, false, s),
        )
    }
    fn fitted(&self, value: &str, iw: Au, ih: Au, w: Au, h: Au) -> (Au, Au) {
        if iw <= 0 || ih <= 0 {
            return (0, 0);
        }
        match value {
            "contain" | "cover" | "scale-down" => {
                let use_width = if value == "cover" {
                    w * ih >= h * iw
                } else {
                    w * ih <= h * iw
                };
                let (mut a, mut b) = if use_width {
                    (w, ih * w / iw)
                } else {
                    (iw * h / ih, h)
                };
                if value == "scale-down" && a > iw {
                    a = iw;
                    b = ih;
                }
                (a, b)
            }
            "none" => (iw, ih),
            _ => (w, h),
        }
    }
    fn backgrounds(&mut self, s: &Style, r: Rect, content: Rect, clip: Rect) -> Result<()> {
        let area = self.area(s, r, content, &s.background_origin);
        let own_clip = self.area(s, r, content, &s.background_clip);
        let paint_clip = if self.fixed_clip.is_some() {
            clip.intersect(own_clip)
        } else {
            own_clip
        };
        for background in s.backgrounds.iter().rev() {
            match background {
                Background::Linear(gradient) => {
                    let id = self.emit(
                        Draw::Gradient {
                            rect: area,
                            gradient: gradient.clone(),
                            color: s.color,
                            repeat_x: matches!(s.background_repeat.as_str(), "repeat" | "repeat-x"),
                            repeat_y: matches!(s.background_repeat.as_str(), "repeat" | "repeat-y"),
                        },
                        paint_clip,
                        s,
                    )?;
                    self.scene.primitives[id].fixed_clip = self.fixed_clip.or(Some(clip));
                    self.scene.primitives[id].clip_radius = self.corners(s, r);
                }
                Background::Image(key) => {
                    if let Some(i) = self.images.iter().position(|x| &x.key == key) {
                        let iw = self.images[i].width as Au * PX;
                        let ih = self.images[i].height as Au * PX;
                        let mut size = simple_words(&s.background_size);
                        let (tw, th) = if matches!(s.background_size.as_str(), "contain" | "cover")
                        {
                            self.fitted(&s.background_size, iw, ih, area.w, area.h)
                        } else {
                            if size.is_empty() {
                                size.push("auto".into());
                            }
                            let w = size
                                .first()
                                .and_then(|v| length(v))
                                .map(|l| self.eval(l, area.w, s));
                            let h = size
                                .get(1)
                                .and_then(|v| length(v))
                                .map(|l| self.eval(l, area.h, s));
                            match (w, h) {
                                (Some(w), Some(h)) => (w, h),
                                (Some(w), None) => (w, if iw > 0 { ih * w / iw } else { 0 }),
                                (None, Some(h)) => (if ih > 0 { iw * h / ih } else { 0 }, h),
                                _ => (iw, ih),
                            }
                        };
                        if tw <= 0 || th <= 0 {
                            continue;
                        }
                        let (dx, dy) =
                            self.position_pair(&s.background_position, area.w - tw, area.h - th, s);
                        let repeat_x =
                            s.background_repeat == "repeat" || s.background_repeat == "repeat-x";
                        let repeat_y =
                            s.background_repeat == "repeat" || s.background_repeat == "repeat-y";
                        let bx = area.x + if repeat_x { dx.rem_euclid(tw) - tw } else { dx };
                        let by = area.y + if repeat_y { dy.rem_euclid(th) - th } else { dy };
                        let bounds = Rect::new(
                            bx,
                            by,
                            if repeat_x {
                                paint_clip.right() - bx
                            } else {
                                tw
                            },
                            if repeat_y {
                                paint_clip.bottom() - by
                            } else {
                                th
                            },
                        );
                        let id = self.emit(
                            Draw::TiledImage {
                                rect: bounds,
                                resource: i,
                                tile: (tw, th),
                            },
                            paint_clip,
                            s,
                        )?;
                        self.scene.primitives[id].fixed_clip = self.fixed_clip.or(Some(clip));
                        self.scene.primitives[id].clip_radius = self.corners(s, r);
                    }
                }
            }
        }
        Ok(())
    }

    fn grid(&mut self, id: NodeId) -> Result<Grid> {
        let mut rows = vec![];
        let mut captions = vec![];
        let mut pending: Vec<_> = self.doc.nodes[id].children.iter().rev().copied().collect();
        while let Some(node) = pending.pop() {
            self.budget.charge(1)?;
            match self.styles[node].display {
                Display::Row => rows.push(node),
                Display::RowGroup => {
                    for child in self.doc.nodes[node].children.iter().rev() {
                        pending.push(*child);
                    }
                }
                Display::Caption => captions.push(node),
                _ => {}
            }
        }
        let mut cells = vec![];
        let mut occupied: Vec<u64> = vec![0; 256];
        let mut cols = 0usize;
        for (row, node) in rows.iter().enumerate() {
            let mut col = 0;
            let mut anonymous_group: Option<(usize, usize)> = None;
            for cell in &self.doc.nodes[*node].children {
                let display = self.styles[*cell].display;
                if display != Display::Cell
                    && !(self.doc.nodes[*cell].element() && display != Display::None)
                {
                    continue;
                }
                if display != Display::Cell {
                    if let Some((group, anonymous_col)) = anonymous_group {
                        cells.push(Cell {
                            id: *cell,
                            row,
                            col: anonymous_col,
                            rs: 1,
                            cs: 1,
                            anonymous_group: Some(group),
                        });
                        continue;
                    }
                } else {
                    anonymous_group = None;
                }
                while col < occupied.len() && occupied[col] > row as u64 {
                    col += 1;
                    self.budget.charge(1)?;
                }
                let cs = self.doc.nodes[*cell]
                    .attr("colspan")
                    .and_then(|x| x.parse::<usize>().ok())
                    .unwrap_or(1)
                    .clamp(1, 256);
                let raw_rs = self.doc.nodes[*cell]
                    .attr("rowspan")
                    .and_then(|x| x.parse::<usize>().ok())
                    .unwrap_or(1);
                let rs = if raw_rs == 0 {
                    rows.len() - row
                } else {
                    raw_rs.min(rows.len() - row).max(1)
                };
                if col + cs > 256 || cells.len() >= self.limits.table_cells {
                    return Err(Error::Budget("table grid"));
                }
                self.budget.charge(cs as u64)?;
                if !crate::verified::mark_columns(&mut occupied, col, cs, (row + rs) as u64) {
                    return Err(Error::Budget("table grid"));
                }
                let group = (display != Display::Cell).then_some(cells.len());
                cells.push(Cell {
                    id: *cell,
                    row,
                    col,
                    rs,
                    cs,
                    anonymous_group: group,
                });
                if let Some(group) = group {
                    anonymous_group = Some((group, col));
                }
                cols = cols.max(col + cs);
                col += cs;
            }
        }
        Ok(Grid {
            rows,
            captions,
            cells,
            cols,
        })
    }
    fn effective(&self, id: NodeId) -> Style {
        let mut s = self.styles[id].clone();
        if let Some(border) = self.collapsed[id] {
            s.border = border;
        }
        s
    }
    fn collapsed_grid(&mut self, id: NodeId, grid: &Grid) -> Result<CollapsedGrid> {
        let (nr, nc) = (grid.rows.len(), grid.cols);
        let slots = (nr + 1)
            .checked_mul(nc + 1)
            .ok_or(Error::Budget("collapsed grid"))?;
        if slots > self.limits.table_cells {
            return Err(Error::Budget("collapsed grid"));
        }
        self.budget.charge((slots as u64) * 4)?;
        let mut h = vec![SharedEdge::default(); (nr + 1) * nc];
        let mut v = vec![SharedEdge::default(); nr * (nc + 1)];
        let table = &self.styles[id];
        for c in 0..nc {
            h[c].offer(table.border.top, 1);
            h[nr * nc + c].offer(table.border.bottom, 1);
        }
        for r in 0..nr {
            v[r * (nc + 1)].offer(table.border.left, 1);
            v[r * (nc + 1) + nc].offer(table.border.right, 1);
        }
        for (r, node) in grid.rows.iter().enumerate() {
            let row = &self.styles[*node];
            for c in 0..nc {
                h[r * nc + c].offer(row.border.top, 2);
                h[(r + 1) * nc + c].offer(row.border.bottom, 2);
            }
            v[r * (nc + 1)].offer(row.border.left, 2);
            v[r * (nc + 1) + nc].offer(row.border.right, 2);
        }
        for cell in &grid.cells {
            let b = self.styles[cell.id].border;
            self.budget.charge((cell.cs as u64 + cell.rs as u64) * 2)?;
            for c in cell.col..cell.col + cell.cs {
                h[cell.row * nc + c].offer(b.top, 3);
                h[(cell.row + cell.rs) * nc + c].offer(b.bottom, 3);
            }
            for r in cell.row..cell.row + cell.rs {
                v[r * (nc + 1) + cell.col].offer(b.left, 3);
                v[r * (nc + 1) + cell.col + cell.cs].offer(b.right, 3);
            }
        }
        for cell in &grid.cells {
            for r in cell.row + 1..cell.row + cell.rs {
                for c in cell.col..cell.col + cell.cs {
                    self.budget.charge(1)?;
                    h[r * nc + c] = SharedEdge::default();
                }
            }
            for r in cell.row..cell.row + cell.rs {
                for c in cell.col + 1..cell.col + cell.cs {
                    self.budget.charge(1)?;
                    v[r * (nc + 1) + c] = SharedEdge::default();
                }
            }
            let half = |width: Au| Border {
                width: width / 2,
                color: 0,
                style: BorderStyle::Solid,
            };
            let logical_left = half(
                (cell.row..cell.row + cell.rs)
                    .map(|r| v[r * (nc + 1) + cell.col].width())
                    .max()
                    .unwrap_or(0),
            );
            let logical_right = half(
                (cell.row..cell.row + cell.rs)
                    .map(|r| v[r * (nc + 1) + cell.col + cell.cs].width())
                    .max()
                    .unwrap_or(0),
            );
            self.collapsed[cell.id] = Some(Edges {
                top: half(
                    (cell.col..cell.col + cell.cs)
                        .map(|c| h[cell.row * nc + c].width())
                        .max()
                        .unwrap_or(0),
                ),
                bottom: half(
                    (cell.col..cell.col + cell.cs)
                        .map(|c| h[(cell.row + cell.rs) * nc + c].width())
                        .max()
                        .unwrap_or(0),
                ),
                left: if table.direction_rtl {
                    logical_right
                } else {
                    logical_left
                },
                right: if table.direction_rtl {
                    logical_left
                } else {
                    logical_right
                },
            });
            self.intrinsic[cell.id] = None;
        }
        let logical_outer_left = (0..nr)
            .map(|r| v[r * (nc + 1)].width() / 2)
            .max()
            .unwrap_or(0);
        let logical_outer_right = (0..nr)
            .map(|r| v[r * (nc + 1) + nc].width() / 2)
            .max()
            .unwrap_or(0);
        let outer = Edges {
            top: (0..nc).map(|c| h[c].width() / 2).max().unwrap_or(0),
            bottom: (0..nc)
                .map(|c| h[nr * nc + c].width() / 2)
                .max()
                .unwrap_or(0),
            left: if table.direction_rtl {
                logical_outer_right
            } else {
                logical_outer_left
            },
            right: if table.direction_rtl {
                logical_outer_left
            } else {
                logical_outer_right
            },
        };
        Ok(CollapsedGrid {
            horizontal: h,
            vertical: v,
            outer,
        })
    }
    fn table(
        &mut self,
        id: NodeId,
        x: Au,
        y: Au,
        available: Au,
        forced: Option<Au>,
        clip: Rect,
        depth: usize,
    ) -> Result<Rect> {
        self.budget.charge(1)?;
        if depth > self.limits.depth {
            return Err(Error::Budget("table depth"));
        }
        let s = self.styles[id].clone();
        let margins = self.margins(&s, available);
        let grid = self.grid(id)?;
        let collapsed = if s.border_collapse {
            Some(self.collapsed_grid(id, &grid)?)
        } else {
            None
        };
        let e = collapsed
            .as_ref()
            .map(|c| c.outer)
            .unwrap_or_else(|| self.insets(&s, available));
        let Grid {
            rows,
            captions,
            cells,
            cols,
        } = grid;
        let fixed =
            s.table_fixed && (forced.is_some() || self.val(s.width, available, &s).is_some());
        let mut mins = vec![0i64; cols];
        let mut maxs = vec![0i64; cols];
        let (sx, sy) = if s.border_collapse {
            (0, 0)
        } else {
            s.border_spacing
        };
        for cell in &cells {
            if fixed {
                continue;
            }
            let (a, b) = self.measure(cell.id, depth + 1)?;
            if cell.cs == 1 {
                mins[cell.col] = mins[cell.col].max(a);
                maxs[cell.col] = maxs[cell.col].max(b);
            }
        }
        for cell in &cells {
            if !fixed && cell.cs > 1 {
                let (a, b) = self.measure(cell.id, depth + 1)?;
                let amin: Au = mins[cell.col..cell.col + cell.cs].iter().sum();
                let bmax: Au = maxs[cell.col..cell.col + cell.cs].iter().sum();
                for i in cell.col..cell.col + cell.cs {
                    mins[i] += (a - amin - sx * (cell.cs - 1) as i64).max(0) / cell.cs as i64;
                    maxs[i] += (b - bmax - sx * (cell.cs - 1) as i64).max(0) / cell.cs as i64;
                }
            }
        }
        if !fixed {
            for cell in &cells {
                if cell.cs != 1 || self.styles[cell.id].display != Display::Cell {
                    continue;
                }
                let Size::Length(length) = self.styles[cell.id].width else {
                    continue;
                };
                if length.unit == Unit::Percent || length.extra[1] != 0 {
                    continue;
                }
                if let Some(value) =
                    self.val(self.styles[cell.id].width, available, &self.styles[cell.id])
                {
                    let edge = self.insets(&self.effective(cell.id), available);
                    // A definite auto-layout cell width replaces that cell's
                    // max-content contribution (while never going below its
                    // minimum content width). Treating max-content as an
                    // additional preferred width makes the table wider and
                    // incorrectly hands the excess to flexible columns.
                    maxs[cell.col] = mins[cell.col].max(value + edge.left + edge.right);
                }
            }
        }
        let spacing = sx * (cols as i64 + 1);
        let min: Au = mins.iter().sum::<Au>() + spacing + e.left + e.right;
        let mut max: Au = maxs.iter().sum::<Au>() + spacing + e.left + e.right;
        let mut intrinsic_percentage_parts = vec![0i64; cols];
        for cell in &cells {
            if cell.cs != 1 {
                continue;
            }
            let Size::Length(length) = self.styles[cell.id].width else {
                continue;
            };
            if length.unit != Unit::Percent || !(1..10_000).contains(&length.n) {
                continue;
            }
            intrinsic_percentage_parts[cell.col] =
                intrinsic_percentage_parts[cell.col].max(length.n);
            // The table's own preferred width still uses max-content; only
            // its contribution to an ancestor's intrinsic sizing uses the
            // min-content floor above. CSS percentage evaluation truncates
            // at app-unit precision, which is observable at a wrap boundary.
            let required = maxs[cell.col] * 10_000 / length.n;
            max = max.max(required + spacing + e.left + e.right);
        }
        let intrinsic_percentage_total = intrinsic_percentage_parts.iter().sum::<Au>();
        if intrinsic_percentage_total < 10_000 {
            let ordinary: Au = maxs
                .iter()
                .zip(&intrinsic_percentage_parts)
                .filter_map(|(width, part)| (*part == 0).then_some(*width))
                .sum();
            let required = ordinary * 10_000 / (10_000 - intrinsic_percentage_total);
            max = max.max(required + spacing + e.left + e.right);
        }
        let mut caption_max = 0;
        for caption in &captions {
            let (_, measured_max) = self.measure(*caption, depth + 1)?;
            caption_max = caption_max.max(measured_max);
        }
        let desired = forced
            .or_else(|| self.val(s.width, available, &s))
            .unwrap_or(max.min(available - margins.left - margins.right));
        let mut grid_width = desired.max(min);
        if let Some(max) = self.val(s.max_width, available, &s) {
            grid_width = grid_width.min(max).max(min);
        }
        let w = grid_width.max(caption_max);
        let inner = (grid_width - e.left - e.right - spacing).max(0);
        let sum_min: Au = mins.iter().sum();
        let sum_max: Au = maxs.iter().sum();
        let extra = (inner - sum_min).max(0);
        let grow = (sum_max - sum_min).max(0);
        let mut widths = mins.clone();
        let mut specified = vec![false; cols];
        let mut percentage_specified = vec![false; cols];
        let mut percentage_targets = vec![0i64; cols];
        let mut pure_percentage_parts = vec![None; cols];
        let mut pure_percentage_conflicts = vec![false; cols];
        let mut fixed_percentage_parts = vec![0i64; cols];
        let mut complete_pure_fixed_percentages = vec![false; cols];
        let complete_fixed_percentage_row = fixed && cols > 0 && {
            let mut covered = vec![false; cols];
            for cell in &cells {
                if cell.row != 0 || self.styles[cell.id].display != Display::Cell {
                    continue;
                }
                let pure_percentage = matches!(
                    self.styles[cell.id].width,
                    Size::Length(length)
                        if length.unit == crate::style::Unit::Percent
                            && length.extra.iter().all(|coefficient| *coefficient == 0)
                );
                if pure_percentage {
                    for column in cell.col..cell.col + cell.cs {
                        covered[column] = true;
                    }
                }
            }
            covered.iter().all(|covered| *covered)
        };
        for cell in &cells {
            if ((cell.cs == 1 && !fixed) || (fixed && cell.row == 0))
                && self.styles[cell.id].display == Display::Cell
            {
                if let Some(value) =
                    self.val(self.styles[cell.id].width, inner, &self.styles[cell.id])
                {
                    let edge = self.insets(&self.effective(cell.id), inner);
                    let percentage_declared = matches!(
                        self.styles[cell.id].width,
                        Size::Length(length)
                            if length.unit == crate::style::Unit::Percent
                                || length.extra[1] != 0
                    );
                    // In auto layout a percentage is a track constraint.  In
                    // fixed layout the first-row cell contributes its
                    // content width plus cell edges, as CSS 2.1 specifies.
                    // Mixed or partial percentage rows are normalized back
                    // to the available inner width below; a complete pure
                    // percentage partition takes the border-box path below.
                    let percentage_track = !fixed && percentage_declared;
                    let can_underflow_min_content = percentage_track
                        && self.percentage_track_can_underflow_min_content(cell.id)?;
                    let pure_percentage = match self.styles[cell.id].width {
                        Size::Length(length)
                            if length.unit == crate::style::Unit::Percent
                                && length.extra.iter().all(|coefficient| *coefficient == 0) =>
                        {
                            Some(length)
                        }
                        _ => None,
                    };
                    let complete_fixed_percentage =
                        complete_fixed_percentage_row && pure_percentage.is_some();
                    if fixed {
                        if let Some(length) = pure_percentage {
                            let part = length.n / cell.cs as Au;
                            for column in cell.col..cell.col + cell.cs {
                                fixed_percentage_parts[column] =
                                    fixed_percentage_parts[column].max(part);
                            }
                        }
                    }
                    // Auto-layout percentages use CSS length evaluation's
                    // truncation.  Rounding every track independently moves
                    // a 34% boundary one app unit to the right whenever the
                    // fractional part is at least one half.  Gecko only uses
                    // independent nearest rounding when a fixed first row is
                    // completely partitioned by pure percentages. In that
                    // case the percentage defines the track border box: cell
                    // padding does not get added a second time, and an odd
                    // 50/50 split may overflow the grid by one app unit.
                    let independently_rounded = complete_fixed_percentage;
                    let percentage_value = if independently_rounded {
                        let length = pure_percentage.unwrap();
                        ((inner as i128 * length.n as i128 + 5000) / 10_000)
                            .clamp(0, MAX_COORD as i128) as Au
                    } else {
                        value
                    };
                    let target = if percentage_track || (fixed && independently_rounded) {
                        percentage_value
                    } else {
                        value + edge.left + edge.right
                    } / cell.cs as Au;
                    for c in cell.col..cell.col + cell.cs {
                        if percentage_track {
                            // An auto-layout percentage is a track constraint,
                            // not a min-content floor. Gecko lets that track
                            // become narrower than an `overflow-wrap:anywhere`
                            // grapheme (or a percentage-capped image), while
                            // preserving the intrinsic minima of the other,
                            // unconstrained tracks.
                            percentage_targets[c] = percentage_targets[c].max(target);
                            widths[c] = if can_underflow_min_content {
                                percentage_targets[c]
                            } else {
                                percentage_targets[c].max(mins[c])
                            };
                            if cell.cs == 1 {
                                if let Some(length) = pure_percentage {
                                    match pure_percentage_parts[c] {
                                        None => pure_percentage_parts[c] = Some(length.n),
                                        Some(part) if part == length.n => {}
                                        Some(_) => pure_percentage_conflicts[c] = true,
                                    }
                                } else {
                                    pure_percentage_conflicts[c] = true;
                                }
                            }
                        } else {
                            widths[c] = widths[c].max(target);
                        }
                        specified[c] = true;
                        percentage_specified[c] |= percentage_declared;
                        complete_pure_fixed_percentages[c] |= complete_fixed_percentage;
                        if percentage_declared && !percentage_track {
                            percentage_targets[c] = percentage_targets[c].max(target);
                        }
                    }
                }
            }
        }
        if !fixed
            && cols > 0
            && pure_percentage_conflicts.iter().all(|conflict| !*conflict)
            && pure_percentage_parts.iter().all(Option::is_some)
            && pure_percentage_parts.iter().flatten().sum::<Au>() == 10_000
        {
            // When a complete auto-layout row partitions the table with
            // percentages, Gecko assigns the indivisible app-unit remainder
            // to the tracks with the largest fractional shares. In an odd
            // 50%/50% split this gives the first track the extra app unit;
            // simply handing all residual width to the last column moves the
            // shared boundary and every descendant on its right.
            let parts: Vec<Au> = pure_percentage_parts.iter().flatten().copied().collect();
            let mut allocations: Vec<Au> = parts
                .iter()
                .map(|part| (inner as i128 * *part as i128 / 10_000) as Au)
                .collect();
            let mut remainder = inner - allocations.iter().sum::<Au>();
            let mut order: Vec<usize> = (0..cols).collect();
            order.sort_by(|left, right| {
                let left_fraction = (inner as i128 * parts[*left] as i128) % 10_000;
                let right_fraction = (inner as i128 * parts[*right] as i128) % 10_000;
                right_fraction
                    .cmp(&left_fraction)
                    .then_with(|| left.cmp(right))
            });
            for column in order {
                if remainder <= 0 {
                    break;
                }
                allocations[column] += 1;
                remainder -= 1;
            }
            for column in 0..cols {
                let old_target = percentage_targets[column];
                percentage_targets[column] = allocations[column];
                if sum_min == inner {
                    // Min-content exactly exhausts the grid, so percentage
                    // preferences have no free space to redistribute. This
                    // is observable when two 50% tracks have unequal minima
                    // and the available width is odd.
                    widths[column] = mins[column];
                } else if sum_min < inner {
                    // When every intrinsic minimum fits, a complete
                    // percentage partition does not need its emergency
                    // underflow escape hatch. Preserve the real minima and
                    // let the general excess pass below take any rounding
                    // remainder from tracks that still have slack.
                    widths[column] = allocations[column].max(mins[column]);
                } else if widths[column] <= old_target {
                    widths[column] = allocations[column];
                } else {
                    widths[column] = widths[column].max(allocations[column]);
                }
            }
        }
        let assigned: Au = widths.iter().sum();
        let rounded_percentage_overflow = cols > 0
            && percentage_specified.iter().all(|specified| *specified)
            && (!fixed
                || complete_pure_fixed_percentages
                    .iter()
                    .all(|complete_pure| *complete_pure))
            && assigned > inner
            && assigned - inner <= cols as Au;
        if !fixed && assigned > inner && !rounded_percentage_overflow {
            // Percentage tracks in auto layout are preferences, not license
            // to squeeze another column below min-content. Give back their
            // growth above the intrinsic minima before allowing the table to
            // overflow. This is especially visible in a narrow 50%/50% row
            // whose first cell contains an unbreakable grapheme.
            let excess = assigned - inner;
            let shrinkable: Au = widths
                .iter()
                .zip(&mins)
                .map(|(width, minimum)| (width - minimum).max(0))
                .sum();
            if shrinkable > 0 {
                let target = excess.min(shrinkable);
                let mut removed = 0;
                let last = widths
                    .iter()
                    .zip(&mins)
                    .rposition(|(width, minimum)| width > minimum);
                for (index, (width, minimum)) in widths.iter_mut().zip(&mins).enumerate() {
                    let capacity = (*width - *minimum).max(0);
                    if capacity == 0 {
                        continue;
                    }
                    let reduction = if Some(index) == last {
                        target - removed
                    } else {
                        (target * capacity / shrinkable).min(target - removed)
                    };
                    *width -= reduction;
                    removed += reduction;
                }
            }
        }
        let assigned: Au = widths.iter().sum();
        if fixed
            && assigned > inner
            && cols > 0
            && specified.iter().all(|value| *value)
            && percentage_specified.iter().all(|value| *value)
            && !rounded_percentage_overflow
        {
            // Padding can make a first row of percentage cells exceed a
            // definite fixed table (for example two padded 50% cells). Gecko
            // proportionally normalizes those tracks instead of letting them
            // consume the table's trailing border-spacing.
            let percentage_total: Au = percentage_targets.iter().sum();
            let basis = if percentage_total > 0 {
                percentage_targets.clone()
            } else {
                widths.clone()
            };
            let basis_total: Au = basis.iter().sum();
            let mut normalized = 0;
            for (width, target) in widths.iter_mut().zip(&basis) {
                *width = *target * inner / basis_total;
                normalized += *width;
            }
            widths[cols - 1] += inner - normalized;
        }
        let flexible: Vec<_> = (0..cols).filter(|i| !specified[*i]).collect();
        let assigned: Au = widths.iter().sum();
        let residual = (inner - assigned).max(0);
        let targets: Vec<_> = if flexible.is_empty() {
            (0..cols).collect()
        } else {
            flexible
        };
        let growth: Au = targets.iter().map(|i| (maxs[*i] - widths[*i]).max(0)).sum();
        let preferred: Au = targets.iter().map(|i| maxs[*i]).sum();
        let mut anonymous_proportional_bases = mins.clone();
        for cell in &cells {
            if cell.anonymous_group.is_none() || cell.cs != 1 {
                continue;
            }
            let style = &self.styles[cell.id];
            if let Size::Length(maximum) = style.max_width {
                if maximum.unit != Unit::Percent && maximum.extra[1] == 0 {
                    let edges = self.insets(&self.effective(cell.id), inner);
                    let preferred = self.eval(maximum, inner, style) + edges.left + edges.right;
                    anonymous_proportional_bases[cell.col] =
                        anonymous_proportional_bases[cell.col].max(preferred);
                }
            }
        }
        let anonymous_proportional_total: Au = anonymous_proportional_bases.iter().sum();
        let anonymous_proportional_tracks = !fixed
            && residual > 0
            && anonymous_proportional_total > 0
            && anonymous_proportional_total <= inner
            && targets.len() == cols
            && cells.iter().any(|cell| cell.anonymous_group.is_some());
        if anonymous_proportional_tracks {
            // A non-cell row child is wrapped in an anonymous table cell.
            // Gecko grows that anonymous grid by scaling every column's
            // min-content share, including otherwise-empty flanking cells.
            // Growing only toward max-content instead leaves those cells at
            // their padding minimum and shifts the trailing table boundary.
            let mut assigned = 0;
            for (width, basis) in widths.iter_mut().zip(&anonymous_proportional_bases) {
                *width = ((inner as i128 * *basis as i128
                    + (anonymous_proportional_total / 2) as i128)
                    / anonymous_proportional_total as i128) as Au;
                assigned += *width;
            }
            if let Some(dominant) = anonymous_proportional_bases
                .iter()
                .enumerate()
                .max_by_key(|(_, basis)| **basis)
                .map(|(index, _)| index)
            {
                widths[dominant] += inner - assigned;
            }
        } else {
            for i in &targets {
                let g = (maxs[*i] - widths[*i]).max(0);
                widths[*i] += if residual <= growth && growth > 0 {
                    (residual * g + growth / 2) / growth
                } else {
                    g + if preferred > 0 {
                        ((residual - growth).max(0) * maxs[*i] + preferred / 2) / preferred
                    } else if !targets.is_empty() {
                        residual / targets.len() as i64
                    } else {
                        0
                    }
                };
            }
        }
        let _ = (extra, grow);

        // Gecko shrinks an overcommitted partial fixed-layout percentage row
        // through its historical f32 percentage accumulator. It floors the
        // percentage-derived reduction and then deliberately leaves any
        // rounding remainder as track overflow rather than normalizing the
        // grid a second time. Deeply nested email tables expose that remainder
        // as a one-app-unit cell boundary.
        let fixed_percentage_total = fixed_percentage_parts
            .iter()
            .map(|part| *part as f32 / 10_000.0)
            .sum::<f32>();
        let assigned_before_fixed_reduction: Au = widths.iter().sum();
        let partial_fixed_percentage_overflow = fixed
            && !complete_fixed_percentage_row
            && fixed_percentage_total > 0.0
            && assigned_before_fixed_reduction > inner;
        if partial_fixed_percentage_overflow {
            let percentage_used = (fixed_percentage_total * inner as f32).floor() as Au;
            let reduction = percentage_used.min(assigned_before_fixed_reduction - inner);
            let reduction_ratio = reduction as f32 / fixed_percentage_total;
            for (width, part) in widths.iter_mut().zip(&fixed_percentage_parts) {
                if *part == 0 {
                    continue;
                }
                let percentage = *part as f32 / 10_000.0;
                *width = width.saturating_sub((percentage * reduction_ratio).floor() as Au);
            }
        }

        // Definite cell widths participate before distributing residual free width.
        if cols > 0 {
            let assigned: Au = widths.iter().sum();
            if assigned <= inner {
                // Fixed-layout columns without first-row widths divide the
                // available width equally at app-unit precision. Gecko floors
                // every equal share and leaves an indivisible remainder at
                // the table's trailing edge; it does not enlarge the final
                // cell. Once any column is authored, the ordinary residual
                // allocation below still consumes the whole grid.
                if !fixed || specified.iter().any(|value| *value) {
                    widths[cols - 1] += inner - assigned;
                }
            } else if sum_min <= inner
                && !rounded_percentage_overflow
                && !partial_fixed_percentage_overflow
            {
                // Per-track rounded growth can overshoot the available grid
                // by an app unit. Gecko removes that rounding remainder from
                // the dominant track rather than shrinking an intrinsic
                // overflow or the final empty track.
                let excess = assigned - inner;
                if let Some(index) = widths
                    .iter()
                    .enumerate()
                    .max_by_key(|(_, width)| **width)
                    .map(|(index, _)| index)
                {
                    widths[index] = widths[index].saturating_sub(excess);
                }
            }
        }
        let remaining = available - w - margins.left - margins.right;
        let free = remaining.max(0);
        let containing_rtl = self.doc.nodes[id]
            .parent
            .map(|parent| self.styles[parent].direction_rtl)
            .unwrap_or(false);
        let bx = x
            + margins.left
            + if s.margin.left == Size::Auto && s.margin.right == Size::Auto && remaining >= 0 {
                free / 2
            } else if s.margin.left == Size::Auto && s.margin.right == Size::Auto && containing_rtl
            {
                remaining
            } else if s.margin.left == Size::Auto {
                free
            } else if containing_rtl {
                remaining
            } else {
                0
            };
        let mut top = y;
        for cap in &captions {
            if !self.styles[*cap].caption_bottom {
                let r = self.block(*cap, bx, top, w, Some(w), clip, depth + 1)?;
                top = r.bottom();
            }
        }
        let bg = self.emit(
            Draw::Rect {
                rect: Rect::new(bx, top, grid_width, 0),
                color: s.background_color,
                radius: [0; 4],
            },
            clip,
            &s,
        )?;
        let mut row_heights = vec![0i64; rows.len()];
        let mut placements = vec![];
        let mut anonymous_heights = vec![0i64; cells.len()];
        for cell in &cells {
            let cell_width =
                widths[cell.col..cell.col + cell.cs].iter().sum::<Au>() + sx * (cell.cs - 1) as i64;
            let first = self.scene.primitives.len();
            let lines = self.scene.lines.len();
            // A non-table-cell child of a row is wrapped in an anonymous
            // table cell. Its own block sizing still applies *inside* that
            // track; forcing the element itself to the track width makes a
            // `width:100%; padding:...` block determine and then overflow the
            // whole fixed table instead of merely overflowing its wrapper.
            let forced = (self.styles[cell.id].display == Display::Cell).then_some(cell_width);
            let r = self.block(cell.id, 0, 0, cell_width, forced, clip, depth + 1)?;
            let last = self.scene.primitives.len();
            let stack_offset = if let Some(group) = cell.anonymous_group {
                let offset = anonymous_heights[group];
                anonymous_heights[group] = checked_add(offset, r.h)?;
                row_heights[cell.row] = row_heights[cell.row].max(anonymous_heights[group]);
                offset
            } else {
                0
            };
            if cell.rs == 1 && cell.anonymous_group.is_none() {
                row_heights[cell.row] = row_heights[cell.row].max(r.h);
            }
            let natural_height = self.natural_outer_height[cell.id].unwrap_or(r.h).min(r.h);
            placements.push((
                first,
                last,
                (lines, self.scene.lines.len()),
                r,
                natural_height,
                stack_offset,
            ));
        }
        for (cell, (_, _, _, r, _, _)) in cells.iter().zip(&placements) {
            if cell.anonymous_group.is_some() {
                continue;
            }
            let have: Au = row_heights[cell.row..cell.row + cell.rs].iter().sum::<Au>()
                + sy * (cell.rs - 1) as i64;
            if r.h > have {
                let missing = r.h - have;
                let base: Au = row_heights[cell.row..cell.row + cell.rs].iter().sum();
                if base > 0 {
                    // Gecko allocates a spanning cell's excess in proportion
                    // to the rows' unconstrained natural heights. It walks
                    // from the final row backwards and gives the originating
                    // row the remainder. Its calculation deliberately rounds
                    // the row/base ratio to f32 before multiplying by the
                    // excess; combining the operations changes which side of
                    // a half app-unit some shares land on. Equal division or
                    // exact-rational rounding noticeably shifts baselines in
                    // mixed one-line/multiline email tables.
                    let mut used = 0;
                    for i in (cell.row..cell.row + cell.rs).rev() {
                        let share = if i == cell.row {
                            missing - used
                        } else {
                            let percent = row_heights[i] as f32 / base as f32;
                            ((missing as f32 * percent).round() as Au).min(missing - used)
                        };
                        row_heights[i] += share;
                        used += share;
                        if used >= missing {
                            break;
                        }
                    }
                } else {
                    row_heights[cell.row + cell.rs - 1] += missing;
                }
            }
        }
        // Fixed layout may squeeze the declared grid below a first-row
        // cell's irreducible padding/border box. Gecko keeps the table's
        // declared width, but lets that cell overflow its track and carries
        // the overflow forward when positioning the following columns. This
        // is common in deeply nested responsive email tables whose available
        // width has collapsed to only a few pixels.
        let mut placement_overflow = vec![0; cols];
        if fixed {
            for (cell, (_, _, _, r, _, _)) in cells.iter().zip(&placements) {
                if cell.row != 0
                    || cell.cs != 1
                    || self.styles[cell.id].display != Display::Cell
                    || self.styles[cell.id].width == Size::Auto
                {
                    continue;
                }
                let cell_width = widths[cell.col];
                placement_overflow[cell.col] =
                    placement_overflow[cell.col].max((r.w - cell_width).max(0));
            }
        }
        let mut row_y = vec![];
        let mut yy = top + e.top + sy;
        for h in &row_heights {
            row_y.push(yy);
            yy = checked_add(yy, *h + sy)?;
        }
        let track_overflow = (widths.iter().sum::<Au>() - inner).max(0);
        for (cell, &(first, last, lines, r, natural_height, stack_offset)) in
            cells.iter().zip(&placements)
        {
            let cell_width =
                widths[cell.col..cell.col + cell.cs].iter().sum::<Au>() + sx * (cell.cs - 1) as i64;
            let prior_placement_overflow: Au = placement_overflow[..cell.col].iter().sum();
            let xx = if s.direction_rtl {
                let after = cell.col + cell.cs;
                bx + e.left + sx + widths[after..].iter().sum::<Au>() + sx * (cols - after) as i64
                    - track_overflow
                    - prior_placement_overflow
            } else {
                bx + e.left
                    + sx
                    + widths[..cell.col].iter().sum::<Au>()
                    + sx * cell.col as i64
                    + prior_placement_overflow
            };
            let cell_h = row_heights[cell.row..cell.row + cell.rs].iter().sum::<Au>()
                + sy * (cell.rs - 1) as i64;
            let anonymous = cell.anonymous_group.is_some();
            let extra = if anonymous {
                0
            } else {
                cell_h - natural_height
            };
            let delta = match self.styles[cell.id].vertical_align.as_str() {
                "middle" => extra / 2,
                "bottom" => extra,
                _ => 0,
            };
            // Ordinary cells are laid out at the temporary origin and then
            // placed by their border-box origin. A non-cell row child lives
            // *inside* an anonymous cell, however, so its own RTL alignment,
            // auto margins, or negative overflow offset is meaningful. Keep
            // that offset when moving the anonymous wrapper into its track.
            let undersized_rtl_track = if s.direction_rtl && !anonymous && r.w > cell_width {
                let authored = &self.styles[cell.id];
                let horizontal_padding = self.eval(authored.padding.left, cell_width, authored)
                    + self.eval(authored.padding.right, cell_width, authored);
                let collapsed_borders = self.collapsed[cell.id]
                    .map(|edges| edges.left.width + edges.right.width)
                    .unwrap_or(0);
                // `block` expands an undersized cell to its full insets and
                // resolves the over-constraint toward the RTL start edge.
                // Padding makes the collapsed half-borders participate in
                // that overflow for a declared-width first-row cell. An auto
                // cell in a zero-width track (or a border-only cell) instead
                // keeps its content origin and lets the collapsed border
                // straddle the track.
                let decorative_only = if horizontal_padding == 0 {
                    collapsed_borders
                } else if authored.width == Size::Auto {
                    // An auto track narrower than its collapsed half-borders
                    // lets only the uncovered decorative remainder straddle
                    // the track. Discounting that remainder keeps RTL inline
                    // overflow aligned to the track boundary while the
                    // reported cell border box retains its fractional width.
                    (collapsed_borders - cell_width).max(0)
                } else {
                    0
                };
                (r.w - cell_width - decorative_only).max(0)
            } else {
                0
            };
            let reported_overflow =
                if fixed && cell.cs == 1 && self.styles[cell.id].display == Display::Cell {
                    // The first-row cell establishes this column overflow, but
                    // every cell subsequently occupying the same track has the
                    // same used border-box width. Keeping the overflow only on
                    // the authored cell made later rows report the squeezed track
                    // width even though their padding box visibly overflowed it.
                    placement_overflow[cell.col]
                } else {
                    0
                };
            let reported_x = if s.direction_rtl {
                xx - reported_overflow
            } else {
                xx
            };
            let reported_width = cell_width + reported_overflow;
            let translate_x = if anonymous {
                xx
            } else {
                xx - r.x - undersized_rtl_track
            };
            self.translate(
                cell.id,
                first,
                last,
                lines,
                translate_x,
                row_y[cell.row] - r.y + stack_offset + delta,
            );
            let before = Rect::new(reported_x, row_y[cell.row] + stack_offset + delta, r.w, r.h);
            if !anonymous {
                for primitive in &mut self.scene.primitives[first..last] {
                    if let Draw::Border { rect, .. } = &mut primitive.draw {
                        if *rect == before {
                            *rect = Rect::new(xx, row_y[cell.row], r.w, cell_h);
                        }
                    }
                }
            }
            if !anonymous {
                if let Some(b) = self.scene.boxes[cell.id].as_mut() {
                    b.border.x = reported_x;
                    b.border.w = reported_width;
                    b.border.y = row_y[cell.row] + stack_offset;
                    b.border.h = cell_h;
                }
                if let Some(Primitive {
                    draw: Draw::Rect { rect, .. },
                    ..
                }) = self.scene.primitives.get_mut(first)
                {
                    rect.x = reported_x;
                    rect.w = reported_width;
                    rect.y = row_y[cell.row] + stack_offset;
                    rect.h = cell_h;
                }
            }
        }
        let r = Rect::new(bx, top, grid_width, (yy - top + e.bottom).max(0));
        let table_radius = self.corners(&s, r);
        if let Draw::Rect { rect, radius, .. } = &mut self.scene.primitives[bg].draw {
            *rect = r;
            *radius = table_radius;
        }
        let mut cell_foreground = Vec::new();
        if collapsed.is_some() {
            if let (Some(first), Some(last)) = (
                placements.first().map(|placement| placement.0),
                placements.last().map(|placement| placement.1),
            ) {
                // CSS collapsed borders paint above every cell background but
                // below cell contents. Cells were laid out one at a time, so
                // their backgrounds and foregrounds are initially interleaved.
                // Split that contiguous table-cell range into the two table
                // painting layers before inserting the shared borders.
                let tail = self.scene.primitives.split_off(first);
                debug_assert_eq!(tail.len(), last - first);
                let mut background = vec![false; tail.len()];
                for (cell, placement) in cells.iter().zip(&placements) {
                    if self.styles[cell.id].opacity < 1000 {
                        // Preserve a cell opacity stacking context as one
                        // indivisible foreground group.
                        continue;
                    }
                    let foreground = self.foreground_start[cell.id]
                        .unwrap_or(placement.0)
                        .clamp(placement.0, placement.1);
                    for index in placement.0..foreground {
                        background[index - first] = true;
                    }
                }
                for (primitive, is_background) in tail.into_iter().zip(background) {
                    if is_background {
                        self.scene.primitives.push(primitive);
                    } else {
                        cell_foreground.push(primitive);
                    }
                }
            }
        }
        if let Some(shared) = &collapsed {
            let xs = if s.direction_rtl {
                (0..=cols)
                    .map(|column| {
                        bx + e.left + widths[column..].iter().sum::<Au>() - track_overflow
                    })
                    .collect::<Vec<_>>()
            } else {
                let mut positions = vec![bx + e.left];
                for width in &widths {
                    positions.push(positions.last().unwrap() + width);
                }
                positions
            };
            let mut ys = row_y.clone();
            ys.push(yy);
            for row in 0..rows.len() {
                for c in 0..=cols {
                    let edge = shared.vertical[row * (cols + 1) + c];
                    let width = edge.width();
                    if width > 0 {
                        let one_sided_horizontal = |grid_row: usize| {
                            let left = c
                                .checked_sub(1)
                                .map(|column| shared.horizontal[grid_row * cols + column].width())
                                .unwrap_or(0);
                            let right = (c < cols)
                                .then(|| shared.horizontal[grid_row * cols + c].width())
                                .unwrap_or(0);
                            (left > 0) ^ (right > 0)
                        };
                        let internal_column = c > 0 && c < cols;
                        let extend_top = if internal_column
                            && row > 0
                            && row < rows.len()
                            && one_sided_horizontal(row)
                        {
                            width / 2
                        } else {
                            0
                        };
                        let bottom_row = row + 1;
                        let extend_bottom = if internal_column
                            && bottom_row > 0
                            && bottom_row < rows.len()
                            && one_sided_horizontal(bottom_row)
                        {
                            width / 2
                        } else {
                            0
                        };
                        self.rect(
                            Rect::new(
                                xs[c] - width / 2,
                                ys[row] - e.top - extend_top,
                                width,
                                // Vertical collapsed-border segments run
                                // centerline-to-centerline when a horizontal
                                // edge continues through the junction. At a
                                // T-junction the vertical path owns the open
                                // half, preventing a one-pixel hole at the end
                                // of the arriving horizontal segment.
                                row_heights[row] + extend_top + extend_bottom,
                            ),
                            edge.border.color,
                            [0; 4],
                            clip,
                            &s,
                        )?;
                    }
                }
            }
            for row in 0..=rows.len() {
                for c in 0..cols {
                    let edge = shared.horizontal[row * cols + c];
                    let width = edge.width();
                    if width > 0 {
                        let cell_x = if s.direction_rtl { xs[c + 1] } else { xs[c] };
                        self.rect(
                            Rect::new(
                                cell_x - e.left,
                                ys[row] - width / 2,
                                widths[c] + e.left + e.right,
                                width,
                            ),
                            edge.border.color,
                            [0; 4],
                            clip,
                            &s,
                        )?;
                    }
                }
            }
            // Collapsed table backgrounds and the shared border grid form a
            // single decoration layer below every cell's contents.  Expose
            // that boundary to the containing block so a table following an
            // overflowing sibling does not paint its grid over the earlier
            // sibling's foreground.
            self.foreground_start[id] = Some(self.scene.primitives.len());
            self.scene.primitives.append(&mut cell_foreground);
        } else {
            self.borders(&s, r, clip)?;
        }
        for (i, node) in rows.iter().enumerate() {
            self.scene.boxes[*node] = Some(LayoutBox {
                node: *node,
                border: Rect::new(
                    bx + e.left + sx,
                    row_y[i],
                    inner + sx * cols.saturating_sub(1) as Au,
                    row_heights[i],
                ),
                content: Rect::new(
                    bx + e.left + sx,
                    row_y[i],
                    inner + sx * cols.saturating_sub(1) as Au,
                    row_heights[i],
                ),
                baseline: row_y[i] + row_heights[i],
            });
        }
        let mut bottom = r.bottom();
        for cap in &captions {
            if self.styles[*cap].caption_bottom {
                bottom = self
                    .block(*cap, bx, bottom, w, Some(w), clip, depth + 1)?
                    .bottom();
            }
        }
        let wrapper = Rect::new(bx, y, w, bottom - y);
        self.scene.boxes[id] = Some(LayoutBox {
            node: id,
            border: wrapper,
            content: wrapper,
            baseline: wrapper.bottom(),
        });
        Ok(wrapper)
    }
    fn semantics(&mut self) -> Result<()> {
        let mut fragments: Vec<Vec<Rect>> = vec![vec![]; self.doc.nodes.len()];
        for primitive in &self.scene.primitives {
            if let Draw::Text {
                node,
                x,
                baseline,
                run,
                ..
            } = &primitive.draw
            {
                let r = Rect::new(
                    *x,
                    *baseline - run.ascent,
                    run.width,
                    run.ascent + run.descent,
                );
                if r.w == 0 || r.h == 0 {
                    continue;
                }
                let mut ancestor = Some(*node);
                while let Some(id) = ancestor {
                    self.budget.charge(1)?;
                    if self.doc.nodes[id].tag == "a" {
                        if let Some(previous) = fragments[id].last_mut().filter(|p| {
                            p.y == r.y && p.h == r.h && r.x <= p.right() + 1 && r.right() >= p.x
                        }) {
                            let left = previous.x.min(r.x);
                            *previous =
                                Rect::new(left, r.y, previous.right().max(r.right()) - left, r.h);
                        } else {
                            fragments[id].push(r);
                        }
                    }
                    ancestor = self.doc.nodes[id].parent;
                }
            }
        }
        for (id, n) in self.doc.nodes.iter().enumerate() {
            if n.tag != "img" {
                continue;
            }
            if let Some(b) = &self.scene.boxes[id] {
                let image_rect = b.border;
                let image_baseline = b.baseline;
                let mut ancestor = n.parent;
                while let Some(i) = ancestor {
                    self.budget.charge(1)?;
                    if self.doc.nodes[i].tag == "a" {
                        let rectangle = if self.styles[id].display == Display::Inline
                            && self.styles[i].display == Display::Inline
                        {
                            // `getClientRects()` reports the inline anchor's
                            // font box around an inline replaced child, not
                            // the child's intrinsic image rectangle. This is
                            // especially visible for a small icon: the link's
                            // clickable height remains the surrounding text
                            // height while the image sits on its baseline.
                            let run = self.fonts.shape(" ", &self.styles[i], self.budget)?;
                            Rect::new(
                                image_rect.x,
                                image_baseline - run.ascent,
                                image_rect.w,
                                run.ascent + run.descent,
                            )
                        } else {
                            image_rect
                        };
                        fragments[i].push(rectangle);
                    }
                    ancestor = self.doc.nodes[i].parent;
                }
            }
        }
        let mut ids: Vec<(String, usize)> = self
            .doc
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(i, n)| n.attr("id").map(|key| (key.to_string(), i)))
            .collect();
        ids.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        for (id, n) in self.doc.nodes.iter().enumerate() {
            self.budget.charge(1)?;
            if !n.element() || n.disabled {
                continue;
            }
            let s = &self.styles[id];
            if n.tag == "a" {
                if let Some(target) = n.attr("href") {
                    let rectangles = if s.display == Display::Inline {
                        std::mem::take(&mut fragments[id])
                    } else {
                        self.scene.boxes[id]
                            .as_ref()
                            .map(|b| vec![b.border])
                            .unwrap_or_default()
                    };
                    self.scene.links.push(Link {
                        node: id,
                        target: target.to_string(),
                        rectangles,
                    });
                }
            }
            let implicit = match n.tag.as_str() {
                "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => "heading",
                "a" => "link",
                "ul" | "ol" => "list",
                "li" => "listitem",
                "table" => "table",
                "tr" => "row",
                "td" => "cell",
                "th" => "columnheader",
                "img" => "img",
                "p" => "paragraph",
                _ => "generic",
            };
            let role = n
                .attr("role")
                .filter(|x| {
                    matches!(
                        *x,
                        "presentation"
                            | "none"
                            | "table"
                            | "row"
                            | "cell"
                            | "list"
                            | "listitem"
                            | "heading"
                            | "link"
                            | "img"
                            | "document"
                            | "paragraph"
                    )
                })
                .unwrap_or(implicit)
                .to_string();
            let mut label = String::new();
            let mut description = String::new();
            for (attr, target) in [
                ("aria-labelledby", &mut label),
                ("aria-describedby", &mut description),
            ] {
                if let Some(refs) = n.attr(attr) {
                    for key in refs.split_ascii_whitespace().take(32) {
                        self.budget.charge(32)?;
                        let pos = ids.partition_point(|(s, _)| s.as_str() < key);
                        if let Some((s, i)) = ids.get(pos) {
                            if s == key {
                                let text = self.doc.text_content(*i);
                                self.budget.charge(text.len() as u64)?;
                                if !target.is_empty() {
                                    target.push(' ');
                                }
                                target.push_str(&text);
                            }
                        }
                    }
                }
            }
            if label.is_empty() {
                label = n
                    .attr("aria-label")
                    .or_else(|| n.attr("alt"))
                    .map(String::from)
                    .unwrap_or_else(|| {
                        if matches!(implicit, "link" | "heading" | "listitem") {
                            self.doc.text_content(id)
                        } else {
                            String::new()
                        }
                    });
            }
            let mut hidden =
                s.display == Display::None || !s.visible || n.attr("aria-hidden") == Some("true");
            let mut lang = n.attr("lang").map(String::from);
            let mut ancestor = n.parent;
            while let Some(i) = ancestor {
                self.budget.charge(1)?;
                let a = &self.doc.nodes[i];
                hidden |= self.styles[i].display == Display::None
                    || a.disabled
                    || a.attr("aria-hidden") == Some("true");
                if lang.is_none() {
                    lang = a.attr("lang").map(String::from);
                }
                ancestor = a.parent;
            }
            self.scene.accessible.push(AccessibleNode {
                node: id,
                role,
                name: label,
                lang,
                description,
                hidden,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_list_counters_match_css_sequences() {
        assert_eq!(alphabetic_counter(1, false).as_deref(), Some("a"));
        assert_eq!(alphabetic_counter(27, true).as_deref(), Some("AA"));
        assert_eq!(roman_counter(4, false).as_deref(), Some("iv"));
        assert_eq!(roman_counter(1999, true).as_deref(), Some("MCMXCIX"));
        assert_eq!(roman_counter(4000, false), None);
    }
}
