use super::{
    reader_copy_menu::CopyMenu,
    reader_links::{self, HitTarget},
    trace_reader, UiMessage,
};
use iced::advanced::{
    clipboard, layout, mouse, overlay, renderer,
    widget::{tree, Tree},
    Clipboard, Layout, Renderer as _, Shell, Widget,
};
use iced::{
    event, keyboard, window, Background, Border, Color, Element, Event, Length, Point, Rectangle,
    Shadow, Size, Theme, Vector,
};
use lizard::runtime::SelectionFragment;
use lizard_mail_backend::MessageId;
use std::sync::Arc;

const APP_UNITS_PER_PIXEL: f32 = 60.0;

pub(super) fn overlay(
    message_id: MessageId,
    source_width: u32,
    source_height: u32,
    selection_text: Arc<String>,
    fragments: Arc<Vec<SelectionFragment>>,
    links: Arc<Vec<HitTarget>>,
) -> Element<'static, UiMessage> {
    Element::new(SelectableOverlay {
        message_key: message_id.to_string(),
        message_id: Some(message_id),
        source_width: source_width.max(1),
        source_height: source_height.max(1),
        selection_text,
        fragments,
        links,
    })
}

struct SelectableOverlay {
    message_key: String,
    message_id: Option<MessageId>,
    source_width: u32,
    source_height: u32,
    selection_text: Arc<String>,
    fragments: Arc<Vec<SelectionFragment>>,
    links: Arc<Vec<HitTarget>>,
}

#[derive(Default)]
struct State {
    message_key: String,
    anchor: Option<usize>,
    extent: Option<usize>,
    dragging: bool,
    focused: bool,
    copy_menu: CopyMenu,
    hover: Option<(usize, Point)>,
    hover_card_tree: Option<Tree>,
    link_press: Option<(usize, Point)>,
}

impl SelectableOverlay {
    fn reset_if_needed(&self, state: &mut State) {
        if state.message_key != self.message_key {
            state.message_key.clone_from(&self.message_key);
            state.anchor = None;
            state.extent = None;
            state.dragging = false;
            state.focused = false;
            state.copy_menu.close();
            state.hover = None;
            state.hover_card_tree = None;
            state.link_press = None;
        }
    }

    fn link_at(&self, bounds: Rectangle, point: Point) -> Option<usize> {
        let point = self.source_point(bounds, point);
        let (x, y) = (point.x * APP_UNITS_PER_PIXEL, point.y * APP_UNITS_PER_PIXEL);
        let mut hit: Option<usize> = None;
        for (index, link) in self.links.iter().enumerate() {
            if link.rectangles.iter().any(|r| {
                x >= r.x as f32 && x < r.right() as f32 && y >= r.y as f32 && y < r.bottom() as f32
            }) {
                if let Some(previous) = hit {
                    if self.links[previous].details.destination != link.details.destination {
                        return None;
                    }
                } else {
                    hit = Some(index);
                }
            }
        }
        hit
    }

    fn selected_range(state: &State) -> Option<std::ops::Range<usize>> {
        let anchor = state.anchor?;
        let extent = state.extent?;
        let start = anchor.min(extent);
        let end = anchor.max(extent);
        (start < end).then_some(start..end)
    }

    fn selected_text(&self, state: &State) -> Option<String> {
        let range = Self::selected_range(state)?;
        self.selection_text
            .get(range)
            .filter(|selected| !selected.is_empty())
            .map(str::to_owned)
    }

    fn source_point(&self, bounds: Rectangle, point: Point) -> Point {
        Point::new(
            (point.x - bounds.x) * self.source_width as f32 / bounds.width.max(1.0),
            (point.y - bounds.y) * self.source_height as f32 / bounds.height.max(1.0),
        )
    }

    fn fragment_rect(&self, bounds: Rectangle, fragment: &SelectionFragment) -> Rectangle {
        let scale_x = bounds.width / self.source_width as f32;
        let scale_y = bounds.height / self.source_height as f32;
        Rectangle {
            x: bounds.x + fragment.x as f32 / APP_UNITS_PER_PIXEL * scale_x,
            y: bounds.y + fragment.y as f32 / APP_UNITS_PER_PIXEL * scale_y,
            width: fragment.width as f32 / APP_UNITS_PER_PIXEL * scale_x,
            height: fragment.height as f32 / APP_UNITS_PER_PIXEL * scale_y,
        }
    }

    fn selection_boundary(
        &self,
        bounds: Rectangle,
        point: Point,
        require_near_text: bool,
    ) -> Option<usize> {
        if self.fragments.is_empty() || !bounds.contains(point) {
            return None;
        }
        let point = self.source_point(bounds, point);
        let mut nearest = None::<(usize, f32)>;
        for (index, fragment) in self.fragments.iter().enumerate() {
            let left = fragment.x as f32 / APP_UNITS_PER_PIXEL;
            let top = fragment.y as f32 / APP_UNITS_PER_PIXEL;
            let width = fragment.width as f32 / APP_UNITS_PER_PIXEL;
            let height = fragment.height as f32 / APP_UNITS_PER_PIXEL;
            let right = left + width;
            let bottom = top + height;
            let dx = if point.x < left {
                left - point.x
            } else if point.x > right {
                point.x - right
            } else {
                0.0
            };
            let dy = if point.y < top {
                top - point.y
            } else if point.y > bottom {
                point.y - bottom
            } else {
                0.0
            };
            let distance = dx * dx + dy * dy;
            if nearest.is_none_or(|(_, best)| distance < best) {
                nearest = Some((index, distance));
            }
            if distance == 0.0 && width > 0.0 {
                let before = if fragment.rtl {
                    point.x >= left + width / 2.0
                } else {
                    point.x < left + width / 2.0
                };
                return usize::try_from(if before {
                    fragment.logical_start
                } else {
                    fragment.logical_end
                })
                .ok();
            }
        }
        let (index, distance) = nearest?;
        if require_near_text && distance > 24.0 * 24.0 {
            return None;
        }
        let fragment = &self.fragments[index];
        let center = (fragment.x + fragment.width / 2) as f32 / APP_UNITS_PER_PIXEL;
        let before = if fragment.rtl {
            point.x >= center
        } else {
            point.x < center
        };
        usize::try_from(if before {
            fragment.logical_start
        } else {
            fragment.logical_end
        })
        .ok()
    }

    fn begin_selection(&self, state: &mut State, bounds: Rectangle, point: Point) -> bool {
        state.focused = true;
        state.anchor = self.selection_boundary(bounds, point, true);
        state.extent = state.anchor;
        state.dragging = state.anchor.is_some();
        state.dragging
    }

    fn extend_selection(&self, state: &mut State, bounds: Rectangle, point: Point) {
        // Once a drag has started on text, blank line margins still map to the
        // nearest logical boundary. Window systems may coalesce all motion
        // events into a release in that margin; rejecting it would collapse
        // an ordinary left-to-right selection back to zero bytes.
        if let Some(boundary) = self.selection_boundary(bounds, point, false) {
            state.extent = Some(boundary);
        }
    }

    fn finish_selection(
        &self,
        state: &mut State,
        bounds: Rectangle,
        point: Option<Point>,
    ) -> Option<String> {
        if let Some(point) = point {
            self.extend_selection(state, bounds, point);
        }
        state.dragging = false;
        self.selected_text(state)
    }

    fn handle_pointer_event(
        &self,
        state: &mut State,
        event: &Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
        clipboard: &mut dyn Clipboard,
    ) -> Option<(event::Status, bool)> {
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                let Some(point) = cursor.position_over(bounds) else {
                    state.focused = false;
                    state.dragging = false;
                    return Some((event::Status::Ignored, false));
                };
                self.begin_selection(state, bounds, point);
                trace_reader(format_args!(
                    "body-press message={} point={:?} source_point={:?} size={}x{} fragments={} anchor={:?}",
                    self.message_key,
                    point - bounds.position(),
                    self.source_point(bounds, point),
                    bounds.width,
                    bounds.height,
                    self.fragments.len(),
                    state.anchor,
                ));
                Some((event::Status::Captured, true))
            }
            Event::Mouse(mouse::Event::CursorMoved { .. }) if state.dragging => {
                // Scrollable translates the cursor into content coordinates;
                // the position embedded in the raw event remains in window
                // coordinates and is wrong after the reader has scrolled.
                let redraw = cursor.position_over(bounds).is_some_and(|point| {
                    let previous_extent = state.extent;
                    self.extend_selection(state, bounds, point);
                    if state.extent != previous_extent {
                        trace_reader(format_args!(
                            "body-highlight message={} range={:?}",
                            self.message_key,
                            Self::selected_range(state),
                        ));
                    }
                    true
                });
                Some((event::Status::Captured, redraw))
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) if state.dragging => {
                // Use the release position too. Under load, window systems may
                // coalesce intermediate motion events; relying on CursorMoved
                // alone made a real drag occasionally collapse to zero bytes.
                let point = cursor.position_over(bounds);
                let selected = self.finish_selection(state, bounds, point);
                trace_reader(format_args!(
                    "body-release message={} inside={} range={:?} clipboard_write_bytes={}",
                    self.message_key,
                    point.is_some(),
                    Self::selected_range(state),
                    selected.as_ref().map_or(0, String::len),
                ));
                if let Some(selected) = selected {
                    write_drag_selection(clipboard, &selected);
                }
                Some((event::Status::Captured, true))
            }
            _ => None,
        }
    }
}

fn write_drag_selection(clipboard: &mut dyn Clipboard, selected: &str) {
    // Primary selection is convenient on Unix, while the standard clipboard
    // is the portable Ctrl/Cmd+V destination. Populate both so a completed
    // drag is useful even when the platform does not expose Primary.
    clipboard.write(clipboard::Kind::Primary, selected.to_owned());
    clipboard.write(clipboard::Kind::Standard, selected.to_owned());
}

#[cfg(any(test, feature = "test-harness"))]
#[derive(Default)]
struct MemoryClipboard {
    writes: Vec<(clipboard::Kind, String)>,
}

#[cfg(any(test, feature = "test-harness"))]
impl Clipboard for MemoryClipboard {
    fn read(&self, kind: clipboard::Kind) -> Option<String> {
        self.writes
            .iter()
            .rev()
            .find_map(|(written_kind, text)| (*written_kind == kind).then(|| text.clone()))
    }

    fn write(&mut self, kind: clipboard::Kind, contents: String) {
        self.writes.push((kind, contents));
    }
}

#[cfg(feature = "test-harness")]
pub(super) fn drag_selection_for_test(
    source_width: u32,
    source_height: u32,
    selection_text: String,
    fragments: Vec<SelectionFragment>,
    start: (f32, f32),
    end: (f32, f32),
) -> Option<(String, Option<String>, Option<String>)> {
    let selectable = SelectableOverlay {
        message_key: "integration-test".into(),
        message_id: None,
        links: Arc::default(),
        source_width: source_width.max(1),
        source_height: source_height.max(1),
        selection_text: Arc::new(selection_text),
        fragments: Arc::new(fragments),
    };
    let bounds = Rectangle::new(
        Point::ORIGIN,
        Size::new(source_width as f32, source_height as f32),
    );
    let mut state = State::default();
    selectable.reset_if_needed(&mut state);
    let mut clipboard = MemoryClipboard::default();
    let press = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
    let move_with_window_coordinates = Event::Mouse(mouse::Event::CursorMoved {
        // Intentionally unrelated to the translated content cursor below. A
        // scrolled reader must use the cursor Iced gives the child widget, not
        // the raw window-space position embedded in this event.
        position: Point::new(-10_000.0, -10_000.0),
    });
    let release = Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left));
    selectable.handle_pointer_event(
        &mut state,
        &press,
        bounds,
        mouse::Cursor::Available(Point::new(start.0, start.1)),
        &mut clipboard,
    );
    selectable.handle_pointer_event(
        &mut state,
        &move_with_window_coordinates,
        bounds,
        mouse::Cursor::Available(Point::new(end.0, end.1)),
        &mut clipboard,
    );
    // The move already established the translated end point. Making the
    // cursor unavailable on release ensures this test catches any regression
    // back to the raw CursorMoved position.
    selectable.handle_pointer_event(
        &mut state,
        &release,
        bounds,
        mouse::Cursor::Unavailable,
        &mut clipboard,
    );
    let selected = selectable.selected_text(&state)?;
    Some((
        selected,
        clipboard.read(clipboard::Kind::Primary),
        clipboard.read(clipboard::Kind::Standard),
    ))
}

impl Widget<UiMessage, Theme, iced::Renderer> for SelectableOverlay {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<State>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(State::default())
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Fill)
    }

    fn layout(
        &self,
        _tree: &mut Tree,
        _renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        layout::Node::new(limits.max())
    }

    fn on_event(
        &mut self,
        tree: &mut Tree,
        event: Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _renderer: &iced::Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, UiMessage>,
        viewport: &Rectangle,
    ) -> event::Status {
        let state = tree.state.downcast_mut::<State>();
        self.reset_if_needed(state);
        let bounds = layout.bounds();
        let hit = bounds
            .intersection(viewport)
            .and_then(|visible| cursor.position_over(visible))
            .and_then(|point| self.link_at(bounds, point).map(|index| (index, point)));
        let context_link = hit.map(|(index, _)| self.links[index].details.destination.as_str());
        let range = Self::selected_range(state);
        if state.copy_menu.on_event(
            &event,
            cursor,
            bounds,
            viewport,
            shell,
            context_link,
            || self.selection_text.get(range?).map(str::to_owned),
        ) == event::Status::Captured
        {
            state.hover = None;
            shell.invalidate_layout();
            return event::Status::Captured;
        }

        let previous_hover = state.hover;
        match &event {
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                state.link_press =
                    hit.filter(|(index, _)| self.links[*index].details.disabled.is_none());
                state.hover = None;
            }
            Event::Mouse(mouse::Event::CursorMoved { .. }) => {
                if let Some((_, start)) = state.link_press {
                    if cursor
                        .position()
                        .is_none_or(|point| !within_click_distance(start, point))
                    {
                        state.link_press = None;
                    }
                }
                state.hover = if state.dragging || state.copy_menu.is_open() {
                    None
                } else {
                    hit
                };
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
                if let (Some(id), Some((start_index, start)), Some((end_index, end))) =
                    (self.message_id, state.link_press.take(), hit)
                {
                    let link = &self.links[start_index].details;
                    if link.disabled.is_none()
                        && link.destination == self.links[end_index].details.destination
                        && within_click_distance(start, end)
                    {
                        state.dragging = false;
                        shell.publish(UiMessage::OpenLink(id, link.destination.clone()));
                        return event::Status::Captured;
                    }
                }
                state.hover = hit;
            }
            Event::Mouse(mouse::Event::CursorLeft | mouse::Event::WheelScrolled { .. })
            | Event::Window(window::Event::Unfocused | window::Event::Resized(_)) => {
                state.hover = None;
                state.link_press = None;
            }
            _ => {}
        }
        if previous_hover != state.hover {
            shell.invalidate_layout();
        }

        if let Some((status, redraw)) =
            self.handle_pointer_event(state, &event, bounds, cursor, clipboard)
        {
            if redraw {
                shell.request_redraw(window::RedrawRequest::NextFrame);
            }
            return status;
        }

        match event {
            Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. })
                if modifiers.control() || modifiers.logo() =>
            {
                use keyboard::Key;
                match key.as_ref() {
                    Key::Character(character) if character.eq_ignore_ascii_case("c") => {
                        let selected = state.focused.then(|| self.selected_text(state)).flatten();
                        trace_reader(format_args!(
                            "body-copy message={} focused={} clipboard_write_bytes={}",
                            self.message_key,
                            state.focused,
                            selected.as_ref().map_or(0, String::len),
                        ));
                        if let Some(selected) = selected {
                            clipboard.write(clipboard::Kind::Standard, selected);
                            event::Status::Captured
                        } else {
                            event::Status::Ignored
                        }
                    }
                    Key::Character(character)
                        if state.focused && character.eq_ignore_ascii_case("a") =>
                    {
                        state.anchor = Some(0);
                        state.extent = Some(self.selection_text.len());
                        trace_reader(format_args!(
                            "body-highlight message={} range={:?} via=select-all",
                            self.message_key,
                            Self::selected_range(state),
                        ));
                        shell.request_redraw(window::RedrawRequest::NextFrame);
                        event::Status::Captured
                    }
                    _ => event::Status::Ignored,
                }
            }
            Event::Window(window::Event::Unfocused) => {
                state.dragging = false;
                event::Status::Ignored
            }
            _ => event::Status::Ignored,
        }
    }

    fn overlay<'a>(
        &'a mut self,
        tree: &'a mut Tree,
        _: Layout<'_>,
        _: &iced::Renderer,
        translation: Vector,
    ) -> Option<overlay::Element<'a, UiMessage, Theme, iced::Renderer>> {
        let state = tree.state.downcast_mut::<State>();
        self.reset_if_needed(state);
        if state.copy_menu.is_open() {
            return state.copy_menu.overlay(translation);
        }
        let (index, point) = state.hover?;
        let link = self.links.get(index)?;
        let content = reader_links::hover_card(&link.details);
        // Iced rebuilds the overlay between layout and draw. Keep the shaped
        // text in widget state so the draw pass can use the layout's paragraphs.
        let tree = state.hover_card_tree.get_or_insert_with(Tree::empty);
        tree.diff(content.as_widget());
        Some(overlay::Element::new(Box::new(LinkTooltip {
            content,
            tree,
            position: point + translation,
        })))
    }

    fn mouse_interaction(
        &self,
        _tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _viewport: &Rectangle,
        _renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        let bounds = layout.bounds();
        if cursor
            .position_over(bounds)
            .and_then(|point| self.link_at(bounds, point))
            .is_some_and(|index| self.links[index].details.disabled.is_none())
        {
            mouse::Interaction::Pointer
        } else if cursor.is_over(bounds) && !self.fragments.is_empty() {
            mouse::Interaction::Text
        } else {
            mouse::Interaction::None
        }
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        _theme: &Theme,
        _style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let state = tree.state.downcast_ref::<State>();
        if state.message_key != self.message_key {
            return;
        }
        let Some(range) = Self::selected_range(state) else {
            return;
        };
        let bounds = layout.bounds();
        let Some(clip) = bounds.intersection(viewport) else {
            return;
        };
        renderer.with_layer(clip, |renderer| {
            for fragment in self.fragments.iter().filter(|fragment| {
                let Ok(start) = usize::try_from(fragment.logical_start) else {
                    return false;
                };
                let Ok(end) = usize::try_from(fragment.logical_end) else {
                    return false;
                };
                start < range.end && end > range.start
            }) {
                let selected = self.fragment_rect(bounds, fragment);
                if selected.width <= 0.0 || selected.height <= 0.0 {
                    continue;
                }
                renderer.fill_quad(
                    renderer::Quad {
                        bounds: selected,
                        border: Border::default(),
                        shadow: Shadow::default(),
                    },
                    Background::Color(Color::from_rgba(0.10, 0.42, 0.96, 0.52)),
                );
            }
        });
    }
}

fn within_click_distance(start: Point, end: Point) -> bool {
    (end.x - start.x).powi(2) + (end.y - start.y).powi(2) <= 16.0
}

struct LinkTooltip<'a> {
    content: Element<'static, UiMessage>,
    tree: &'a mut Tree,
    position: Point,
}

impl overlay::Overlay<UiMessage, Theme, iced::Renderer> for LinkTooltip<'_> {
    fn layout(&mut self, renderer: &iced::Renderer, bounds: Size) -> layout::Node {
        let limits = layout::Limits::new(Size::ZERO, bounds);
        let node = self
            .content
            .as_widget()
            .layout(self.tree, renderer, &limits);
        let size = node.size();
        let below = self.position.y + 14.0;
        let y = if below + size.height <= bounds.height {
            below
        } else {
            self.position.y - size.height - 8.0
        };
        node.move_to(Point::new(
            (self.position.x + 10.0).clamp(0.0, (bounds.width - size.width).max(0.0)),
            y.max(0.0),
        ))
    }

    fn draw(
        &self,
        renderer: &mut iced::Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
    ) {
        self.content.as_widget().draw(
            self.tree,
            renderer,
            theme,
            style,
            layout,
            cursor,
            &layout.bounds(),
        );
    }

    fn is_over(&self, _: Layout<'_>, _: &iced::Renderer, _: Point) -> bool {
        // The preview does not intercept a click or selection in the email.
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "test-harness")]
    #[test]
    fn hovered_link_draws_the_destination_and_the_finding() {
        use iced::advanced::graphics::Viewport;
        use iced_runtime::user_interface::{Cache, UserInterface};

        let viewport = Viewport::with_physical_size(Size::new(500, 180), 1.0);
        let mut renderer = iced::Renderer::Secondary(iced_tiny_skia::Renderer::new(
            iced::Font::DEFAULT,
            iced::Pixels(16.0),
        ));
        let root = overlay(
            MessageId::new(),
            500,
            180,
            Arc::default(),
            Arc::default(),
            Arc::new(vec![HitTarget {
                details: Arc::new(reader_links::Details {
                    destination: "https://example.test/destination".into(),
                    findings: vec![(
                        lizard_mail_backend::FindingSeverity::Warning,
                        "Misleading link label".into(),
                    )],
                    disabled: None,
                }),
                rectangles: vec![lizard::core::Rect::new(0, 0, 3_000, 2_400)],
            }]),
        );
        let mut ui = UserInterface::build(
            root,
            viewport.logical_size(),
            Cache::default(),
            &mut renderer,
        );
        let position = Point::new(32.0, 24.0);
        let cursor = mouse::Cursor::Available(position);
        ui.update(
            &[Event::Mouse(mouse::Event::CursorMoved { position })],
            cursor,
            &mut renderer,
            &mut MemoryClipboard::default(),
            &mut Vec::new(),
        );
        ui.draw(
            &mut renderer,
            &Theme::Light,
            &renderer::Style {
                text_color: Color::BLACK,
            },
            cursor,
        );

        let iced::Renderer::Secondary(mut renderer) = renderer else {
            unreachable!()
        };
        let mut pixmap = tiny_skia::Pixmap::new(500, 180).unwrap();
        let mut mask = tiny_skia::Mask::new(500, 180).unwrap();
        renderer.draw::<&str>(
            &mut pixmap.as_mut(),
            &mut mask,
            &viewport,
            &[Rectangle::with_size(viewport.logical_size())],
            Color::WHITE,
            &[],
        );
        let paper = pixmap.pixel(46, 42).unwrap();
        assert!(
            (235..=250).contains(&paper.green()) && paper.red().abs_diff(paper.blue()) > 5,
            "hover card background should be visible, sampled {paper:?}"
        );
        let destination_has_ink = (66..87).any(|y| {
            (52..325).any(|x| {
                let pixel = pixmap.pixel(x, y).unwrap();
                pixel.red() < 100 && pixel.green() < 100 && pixel.blue() < 100
            })
        });
        let finding_has_ink = (87..112).any(|y| {
            (52..325).any(|x| {
                let pixel = pixmap.pixel(x, y).unwrap();
                let warm = pixel.red().max(pixel.blue());
                let cool = pixel.red().min(pixel.blue());
                warm > 180 && pixel.green() < 180 && cool < 125
            })
        });
        assert!(
            destination_has_ink,
            "hover card should draw the destination text"
        );
        assert!(
            finding_has_ink,
            "hover card should draw the security finding"
        );
    }

    fn fragment(
        logical_start: u32,
        logical_end: u32,
        x: i64,
        width: i64,
        rtl: bool,
    ) -> SelectionFragment {
        SelectionFragment {
            logical_start,
            logical_end,
            x: x * APP_UNITS_PER_PIXEL as i64,
            y: 10 * APP_UNITS_PER_PIXEL as i64,
            width: width * APP_UNITS_PER_PIXEL as i64,
            height: 20 * APP_UNITS_PER_PIXEL as i64,
            rtl,
        }
    }

    fn selectable(text: &str, fragments: Vec<SelectionFragment>) -> SelectableOverlay {
        SelectableOverlay {
            message_key: "message".into(),
            message_id: None,
            links: Arc::default(),
            source_width: 100,
            source_height: 100,
            selection_text: Arc::new(text.into()),
            fragments: Arc::new(fragments),
        }
    }

    #[test]
    fn copied_text_follows_the_dragged_fragment_range() {
        let selectable = selectable(
            "Hello world",
            vec![
                fragment(0, 5, 10, 20, false),
                fragment(5, 11, 30, 30, false),
            ],
        );
        let state = State {
            anchor: Some(11),
            extent: Some(0),
            ..State::default()
        };
        assert_eq!(
            selectable.selected_text(&state).as_deref(),
            Some("Hello world")
        );
    }

    #[test]
    fn release_position_completes_drag_and_populates_both_clipboards() {
        let selectable = selectable(
            "Ordinary prose",
            vec![
                fragment(0, 8, 10, 32, false),
                fragment(8, 14, 42, 30, false),
            ],
        );
        let bounds = Rectangle::new(Point::ORIGIN, Size::new(100.0, 100.0));
        let mut state = State::default();
        selectable.reset_if_needed(&mut state);
        assert!(selectable.begin_selection(&mut state, bounds, Point::new(11.0, 20.0)));

        // Deliberately omit a CursorMoved event. The release itself must
        // establish the other end of the selection.
        let selected = selectable
            .finish_selection(&mut state, bounds, Some(Point::new(71.0, 20.0)))
            .expect("dragged ordinary prose");
        assert_eq!(selected, "Ordinary prose");

        let mut clipboard = MemoryClipboard::default();
        write_drag_selection(&mut clipboard, &selected);
        assert_eq!(
            clipboard.read(clipboard::Kind::Primary).as_deref(),
            Some("Ordinary prose")
        );
        assert_eq!(
            clipboard.read(clipboard::Kind::Standard).as_deref(),
            Some("Ordinary prose")
        );
    }

    #[test]
    fn hit_testing_respects_ltr_and_rtl_boundaries() {
        let bounds = Rectangle::new(Point::ORIGIN, Size::new(100.0, 100.0));
        let ltr = selectable("a", vec![fragment(0, 1, 10, 20, false)]);
        assert_eq!(
            ltr.selection_boundary(bounds, Point::new(11.0, 20.0), true),
            Some(0)
        );
        assert_eq!(
            ltr.selection_boundary(bounds, Point::new(29.0, 20.0), true),
            Some(1)
        );

        let rtl = selectable("א", vec![fragment(0, 2, 10, 20, true)]);
        assert_eq!(
            rtl.selection_boundary(bounds, Point::new(11.0, 20.0), true),
            Some(2)
        );
        assert_eq!(
            rtl.selection_boundary(bounds, Point::new(29.0, 20.0), true),
            Some(0)
        );
    }

    #[test]
    fn an_active_drag_snaps_a_blank_line_margin_to_the_nearest_text_boundary() {
        let selectable = selectable(
            "Ordinary prose",
            vec![
                fragment(0, 8, 10, 32, false),
                fragment(8, 14, 42, 30, false),
            ],
        );
        let bounds = Rectangle::new(Point::ORIGIN, Size::new(100.0, 100.0));
        let mut state = State::default();
        selectable.reset_if_needed(&mut state);
        assert!(selectable.begin_selection(&mut state, bounds, Point::new(11.0, 20.0)));
        assert_eq!(
            selectable
                .finish_selection(&mut state, bounds, Some(Point::new(99.0, 20.0)))
                .as_deref(),
            Some("Ordinary prose")
        );
    }
}
