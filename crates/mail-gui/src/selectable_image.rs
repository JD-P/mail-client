use super::UiMessage;
use iced::advanced::{
    clipboard, layout, mouse, renderer,
    widget::{tree, Tree},
    Clipboard, Layout, Renderer as _, Shell, Widget,
};
use iced::{
    event, keyboard, window, Background, Border, Color, Element, Event, Length, Point, Rectangle,
    Shadow, Size, Theme,
};
use lizard::runtime::SelectionFragment;
use std::sync::Arc;

const APP_UNITS_PER_PIXEL: f32 = 60.0;

pub(super) fn overlay(
    message_key: String,
    source_width: u32,
    source_height: u32,
    fragments: Arc<Vec<SelectionFragment>>,
) -> Element<'static, UiMessage> {
    Element::new(SelectableOverlay {
        message_key,
        source_width: source_width.max(1),
        source_height: source_height.max(1),
        fragments,
    })
}

struct SelectableOverlay {
    message_key: String,
    source_width: u32,
    source_height: u32,
    fragments: Arc<Vec<SelectionFragment>>,
}

#[derive(Default)]
struct State {
    message_key: String,
    anchor: Option<usize>,
    extent: Option<usize>,
    dragging: bool,
    focused: bool,
    reported_width: u32,
}

impl SelectableOverlay {
    fn reset_if_needed(&self, state: &mut State) {
        if state.message_key != self.message_key {
            state.message_key.clone_from(&self.message_key);
            state.anchor = None;
            state.extent = None;
            state.dragging = false;
            state.focused = false;
            state.reported_width = 0;
        }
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
        let mut selected = String::new();
        for fragment in self.fragments.get(range)? {
            selected.push_str(&fragment.text);
        }
        (!selected.is_empty()).then_some(selected)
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

    fn selection_boundary(&self, bounds: Rectangle, point: Point) -> Option<usize> {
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
                return Some(if before { index } else { index + 1 });
            }
        }
        let (index, distance) = nearest?;
        if distance > 24.0 * 24.0 {
            return None;
        }
        let fragment = &self.fragments[index];
        let center = (fragment.x + fragment.width / 2) as f32 / APP_UNITS_PER_PIXEL;
        let before = if fragment.rtl {
            point.x >= center
        } else {
            point.x < center
        };
        Some(if before { index } else { index + 1 })
    }

    fn begin_selection(&self, state: &mut State, bounds: Rectangle, point: Point) -> bool {
        state.focused = true;
        state.anchor = self.selection_boundary(bounds, point);
        state.extent = state.anchor;
        state.dragging = state.anchor.is_some();
        state.dragging
    }

    fn extend_selection(&self, state: &mut State, bounds: Rectangle, point: Point) {
        if let Some(boundary) = self.selection_boundary(bounds, point) {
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
                Some((event::Status::Captured, true))
            }
            Event::Mouse(mouse::Event::CursorMoved { .. }) if state.dragging => {
                // Scrollable translates the cursor into content coordinates;
                // the position embedded in the raw event remains in window
                // coordinates and is wrong after the reader has scrolled.
                let redraw = cursor.position_over(bounds).is_some_and(|point| {
                    self.extend_selection(state, bounds, point);
                    true
                });
                Some((event::Status::Captured, redraw))
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) if state.dragging => {
                // Use the release position too. Under load, window systems may
                // coalesce intermediate motion events; relying on CursorMoved
                // alone made a real drag occasionally collapse to zero bytes.
                if let Some(selected) =
                    self.finish_selection(state, bounds, cursor.position_over(bounds))
                {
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
    fragments: Vec<SelectionFragment>,
    start: (f32, f32),
    end: (f32, f32),
) -> Option<(String, Option<String>, Option<String>)> {
    let selectable = SelectableOverlay {
        message_key: "integration-test".into(),
        source_width: source_width.max(1),
        source_height: source_height.max(1),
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
        _viewport: &Rectangle,
    ) -> event::Status {
        let state = tree.state.downcast_mut::<State>();
        self.reset_if_needed(state);
        let bounds = layout.bounds();
        let observed_width = bounds.width.round().clamp(1.0, 4096.0) as u32;
        if state.reported_width != observed_width {
            state.reported_width = observed_width;
            shell.publish(UiMessage::ReaderViewportObserved(observed_width));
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
                if state.focused && (modifiers.control() || modifiers.logo()) =>
            {
                use keyboard::Key;
                match key.as_ref() {
                    Key::Character(character) if character.eq_ignore_ascii_case("c") => {
                        if let Some(selected) = self.selected_text(state) {
                            clipboard.write(clipboard::Kind::Standard, selected);
                            event::Status::Captured
                        } else {
                            event::Status::Ignored
                        }
                    }
                    Key::Character(character) if character.eq_ignore_ascii_case("a") => {
                        state.anchor = Some(0);
                        state.extent = Some(self.fragments.len());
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

    fn mouse_interaction(
        &self,
        _tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _viewport: &Rectangle,
        _renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        if cursor.is_over(layout.bounds()) && !self.fragments.is_empty() {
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
            for fragment in self.fragments.get(range).unwrap_or_default() {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment(text: &str, x: i64, width: i64, rtl: bool) -> SelectionFragment {
        SelectionFragment {
            text: text.into(),
            x: x * APP_UNITS_PER_PIXEL as i64,
            y: 10 * APP_UNITS_PER_PIXEL as i64,
            width: width * APP_UNITS_PER_PIXEL as i64,
            height: 20 * APP_UNITS_PER_PIXEL as i64,
            rtl,
        }
    }

    fn selectable(fragments: Vec<SelectionFragment>) -> SelectableOverlay {
        SelectableOverlay {
            message_key: "message".into(),
            source_width: 100,
            source_height: 100,
            fragments: Arc::new(fragments),
        }
    }

    #[test]
    fn copied_text_follows_the_dragged_fragment_range() {
        let selectable = selectable(vec![
            fragment("Hello", 10, 20, false),
            fragment(" world", 30, 30, false),
        ]);
        let state = State {
            anchor: Some(2),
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
        let selectable = selectable(vec![
            fragment("Ordinary", 10, 32, false),
            fragment(" prose", 42, 30, false),
        ]);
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
        let ltr = selectable(vec![fragment("a", 10, 20, false)]);
        assert_eq!(
            ltr.selection_boundary(bounds, Point::new(11.0, 20.0)),
            Some(0)
        );
        assert_eq!(
            ltr.selection_boundary(bounds, Point::new(29.0, 20.0)),
            Some(1)
        );

        let rtl = selectable(vec![fragment("א", 10, 20, true)]);
        assert_eq!(
            rtl.selection_boundary(bounds, Point::new(11.0, 20.0)),
            Some(1)
        );
        assert_eq!(
            rtl.selection_boundary(bounds, Point::new(29.0, 20.0)),
            Some(0)
        );
    }
}
