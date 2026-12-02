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

        match event {
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                let Some(point) = cursor.position_over(bounds) else {
                    state.focused = false;
                    state.dragging = false;
                    return event::Status::Ignored;
                };
                state.focused = true;
                state.anchor = self.selection_boundary(bounds, point);
                state.extent = state.anchor;
                state.dragging = state.anchor.is_some();
                shell.request_redraw(window::RedrawRequest::NextFrame);
                event::Status::Captured
            }
            Event::Mouse(mouse::Event::CursorMoved { position }) if state.dragging => {
                if let Some(boundary) = self.selection_boundary(bounds, position) {
                    state.extent = Some(boundary);
                    shell.request_redraw(window::RedrawRequest::NextFrame);
                }
                event::Status::Captured
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) if state.dragging => {
                state.dragging = false;
                if let Some(selected) = self.selected_text(state) {
                    clipboard.write(clipboard::Kind::Primary, selected);
                }
                shell.request_redraw(window::RedrawRequest::NextFrame);
                event::Status::Captured
            }
            Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. })
                if state.focused && (modifiers.control() || modifiers.logo()) =>
            {
                use keyboard::Key;
                match key.as_ref() {
                    Key::Character("c") => {
                        if let Some(selected) = self.selected_text(state) {
                            clipboard.write(clipboard::Kind::Standard, selected);
                            event::Status::Captured
                        } else {
                            event::Status::Ignored
                        }
                    }
                    Key::Character("a") => {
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
                    Background::Color(Color::from_rgba(0.18, 0.50, 0.98, 0.34)),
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
