use super::UiMessage;
use iced::advanced::{
    layout, mouse, overlay, renderer,
    widget::{tree, Tree},
    Clipboard, Layout, Shell, Widget,
};
use iced::{event, window, Element, Event, Length, Rectangle, Renderer, Size, Theme, Vector};
use std::time::{Duration, Instant};

const DOUBLE_CLICK_INTERVAL: Duration = Duration::from_millis(400);

pub(super) fn on_double_click<'a>(
    content: impl Into<Element<'a, UiMessage>>,
    message: UiMessage,
) -> Element<'a, UiMessage> {
    Element::new(DoubleClick {
        content: content.into(),
        message,
    })
}

struct DoubleClick<'a> {
    content: Element<'a, UiMessage>,
    message: UiMessage,
}

#[derive(Default)]
struct State {
    last_press: Option<Instant>,
    trigger_on_release: bool,
}

impl State {
    fn press(&mut self, now: Instant, over: bool) {
        self.trigger_on_release = false;
        if !over {
            self.last_press = None;
            return;
        }
        if self.last_press.is_some_and(|last| {
            now.checked_duration_since(last)
                .is_some_and(|elapsed| elapsed <= DOUBLE_CLICK_INTERVAL)
        }) {
            self.last_press = None;
            self.trigger_on_release = true;
        } else {
            self.last_press = Some(now);
        }
    }
}

impl Widget<UiMessage, Theme, Renderer> for DoubleClick<'_> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<State>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(State::default())
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.content));
    }

    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }

    fn layout(
        &self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.content
            .as_widget()
            .layout(&mut tree.children[0], renderer, limits)
    }

    fn operate(
        &self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn iced::advanced::widget::Operation,
    ) {
        self.content
            .as_widget()
            .operate(&mut tree.children[0], layout, renderer, operation);
    }

    fn on_event(
        &mut self,
        tree: &mut Tree,
        event: Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, UiMessage>,
        viewport: &Rectangle,
    ) -> event::Status {
        let visible = layout.bounds().intersection(viewport);
        let over = visible.is_some_and(|bounds| cursor.is_over(bounds));
        let state = tree.state.downcast_mut::<State>();
        match &event {
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                state.press(Instant::now(), over);
            }
            Event::Window(window::Event::Unfocused) | Event::Mouse(mouse::Event::CursorLeft) => {
                state.last_press = None;
                state.trigger_on_release = false;
            }
            _ => {}
        }
        let released = matches!(
            &event,
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))
        );
        let status = self.content.as_widget_mut().on_event(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );
        if released {
            if state.trigger_on_release && over {
                shell.publish(self.message.clone());
            }
            state.trigger_on_release = false;
        }
        status
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.content.as_widget().mouse_interaction(
            &tree.children[0],
            layout,
            cursor,
            viewport,
            renderer,
        )
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        self.content.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
    }

    fn overlay<'a>(
        &'a mut self,
        tree: &'a mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        translation: Vector,
    ) -> Option<overlay::Element<'a, UiMessage, Theme, Renderer>> {
        self.content
            .as_widget_mut()
            .overlay(&mut tree.children[0], layout, renderer, translation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rapid_second_press_triggers_once() {
        let start = Instant::now();
        let mut state = State::default();
        state.press(start, true);
        assert!(!state.trigger_on_release);
        state.press(start + Duration::from_millis(250), true);
        assert!(state.trigger_on_release);
        state.press(start + Duration::from_millis(300), true);
        assert!(!state.trigger_on_release);
    }

    #[test]
    fn slow_or_interrupted_clicks_do_not_trigger() {
        let start = Instant::now();
        let mut state = State::default();
        state.press(start, true);
        state.press(start + Duration::from_millis(500), true);
        assert!(!state.trigger_on_release);
        state.press(start + Duration::from_millis(550), false);
        state.press(start + Duration::from_millis(600), true);
        assert!(!state.trigger_on_release);
    }
}
