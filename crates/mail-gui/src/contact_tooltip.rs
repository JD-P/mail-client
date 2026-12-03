use super::{styled_help_tooltip, UiMessage};
use iced::advanced::{
    layout, mouse, overlay, renderer,
    widget::{tree, Operation, Tree},
    Clipboard, Layout, Shell, Widget,
};
use iced::widget::tooltip::{Position, Tooltip};
use iced::{event, window, Element, Event, Length, Rectangle, Renderer, Size, Theme, Vector};
use std::time::{Duration, Instant};

const HOVER_DELAY: Duration = Duration::from_millis(500);

pub(super) fn help<'a>(
    control: impl Into<Element<'a, UiMessage>>,
    explanation: &'static str,
) -> Element<'a, UiMessage> {
    Element::new(ContactTooltip(
        styled_help_tooltip(control, explanation, Position::Top).gap(6),
    ))
}

struct ContactTooltip<'a>(Tooltip<'a, UiMessage>);

#[derive(Default)]
struct Hover {
    deadline: Option<Instant>,
    visible: bool,
}

impl Widget<UiMessage, Theme, Renderer> for ContactTooltip<'_> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<Hover>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(Hover::default())
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(
            &self.0 as &dyn Widget<UiMessage, Theme, Renderer>,
        )]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.children[0].diff(&self.0 as &dyn Widget<UiMessage, Theme, Renderer>);
    }

    fn size(&self) -> Size<Length> {
        self.0.size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.0.size_hint()
    }

    fn layout(
        &self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.0.layout(&mut tree.children[0], renderer, limits)
    }

    fn operate(
        &self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        self.0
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
        let hover = tree.state.downcast_mut::<Hover>();
        let was_visible = hover.visible;
        let over_control = layout
            .bounds()
            .intersection(viewport)
            .is_some_and(|bounds| cursor.is_over(bounds));
        if over_control {
            let now = Instant::now();
            if matches!(
                event,
                Event::Mouse(mouse::Event::ButtonPressed(_) | mouse::Event::ButtonReleased(_))
            ) {
                hover.deadline = None;
            }
            let deadline = *hover.deadline.get_or_insert(now + HOVER_DELAY);
            hover.visible = now >= deadline;
            if !hover.visible {
                shell.request_redraw(window::RedrawRequest::At(deadline));
            }
        } else {
            *hover = Hover::default();
        }
        if hover.visible != was_visible {
            shell.invalidate_layout();
        }
        self.0.on_event(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        )
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.0
            .mouse_interaction(&tree.children[0], layout, cursor, viewport, renderer)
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
        self.0.draw(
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
        // The wrapped form controls are labels and buttons. Their only overlay is the help text.
        if tree.state.downcast_ref::<Hover>().visible {
            self.0
                .overlay(&mut tree.children[0], layout, renderer, translation)
        } else {
            None
        }
    }
}
