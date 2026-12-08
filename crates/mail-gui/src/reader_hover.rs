use super::UiMessage;
use iced::advanced::{layout, mouse, widget::tree, Clipboard, Layout, Shell, Widget};
use iced::{event, touch, window, Element, Event, Length, Point, Rectangle, Renderer, Size, Theme};
use lizard_mail_backend::MessageId;
use std::time::{Duration, Instant};

pub(super) const FOLD_DELAY: Duration = Duration::from_millis(500);

pub(super) fn trigger(id: MessageId, enabled: bool) -> Element<'static, UiMessage> {
    Element::new(FoldOnHover { id, enabled })
}

struct FoldOnHover {
    id: MessageId,
    enabled: bool,
}

#[derive(Default)]
struct Hover {
    message: Option<MessageId>,
    deadline: Option<Instant>,
    dragging: bool,
    touch: Option<(touch::Finger, Point)>,
}

impl Widget<UiMessage, Theme, Renderer> for FoldOnHover {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<Hover>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(Hover {
            message: Some(self.id),
            ..Hover::default()
        })
    }

    fn diff(&self, tree: &mut tree::Tree) {
        let hover = tree.state.downcast_mut::<Hover>();
        if hover.message != Some(self.id) {
            tree.state = self.state();
        } else if !self.enabled {
            hover.deadline = None;
        }
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Fill)
    }

    fn layout(&self, _: &mut tree::Tree, _: &Renderer, limits: &layout::Limits) -> layout::Node {
        layout::Node::new(limits.max())
    }

    fn on_event(
        &mut self,
        tree: &mut tree::Tree,
        event: Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _: &Renderer,
        _: &mut dyn Clipboard,
        shell: &mut Shell<'_, UiMessage>,
        viewport: &Rectangle,
    ) -> event::Status {
        let hover = tree.state.downcast_mut::<Hover>();
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => hover.dragging = true,
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
                hover.dragging = false
            }
            Event::Touch(touch::Event::FingerMoved { id, position }) => {
                hover.touch = Some((id, position));
            }
            Event::Touch(
                touch::Event::FingerLifted { id, .. } | touch::Event::FingerLost { id, .. },
            ) if hover.touch.is_some_and(|(finger, _)| finger == id) => {
                hover.touch = None;
            }
            Event::Window(window::Event::Unfocused) | Event::Mouse(mouse::Event::CursorLeft) => {
                hover.deadline = None;
                hover.dragging = false;
                hover.touch = None;
                return event::Status::Ignored;
            }
            _ => {}
        }

        let over_body = layout
            .bounds()
            .intersection(viewport)
            .is_some_and(|bounds| {
                cursor.is_over(bounds)
                    || hover.touch.is_some_and(|(_, point)| bounds.contains(point))
            });
        if self.enabled && over_body && !hover.dragging {
            let now = match event {
                Event::Window(window::Event::RedrawRequested(at)) => at,
                _ => Instant::now(),
            };
            let deadline = *hover.deadline.get_or_insert(now + FOLD_DELAY);
            if now >= deadline {
                hover.deadline = None;
                shell.publish(UiMessage::ShowReaderControls(self.id, false));
            } else {
                shell.request_redraw(window::RedrawRequest::At(deadline));
            }
        } else {
            hover.deadline = None;
        }

        // This layer observes the pointer before the body handles its events.
        event::Status::Ignored
    }

    fn draw(
        &self,
        _: &tree::Tree,
        _: &mut Renderer,
        _: &Theme,
        _: &iced::advanced::renderer::Style,
        _: Layout<'_>,
        _: mouse::Cursor,
        _: &Rectangle,
    ) {
    }
}
