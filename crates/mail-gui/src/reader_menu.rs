use super::{reader_toolbar, UiMessage, INK, PAPER};
use iced::advanced::{
    layout, mouse, overlay,
    renderer::{self, Renderer as _},
    text::Renderer as _,
    widget::{tree, Tree},
    Clipboard, Layout, Shell, Widget,
};
use iced::widget::{container, overlay::menu, text};
use iced::{
    border, color, event, keyboard, window, Color, Element, Event, Length, Pixels, Point,
    Rectangle, Renderer, Size, Theme, Vector,
};
use lizard_mail_backend::MessageId;
use std::fmt;

const MENU_MIN_WIDTH: f32 = 136.0;
const MENU_MAX_WIDTH: f32 = 280.0;
pub(super) const CONTROL_BORDER: Color = color!(0xB8B2A8);
pub(super) const CONTROL_HOVER: Color = color!(0xE9E3DA);

#[derive(Clone)]
pub(super) struct Item(pub String, pub UiMessage);

impl fmt::Display for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

pub(super) fn chevron() -> iced::widget::Text<'static> {
    text(Renderer::ARROW_DOWN_ICON.to_string())
        .font(Renderer::ICON_FONT)
        .size(12)
        .line_height(Pixels(16.0))
        .color(INK)
}

pub(super) fn arrow(
    id: MessageId,
    items: Vec<Item>,
    align_right: bool,
) -> Element<'static, UiMessage> {
    let menu_width = items
        .iter()
        .map(|item| item.0.chars().count() as f32 * 8.25 + 20.0)
        .fold(MENU_MIN_WIDTH, f32::max)
        .min(MENU_MAX_WIDTH);
    Element::new(Arrow {
        id,
        items,
        align_right,
        menu_width,
        icon: container(chevron())
            .center_x(28)
            .center_y(reader_toolbar::CONTROL_HEIGHT)
            .into(),
    })
}

struct Arrow {
    id: MessageId,
    items: Vec<Item>,
    align_right: bool,
    menu_width: f32,
    icon: Element<'static, UiMessage>,
}

struct State {
    id: MessageId,
    open: bool,
    hovered: Option<usize>,
    menu: menu::State,
    style: menu::StyleFn<'static, Theme>,
}

impl Widget<UiMessage, Theme, Renderer> for Arrow {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<State>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(State {
            id: self.id,
            open: false,
            hovered: None,
            menu: menu::State::new(),
            style: Box::new(|_| menu::Style {
                background: PAPER.into(),
                border: border::rounded(5).width(1).color(CONTROL_BORDER),
                text_color: INK,
                selected_background: CONTROL_HOVER.into(),
                selected_text_color: INK,
            }),
        })
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(self.icon.as_widget())]
    }

    fn diff(&self, tree: &mut Tree) {
        let state = tree.state.downcast_mut::<State>();
        if state.id != self.id {
            state.id = self.id;
            state.open = false;
        }
        tree.children[0].diff(self.icon.as_widget());
    }

    fn size(&self) -> Size<Length> {
        self.icon.as_widget().size()
    }

    fn layout(
        &self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.icon
            .as_widget()
            .layout(&mut tree.children[0], renderer, limits)
    }

    fn on_event(
        &mut self,
        tree: &mut Tree,
        event: Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _: &Renderer,
        _: &mut dyn Clipboard,
        shell: &mut Shell<'_, UiMessage>,
        viewport: &Rectangle,
    ) -> event::Status {
        let state = tree.state.downcast_mut::<State>();
        let toggle = matches!(
            event,
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
        ) && layout
            .bounds()
            .intersection(viewport)
            .is_some_and(|bounds| cursor.is_over(bounds));
        if toggle {
            state.open = !state.open;
            state.hovered = Some(0);
            shell.request_redraw(window::RedrawRequest::NextFrame);
            return event::Status::Captured;
        }
        if !state.open {
            return event::Status::Ignored;
        }
        match event {
            Event::Keyboard(keyboard::Event::KeyPressed { key, .. }) => {
                use keyboard::key::Named;
                use keyboard::Key;
                let index = state.hovered.unwrap_or(0).min(self.items.len() - 1);
                match key.as_ref() {
                    Key::Named(Named::Escape) => state.open = false,
                    Key::Named(Named::ArrowUp) => state.hovered = Some(index.saturating_sub(1)),
                    Key::Named(Named::ArrowDown) => {
                        state.hovered = Some((index + 1).min(self.items.len() - 1))
                    }
                    Key::Named(Named::Enter) => {
                        state.open = false;
                        shell.publish(self.items[index].1.clone());
                    }
                    _ => {}
                }
                shell.request_redraw(window::RedrawRequest::NextFrame);
                event::Status::Captured
            }
            Event::Mouse(mouse::Event::ButtonPressed(_))
            | Event::Window(window::Event::Unfocused) => {
                state.open = false;
                shell.request_redraw(window::RedrawRequest::NextFrame);
                event::Status::Ignored
            }
            _ => event::Status::Ignored,
        }
    }

    fn mouse_interaction(
        &self,
        _: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        _: &Renderer,
    ) -> mouse::Interaction {
        if layout
            .bounds()
            .intersection(viewport)
            .is_some_and(|bounds| cursor.is_over(bounds))
        {
            mouse::Interaction::Pointer
        } else {
            mouse::Interaction::None
        }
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
        let bounds = layout.bounds();
        if tree.state.downcast_ref::<State>().open || cursor.is_over(bounds) {
            renderer.fill_quad(
                renderer::Quad {
                    bounds,
                    ..renderer::Quad::default()
                },
                CONTROL_HOVER,
            );
        }
        renderer.fill_quad(
            renderer::Quad {
                bounds: Rectangle {
                    width: 1.0,
                    ..bounds
                },
                ..renderer::Quad::default()
            },
            CONTROL_BORDER,
        );
        self.icon.as_widget().draw(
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
        _: &Renderer,
        translation: Vector,
    ) -> Option<overlay::Element<'a, UiMessage, Theme, Renderer>> {
        let state = tree.state.downcast_mut::<State>();
        if !state.open {
            return None;
        }
        let bounds = layout.bounds();
        let x = if self.align_right {
            (bounds.x + bounds.width - self.menu_width).max(0.0)
        } else {
            (bounds.x - 56.0).max(0.0)
        };
        let open = &mut state.open;
        Some(
            menu::Menu::new(
                &mut state.menu,
                &self.items,
                &mut state.hovered,
                |Item(_, message)| {
                    *open = false;
                    message
                },
                None,
                &state.style,
            )
            .width(self.menu_width)
            .font(reader_toolbar::SEMIBOLD)
            .text_size(14)
            .padding([7, 10])
            .overlay(Point::new(x, bounds.y) + translation, bounds.height + 2.0),
        )
    }
}

#[cfg(all(test, feature = "test-harness"))]
mod tests {
    use super::*;
    use iced::advanced::clipboard;
    use iced::{Font, Pixels};
    use iced_runtime::user_interface::{Cache, UserInterface};

    #[test]
    fn menu_arrow_selects_the_clicked_alternate_action() {
        let id = MessageId::new();
        let mut renderer =
            Renderer::Secondary(iced_tiny_skia::Renderer::new(Font::DEFAULT, Pixels(16.0)));
        let control = arrow(
            id,
            vec![
                Item(
                    "Reply all".into(),
                    UiMessage::Reply(id, lizard_mail_backend::ReplyAudience::All),
                ),
                Item("Forward".into(), UiMessage::Forward(id)),
            ],
            false,
        );
        let mut ui = UserInterface::build(
            control,
            Size::new(180.0, 140.0),
            Cache::default(),
            &mut renderer,
        );
        let mut messages = Vec::new();
        let mut send = |position: Point, mouse_events: &[mouse::Event]| {
            let events = mouse_events
                .iter()
                .cloned()
                .map(Event::Mouse)
                .collect::<Vec<_>>();
            ui.update(
                &events,
                mouse::Cursor::Available(position),
                &mut renderer,
                &mut clipboard::Null,
                &mut messages,
            );
        };
        send(
            Point::new(12.0, 14.0),
            &[
                mouse::Event::ButtonPressed(mouse::Button::Left),
                mouse::Event::ButtonReleased(mouse::Button::Left),
            ],
        );
        let forward = Point::new(24.0, 78.0);
        send(forward, &[mouse::Event::CursorMoved { position: forward }]);
        send(forward, &[mouse::Event::ButtonPressed(mouse::Button::Left)]);
        assert!(matches!(&messages[..], [UiMessage::Forward(message)] if *message == id));
    }
}
