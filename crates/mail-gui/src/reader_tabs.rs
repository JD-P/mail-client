use super::{panel, shorten_subject, subject_text, tab_button, ReaderTab, UiMessage, LINE, MUTED};
use iced::advanced::{
    layout, mouse, overlay, renderer,
    widget::{operation, tree, Tree},
    Clipboard, Layout, Shell, Widget,
};
use iced::widget::{button, container, overlay::menu, row, scrollable, text, Scrollable};
use iced::{
    event, keyboard, window, Color, Element, Event, Length, Point, Rectangle, Renderer, Size,
    Theme, Vector,
};
use lizard_mail_backend::MessageId;

const STRIP_HEIGHT: f32 = 34.0;
const SCROLL_ID: &str = "reader-tabs";
const MENU_WIDTH: f32 = 140.0;

pub(super) fn view(tabs: &[ReaderTab], active: Option<MessageId>) -> Element<'_, UiMessage> {
    let content = if tabs.is_empty() {
        container(text("No message open").size(11).color(MUTED))
            .padding([7, 12])
            .into()
    } else {
        let mut strip = row![].spacing(2);
        for tab in tabs {
            let selected = active == Some(tab.id);
            strip = strip.push(row![
                button(subject_text(shorten_subject(&tab.subject, 24)).size(11))
                    .padding([6, 10])
                    .height(Length::Fixed(28.0))
                    .style(tab_button(selected))
                    .on_press(UiMessage::SelectTab(tab.id)),
                button(text("×").size(12))
                    .padding([6, 6])
                    .height(Length::Fixed(28.0))
                    .style(tab_button(selected))
                    .on_press(UiMessage::CloseTab(tab.id)),
            ]);
        }
        let direction = scrollable::Direction::Horizontal(
            scrollable::Scrollbar::new()
                .width(4)
                .scroller_width(4)
                .margin(1),
        );
        let scroll = Scrollable::with_direction(strip, direction)
            .id(scrollable::Id::new(SCROLL_ID))
            .width(Length::Fill)
            .height(Length::Fixed(STRIP_HEIGHT))
            .style(|theme, status| {
                let mut style = scrollable::default(theme, status);
                if status == scrollable::Status::Active {
                    style.horizontal_rail.background = None;
                    style.horizontal_rail.scroller.color = Color::TRANSPARENT;
                }
                style
            });
        Element::new(TabStrip {
            scroll,
            active_at_end: active.filter(|id| tabs.last().is_some_and(|tab| tab.id == *id)),
        })
    };
    container(content)
        .height(Length::Fixed(STRIP_HEIGHT))
        .width(Length::Fill)
        .style(panel(Color::from_rgb(0.043, 0.052, 0.071), LINE))
        .into()
}

struct TabStrip<'a> {
    scroll: Scrollable<'a, UiMessage>,
    active_at_end: Option<MessageId>,
}

struct StripState {
    active_at_end: Option<MessageId>,
    menu: menu::State,
    menu_position: Option<Point>,
    hovered: Option<usize>,
    menu_style: menu::StyleFn<'static, Theme>,
}

impl Widget<UiMessage, Theme, Renderer> for TabStrip<'_> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<StripState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(StripState {
            active_at_end: None,
            menu: menu::State::new(),
            menu_position: None,
            hovered: None,
            menu_style: Box::new(menu::default),
        })
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.scroll as &dyn Widget<_, _, _>)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.children[0].diff(&self.scroll as &dyn Widget<_, _, _>);
    }

    fn size(&self) -> Size<Length> {
        self.scroll.size()
    }

    fn layout(
        &self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let child = &mut tree.children[0];
        let node = self.scroll.layout(child, renderer, limits);
        let state = tree.state.downcast_mut::<StripState>();
        if state.active_at_end != self.active_at_end {
            state.active_at_end = self.active_at_end;
            if state.active_at_end.is_some() {
                self.scroll.operate(
                    child,
                    Layout::new(&node),
                    renderer,
                    &mut operation::scrollable::snap_to(
                        scrollable::Id::new(SCROLL_ID).into(),
                        scrollable::RelativeOffset::END,
                    ),
                );
            }
        }
        node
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
        let state = tree.state.downcast_mut::<StripState>();
        match &event {
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right)) => {
                let previous = state.menu_position.take();
                if let Some(point) = layout
                    .bounds()
                    .intersection(viewport)
                    .and_then(|visible| cursor.position_over(visible))
                {
                    let right = (viewport.x + viewport.width - MENU_WIDTH).max(viewport.x);
                    state.menu_position = Some(Point::new(point.x.min(right), point.y));
                    state.hovered = Some(0);
                    shell.request_redraw(window::RedrawRequest::NextFrame);
                    return event::Status::Captured;
                }
                if previous.is_some() {
                    shell.request_redraw(window::RedrawRequest::NextFrame);
                }
            }
            Event::Keyboard(keyboard::Event::KeyPressed { key, .. })
                if key.as_ref() == keyboard::Key::Named(keyboard::key::Named::Escape)
                    && state.menu_position.take().is_some() =>
            {
                shell.request_redraw(window::RedrawRequest::NextFrame);
                return event::Status::Captured;
            }
            Event::Mouse(mouse::Event::ButtonPressed(_) | mouse::Event::WheelScrolled { .. })
            | Event::Window(window::Event::Unfocused) => {
                if state.menu_position.take().is_some() {
                    shell.request_redraw(window::RedrawRequest::NextFrame);
                }
            }
            _ => {}
        }
        // Preserve a trackpad's horizontal motion and let a vertical wheel scroll the strip too.
        let event = match event {
            Event::Mouse(mouse::Event::WheelScrolled { delta }) => {
                let (x, y) = match delta {
                    mouse::ScrollDelta::Lines { x, y } => (x * 60.0, y * 60.0),
                    mouse::ScrollDelta::Pixels { x, y } => (x, y),
                };
                Event::Mouse(mouse::Event::WheelScrolled {
                    delta: mouse::ScrollDelta::Pixels {
                        x: if x == 0.0 { y } else { x },
                        y: 0.0,
                    },
                })
            }
            event => event,
        };
        self.scroll.on_event(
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

    fn overlay<'a>(
        &'a mut self,
        tree: &'a mut Tree,
        _: Layout<'_>,
        _: &Renderer,
        translation: Vector,
    ) -> Option<overlay::Element<'a, UiMessage, Theme, Renderer>> {
        let state = tree.state.downcast_mut::<StripState>();
        let position = state.menu_position?;
        Some(
            menu::Menu::new(
                &mut state.menu,
                &["Close all tabs"],
                &mut state.hovered,
                |_| {
                    state.menu_position = None;
                    UiMessage::CloseAllTabs
                },
                None,
                &state.menu_style,
            )
            .width(MENU_WIDTH)
            .text_size(14)
            .padding([6, 10])
            .overlay(position + translation, 0.0),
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
        self.scroll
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
        self.scroll.draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
    }
}

#[cfg(all(test, feature = "test-harness"))]
mod tests {
    use super::*;
    use iced::advanced::{clipboard, graphics::Viewport};
    use iced_runtime::user_interface::{Cache, UserInterface};
    use lizard_mail_backend::{InboxClass, ThreadId};
    use mouse::{Button, Cursor, Event as MouseEvent};

    #[test]
    fn overflow_scrollbar_and_close_all_menu_are_interactive() {
        let tabs: Vec<_> = (1..=6)
            .map(|n| ReaderTab {
                id: MessageId::new(),
                thread_id: ThreadId::new(),
                inbox_class: InboxClass::Warm,
                subject: format!("Message {n} in the tab strip"),
            })
            .collect();
        let viewport = Viewport::with_physical_size(Size::new(240, 120), 1.0);
        let mut renderer = Renderer::Secondary(iced_tiny_skia::Renderer::new(
            iced::Font::DEFAULT,
            iced::Pixels(16.0),
        ));
        let active = Some(tabs.last().unwrap().id);
        let mut ui = UserInterface::build(
            view(&tabs, active),
            viewport.logical_size(),
            Cache::default(),
            &mut renderer,
        );
        let mut rail_pixel = |cursor| {
            ui.draw(
                &mut renderer,
                &Theme::Dark,
                &renderer::Style {
                    text_color: Color::WHITE,
                },
                cursor,
            );
            let Renderer::Secondary(renderer) = &mut renderer else {
                unreachable!()
            };
            let mut pixmap = tiny_skia::Pixmap::new(240, 120).unwrap();
            let mut mask = tiny_skia::Mask::new(240, 120).unwrap();
            renderer.draw::<&str>(
                &mut pixmap.as_mut(),
                &mut mask,
                &viewport,
                &[Rectangle::with_size(viewport.logical_size())],
                Color::BLACK,
                &[],
            );
            pixmap.pixel(214, 31).unwrap()
        };
        assert_ne!(
            rail_pixel(Cursor::Available(Point::new(110.0, 14.0))),
            rail_pixel(Cursor::Unavailable),
            "the overflowing strip should paint a scrollbar only on hover"
        );

        let mut send = |x, y, events: &[MouseEvent]| {
            let events: Vec<_> = events.iter().copied().map(Event::Mouse).collect();
            let mut messages = Vec::new();
            ui.update(
                &events,
                Cursor::Available(Point::new(x, y)),
                &mut renderer,
                &mut clipboard::Null,
                &mut messages,
            );
            messages
        };
        let click = [
            MouseEvent::ButtonPressed(Button::Left),
            MouseEvent::ButtonReleased(Button::Left),
        ];
        assert!(matches!(
            send(195.0, 12.0, &click).as_slice(),
            [UiMessage::SelectTab(id)] if Some(*id) == active
        ));

        send(225.0, 31.0, &[MouseEvent::ButtonPressed(Button::Left)]);
        send(
            6.0,
            31.0,
            &[MouseEvent::CursorMoved {
                position: Point::new(6.0, 31.0),
            }],
        );
        send(6.0, 31.0, &[MouseEvent::ButtonReleased(Button::Left)]);
        assert!(matches!(
            send(12.0, 12.0, &click).as_slice(),
            [UiMessage::SelectTab(id)] if *id == tabs[0].id
        ));

        send(
            195.0,
            12.0,
            &[MouseEvent::WheelScrolled {
                delta: mouse::ScrollDelta::Pixels {
                    x: 0.0,
                    y: -2_000.0,
                },
            }],
        );
        assert!(matches!(
            send(195.0, 12.0, &click).as_slice(),
            [UiMessage::SelectTab(id)] if Some(*id) == active
        ));

        send(230.0, 13.0, &[MouseEvent::ButtonPressed(Button::Right)]);
        send(
            120.0,
            26.0,
            &[MouseEvent::CursorMoved {
                position: Point::new(120.0, 26.0),
            }],
        );
        assert!(matches!(
            send(120.0, 26.0, &click).as_slice(),
            [UiMessage::CloseAllTabs]
        ));
    }
}
