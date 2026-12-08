use super::{
    inbox_accent, panel, shorten_subject, styled_help_tooltip, subject_text, ReaderTab, UiMessage,
    LINE, LIST_BG, MUTED,
};
use iced::advanced::{
    layout, mouse, overlay, renderer,
    widget::{operation, tree, Tree},
    Clipboard, Layout, Shell, Widget,
};
use iced::widget::{
    button, container, overlay::menu, row, scrollable, stack, text, tooltip, Scrollable, Space,
};
use iced::{
    border, event, keyboard, window, Border, Color, Element, Event, Length, Point, Rectangle,
    Renderer, Size, Theme, Vector,
};
use lizard_mail_backend::MessageId;

const STRIP_HEIGHT: f32 = 34.0;
const CLOSE_ALL_SLOT: f32 = 46.0;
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
            let accent = inbox_accent(tab.inbox_class);
            let mut controls = row![button(
                container(subject_text(shorten_subject(&tab.subject, 24)).size(11)).center_y(26)
            )
            .padding([0, 9])
            .style(tab_control(selected))
            .on_press(UiMessage::SelectTab(tab.id))];
            if selected {
                controls = controls.push(
                    button(container(text("×").size(12)).center_y(26))
                        .padding([0, 6])
                        .style(tab_control(true))
                        .on_press(UiMessage::CloseTab(tab.id)),
                );
            }
            strip = strip.push(container(controls).padding(1).style(move |_| {
                container::Style {
                    background: Some(
                        if selected {
                            LIST_BG
                        } else {
                            Color::from_rgb8(13, 16, 21)
                        }
                        .into(),
                    ),
                    border: border::rounded(border::Radius::default().top(5.0))
                        .color(accent)
                        .width(1),
                    ..container::Style::default()
                }
            }));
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
            close_all: close_all_button(),
            active_at_end: active.filter(|id| tabs.last().is_some_and(|tab| tab.id == *id)),
        })
    };
    container(content)
        .height(Length::Fixed(STRIP_HEIGHT))
        .width(Length::Fill)
        .style(panel(Color::from_rgb(0.043, 0.052, 0.071), LINE))
        .into()
}

fn tab_control(selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hover = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: hover.then(|| Color::from_rgb8(34, 43, 58).into()),
            text_color: if selected || hover {
                Color::WHITE
            } else {
                MUTED
            },
            border: border::rounded(3),
            ..button::Style::default()
        }
    }
}

fn close_all_button() -> Element<'static, UiMessage> {
    let background = Color::from_rgb8(20, 27, 37);
    let icon_tab = move |stroke| {
        move |_: &Theme| container::Style {
            background: Some(background.into()),
            border: border::rounded(2).color(stroke).width(1),
            ..container::Style::default()
        }
    };
    let rear = container(Space::new(13, 10)).style(icon_tab(Color::from_rgb8(141, 154, 176)));
    let front = container(text("×").size(10))
        .center_x(13)
        .center_y(11)
        .style(icon_tab(Color::from_rgb8(214, 223, 234)));
    let icon = stack![
        container(rear).align_right(18).align_top(16),
        container(front).align_left(18).align_bottom(16),
    ];
    let control = button(container(icon).center_x(32).center_y(24))
        .padding(0)
        .style(move |_, status| button::Style {
            background: Some(
                if matches!(status, button::Status::Hovered | button::Status::Pressed) {
                    Color::from_rgb8(36, 48, 66)
                } else {
                    background
                }
                .into(),
            ),
            text_color: Color::WHITE,
            border: Border {
                color: Color::from_rgb8(48, 60, 78),
                width: 1.0,
                radius: border::Radius::from(5),
            },
            ..button::Style::default()
        })
        .on_press(UiMessage::CloseAllTabs);
    styled_help_tooltip(control, "Close all tabs", tooltip::Position::Bottom)
        .gap(4)
        .into()
}

struct TabStrip<'a> {
    scroll: Scrollable<'a, UiMessage>,
    close_all: Element<'a, UiMessage>,
    active_at_end: Option<MessageId>,
}

struct StripState {
    active_at_end: Option<MessageId>,
    revealed: bool,
    left_pressed: bool,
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
            revealed: false,
            left_pressed: false,
            menu: menu::State::new(),
            menu_position: None,
            hovered: None,
            menu_style: Box::new(menu::default),
        })
    }

    fn children(&self) -> Vec<Tree> {
        vec![
            Tree::new(&self.scroll as &dyn Widget<_, _, _>),
            Tree::new(self.close_all.as_widget()),
        ]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.children[0].diff(&self.scroll as &dyn Widget<_, _, _>);
        tree.children[1].diff(self.close_all.as_widget());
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
        let state = tree.state.downcast_mut::<StripState>();
        let slot_width = if state.revealed {
            CLOSE_ALL_SLOT.min(limits.max().width)
        } else {
            0.0
        };
        let scroll_limits = limits.shrink(Size::new(slot_width, 0.0));
        let scroll_state = &mut tree.children[0];
        let scroll = self.scroll.layout(scroll_state, renderer, &scroll_limits);
        if state.active_at_end != self.active_at_end {
            state.active_at_end = self.active_at_end;
            if state.active_at_end.is_some() {
                self.scroll.operate(
                    scroll_state,
                    Layout::new(&scroll),
                    renderer,
                    &mut operation::scrollable::snap_to(
                        scrollable::Id::new(SCROLL_ID).into(),
                        scrollable::RelativeOffset::END,
                    ),
                );
            }
        }
        let close_all = if state.revealed {
            self.close_all
                .as_widget()
                .layout(
                    &mut tree.children[1],
                    renderer,
                    &layout::Limits::new(
                        Size::ZERO,
                        Size::new((slot_width - 4.0).max(0.0), STRIP_HEIGHT),
                    ),
                )
                .move_to(Point::new(4.0, 4.0))
        } else {
            layout::Node::new(Size::ZERO)
        };
        layout::Node::with_children(
            Size::new(scroll.size().width + slot_width, STRIP_HEIGHT),
            vec![scroll.move_to(Point::new(slot_width, 0.0)), close_all],
        )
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
        let mut children = layout.children();
        let scroll_layout = children.next().unwrap();
        let close_all_layout = children.next().unwrap();
        let close_all_event = if state.revealed {
            self.close_all.as_widget_mut().on_event(
                &mut tree.children[1],
                event.clone(),
                close_all_layout,
                cursor,
                renderer,
                clipboard,
                shell,
                viewport,
            )
        } else {
            event::Status::Ignored
        };

        let left_press = matches!(
            event,
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
        );
        let unfocused = matches!(event, Event::Window(window::Event::Unfocused));
        if unfocused
            || matches!(
                event,
                Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))
            )
        {
            state.left_pressed = false;
        }
        let pointer_over_strip = !unfocused
            && !matches!(event, Event::Mouse(mouse::Event::CursorLeft))
            && layout
                .bounds()
                .intersection(viewport)
                .is_some_and(|visible| cursor.is_over(visible));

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
        let status = if close_all_event == event::Status::Captured {
            close_all_event
        } else {
            self.scroll.on_event(
                &mut tree.children[0],
                event,
                scroll_layout,
                cursor,
                renderer,
                clipboard,
                shell,
                viewport,
            )
        };
        // Keep the tab and scrollbar hit areas in place for the duration of a press or drag.
        if left_press && status == event::Status::Captured {
            state.left_pressed = true;
        }
        if !state.left_pressed && state.revealed != pointer_over_strip {
            state.revealed = pointer_over_strip;
            shell.invalidate_layout();
            shell.request_redraw(window::RedrawRequest::NextFrame);
        }
        status
    }

    fn overlay<'a>(
        &'a mut self,
        tree: &'a mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        translation: Vector,
    ) -> Option<overlay::Element<'a, UiMessage, Theme, Renderer>> {
        let state = tree.state.downcast_mut::<StripState>();
        let Some(position) = state.menu_position else {
            return if state.revealed {
                self.close_all.as_widget_mut().overlay(
                    &mut tree.children[1],
                    layout.children().nth(1).unwrap(),
                    renderer,
                    translation,
                )
            } else {
                None
            };
        };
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
        let state = tree.state.downcast_ref::<StripState>();
        let mut children = layout.children();
        let scroll_layout = children.next().unwrap();
        let close_all_layout = children.next().unwrap();
        if state.revealed && cursor.is_over(close_all_layout.bounds()) {
            self.close_all.as_widget().mouse_interaction(
                &tree.children[1],
                close_all_layout,
                cursor,
                viewport,
                renderer,
            )
        } else {
            self.scroll.mouse_interaction(
                &tree.children[0],
                scroll_layout,
                cursor,
                viewport,
                renderer,
            )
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
        let mut children = layout.children();
        self.scroll.draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            children.next().unwrap(),
            cursor,
            viewport,
        );
        if tree.state.downcast_ref::<StripState>().revealed {
            self.close_all.as_widget().draw(
                &tree.children[1],
                renderer,
                theme,
                style,
                children.next().unwrap(),
                cursor,
                viewport,
            );
        }
    }
}

#[cfg(all(test, feature = "test-harness"))]
mod tests {
    use super::*;
    use crate::{ACTION, COLD, SPAM};
    use iced::advanced::{clipboard, graphics::Viewport};
    use iced_runtime::user_interface::{Cache, UserInterface};
    use lizard_mail_backend::{InboxClass, ThreadId};
    use mouse::{Button, Cursor, Event as MouseEvent};

    fn render_strip(
        ui: &mut UserInterface<'_, UiMessage, Theme, Renderer>,
        renderer: &mut Renderer,
        cursor: Cursor,
        viewport: &Viewport,
    ) -> tiny_skia::Pixmap {
        ui.draw(
            renderer,
            &Theme::Dark,
            &renderer::Style {
                text_color: Color::WHITE,
            },
            cursor,
        );
        let Renderer::Secondary(renderer) = renderer else {
            unreachable!()
        };
        let size = viewport.physical_size();
        let mut pixmap = tiny_skia::Pixmap::new(size.width, size.height).unwrap();
        let mut mask = tiny_skia::Mask::new(size.width, size.height).unwrap();
        renderer.draw::<&str>(
            &mut pixmap.as_mut(),
            &mut mask,
            viewport,
            &[Rectangle::with_size(viewport.logical_size())],
            Color::BLACK,
            &[],
        );
        pixmap
    }

    #[test]
    fn open_tabs_keep_their_inbox_colors_when_selection_changes() {
        // Sample a horizontal scanline through the vertical edges.
        let viewport = Viewport::with_physical_size(Size::new(800, 140), 2.0);
        let mut renderer = Renderer::Secondary(iced_tiny_skia::Renderer::new(
            iced::Font::DEFAULT,
            iced::Pixels(16.0),
        ));
        let tabs =
            [InboxClass::Warm, InboxClass::Cold, InboxClass::Spam].map(|inbox_class| ReaderTab {
                id: MessageId::new(),
                thread_id: ThreadId::new(),
                inbox_class,
                subject: format!("{inbox_class:?} message"),
            });
        let mut widths = [[0; 3]; 3];
        for (selected_index, selected) in tabs.iter().enumerate() {
            let mut ui = UserInterface::build(
                view(&tabs, Some(selected.id)),
                viewport.logical_size(),
                Cache::default(),
                &mut renderer,
            );
            let frame = render_strip(&mut ui, &mut renderer, Cursor::Unavailable, &viewport);
            for (index, (tab, accent)) in tabs.iter().zip([ACTION, COLD, SPAM]).enumerate() {
                let [red, green, blue, alpha] = accent.into_rgba8();
                // Iced's software compositor stores pixels in BGRA order.
                let scanline = frame
                    .data()
                    .chunks_exact(frame.width() as usize * 4)
                    .nth(40)
                    .unwrap();
                let mut previous_is_border = false;
                let mut borders = 0;
                let mut first = None;
                let mut last = 0;
                for (x, pixel) in scanline.chunks_exact(4).enumerate() {
                    let is_border = pixel == [blue, green, red, alpha];
                    if is_border {
                        first.get_or_insert(x);
                        last = x;
                    }
                    if is_border && !previous_is_border {
                        borders += 1;
                    }
                    previous_is_border = is_border;
                }
                assert_eq!(
                    borders, 2,
                    "the {:?} tab should have two outer edges in its inbox color when {:?} is selected",
                    tab.inbox_class,
                    selected.inbox_class,
                );
                widths[selected_index][index] = last - first.unwrap();
            }
        }
        for (selected, row) in widths.iter().enumerate() {
            for (index, width) in row.iter().enumerate() {
                if selected != index {
                    assert!(
                        *width + 16 < widths[index][index],
                        "inactive tabs should reclaim the close button space"
                    );
                }
            }
        }
    }

    #[test]
    fn close_all_button_reveals_without_leaving_an_empty_slot() {
        let tab = ReaderTab {
            id: MessageId::new(),
            thread_id: ThreadId::new(),
            inbox_class: InboxClass::Warm,
            subject: "A message in the reader".into(),
        };
        let tabs = [tab];
        let viewport = Viewport::with_physical_size(Size::new(240, 120), 1.0);
        let mut renderer = Renderer::Secondary(iced_tiny_skia::Renderer::new(
            iced::Font::DEFAULT,
            iced::Pixels(16.0),
        ));
        let mut ui = UserInterface::build(
            view(&tabs, Some(tabs[0].id)),
            viewport.logical_size(),
            Cache::default(),
            &mut renderer,
        );
        let outside = Point::new(18.0, 88.0);
        let inside = Point::new(78.0, 15.0);
        let idle = render_strip(
            &mut ui,
            &mut renderer,
            Cursor::Available(outside),
            &viewport,
        );
        let mut messages = Vec::new();
        let mut clipboard = clipboard::Null;
        for position in [inside, outside, inside] {
            ui.update(
                &[Event::Mouse(MouseEvent::CursorMoved { position })],
                Cursor::Available(position),
                &mut renderer,
                &mut clipboard,
                &mut messages,
            );
            let frame = render_strip(
                &mut ui,
                &mut renderer,
                Cursor::Available(position),
                &viewport,
            );
            if position == outside {
                assert_eq!(
                    idle.data(),
                    frame.data(),
                    "idle tabs should reclaim the slot"
                );
            } else {
                assert_ne!(
                    idle.pixel(8, 8),
                    frame.pixel(8, 8),
                    "the button should appear"
                );
            }
        }
        let button = Point::new(18.0, 15.0);
        ui.update(
            &[
                Event::Mouse(MouseEvent::CursorMoved { position: button }),
                Event::Mouse(MouseEvent::ButtonPressed(Button::Left)),
                Event::Mouse(MouseEvent::ButtonReleased(Button::Left)),
            ],
            Cursor::Available(button),
            &mut renderer,
            &mut clipboard,
            &mut messages,
        );
        assert!(matches!(messages.as_slice(), [UiMessage::CloseAllTabs]));
    }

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
            render_strip(&mut ui, &mut renderer, cursor, &viewport)
                .pixel(214, 31)
                .unwrap()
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
            send(CLOSE_ALL_SLOT + 12.0, 12.0, &click).as_slice(),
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
        assert!(matches!(
            send(230.0, 12.0, &click).as_slice(),
            [UiMessage::CloseTab(id)] if Some(*id) == active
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
