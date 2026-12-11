use super::UiMessage;
use iced::advanced::{
    layout, mouse, overlay, renderer,
    widget::{tree, Tree},
    Clipboard, Layout, Shell, Widget,
};
use iced::widget::{overlay::menu, text_editor};
use iced::{
    event, keyboard, window, Element, Event, Length, Point, Rectangle, Size, Theme, Vector,
};

const MENU_WIDTH: f32 = 156.0;
const COPY_TEXT: &str = "Copy";
const COPY_LINK: &str = "Copy link address";

pub(super) struct CopyMenu {
    position: Option<Point>,
    selected: String,
    link: String,
    items: Vec<&'static str>,
    menu: menu::State,
    hovered: Option<usize>,
    style: menu::StyleFn<'static, Theme>,
}

impl Default for CopyMenu {
    fn default() -> Self {
        Self {
            position: None,
            selected: String::new(),
            link: String::new(),
            items: Vec::new(),
            menu: menu::State::new(),
            hovered: None,
            style: Box::new(menu::default),
        }
    }
}

impl CopyMenu {
    pub(super) fn close(&mut self) {
        self.position = None;
        self.selected.clear();
        self.link.clear();
        self.items.clear();
    }

    pub(super) fn is_open(&self) -> bool {
        self.position.is_some()
    }

    pub(super) fn on_event(
        &mut self,
        event: &Event,
        cursor: mouse::Cursor,
        bounds: Rectangle,
        viewport: &Rectangle,
        shell: &mut Shell<'_, UiMessage>,
        link: Option<&str>,
        selection: impl FnOnce() -> Option<String>,
    ) -> event::Status {
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right)) => {
                if self.position.is_some() {
                    shell.request_redraw(window::RedrawRequest::NextFrame);
                }
                self.close();
                let Some(point) = bounds
                    .intersection(viewport)
                    .and_then(|visible| cursor.position_over(visible))
                else {
                    return event::Status::Ignored;
                };
                if let Some(selected) = selection().filter(|text| !text.is_empty()) {
                    self.selected = selected;
                    self.items.push(COPY_TEXT);
                }
                if let Some(link) = link {
                    self.link = link.to_owned();
                    self.items.push(COPY_LINK);
                }
                if self.items.is_empty() {
                    return event::Status::Ignored;
                }
                let right = (viewport.x + viewport.width - MENU_WIDTH).max(viewport.x);
                self.position = Some(Point::new(point.x.min(right), point.y));
                self.hovered = Some(0);
                shell.request_redraw(window::RedrawRequest::NextFrame);
                super::trace_reader(format_args!("reader-menu-open"));
                event::Status::Captured
            }
            Event::Keyboard(keyboard::Event::KeyPressed { key, .. })
                if self.position.is_some()
                    && key.as_ref() == keyboard::Key::Named(keyboard::key::Named::Escape) =>
            {
                self.close();
                shell.request_redraw(window::RedrawRequest::NextFrame);
                event::Status::Captured
            }
            Event::Mouse(mouse::Event::ButtonPressed(_) | mouse::Event::WheelScrolled { .. })
            | Event::Window(window::Event::Unfocused)
                if self.position.is_some() =>
            {
                self.close();
                shell.request_redraw(window::RedrawRequest::NextFrame);
                event::Status::Ignored
            }
            _ => event::Status::Ignored,
        }
    }

    pub(super) fn overlay(
        &mut self,
        translation: Vector,
    ) -> Option<overlay::Element<'_, UiMessage, Theme, iced::Renderer>> {
        let position = self.position?;
        let open = &mut self.position;
        let selected = &mut self.selected;
        let link = &mut self.link;
        Some(
            menu::Menu::new(
                &mut self.menu,
                &self.items,
                &mut self.hovered,
                |item| {
                    *open = None;
                    let content = if item == COPY_LINK {
                        std::mem::take(link)
                    } else {
                        std::mem::take(selected)
                    };
                    link.clear();
                    selected.clear();
                    UiMessage::CopyReaderSelection(content)
                },
                None,
                &self.style,
            )
            .width(MENU_WIDTH)
            .text_size(14)
            .padding([6, 10])
            .overlay(position + translation, 0.0),
        )
    }
}

pub(super) fn plain_text_menu(content: &text_editor::Content) -> Element<'_, UiMessage> {
    Element::new(PlainTextMenu(content))
}

struct PlainTextMenu<'a>(&'a text_editor::Content);

impl Widget<UiMessage, Theme, iced::Renderer> for PlainTextMenu<'_> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<CopyMenu>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(CopyMenu::default())
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Fill)
    }

    fn layout(&self, _: &mut Tree, _: &iced::Renderer, limits: &layout::Limits) -> layout::Node {
        layout::Node::new(limits.max())
    }

    fn on_event(
        &mut self,
        tree: &mut Tree,
        event: Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _: &iced::Renderer,
        _: &mut dyn Clipboard,
        shell: &mut Shell<'_, UiMessage>,
        viewport: &Rectangle,
    ) -> event::Status {
        tree.state.downcast_mut::<CopyMenu>().on_event(
            &event,
            cursor,
            layout.bounds(),
            viewport,
            shell,
            None,
            || self.0.selection(),
        )
    }

    fn overlay<'a>(
        &'a mut self,
        tree: &'a mut Tree,
        _: Layout<'_>,
        _: &iced::Renderer,
        translation: Vector,
    ) -> Option<overlay::Element<'a, UiMessage, Theme, iced::Renderer>> {
        tree.state.downcast_mut::<CopyMenu>().overlay(translation)
    }

    fn draw(
        &self,
        _: &Tree,
        _: &mut iced::Renderer,
        _: &Theme,
        _: &renderer::Style,
        _: Layout<'_>,
        _: mouse::Cursor,
        _: &Rectangle,
    ) {
    }
}
