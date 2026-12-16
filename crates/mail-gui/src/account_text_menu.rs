use super::{AccountField, UiMessage};
use iced::advanced::{
    layout, mouse, overlay, renderer,
    widget::{tree, Tree},
    Clipboard, Layout, Shell, Widget,
};
use iced::widget::{overlay::menu, text_input};
use iced::{
    event, keyboard, window, Element, Event, Length, Point, Rectangle, Size, Theme, Vector,
};

const MENU_WIDTH: f32 = 138.0;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Action {
    Cut,
    Copy,
    Paste,
    SelectAll,
}

impl ToString for Action {
    fn to_string(&self) -> String {
        match self {
            Self::Cut => "Cut",
            Self::Copy => "Copy",
            Self::Paste => "Paste",
            Self::SelectAll => "Select all",
        }
        .into()
    }
}

pub(super) fn wrap<'a>(
    field: AccountField,
    secure: bool,
    value: &'a str,
    input: impl Into<Element<'a, UiMessage>>,
) -> Element<'a, UiMessage> {
    Element::new(TextMenu {
        field,
        secure,
        value,
        input: input.into(),
    })
}

struct TextMenu<'a> {
    field: AccountField,
    secure: bool,
    value: &'a str,
    input: Element<'a, UiMessage>,
}

struct State {
    position: Option<Point>,
    menu: menu::State,
    hovered: Option<usize>,
    items: Vec<Action>,
    selection: (usize, usize),
    style: menu::StyleFn<'static, Theme>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            position: None,
            menu: menu::State::new(),
            hovered: None,
            items: Vec::new(),
            selection: (0, 0),
            style: Box::new(menu::default),
        }
    }
}

impl Widget<UiMessage, Theme, iced::Renderer> for TextMenu<'_> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<State>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(State::default())
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.input)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.input));
    }

    fn size(&self) -> Size<Length> {
        self.input.as_widget().size()
    }

    fn layout(
        &self,
        tree: &mut Tree,
        renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.input
            .as_widget()
            .layout(&mut tree.children[0], renderer, limits)
    }

    fn operate(
        &self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &iced::Renderer,
        operation: &mut dyn iced::advanced::widget::Operation,
    ) {
        let id = super::account_focus::control_id(format!("field-{}", self.field.key()));
        operation.container(Some(&id), layout.bounds(), &mut |operation| {
            self.input
                .as_widget()
                .operate(&mut tree.children[0], layout, renderer, operation);
        });
    }

    fn on_event(
        &mut self,
        tree: &mut Tree,
        event: Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &iced::Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, UiMessage>,
        viewport: &Rectangle,
    ) -> event::Status {
        let state = tree.state.downcast_mut::<State>();
        match &event {
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right)) => {
                let Some(position) = layout
                    .bounds()
                    .intersection(viewport)
                    .and_then(|visible| cursor.position_over(visible))
                else {
                    return event::Status::Ignored;
                };
                let input = tree.children[0].state.downcast_ref::<text_input::State<
                    <iced::Renderer as iced::advanced::text::Renderer>::Paragraph,
                >>();
                let value = text_input::Value::new(self.value);
                let selection = match input.cursor().state(&value) {
                    text_input::cursor::State::Index(index) => (index, index),
                    text_input::cursor::State::Selection { start, end } => {
                        (start.min(end), start.max(end))
                    }
                };
                state.selection = selection;
                let has_selection = selection.0 < selection.1;
                state.items.clear();
                if !self.secure && has_selection {
                    state.items.extend([Action::Cut, Action::Copy]);
                }
                state.items.push(Action::Paste);
                state.items.push(Action::SelectAll);
                let right = (viewport.x + viewport.width - MENU_WIDTH).max(viewport.x);
                state.position = Some(Point::new(position.x.min(right), position.y));
                state.hovered = Some(0);
                shell.request_redraw(window::RedrawRequest::NextFrame);
                return event::Status::Captured;
            }
            Event::Mouse(mouse::Event::ButtonPressed(_))
            | Event::Mouse(mouse::Event::WheelScrolled { .. })
            | Event::Window(window::Event::Unfocused)
                if state.position.is_some() =>
            {
                state.position = None;
                shell.request_redraw(window::RedrawRequest::NextFrame);
            }
            Event::Keyboard(keyboard::Event::KeyPressed { key, .. })
                if state.position.is_some()
                    && key.as_ref() == keyboard::Key::Named(keyboard::key::Named::Escape) =>
            {
                state.position = None;
                shell.request_redraw(window::RedrawRequest::NextFrame);
                return event::Status::Captured;
            }
            _ => {}
        }
        self.input.as_widget_mut().on_event(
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
        renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        self.input.as_widget().mouse_interaction(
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
        renderer: &mut iced::Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        self.input.as_widget().draw(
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
        _: Layout<'_>,
        _: &iced::Renderer,
        translation: Vector,
    ) -> Option<overlay::Element<'a, UiMessage, Theme, iced::Renderer>> {
        let state = tree.state.downcast_mut::<State>();
        let position = state.position?;
        let open = &mut state.position;
        let selection = state.selection;
        let field = self.field;
        Some(
            menu::Menu::new(
                &mut state.menu,
                &state.items,
                &mut state.hovered,
                move |action| {
                    *open = None;
                    UiMessage::AccountTextAction(field, action, selection)
                },
                None,
                &state.style,
            )
            .width(MENU_WIDTH)
            .text_size(13)
            .padding([6, 10])
            .overlay(position + translation, 0.0),
        )
    }
}
