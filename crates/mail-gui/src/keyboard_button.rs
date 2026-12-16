use super::{account_focus, UiMessage, COLD};
use iced::advanced::{
    layout, mouse, overlay, renderer,
    widget::{operation::Focusable, tree, Operation, Tree},
    Clipboard, Layout, Shell, Widget,
};
use iced::{
    event, keyboard, Background, Element, Event, Length, Rectangle, Renderer, Size, Theme, Vector,
};

pub(super) fn focusable<'a>(
    id: impl Into<String>,
    content: impl Into<Element<'a, UiMessage>>,
    on_press: Option<UiMessage>,
) -> Element<'a, UiMessage> {
    Element::new(KeyboardButton {
        id: account_focus::control_id(id),
        content: content.into(),
        on_press,
    })
}

struct KeyboardButton<'a> {
    id: iced::advanced::widget::Id,
    content: Element<'a, UiMessage>,
    on_press: Option<UiMessage>,
}

#[derive(Debug, Default)]
struct State {
    focused: bool,
}

impl Focusable for State {
    fn is_focused(&self) -> bool {
        self.focused
    }

    fn focus(&mut self) {
        self.focused = true;
    }

    fn unfocus(&mut self) {
        self.focused = false;
    }
}

impl Widget<UiMessage, Theme, Renderer> for KeyboardButton<'_> {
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
        operation: &mut dyn Operation,
    ) {
        operation.container(Some(&self.id), layout.bounds(), &mut |operation| {
            if self.on_press.is_some() {
                operation.focusable(tree.state.downcast_mut::<State>(), Some(&self.id));
            }
            self.content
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
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, UiMessage>,
        viewport: &Rectangle,
    ) -> event::Status {
        if matches!(
            event,
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
        ) {
            tree.state.downcast_mut::<State>().focused =
                self.on_press.is_some() && cursor.is_over(layout.bounds());
        }
        if let event::Status::Captured = self.content.as_widget_mut().on_event(
            &mut tree.children[0],
            event.clone(),
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        ) {
            return event::Status::Captured;
        }
        if tree.state.downcast_ref::<State>().focused {
            if let Event::Keyboard(keyboard::Event::KeyPressed { key, .. }) = event {
                if matches!(
                    key.as_ref(),
                    keyboard::Key::Named(keyboard::key::Named::Enter | keyboard::key::Named::Space)
                ) {
                    if let Some(message) = self.on_press.clone() {
                        shell.publish(message);
                        return event::Status::Captured;
                    }
                }
            }
        }
        event::Status::Ignored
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
        if tree.state.downcast_ref::<State>().focused {
            use iced::advanced::renderer::Renderer as _;
            renderer.fill_quad(
                renderer::Quad {
                    bounds: layout.bounds().expand(2.0),
                    border: iced::border::rounded(7).width(2).color(COLD),
                    ..renderer::Quad::default()
                },
                Background::Color(iced::Color::TRANSPARENT),
            );
        }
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
