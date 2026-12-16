use super::{UiMessage, MUTED};
use iced::advanced::{
    layout,
    renderer::{self, Renderer as _},
    widget::Tree,
    Layout, Widget,
};
use iced::{Background, Element, Length, Rectangle, Renderer, Size, Theme};

const ICON_SIZE: f32 = 13.0;

pub(super) fn view() -> Element<'static, UiMessage> {
    Element::new(SyncIcon)
}

struct SyncIcon;

impl Widget<UiMessage, Theme, Renderer> for SyncIcon {
    fn size(&self) -> Size<Length> {
        Size::new(Length::Fixed(ICON_SIZE), Length::Fixed(ICON_SIZE))
    }

    fn layout(&self, _: &mut Tree, _: &Renderer, limits: &layout::Limits) -> layout::Node {
        layout::atomic(limits, Length::Fixed(ICON_SIZE), Length::Fixed(ICON_SIZE))
    }

    fn draw(
        &self,
        _: &Tree,
        renderer: &mut Renderer,
        _: &Theme,
        _: &renderer::Style,
        layout: Layout<'_>,
        _: iced::advanced::mouse::Cursor,
        _: &Rectangle,
    ) {
        let bounds = layout.bounds();
        let ring = Rectangle {
            x: bounds.x + 1.5,
            y: bounds.y + 1.5,
            width: bounds.width - 3.0,
            height: bounds.height - 3.0,
        };
        renderer.fill_quad(
            renderer::Quad {
                bounds: ring,
                border: iced::border::rounded(ring.width / 2.0)
                    .width(1.35)
                    .color(MUTED),
                ..renderer::Quad::default()
            },
            Background::Color(iced::Color::TRANSPARENT),
        );
        let right = ring.x + ring.width;
        renderer.fill_quad(
            renderer::Quad {
                bounds: Rectangle {
                    x: right - 4.0,
                    y: ring.y - 0.25,
                    width: 4.5,
                    height: 1.5,
                },
                border: iced::border::rounded(0.75),
                ..renderer::Quad::default()
            },
            MUTED,
        );
        renderer.fill_quad(
            renderer::Quad {
                bounds: Rectangle {
                    x: right - 1.0,
                    y: ring.y - 0.25,
                    width: 1.5,
                    height: 4.5,
                },
                border: iced::border::rounded(0.75),
                ..renderer::Quad::default()
            },
            MUTED,
        );
    }
}
