use super::{UiMessage, MUTED};
use iced::advanced::{
    layout, mouse,
    renderer::{self, Renderer as _},
    widget::Tree,
    Layout, Widget,
};
use iced::{Length, Rectangle, Renderer, Size, Theme};

pub(super) struct KeyboardRowOutline;

impl Widget<UiMessage, Theme, Renderer> for KeyboardRowOutline {
    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Fill)
    }

    fn layout(&self, _: &mut Tree, _: &Renderer, limits: &layout::Limits) -> layout::Node {
        layout::atomic(limits, Length::Fill, Length::Fill)
    }

    fn draw(
        &self,
        _: &Tree,
        renderer: &mut Renderer,
        _: &Theme,
        _: &renderer::Style,
        layout: Layout<'_>,
        _: mouse::Cursor,
        _: &Rectangle,
    ) {
        const INSET: f32 = 4.0;
        const DASH: f32 = 6.0;
        const GAP: f32 = 3.0;
        let bounds = layout.bounds();
        let width = bounds.width - 2.0 * INSET;
        let height = bounds.height - 2.0 * INSET;
        if width < 2.0 || height < 2.0 {
            return;
        }
        let left = bounds.x + INSET;
        let top = bounds.y + INSET;
        let mut dash = |x, y, width, height| {
            renderer.fill_quad(
                renderer::Quad {
                    bounds: Rectangle {
                        x,
                        y,
                        width,
                        height,
                    },
                    border: Default::default(),
                    shadow: Default::default(),
                },
                MUTED,
            );
        };
        let mut offset = 0.0;
        while offset < width {
            let length = DASH.min(width - offset);
            dash(left + offset, top, length, 1.0);
            dash(left + offset, top + height - 1.0, length, 1.0);
            offset += DASH + GAP;
        }
        let mut offset = 1.0;
        while offset < height - 1.0 {
            let length = DASH.min(height - 1.0 - offset);
            dash(left, top + offset, 1.0, length);
            dash(left + width - 1.0, top + offset, 1.0, length);
            offset += DASH + GAP;
        }
    }
}

#[cfg(all(test, feature = "test-harness"))]
mod tests {
    use super::*;
    use crate::{inbox_rows, App, COLD, LINE};
    use iced::advanced::{clipboard, graphics::Viewport, Shell};
    use iced::{Color, Event, Font, Pixels, Point};
    use lizard_mail_backend::{Backend, BackendConfig, IngestMessage, MessageId};

    #[tokio::test]
    async fn cursor_outline_appears_only_after_selection_and_with_an_empty_reader() {
        let profile = tempfile::tempdir().unwrap();
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let id = backend
            .messages()
            .ingest(IngestMessage::local(
                b"From: sender@example.test\r\nSubject: Saved cursor\r\n\r\nSample message.\r\n"
                    .to_vec(),
            ))
            .await
            .unwrap();
        let cursor_message = backend.messages().get(id).await.unwrap().summary;
        let mut open_message = cursor_message.clone();
        open_message.id = MessageId::new();
        open_message.subject = Some("Open in reader".into());
        let (mut app, _) = App::new(profile.path().to_owned());
        let open_id = open_message.id;
        app.messages = vec![cursor_message, open_message];
        for (cursor_row, active) in [(None, None), (Some(0), None), (Some(0), Some(open_id))] {
            app.message_cursor = cursor_row;
            app.active_tab = active;
            let viewport = Viewport::with_physical_size(Size::new(800, 360), 2.0);
            let mut renderer =
                Renderer::Secondary(iced_tiny_skia::Renderer::new(Font::DEFAULT, Pixels(16.0)));
            let mut list = inbox_rows(&app);
            let mut tree = Tree::new(list.as_widget());
            let node = list.as_widget().layout(
                &mut tree,
                &renderer,
                &layout::Limits::new(Size::ZERO, viewport.logical_size()),
            );
            let layout = Layout::new(&node);
            let mut rows = layout.children().next().unwrap().children();
            let card_bounds = |row: Layout<'_>| {
                row.children()
                    .next()
                    .unwrap()
                    .children()
                    .nth(1)
                    .unwrap()
                    .bounds()
            };
            let saved = card_bounds(rows.next().unwrap());
            let reading = card_bounds(rows.next().unwrap());
            let clip = Rectangle::with_size(viewport.logical_size());
            list.as_widget().draw(
                &tree,
                &mut renderer,
                &Theme::Dark,
                &renderer::Style {
                    text_color: Color::WHITE,
                },
                layout,
                mouse::Cursor::Unavailable,
                &clip,
            );
            let Renderer::Secondary(software) = &mut renderer else {
                unreachable!()
            };
            let mut pixels = tiny_skia::Pixmap::new(800, 360).unwrap();
            let mut mask = tiny_skia::Mask::new(800, 360).unwrap();
            software.draw::<&str>(
                &mut pixels.as_mut(),
                &mut mask,
                &viewport,
                &[clip],
                Color::BLACK,
                &[],
            );
            let color_at = |x: f32, y: f32| {
                let pixel = pixels.pixel((x * 2.0) as u32, (y * 2.0) as u32).unwrap();
                [pixel.blue(), pixel.green(), pixel.red(), pixel.alpha()]
            };
            let dash_y = saved.y + 4.5;
            if cursor_row.is_some() && active.is_none() {
                assert_eq!(color_at(saved.x + 6.0, dash_y), MUTED.into_rgba8());
                assert_ne!(color_at(saved.x + 11.0, dash_y), MUTED.into_rgba8());
                assert_eq!(color_at(saved.x + 15.0, dash_y), MUTED.into_rgba8());
                let cursor = mouse::Cursor::Available(Point::new(saved.x + 30.0, saved.y + 18.0));
                let mut messages = Vec::new();
                for event in [
                    mouse::Event::ButtonPressed(mouse::Button::Left),
                    mouse::Event::ButtonReleased(mouse::Button::Left),
                ] {
                    list.as_widget_mut().on_event(
                        &mut tree,
                        Event::Mouse(event),
                        layout,
                        cursor,
                        &renderer,
                        &mut clipboard::Null,
                        &mut Shell::new(&mut messages),
                        &clip,
                    );
                }
                assert!(
                    matches!(&messages[..], [UiMessage::OpenMessage(message)] if message.id == id)
                );
            } else {
                assert_ne!(color_at(saved.x + 6.0, dash_y), MUTED.into_rgba8());
            }
            let reading_border = if active.is_some() { COLD } else { LINE };
            assert_eq!(
                color_at(reading.x + 22.0, reading.y + 0.5),
                reading_border.into_rgba8()
            );
        }
    }
}
