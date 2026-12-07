use super::UiMessage;
use iced::advanced::widget::{
    operate,
    operation::{scrollable as operation_scroll, Outcome, Scrollable},
    Id, Operation,
};
use iced::widget::{container, scrollable};
use iced::{Rectangle, Task, Vector};
use lizard_mail_backend::MessageId;

pub(super) fn list_id() -> scrollable::Id {
    scrollable::Id::new("inbox-message-list")
}

pub(super) fn row_id(id: MessageId) -> container::Id {
    container::Id::new(id.to_string())
}

pub(super) fn reveal(id: MessageId) -> Task<UiMessage> {
    operate(RevealRow {
        list: list_id().into(),
        row: row_id(id).into(),
        viewport: None,
        target: None,
    })
}

struct RevealRow {
    list: Id,
    row: Id,
    viewport: Option<(Rectangle, f32)>,
    target: Option<operation_scroll::AbsoluteOffset>,
}

impl<Message: 'static> Operation<Message> for RevealRow {
    fn scrollable(
        &mut self,
        _: &mut dyn Scrollable,
        id: Option<&Id>,
        bounds: Rectangle,
        _: Rectangle,
        translation: Vector,
    ) {
        if id == Some(&self.list) {
            self.viewport = Some((bounds, translation.y));
        }
    }

    fn container(
        &mut self,
        id: Option<&Id>,
        row: Rectangle,
        children: &mut dyn FnMut(&mut dyn Operation<Message>),
    ) {
        if id != Some(&self.row) {
            children(self);
        } else if let Some((viewport, scroll_y)) = self.viewport {
            let top = row.y - viewport.y;
            let bottom = top + row.height;
            let y = if top < scroll_y || row.height > viewport.height {
                top
            } else if bottom > scroll_y + viewport.height {
                bottom - viewport.height
            } else {
                return;
            };
            self.target = Some(operation_scroll::AbsoluteOffset { x: 0.0, y });
        }
    }

    fn finish(&self) -> Outcome<Message> {
        match self.target {
            Some(offset) => Outcome::Chain(Box::new(operation_scroll::scroll_to(
                self.list.clone(),
                offset,
            ))),
            None => Outcome::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced::advanced::{layout, Layout};
    use iced::widget::{column, Space};
    use iced::{Element, Font, Pixels, Renderer, Size};

    #[test]
    fn reveals_an_offscreen_row_and_leaves_a_visible_row_in_place() {
        let id = MessageId::new();
        let list: Element<'_, UiMessage> = scrollable(column![
            Space::new(120, 90),
            container(Space::new(120, 30)).id(row_id(id)),
        ])
        .id(list_id())
        .height(50)
        .into();
        let renderer =
            Renderer::Secondary(iced_tiny_skia::Renderer::new(Font::DEFAULT, Pixels(16.0)));
        let widget = list.as_widget();
        let mut tree = iced::advanced::widget::Tree::new(widget);
        let node = widget.layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(Size::ZERO, Size::new(120.0, 50.0)),
        );
        let mut reveal = RevealRow {
            list: list_id().into(),
            row: row_id(id).into(),
            viewport: None,
            target: None,
        };

        widget.operate(&mut tree, Layout::new(&node), &renderer, &mut reveal);
        let Outcome::<()>::Chain(mut scroll) = reveal.finish() else {
            panic!("expected the message below the viewport to scroll into view");
        };
        widget.operate(&mut tree, Layout::new(&node), &renderer, scroll.as_mut());
        reveal.target = None;
        widget.operate(&mut tree, Layout::new(&node), &renderer, &mut reveal);
        assert_eq!(reveal.viewport.unwrap().1, 70.0);
        assert!(matches!(reveal.finish(), Outcome::<()>::None));
    }
}
