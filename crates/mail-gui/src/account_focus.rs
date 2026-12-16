use super::UiMessage;
use iced::advanced::widget::{
    operate,
    operation::{self, focusable::Count, scrollable, Focusable, Operation, Outcome, Scrollable},
    Id,
};
use iced::{Rectangle, Task, Vector};

const SCROLL_ID: &str = "account-editor-scroll";

pub(super) fn scroll_id() -> iced::widget::scrollable::Id {
    iced::widget::scrollable::Id::new(SCROLL_ID)
}

pub(super) fn control_id(name: impl Into<String>) -> Id {
    Id::new(format!("account-editor-control-{}", name.into()))
}

pub(super) fn count(reverse: bool) -> Task<UiMessage> {
    operate(operation::focusable::count())
        .map(move |count| UiMessage::AccountFocusCounted { reverse, count })
}

pub(super) fn focus_and_reveal(count: Count, reverse: bool) -> Task<UiMessage> {
    if count.total == 0 {
        return Task::none();
    }
    let target = target_index(count, reverse);
    operate(operation::then(FocusIndex { target, current: 0 }, |_| {
        RevealFocused::new()
    }))
}

fn target_index(count: Count, reverse: bool) -> usize {
    match (count.focused, reverse) {
        (Some(focused), false) => (focused + 1) % count.total,
        (Some(focused), true) => (focused + count.total - 1) % count.total,
        (None, false) => 0,
        (None, true) => count.total - 1,
    }
}

struct FocusIndex {
    target: usize,
    current: usize,
}

impl Operation<()> for FocusIndex {
    fn focusable(&mut self, state: &mut dyn Focusable, _: Option<&Id>) {
        if self.current == self.target {
            state.focus();
        } else {
            state.unfocus();
        }
        self.current += 1;
    }

    fn container(
        &mut self,
        _: Option<&Id>,
        _: Rectangle,
        children: &mut dyn FnMut(&mut dyn Operation<()>),
    ) {
        children(self);
    }

    fn finish(&self) -> Outcome<()> {
        Outcome::Some(())
    }
}

struct RevealFocused {
    scroll: Option<(Id, Rectangle, f32)>,
    current_control: Option<Rectangle>,
    focused_control: Option<Rectangle>,
}

impl RevealFocused {
    fn new() -> Self {
        Self {
            scroll: None,
            current_control: None,
            focused_control: None,
        }
    }
}

impl<Message: 'static> Operation<Message> for RevealFocused {
    fn focusable(&mut self, state: &mut dyn Focusable, _: Option<&Id>) {
        if state.is_focused() {
            self.focused_control = self.current_control;
        }
    }

    fn scrollable(
        &mut self,
        _: &mut dyn Scrollable,
        id: Option<&Id>,
        bounds: Rectangle,
        _: Rectangle,
        translation: Vector,
    ) {
        if id.is_some_and(|id| id == &Id::new(SCROLL_ID)) {
            self.scroll = Some((id.unwrap().clone(), bounds, translation.y));
        }
    }

    fn container(
        &mut self,
        id: Option<&Id>,
        bounds: Rectangle,
        children: &mut dyn FnMut(&mut dyn Operation<Message>),
    ) {
        let parent = self.current_control;
        if id.is_some_and(|id| id != &Id::new(SCROLL_ID)) {
            self.current_control = Some(bounds);
        }
        children(self);
        self.current_control = parent;
    }

    fn finish(&self) -> Outcome<Message> {
        let Some((scroll, viewport, scroll_y)) = &self.scroll else {
            return Outcome::None;
        };
        let Some(control) = self.focused_control else {
            return Outcome::None;
        };
        let top = control.y - viewport.y;
        let bottom = top + control.height;
        let y = if top < *scroll_y || control.height > viewport.height {
            top
        } else if bottom > *scroll_y + viewport.height {
            bottom - viewport.height
        } else {
            return Outcome::None;
        };
        Outcome::Chain(Box::new(scrollable::scroll_to(
            scroll.clone(),
            scrollable::AbsoluteOffset { x: 0.0, y },
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_wraps_in_both_directions() {
        assert_eq!(
            target_index(
                Count {
                    total: 4,
                    focused: Some(3),
                },
                false,
            ),
            0
        );
        assert_eq!(
            target_index(
                Count {
                    total: 4,
                    focused: Some(0),
                },
                true,
            ),
            3
        );
    }

    #[test]
    fn tab_enters_the_form_from_either_end() {
        assert_eq!(
            target_index(
                Count {
                    total: 4,
                    focused: None,
                },
                false,
            ),
            0
        );
        assert_eq!(
            target_index(
                Count {
                    total: 4,
                    focused: None,
                },
                true,
            ),
            3
        );
    }
}
