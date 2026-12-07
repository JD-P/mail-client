use super::{
    blue_sender_actions, delayed_tooltip, format_local_datetime, message_move, reader_menu,
    safe_single_line, shorten, waiting, App, LoadedMail, Queue, UiMessage, FYI, INK, PAPER,
};
use iced::widget::{button, column, container, horizontal_rule, row, text, Space};
use iced::{alignment, border, Color, Element, Length};
use lizard_mail_backend::{
    Backend, InboxClass, MessageId, ReplyAudience, ThreadWorkStatus, UserTag, WarmRoute,
    WorkflowView,
};

const QUIET_TEXT: Color = Color::from_rgb(0.36, 0.37, 0.40);
const WORKFLOW_BG: Color = Color::from_rgb(0.93, 0.92, 0.89);
const TAG_BG: Color = Color::from_rgb(0.92, 0.91, 0.88);
const PRIMARY_GREEN: Color = Color::from_rgb(0.15, 0.40, 0.29);
pub(super) const PRIMARY_BLUE: Color = Color::from_rgb(0.13, 0.36, 0.68);

#[derive(Clone, Default)]
pub(super) struct Metadata {
    pub(super) workflow: Option<WorkflowView>,
    pub(super) tags: Vec<UserTag>,
}

pub(super) async fn load(backend: Backend, id: MessageId) -> Result<Metadata, String> {
    let workflow = backend
        .messages()
        .workflow_for_message(id)
        .await
        .map_err(|error| error.to_string())?;
    let tags = backend
        .tags()
        .for_message(id)
        .await
        .map_err(|error| error.to_string())?;
    Ok(Metadata { workflow, tags })
}

#[derive(Clone, Copy)]
pub(super) enum Style {
    Quiet,
    Outline,
    Filled(Color),
}

fn button_style(style: Style, status: button::Status) -> button::Style {
    let disabled = status == button::Status::Disabled;
    let hover = matches!(status, button::Status::Hovered | button::Status::Pressed);
    let (background, text_color, line) = match style {
        Style::Quiet => (
            if hover {
                reader_menu::CONTROL_HOVER
            } else {
                Color::TRANSPARENT
            },
            if disabled { QUIET_TEXT } else { INK },
            Color::TRANSPARENT,
        ),
        Style::Outline => (
            if hover {
                reader_menu::CONTROL_HOVER
            } else {
                PAPER
            },
            if disabled { QUIET_TEXT } else { INK },
            reader_menu::CONTROL_BORDER,
        ),
        Style::Filled(color) if !disabled => (
            if hover {
                Color::from_rgb(color.r * 0.86, color.g * 0.86, color.b * 0.86)
            } else {
                color
            },
            Color::WHITE,
            Color::TRANSPARENT,
        ),
        Style::Filled(_) => (TAG_BG, QUIET_TEXT, Color::TRANSPARENT),
    };
    button::Style {
        background: Some(background.into()),
        text_color,
        border: border::rounded(5).width(1).color(line),
        ..button::Style::default()
    }
}

pub(super) fn action(
    label: &'static str,
    help: &'static str,
    style: Style,
    message: impl Into<Option<UiMessage>>,
) -> Element<'static, UiMessage> {
    delayed_tooltip::help(
        button(text(label).size(12).wrapping(text::Wrapping::None))
            .height(30)
            .padding([4, 9])
            .style(move |_, status| button_style(style, status))
            .on_press_maybe(message.into()),
        help,
    )
}

fn split(
    id: MessageId,
    label: &'static str,
    help: &'static str,
    message: UiMessage,
    more: Vec<reader_menu::Item>,
    align_right: bool,
) -> Element<'static, UiMessage> {
    container(row![
        action(label, help, Style::Quiet, message),
        reader_menu::arrow(id, more, align_right),
    ])
    .padding(1)
    .style(|_| container::Style {
        background: Some(PAPER.into()),
        border: border::rounded(5)
            .width(1)
            .color(reader_menu::CONTROL_BORDER),
        ..container::Style::default()
    })
    .into()
}

pub(super) fn reply(id: MessageId) -> Element<'static, UiMessage> {
    split(
        id,
        "Reply",
        "Start a reply and review its recipient. Reply-To can differ from the sender’s address.",
        UiMessage::Reply(id, ReplyAudience::Sender),
        vec![
            reader_menu::Item("Reply all", UiMessage::Reply(id, ReplyAudience::All)),
            reader_menu::Item("Forward", UiMessage::Forward(id)),
        ],
        false,
    )
}

fn trash(mail: &LoadedMail) -> Element<'static, UiMessage> {
    let id = mail.message.summary.id;
    let help = if mail.message.instances.is_empty() {
        "Permanently delete this local-only message."
    } else {
        "Move this message’s server copies to Trash."
    };
    let message = UiMessage::TrashMessage(id);
    if mail.message.summary.inbox_class == InboxClass::Spam {
        action("Trash", help, Style::Outline, message)
    } else {
        split(
            id,
            "Trash",
            help,
            message,
            vec![reader_menu::Item("Report spam", UiMessage::ReportSpam(id))],
            true,
        )
    }
}

pub(super) fn date(mail: &LoadedMail) -> Element<'static, UiMessage> {
    let summary = &mail.message.summary;
    let mut details = column![text(format_local_datetime(
        summary.received_at,
        "%a, %b %-d, %Y · %-I:%M %p",
    ))
    .size(11)
    .color(QUIET_TEXT)]
    .spacing(6)
    .align_x(alignment::Horizontal::Right);
    if !mail.needs_sender_review() && summary.inbox_class != InboxClass::Spam {
        let calendar = container(column![
            Space::new(0, 3),
            horizontal_rule(1).style(super::rule_style(INK)),
        ])
        .width(12)
        .height(11)
        .style(|_| container::Style {
            border: border::rounded(2).width(1).color(INK),
            ..container::Style::default()
        });
        details = details.push(delayed_tooltip::help(
            button(
                row![calendar, text("Calendar").size(12)]
                    .spacing(5)
                    .align_y(alignment::Vertical::Center),
            )
            .padding([5, 8])
            .style(|_, status| button_style(Style::Outline, status))
            .on_press(UiMessage::CalendarEventFromMessage(summary.id)),
            "Draft a calendar event from this email. Requires a writable calendar.",
        ));
    }
    details.into()
}

pub(super) fn commands(mail: &LoadedMail) -> Element<'static, UiMessage> {
    let summary = &mail.message.summary;
    let spam = summary.inbox_class == InboxClass::Spam;
    let mut actions = row![].spacing(6).align_y(alignment::Vertical::Center);
    if !spam {
        if !mail.needs_sender_review() {
            actions = actions.push(reply(summary.id));
        }
        actions = actions.push(action(
            "Move ▾",
            "Choose a folder for this message.",
            Style::Quiet,
            UiMessage::Move(message_move::Event::Open(summary.id)),
        ));
    }
    actions
        .push(Space::with_width(Length::Fill))
        .push(action(
            "Security",
            "See signatures, security findings, and the raw message.",
            Style::Quiet,
            UiMessage::OpenSecurityEvidence(summary.id),
        ))
        .push(trash(mail))
        .into()
}

pub(super) fn workflow(app: &App, mail: &LoadedMail, blocked: bool) -> Element<'static, UiMessage> {
    let summary = &mail.message.summary;
    let queue = match (summary.inbox_class, mail.toolbar.workflow) {
        (InboxClass::Spam, _) => Some(Queue::Spam),
        (_, Some(WorkflowView::Done)) => Some(Queue::Done),
        (_, Some(WorkflowView::Waiting | WorkflowView::Snoozed | WorkflowView::Deferred)) => {
            Some(Queue::Waiting)
        }
        (_, Some(WorkflowView::WarmAction)) => Some(Queue::Action),
        (_, Some(WorkflowView::WarmFyi)) => Some(Queue::Fyi),
        (_, Some(WorkflowView::ColdReview)) => Some(Queue::Cold),
        (InboxClass::Cold, _) if mail.needs_sender_review() => Some(Queue::Cold),
        (InboxClass::Cold, _) if mail.actionable_once => Some(Queue::Action),
        _ => None,
    };
    let label = queue.map_or("Warm", Queue::label);
    let accent = queue.map_or(FYI, Queue::accent);
    let badge = container(
        row![
            text("●").size(9).color(accent),
            text(label).size(12).color(INK)
        ]
        .spacing(5)
        .align_y(alignment::Vertical::Center),
    )
    .padding([4, 7])
    .style(move |_| container::Style {
        background: Some(Color::from_rgba(accent.r, accent.g, accent.b, 0.16).into()),
        border: border::rounded(5),
        ..container::Style::default()
    });
    let mut controls = row![
        row![text("Workflow").size(11).color(QUIET_TEXT), badge]
            .spacing(7)
            .align_y(alignment::Vertical::Center),
        container(Space::new(1, 17)).style(|_| container::background(reader_menu::CONTROL_BORDER)),
    ]
    .spacing(6)
    .align_y(alignment::Vertical::Center);
    if queue == Some(Queue::Spam) {
        controls = controls.push(action(
            "Rescue",
            "Rescue this message or all Spam from its sender’s domain.",
            Style::Filled(PRIMARY_GREEN),
            UiMessage::RescueSpam(summary.id),
        ));
    } else if mail.needs_sender_review() {
        controls = controls.extend(blue_sender_actions(
            app,
            &mail.message,
            blocked,
            queue == Some(Queue::Done),
        ));
    } else {
        if queue == Some(Queue::Done) {
            controls = controls.push(action(
                "Return active",
                "Reopen this conversation in its active queue.",
                Style::Filled(PRIMARY_GREEN),
                UiMessage::SetWork(summary.thread_id, ThreadWorkStatus::Active),
            ));
        } else {
            controls = controls.push(action(
                "Done",
                "Complete this conversation and open the next message. Press d while reading.",
                Style::Filled(PRIMARY_GREEN),
                UiMessage::SetWork(summary.thread_id, ThreadWorkStatus::Done),
            ));
        }
        controls = controls.push(action(
            "Waiting",
            "Set or edit how this conversation returns after a reply or a selected time.",
            Style::Quiet,
            UiMessage::Waiting(waiting::Event::Open(summary.id)),
        ));
        match queue {
            Some(Queue::Action) => {
                controls = controls.push(action(
                    "Move to FYI",
                    "Move this conversation to FYI for reference.",
                    Style::Quiet,
                    UiMessage::RouteThread(summary.thread_id, WarmRoute::Fyi),
                ))
            }
            Some(Queue::Fyi) => {
                controls = controls.push(action(
                    "Move to Action",
                    "Move this conversation to Action for follow-up.",
                    Style::Quiet,
                    UiMessage::RouteThread(summary.thread_id, WarmRoute::Action),
                ))
            }
            Some(Queue::Waiting) => {
                controls = controls.push(action(
                    "Return active",
                    "Return this conversation to its active queue now.",
                    Style::Quiet,
                    UiMessage::SetWork(summary.thread_id, ThreadWorkStatus::Active),
                ))
            }
            _ => {}
        }
        if summary.inbox_pinned_at.is_some() {
            controls = controls.push(action(
                "Unpin",
                "Return this conversation to its usual position in the inbox.",
                Style::Quiet,
                UiMessage::UnpinThread(summary.thread_id),
            ));
        }
    }
    container(controls.wrap())
        .padding([5, 7])
        .width(Length::Fill)
        .style(|_| container::Style {
            background: Some(WORKFLOW_BG.into()),
            border: border::rounded(6),
            ..container::Style::default()
        })
        .into()
}

pub(super) fn tags(mail: &LoadedMail) -> Element<'_, UiMessage> {
    let mut tags = row![text("Tags").size(11).color(QUIET_TEXT)]
        .spacing(6)
        .align_y(alignment::Vertical::Center);
    for tag in &mail.toolbar.tags {
        tags = tags.push(
            container(
                text(shorten(&safe_single_line(&tag.name), 30))
                    .size(11)
                    .color(INK),
            )
            .padding([4, 7])
            .style(|_| container::Style {
                background: Some(TAG_BG.into()),
                border: border::rounded(5),
                ..container::Style::default()
            }),
        );
    }
    let can_tag = !mail.message.instances.is_empty();
    tags.push(action(
        "+",
        if can_tag {
            "Add, remove, or create tags for this message."
        } else {
            "Tags require a message stored in a mail account."
        },
        Style::Outline,
        can_tag.then_some(UiMessage::OpenMessageTags(mail.message.summary.id)),
    ))
    .wrap()
    .into()
}
