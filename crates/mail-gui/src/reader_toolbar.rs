use super::{
    blue_sender_actions, delayed_tooltip, format_local_datetime, message_move, reader_menu,
    safe_single_line, shorten, waiting, App, LoadedMail, Queue, ReaderTaskEditor, UiMessage, INK,
    PAPER,
};
use iced::widget::{button, column, container, horizontal_rule, row, text, text_input, Space};
use iced::{alignment, border, color, font, Color, Element, Font, Length, Pixels};
use lizard_mail_backend::http_api::MailClient as Backend;
use lizard_mail_backend::{
    InboxClass, MessageId, ReplyAudience, ThreadWorkStatus, UserTag, WarmRoute, WorkflowView,
};

pub(super) const REGULAR: Font = Font::with_name("Noto Sans");
pub(super) const SEMIBOLD: Font = Font {
    weight: font::Weight::Semibold,
    ..REGULAR
};
pub(super) const SECONDARY_TEXT: Color = color!(0x454A50);
pub(super) const CONTROL_HEIGHT: f32 = 32.0;
const WORKFLOW_BG: Color = color!(0xEEEAE4);
const TAG_BG: Color = color!(0xEAE5DE);
const PRIMARY_GREEN: Color = color!(0x35734A);
pub(super) const PRIMARY_BLUE: Color = color!(0x145EB2);

#[derive(Clone, Default)]
pub(super) struct Metadata {
    pub(super) workflow: Option<WorkflowView>,
    pub(super) tags: Vec<UserTag>,
}

pub(super) async fn load(backend: Backend, id: MessageId) -> Result<Metadata, String> {
    let (workflow, tags) = backend
        .reader_metadata(id)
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
            if disabled { SECONDARY_TEXT } else { INK },
            Color::TRANSPARENT,
        ),
        Style::Outline => (
            if hover {
                reader_menu::CONTROL_HOVER
            } else {
                PAPER
            },
            if disabled { SECONDARY_TEXT } else { INK },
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
        Style::Filled(_) => (TAG_BG, SECONDARY_TEXT, Color::TRANSPARENT),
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
    control(control_label(label), help, style, message.into())
}

fn control_label(label: &'static str) -> iced::widget::Text<'static> {
    text(label)
        .font(SEMIBOLD)
        .size(14)
        .line_height(Pixels(20.0))
        .wrapping(text::Wrapping::None)
}

fn control(
    content: impl Into<Element<'static, UiMessage>>,
    help: &'static str,
    style: Style,
    message: Option<UiMessage>,
) -> Element<'static, UiMessage> {
    delayed_tooltip::help(
        button(container(content).center_y(CONTROL_HEIGHT))
            .padding([0, 10])
            .style(move |_, status| button_style(style, status))
            .on_press_maybe(message),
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
    split_styled(
        id,
        label,
        help,
        Style::Quiet,
        message,
        more,
        align_right,
    )
}

fn split_styled(
    id: MessageId,
    label: &'static str,
    help: &'static str,
    style: Style,
    message: UiMessage,
    more: Vec<reader_menu::Item>,
    align_right: bool,
) -> Element<'static, UiMessage> {
    container(
        row![
            action(label, help, style, message),
            reader_menu::arrow(id, more, align_right),
        ]
        .align_y(alignment::Vertical::Center),
    )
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

fn rescue(mail: &LoadedMail) -> Element<'static, UiMessage> {
    let summary = &mail.message.summary;
    let Some(domain) = summary
        .from_address
        .as_deref()
        .and_then(|address| address.rsplit_once('@').map(|(_, domain)| domain))
        .filter(|domain| !domain.is_empty())
    else {
        return action(
            "Rescue",
            "Rescue this message from Spam and train the local spam filter.",
            Style::Filled(PRIMARY_GREEN),
            UiMessage::RescueSpam(summary.id),
        );
    };
    split_styled(
        summary.id,
        "Rescue",
        "Rescue only this message from Spam and train the local spam filter.",
        Style::Filled(PRIMARY_GREEN),
        UiMessage::RescueSpam(summary.id),
        vec![reader_menu::Item(
            format!("Rescue all from {domain}"),
            UiMessage::ApplySpamRescue(super::SpamRescueTarget::Domain(domain.to_owned())),
        )],
        false,
    )
}

pub(super) fn reply(id: MessageId) -> Element<'static, UiMessage> {
    split(
        id,
        "Reply",
        "Start a reply and review its recipient. Reply-To can differ from the sender’s address.",
        UiMessage::Reply(id, ReplyAudience::Sender),
        vec![
            reader_menu::Item("Reply all".into(), UiMessage::Reply(id, ReplyAudience::All)),
            reader_menu::Item("Forward".into(), UiMessage::Forward(id)),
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
            vec![reader_menu::Item(
                "Report spam".into(),
                UiMessage::ReportSpam(id),
            )],
            true,
        )
    }
}

pub(super) fn date(
    mail: &LoadedMail,
    collapsed: bool,
    can_write: bool,
) -> Element<'static, UiMessage> {
    let summary = &mail.message.summary;
    let mut details = column![text(format_local_datetime(
        summary.received_at,
        "%a, %b %-d, %Y · %-I:%M %p",
    ))
    .font(REGULAR)
    .size(12)
    .line_height(Pixels(18.0))
    .color(SECONDARY_TEXT)]
    .spacing(6)
    .align_x(alignment::Horizontal::Right);
    if collapsed {
        details = details.push(control(
            reader_menu::chevron().size(20).line_height(Pixels(24.0)),
            "Show mail controls",
            Style::Outline,
            Some(UiMessage::ShowReaderControls(summary.id, true)),
        ));
    } else if can_write && !mail.needs_sender_review() && summary.inbox_class != InboxClass::Spam {
        let calendar = container(column![
            Space::new(0, 4),
            horizontal_rule(1).style(super::rule_style(INK)),
        ])
        .width(14)
        .height(13)
        .style(|_| container::Style {
            border: border::rounded(2).width(1).color(INK),
            ..container::Style::default()
        });
        details = details.push(delayed_tooltip::help(
            button(
                container(
                    row![calendar, control_label("Calendar")]
                        .spacing(6)
                        .align_y(alignment::Vertical::Center),
                )
                .center_y(28),
            )
            .padding([0, 8])
            .style(|_, status| button_style(Style::Outline, status))
            .on_press(UiMessage::CalendarEventFromMessage(summary.id)),
            "Draft a calendar event from this email. Requires a writable calendar.",
        ));
    }
    details.into()
}

pub(super) fn commands(mail: &LoadedMail, can_write: bool) -> Element<'static, UiMessage> {
    let summary = &mail.message.summary;
    let spam = summary.inbox_class == InboxClass::Spam;
    let mut actions = row![].spacing(8).align_y(alignment::Vertical::Center);
    if can_write && !spam {
        if !mail.needs_sender_review() {
            actions = actions.push(reply(summary.id));
        }
        actions = actions.push(control(
            row![control_label("Move"), reader_menu::chevron()]
                .spacing(7)
                .align_y(alignment::Vertical::Center),
            "Choose a folder for this message.",
            Style::Quiet,
            Some(UiMessage::Move(message_move::Event::Open(summary.id))),
        ));
    }
    actions = actions.push(Space::with_width(Length::Fill)).push(action(
        "Security",
        "See signatures, security findings, and the raw message.",
        Style::Quiet,
        UiMessage::OpenSecurityEvidence(summary.id),
    ));
    if can_write {
        actions = actions.push(trash(mail));
    }
    actions.into()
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
    let (accent, tint) = match queue {
        Some(Queue::Action) => (color!(0xC22C36), color!(0xF6DCD5)),
        Some(Queue::Cold) => (color!(0x1369C5), color!(0xDAE8F8)),
        Some(Queue::Spam) => (color!(0x6437A2), color!(0xE8DBF3)),
        Some(Queue::Done) => (color!(0x2A6B49), color!(0xD9EADF)),
        _ => (color!(0xA35413), color!(0xF5E4D1)),
    };
    let dot = container(Space::new(8, 8))
        .style(move |_| container::background(accent).border(border::rounded(4)));
    let badge = container(
        row![dot, control_label(label).color(INK)]
            .spacing(7)
            .align_y(alignment::Vertical::Center),
    )
    .padding([4, 9])
    .style(move |_| container::Style {
        background: Some(tint.into()),
        border: border::rounded(6),
        ..container::Style::default()
    });
    let group = row![
        control_label("Workflow").color(INK),
        badge,
        container(Space::new(1, 20)).style(|_| container::background(reader_menu::CONTROL_BORDER)),
    ]
    .spacing(9)
    .align_y(alignment::Vertical::Center);
    if !app.can_write() {
        return container(group)
            .padding([6, 9])
            .width(Length::Fill)
            .style(|_| container::background(WORKFLOW_BG).border(border::rounded(7)))
            .into();
    }
    let mut controls = row![group].spacing(7).align_y(alignment::Vertical::Center);
    if queue == Some(Queue::Spam) {
        controls = controls.push(rescue(mail));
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
        controls = controls.push(action(
            "To Do",
            "Add a one-line task linked to this email.",
            Style::Outline,
            UiMessage::OpenReaderTask(summary.id),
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
        .padding([6, 9])
        .width(Length::Fill)
        .style(|_| container::Style {
            background: Some(WORKFLOW_BG.into()),
            border: border::rounded(7),
            ..container::Style::default()
        })
        .into()
}

pub(super) fn task_form(editor: &ReaderTaskEditor) -> Element<'_, UiMessage> {
    let submit = (!editor.saving && !editor.description.trim().is_empty())
        .then_some(UiMessage::SaveTask(editor.message_id));
    container(
        column![
            control_label("Task description").color(INK),
            row![
                text_input("Describe your next action", &editor.description)
                    .id(editor.input_id.clone())
                    .on_input_maybe((!editor.saving).then_some(UiMessage::ReaderTaskChanged))
                    .on_submit_maybe(submit.clone())
                    .padding([7, 9])
                    .size(14)
                    .font(REGULAR)
                    .style(|_, status| text_input::Style {
                        background: Color::WHITE.into(),
                        border: border::rounded(5).width(1).color(match status {
                            text_input::Status::Focused => PRIMARY_BLUE,
                            _ => reader_menu::CONTROL_BORDER,
                        }),
                        icon: INK,
                        placeholder: SECONDARY_TEXT,
                        value: INK,
                        selection: color!(0xDAE8F8),
                    }),
                action(
                    "Cancel",
                    "Close the task form.",
                    Style::Quiet,
                    (!editor.saving).then_some(UiMessage::CancelReaderTask),
                ),
                action(
                    if editor.saving {
                        "Saving…"
                    } else {
                        "Add task"
                    },
                    "Save this task to your To-do list.",
                    Style::Filled(PRIMARY_GREEN),
                    submit,
                ),
            ]
            .spacing(6)
            .align_y(alignment::Vertical::Center),
        ]
        .spacing(5),
    )
    .padding([8, 9])
    .width(Length::Fill)
    .style(|_| container::background(WORKFLOW_BG).border(border::rounded(7)))
    .into()
}

pub(super) fn tags(mail: &LoadedMail) -> Element<'_, UiMessage> {
    let mut tags = row![control_label("Tags").color(SECONDARY_TEXT)]
        .spacing(8)
        .align_y(alignment::Vertical::Center);
    for tag in &mail.toolbar.tags {
        tags = tags.push(
            container(
                text(shorten(&safe_single_line(&tag.name), 30))
                    .font(SEMIBOLD)
                    .size(13)
                    .line_height(Pixels(18.0))
                    .shaping(text::Shaping::Advanced)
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
    tags.push(control(
        text("+").font(SEMIBOLD).size(20).height(24).center(),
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
