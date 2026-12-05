use super::{
    finish_mutation, management_header, nav_button, panel, search_style, App, Screen, UiMessage,
    COLD, LINE, LIST_BG, MUTED, SUCCESS,
};
use chrono::{Datelike, Days, Local, Months, NaiveDate, NaiveTime, TimeZone, Timelike, Utc};
use iced::widget::{
    button, checkbox, column, container, mouse_area, radio, row, scrollable, slider, text,
    text_input, Space,
};
use iced::{alignment, Color, Element, Length, Task};
use lizard_mail_backend::{MessageId, ThreadId, ThreadWaitRule, ThreadWorkStatus};

const DEFAULT_TIME_MINUTES: u16 = 9 * 60;
const LAST_MINUTE: u16 = 24 * 60 - 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Preset {
    OneDay,
    ThreeDays,
    NextWeek,
}

impl Preset {
    fn date(self, today: NaiveDate) -> Option<NaiveDate> {
        let days = match self {
            Self::OneDay => 1,
            Self::ThreeDays => 3,
            Self::NextWeek => 7 - today.weekday().num_days_from_monday(),
        };
        today.checked_add_days(Days::new(u64::from(days)))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Picker {
    Calendar,
    Time,
}

#[derive(Clone)]
pub(super) enum Event {
    Open(MessageId),
    Opened(MessageId, ThreadId, Result<Option<ThreadWaitRule>, String>),
    Reply(bool),
    Date(String),
    Time(String),
    PickTime(u16),
    UseTime,
    Preset(Preset),
    ShowPicker(Picker),
    ClosePicker,
    Month(bool),
    Day(NaiveDate),
    Pin(bool),
    KeepVisible(bool),
    Save,
    Cancel,
    Dismiss,
    ReturnNow,
    Saved(MessageId, Result<String, String>),
}

pub(super) struct Editor {
    message: MessageId,
    thread: ThreadId,
    existing: bool,
    on_reply: bool,
    date: String,
    time: String,
    month: NaiveDate,
    picker: Option<Picker>,
    pin: bool,
    keep_visible: bool,
    saving: bool,
    error: Option<String>,
}

fn first_of_month(date: NaiveDate) -> NaiveDate {
    date.with_day(1).expect("every month has a first day")
}

fn parse_date(input: &str) -> Result<NaiveDate, String> {
    NaiveDate::parse_from_str(input.trim(), "%Y/%m/%d")
        .map_err(|_| "Enter a date as YYYY/MM/DD.".into())
}

fn parse_time(input: &str) -> Result<NaiveTime, String> {
    NaiveTime::parse_from_str(input.trim(), "%H:%M")
        .map_err(|_| "Enter a local time as HH:MM.".to_owned())
}

fn format_time(minutes: u16) -> String {
    format!("{:02}:{:02}", minutes / 60, minutes % 60)
}

fn local_timestamp(date: NaiveDate, time: NaiveTime) -> Result<i64, String> {
    let timestamp = Local
        .from_local_datetime(&date.and_time(time))
        .single()
        .ok_or_else(|| "That local time is ambiguous or does not exist.".to_owned())?
        .timestamp();
    if timestamp <= Utc::now().timestamp() {
        return Err("Choose a date and time in the future.".into());
    }
    Ok(timestamp)
}

impl Editor {
    fn new(message: MessageId, thread: ThreadId, existing: Option<ThreadWaitRule>) -> Self {
        let date_time = existing
            .and_then(|rule| rule.until_at)
            .and_then(|timestamp| Local.timestamp_opt(timestamp, 0).single());
        Self {
            message,
            thread,
            existing: existing.is_some(),
            on_reply: existing.is_none_or(|rule| rule.on_reply),
            date: date_time
                .map(|time| time.format("%Y/%m/%d").to_string())
                .unwrap_or_default(),
            time: date_time.map_or_else(
                || format_time(DEFAULT_TIME_MINUTES),
                |time| time.format("%H:%M").to_string(),
            ),
            month: first_of_month(
                date_time.map_or_else(|| Local::now().date_naive(), |value| value.date_naive()),
            ),
            picker: None,
            pin: existing.is_some_and(|rule| rule.pin_on_return),
            keep_visible: existing.is_some_and(|rule| rule.keep_visible),
            saving: false,
            error: None,
        }
    }

    fn set_day(&mut self, day: NaiveDate) {
        self.date = day.format("%Y/%m/%d").to_string();
        self.month = first_of_month(day);
        self.picker = None;
    }

    fn time_minutes(&self) -> u16 {
        parse_time(&self.time).map_or(DEFAULT_TIME_MINUTES, |time| {
            (time.num_seconds_from_midnight() / 60) as u16
        })
    }

    fn rule(&self) -> Result<ThreadWaitRule, String> {
        let until_at = if self.date.trim().is_empty() {
            None
        } else {
            let time = parse_time(&self.time)?;
            Some(local_timestamp(parse_date(&self.date)?, time)?)
        };
        if !self.on_reply && until_at.is_none() {
            return Err("Choose a reply or enter a return date.".into());
        }
        Ok(ThreadWaitRule {
            on_reply: self.on_reply,
            until_at,
            pin_on_return: self.pin,
            keep_visible: self.pin && self.keep_visible,
        })
    }
}

fn ui(event: Event) -> UiMessage {
    UiMessage::Waiting(event)
}

pub(super) fn update(app: &mut App, event: Event) -> Task<UiMessage> {
    match event {
        Event::Open(message) => {
            if app.screen != Screen::Mail || app.active_tab != Some(message) {
                return Task::none();
            }
            let (Some(backend), Some(mail)) = (app.backend.clone(), app.loaded.get(&message))
            else {
                return Task::none();
            };
            if mail.needs_sender_review() {
                return Task::none();
            }
            let thread = mail.message.summary.thread_id;
            return Task::perform(
                async move {
                    backend
                        .threads()
                        .waiting_rule(thread)
                        .await
                        .map_err(|err| err.to_string())
                },
                move |result| ui(Event::Opened(message, thread, result)),
            );
        }
        Event::Opened(message, thread, result) => {
            if app.screen == Screen::Mail && app.active_tab == Some(message) {
                match result {
                    Ok(rule) => {
                        app.waiting_editor = Some(Editor::new(message, thread, rule));
                        app.screen = Screen::Waiting;
                    }
                    Err(error) => app.status = format!("Could not load the waiting rule. {error}"),
                }
            }
        }
        Event::Saved(message, result) => {
            if app.screen == Screen::Waiting
                && app
                    .waiting_editor
                    .as_ref()
                    .is_some_and(|editor| editor.message == message)
            {
                match result {
                    Ok(status) => {
                        app.waiting_editor = None;
                        app.screen = Screen::Mail;
                        if let Some(mail) = app.loaded.get_mut(&message) {
                            mail.message.summary.inbox_pinned_at = None;
                        }
                        return finish_mutation(app, Ok(status));
                    }
                    Err(error) => {
                        let editor = app
                            .waiting_editor
                            .as_mut()
                            .expect("waiting editor checked above");
                        editor.error = Some(error);
                        editor.saving = false;
                    }
                }
            } else if result.is_ok() {
                return Task::batch(super::reload_all_queues(app));
            }
        }
        event => {
            if app.screen != Screen::Waiting {
                return Task::none();
            }
            let Some(editor) = app.waiting_editor.as_mut().filter(|editor| !editor.saving) else {
                return Task::none();
            };
            editor.error = None;
            match event {
                Event::Reply(value) => editor.on_reply = value,
                Event::Date(value) => {
                    if let Ok(date) = parse_date(&value) {
                        editor.month = first_of_month(date);
                    }
                    editor.date = value;
                }
                Event::Time(value) => editor.time = value,
                Event::PickTime(minutes) => editor.time = format_time(minutes.min(LAST_MINUTE)),
                Event::UseTime => {
                    editor.time = format_time(editor.time_minutes());
                    editor.picker = None;
                }
                Event::Preset(preset) => {
                    if let Some(date) = preset.date(Local::now().date_naive()) {
                        editor.set_day(date);
                    }
                }
                Event::ShowPicker(picker) => editor.picker = Some(picker),
                Event::ClosePicker => editor.picker = None,
                Event::Month(forward) => {
                    let month = if forward {
                        editor.month.checked_add_months(Months::new(1))
                    } else {
                        editor.month.checked_sub_months(Months::new(1))
                    };
                    if let Some(month) = month {
                        editor.month = month;
                    }
                }
                Event::Day(day) => editor.set_day(day),
                Event::Pin(pin) => editor.pin = pin,
                Event::KeepVisible(keep) => editor.keep_visible = keep,
                Event::Dismiss if editor.picker.is_some() => editor.picker = None,
                Event::Cancel | Event::Dismiss => {
                    app.waiting_editor = None;
                    app.screen = Screen::Mail;
                }
                Event::Save | Event::ReturnNow => {
                    let Some(backend) = app.backend.clone() else {
                        return Task::none();
                    };
                    let rule = if matches!(event, Event::ReturnNow) {
                        None
                    } else {
                        match editor.rule() {
                            Ok(rule) => Some(rule),
                            Err(error) => {
                                editor.error = Some(error);
                                return Task::none();
                            }
                        }
                    };
                    editor.saving = true;
                    let (message, thread) = (editor.message, editor.thread);
                    return Task::perform(
                        async move {
                            let threads = backend.threads();
                            if let Some(rule) = rule {
                                threads
                                    .set_waiting_rule(message, rule)
                                    .await
                                    .map(|()| "Waiting rule saved".into())
                            } else {
                                threads
                                    .set_work_state(thread, ThreadWorkStatus::Active, None)
                                    .await
                                    .map(|_| "Returned conversation to inbox".into())
                            }
                            .map_err(|err| err.to_string())
                        },
                        move |result| ui(Event::Saved(message, result)),
                    );
                }
                Event::Open(_) | Event::Opened(..) | Event::Saved(..) => unreachable!(),
            }
        }
    }
    Task::none()
}

fn calendar(editor: &Editor) -> Element<'_, UiMessage> {
    let selected = parse_date(&editor.date).ok();
    let today = Local::now().date_naive();
    let header_button = |label, event| {
        button(text(label).size(14))
            .padding([5, 9])
            .style(nav_button(false, MUTED))
            .on_press(ui(event))
    };
    let header = row![
        header_button("‹", Event::Month(false)),
        text(editor.month.format("%B %Y").to_string())
            .size(14)
            .width(Length::Fill)
            .align_x(alignment::Horizontal::Center),
        header_button("›", Event::Month(true)),
        header_button("×", Event::ClosePicker),
    ]
    .align_y(alignment::Vertical::Center)
    .spacing(4);
    let weekdays = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"].into_iter().fold(
        row![].spacing(4),
        |days, day| {
            days.push(
                text(day)
                    .size(11)
                    .color(MUTED)
                    .width(Length::Fixed(34.0))
                    .align_x(alignment::Horizontal::Center),
            )
        },
    );
    let leading = i64::from(editor.month.weekday().num_days_from_monday());
    let mut content = column![header, weekdays].spacing(5);
    for week in 0..6 {
        if week > 0
            && editor
                .month
                .checked_add_days(Days::new((week * 7 - leading) as u64))
                .is_none_or(|start| start.month() != editor.month.month())
        {
            break;
        }
        let mut days = row![].spacing(4);
        for weekday in 0..7 {
            let offset = week * 7 + weekday - leading;
            let date = u64::try_from(offset)
                .ok()
                .and_then(|days| editor.month.checked_add_days(Days::new(days)))
                .filter(|date| date.month() == editor.month.month());
            days = if let Some(date) = date {
                days.push(
                    button(
                        text(date.day().to_string())
                            .size(12)
                            .width(Length::Fill)
                            .align_x(alignment::Horizontal::Center),
                    )
                    .width(Length::Fixed(34.0))
                    .padding([5, 0])
                    .style(nav_button(
                        Some(date) == selected,
                        if date == today { COLD } else { MUTED },
                    ))
                    .on_press_maybe((date >= today).then_some(ui(Event::Day(date)))),
                )
            } else {
                days.push(Space::with_width(Length::Fixed(34.0)))
            };
        }
        content = content.push(days);
    }
    container(content)
        .width(284)
        .padding(10)
        .style(panel(LIST_BG, LINE))
        .into()
}

fn time_picker(editor: &Editor) -> Element<'static, UiMessage> {
    let minutes = editor.time_minutes();
    let change_time = |label: String, selected: u16, enabled: bool| {
        button(text(label).size(12))
            .padding([4, 7])
            .style(nav_button(false, MUTED))
            .on_press_maybe(enabled.then_some(ui(Event::PickTime(selected))))
    };
    let landmarks = [0, 6 * 60, 12 * 60, 18 * 60, LAST_MINUTE]
        .into_iter()
        .enumerate()
        .fold(row![], |mut landmarks, (index, time)| {
            if index > 0 {
                landmarks = landmarks.push(Space::with_width(Length::Fill));
            }
            landmarks.push(change_time(format_time(time), time, true))
        });
    container(
        column![
            text(format_time(minutes))
                .size(22)
                .color(Color::WHITE)
                .width(Length::Fill)
                .align_x(alignment::Horizontal::Center),
            container(
                slider(0..=LAST_MINUTE, minutes, |value| ui(Event::PickTime(value))).height(24)
            )
            .padding([0, 15]),
            landmarks,
            row![
                change_time("-1 min".into(), minutes.saturating_sub(1), minutes > 0),
                change_time("+1 min".into(), minutes + 1, minutes < LAST_MINUTE),
                Space::with_width(Length::Fill),
                button(text("Use time").size(12))
                    .padding([5, 10])
                    .style(nav_button(true, COLD))
                    .on_press(ui(Event::UseTime)),
            ]
            .spacing(6)
            .align_y(alignment::Vertical::Center),
        ]
        .spacing(5),
    )
    .width(Length::Fill)
    .max_width(410)
    .padding(10)
    .style(panel(LIST_BG, LINE))
    .into()
}

pub(super) fn view(app: &App) -> Element<'_, UiMessage> {
    let Some(editor) = app.waiting_editor.as_ref() else {
        return super::empty_state("Waiting rule unavailable", "Return to the conversation.");
    };
    let date_input = mouse_area(
        text_input("YYYY/MM/DD", &editor.date)
            .on_input(|value| ui(Event::Date(value)))
            .on_submit(ui(Event::Save))
            .width(155)
            .padding(8)
            .style(search_style),
    )
    .on_release(ui(Event::ShowPicker(Picker::Calendar)));
    let time_input = mouse_area(
        text_input("HH:MM", &editor.time)
            .on_input(|value| ui(Event::Time(value)))
            .on_submit(ui(Event::Save))
            .width(78)
            .padding(8)
            .style(search_style),
    )
    .on_release(ui(Event::ShowPicker(Picker::Time)));
    let time_open = editor.picker == Some(Picker::Time);
    let time_toggle = button(text("Pick time").size(12))
        .padding([8, 9])
        .style(nav_button(time_open, COLD))
        .on_press(ui(if time_open {
            Event::ClosePicker
        } else {
            Event::ShowPicker(Picker::Time)
        }));
    let preset = |label, value| {
        button(text(label).size(12))
            .padding([8, 10])
            .style(nav_button(false, COLD))
            .on_press(ui(Event::Preset(value)))
    };
    let mut content = column![
        text("Return when").size(15).color(Color::WHITE),
        checkbox("A reply arrives", editor.on_reply)
            .on_toggle(|value| ui(Event::Reply(value)))
            .size(16)
            .text_size(13),
        text(if editor.on_reply {
            "Or at a date and time"
        } else {
            "At a date and time"
        })
        .size(12)
        .color(MUTED),
        row![
            date_input,
            row![time_input, time_toggle]
                .spacing(3)
                .align_y(alignment::Vertical::Center),
            text("Local time").size(11).color(MUTED)
        ]
        .spacing(8)
        .align_y(alignment::Vertical::Center),
    ]
    .spacing(10);
    content = match editor.picker {
        Some(Picker::Calendar) => content.push(calendar(editor)),
        Some(Picker::Time) => content.push(time_picker(editor)),
        None => content,
    };
    content = content.push(
        row![
            preset("1 day", Preset::OneDay),
            preset("3 days", Preset::ThreeDays),
            preset("Next week", Preset::NextWeek),
        ]
        .spacing(6),
    );
    if editor.on_reply && !editor.date.trim().is_empty() {
        content = content.push(text("Whichever comes first").size(12).color(MUTED));
    }
    content = content
        .push(text("On return").size(15).color(Color::WHITE))
        .push(
            radio("Restore mail to inbox", false, Some(editor.pin), |value| {
                ui(Event::Pin(value))
            })
            .size(16)
            .text_size(13),
        )
        .push(
            radio(
                "Pin mail to top of inbox until handled",
                true,
                Some(editor.pin),
                |value| ui(Event::Pin(value)),
            )
            .size(16)
            .text_size(13),
        );
    if editor.pin {
        content = content.push(
            checkbox("Keep in inbox until pinned", editor.keep_visible)
                .on_toggle(|value| ui(Event::KeepVisible(value)))
                .size(16)
                .text_size(13),
        );
    }
    if let Some(error) = &editor.error {
        content = content.push(text(error).size(12).color(super::DANGER));
    }
    let can_save = !editor.saving && (editor.on_reply || !editor.date.trim().is_empty());
    let mut actions = row![button(text("Cancel").size(12))
        .padding([8, 12])
        .style(nav_button(false, MUTED))
        .on_press_maybe((!editor.saving).then_some(ui(Event::Cancel))),]
    .spacing(8);
    if editor.existing {
        actions = actions.push(
            button(text("Return now").size(12))
                .padding([8, 12])
                .style(nav_button(false, COLD))
                .on_press_maybe((!editor.saving).then_some(ui(Event::ReturnNow))),
        );
    }
    actions = actions.push(Space::with_width(Length::Fill)).push(
        button(text(if editor.saving { "Saving…" } else { "Save" }).size(12))
            .padding([8, 12])
            .style(nav_button(true, SUCCESS))
            .on_press_maybe(can_save.then_some(ui(Event::Save))),
    );
    column![
        management_header("Waiting", "Choose when this conversation should come back."),
        scrollable(
            container(content.push(actions))
                .padding(24)
                .width(Length::Fill)
                .max_width(560)
        )
        .height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waiting_presets_use_calendar_days_and_the_following_monday() {
        let friday = NaiveDate::from_ymd_opt(2026, 12, 4).unwrap();
        let sunday = NaiveDate::from_ymd_opt(2026, 12, 6).unwrap();
        let monday = NaiveDate::from_ymd_opt(2026, 12, 7).unwrap();
        assert_eq!(Preset::OneDay.date(friday), friday.succ_opt());
        assert_eq!(Preset::ThreeDays.date(friday), Some(monday));
        assert_eq!(Preset::NextWeek.date(friday), Some(monday));
        assert_eq!(Preset::NextWeek.date(sunday), Some(monday));
        assert_eq!(
            Preset::NextWeek.date(monday),
            NaiveDate::from_ymd_opt(2026, 12, 14)
        );
    }

    #[test]
    fn waiting_defaults_to_an_unpinned_reply_and_requires_a_trigger() {
        let mut editor = Editor::new(MessageId::new(), ThreadId::new(), None);
        assert_eq!(
            editor.rule().unwrap(),
            ThreadWaitRule {
                on_reply: true,
                until_at: None,
                pin_on_return: false,
                keep_visible: false,
            }
        );
        editor.on_reply = false;
        assert!(editor.rule().is_err());
        editor.date = "2000/04/05".into();
        assert!(editor.rule().is_err());
        editor.set_day(Local::now().date_naive().succ_opt().unwrap());
        editor.keep_visible = true;
        assert!(!editor.rule().unwrap().keep_visible);
        editor.pin = true;
        assert!(editor.rule().unwrap().keep_visible);
    }
}
