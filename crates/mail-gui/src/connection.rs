use super::{
    compact_path, management_header, nav_button, search_style, App, Screen, UiMessage, COLD,
    DANGER, LINE, LIST_BG, MUTED, SUCCESS,
};
use iced::widget::{button, column, container, row, scrollable, text, text_input, Space};
use iced::{Color, Element, Length, Task};
use lizard_mail_backend::http_api::{
    pair_profile_from_invite, profile_connection, ProfileConnection,
};
use std::path::PathBuf;
use zeroize::Zeroizing;

pub(super) struct Editor {
    previous: Screen,
    existing: Option<ProfileConnection>,
    url: String,
    invite: Zeroizing<String>,
    label: String,
    error: Option<String>,
    pairing: bool,
}

#[derive(Clone)]
pub(super) enum Event {
    Open,
    Loaded(Result<Option<ProfileConnection>, String>),
    Url(String),
    Invite(String),
    Label(String),
    Pair,
    Paired(Result<(), String>),
    Retry,
    Browse,
    ProfileChosen(Option<PathBuf>),
    Close,
}

pub(super) fn open(app: &mut App, error: Option<String>) -> Task<UiMessage> {
    if app.account_saving
        || app
            .composer
            .as_ref()
            .is_some_and(|draft| draft.busy || draft.dirty)
    {
        app.status = "Finish sign-in or save your draft before changing profiles".into();
        return Task::none();
    }
    if app.connection.is_some() || (app.backend.is_none() && app.loading_list) {
        return Task::none();
    }
    app.connection = Some(Editor {
        previous: app.screen,
        existing: None,
        url: String::new(),
        invite: Zeroizing::new(String::new()),
        label: "Lizard Mail".into(),
        error,
        pairing: false,
    });
    app.screen = Screen::Connection;
    let profile = app.profile.clone();
    Task::perform(
        async move {
            tokio::task::spawn_blocking(move || profile_connection(&profile))
                .await
                .map_err(|error| error.to_string())?
                .map_err(|error| error.to_string())
        },
        |result| UiMessage::Connection(Event::Loaded(result)),
    )
}

pub(super) fn update(app: &mut App, event: Event) -> Task<UiMessage> {
    if matches!(event, Event::Open) {
        return open(app, None);
    }
    let Some(editor) = app.connection.as_mut() else {
        return Task::none();
    };
    if editor.pairing && !matches!(event, Event::Paired(_)) {
        return Task::none();
    }
    match event {
        Event::Loaded(Ok(existing)) => editor.existing = existing,
        Event::Loaded(Err(error)) if editor.error.is_none() => editor.error = Some(error),
        Event::Url(value) => editor.url = value,
        Event::Invite(value) => editor.invite = Zeroizing::new(value),
        Event::Label(value) => editor.label = value,
        Event::Pair if editor.ready() => {
            let profile = app.profile.clone();
            let url = editor.url.trim().to_owned();
            let label = editor.label.trim().to_owned();
            let invite = std::mem::take(&mut editor.invite);
            editor.pairing = true;
            editor.error = None;
            return Task::perform(
                async move {
                    pair_profile_from_invite(&profile, Some(&url), &invite, label)
                        .await
                        .map(|_| ())
                        .map_err(|error| error.to_string())
                },
                |result| UiMessage::Connection(Event::Paired(result)),
            );
        }
        Event::Paired(Ok(())) | Event::Retry => {
            return reopen(app, app.profile.clone());
        }
        Event::Paired(Err(error)) => {
            editor.pairing = false;
            editor.error = Some(error);
        }
        Event::Browse => {
            return Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Open a Lizard Mail profile")
                        .pick_folder()
                        .await
                        .map(|folder| folder.path().to_owned())
                },
                |profile| UiMessage::Connection(Event::ProfileChosen(profile)),
            );
        }
        Event::ProfileChosen(Some(profile)) => return reopen(app, profile),
        Event::Close if app.backend.is_some() => {
            app.screen = editor.previous;
            app.connection = None;
        }
        _ => {}
    }
    Task::none()
}

fn reopen(app: &mut App, profile: PathBuf) -> Task<UiMessage> {
    let (mut next, task) = App::new(profile);
    next.session = app.session.wrapping_add(1);
    *app = next;
    task
}

impl Editor {
    fn ready(&self) -> bool {
        !self.pairing && !self.invite.trim().is_empty() && !self.label.trim().is_empty()
    }
}

pub(super) fn view(app: &App) -> Element<'_, UiMessage> {
    let Some(editor) = &app.connection else {
        return Space::with_height(Length::Fill).into();
    };
    let summary = editor.existing.as_ref().map_or_else(
        || format!("Profile · {}", compact_path(&app.profile)),
        |connection| {
            format!(
                "Saved backend · {} · {}",
                connection.origin,
                role(connection)
            )
        },
    );
    let mut fields = column![text(summary).size(13).color(MUTED)].spacing(11);
    if let Some(error) = &editor.error {
        fields = fields.push(text(error).size(13).color(DANGER));
    }
    fields = fields.push(
        row![
            button(text("Retry connection").size(12))
                .padding(8)
                .style(nav_button(false, COLD))
                .on_press_maybe((!editor.pairing).then_some(UiMessage::Connection(Event::Retry))),
            button(text("Open another profile…").size(12))
                .padding(8)
                .style(nav_button(false, COLD))
                .on_press_maybe((!editor.pairing).then_some(UiMessage::Connection(Event::Browse))),
        ]
        .spacing(8),
    );
    fields = fields
        .push(text("Pair with a backend").size(18).color(Color::WHITE))
        .push(
            text("Paste an invite link, or enter the backend’s HTTPS URL and a pairing code.")
                .size(12)
                .color(MUTED),
        )
        .push(
            text_input("https://mail.example.com/", &editor.url)
                .on_input_maybe(
                    (!editor.pairing).then_some(|value| UiMessage::Connection(Event::Url(value))),
                )
                .padding(9)
                .style(search_style),
        )
        .push(
            text_input("Invite code or link", &editor.invite)
                .secure(true)
                .on_input_maybe(
                    (!editor.pairing)
                        .then_some(|value| UiMessage::Connection(Event::Invite(value))),
                )
                .on_submit_maybe(editor.ready().then_some(UiMessage::Connection(Event::Pair)))
                .padding(9)
                .style(search_style),
        )
        .push(
            text_input("Device name", &editor.label)
                .on_input_maybe(
                    (!editor.pairing).then_some(|value| UiMessage::Connection(Event::Label(value))),
                )
                .padding(9)
                .style(search_style),
        );
    let mut controls = row![button(
        text(if editor.pairing {
            "Connecting…"
        } else {
            "Accept invite"
        })
        .size(13)
    )
    .padding(9)
    .style(nav_button(true, SUCCESS))
    .on_press_maybe(editor.ready().then_some(UiMessage::Connection(Event::Pair))),]
    .spacing(9);
    if app.backend.is_some() {
        controls = controls.push(
            button(text("Back").size(13))
                .padding(9)
                .style(nav_button(false, MUTED))
                .on_press_maybe((!editor.pairing).then_some(UiMessage::Connection(Event::Close))),
        );
    }
    column![
        management_header(
            "Backend connection",
            "Connect this device or reopen an existing profile."
        ),
        scrollable(
            container(
                container(fields.push(controls))
                    .padding(20)
                    .style(super::panel(LIST_BG, LINE))
            )
            .padding(24)
            .max_width(760)
            .width(Length::Fill)
        )
        .height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn role(connection: &ProfileConnection) -> &'static str {
    use lizard_mail_backend::http_api::Access;
    match connection.access {
        Access::ReadOnly => "Read-only",
        Access::ReadWrite => "Read/write",
        Access::Admin => "Admin",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{update_session, SessionMessage};

    #[test]
    fn a_reopened_profile_ignores_the_previous_connections_results() {
        let (mut app, _) = App::new(PathBuf::from("original-profile"));
        app.loading_list = false;
        drop(open(&mut app, Some("Connection declined".into())));
        assert_eq!(app.screen, Screen::Connection);
        let session = app.session;
        let selected = PathBuf::from("different-profile");
        drop(update_session(
            &mut app,
            SessionMessage {
                session,
                message: UiMessage::Connection(Event::ProfileChosen(Some(selected.clone()))),
            },
        ));
        drop(update_session(
            &mut app,
            SessionMessage {
                session,
                message: UiMessage::Bootstrapped(Err("Old connection failure".into())),
            },
        ));
        assert_eq!(app.profile, selected);
        assert_ne!(app.session, session);
        assert!(app.connection.is_none());
        assert!(app.loading_list);
    }

    #[test]
    fn empty_accounts_can_open_backend_settings() {
        let (mut app, _) = App::new(PathBuf::from("empty-profile"));
        app.screen = Screen::Accounts;
        drop(crate::view(&app));
    }
}
