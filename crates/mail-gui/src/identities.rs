use super::{
    management_header, panel, safe_single_line, search_style, small_button, App, Backend, Screen,
    UiMessage, COLD, DANGER, LINE, LIST_BG, MUTED, SUCCESS,
};
use iced::widget::{
    checkbox, column, container, pick_list, row, scrollable, text, text_input, Space,
};
use iced::{Color, Element, Length, Task};
use lizard_mail_backend::{AccountId, AccountIdentity, AccountIdentityId, NewAccountIdentity};

pub(super) struct Management {
    account: AccountId,
    request: u64,
    items: Vec<AccountIdentity>,
    signing_keys: Vec<SigningKey>,
    editor: Option<Editor>,
    removal: Option<AccountIdentityId>,
    busy: bool,
    error: Option<String>,
}

#[derive(Clone)]
pub(super) enum Event {
    Open(AccountId),
    Loaded(u64, Result<(Vec<AccountIdentity>, Vec<String>), String>),
    Add,
    Edit(AccountIdentityId),
    Field(Field, String),
    SigningKey(SigningKey),
    Default(bool),
    Cancel,
    Save,
    Remove(AccountIdentityId),
    ConfirmRemove,
    Changed(u64, Result<(), String>),
}

#[derive(Clone, Copy)]
pub(super) enum Field {
    Address,
    Name,
    ReplyTo,
}

#[derive(Clone, Eq, PartialEq)]
pub(super) struct SigningKey(Option<String>);

impl std::fmt::Display for SigningKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0.as_deref().unwrap_or("Account default"))
    }
}

struct Editor {
    original: Option<AccountIdentity>,
    address: String,
    name: String,
    reply_to: String,
    signing_key: SigningKey,
    is_default: bool,
}

impl Editor {
    fn new(original: Option<AccountIdentity>) -> Self {
        Self {
            address: original
                .as_ref()
                .map(|identity| identity.email_address.clone())
                .unwrap_or_default(),
            name: original
                .as_ref()
                .and_then(|identity| identity.display_name.clone())
                .unwrap_or_default(),
            reply_to: original
                .as_ref()
                .and_then(|identity| identity.reply_to.clone())
                .unwrap_or_default(),
            signing_key: SigningKey(
                original
                    .as_ref()
                    .and_then(|identity| identity.openpgp_fingerprint.clone()),
            ),
            is_default: original
                .as_ref()
                .is_some_and(|identity| identity.is_default),
            original,
        }
    }
}

pub(super) fn update(app: &mut App, event: Event) -> Task<UiMessage> {
    let Some(backend) = app.backend.clone() else {
        return Task::none();
    };
    if let Event::Open(account) = event {
        let request = app
            .identity_management
            .as_ref()
            .map_or(1, |view| view.request + 1);
        app.identity_management = Some(Management {
            account,
            request,
            items: Vec::new(),
            signing_keys: Vec::new(),
            editor: None,
            removal: None,
            busy: true,
            error: None,
        });
        app.screen = Screen::Identities;
        return load(backend, account, request);
    }
    let Some(view) = app
        .identity_management
        .as_mut()
        .filter(|_| app.screen == Screen::Identities)
    else {
        return Task::none();
    };
    match event {
        Event::Loaded(request, result) if request == view.request => {
            view.busy = false;
            match result {
                Ok((items, fingerprints)) => {
                    view.items = items;
                    view.signing_keys = std::iter::once(SigningKey(None))
                        .chain(
                            fingerprints
                                .into_iter()
                                .map(|fingerprint| SigningKey(Some(fingerprint))),
                        )
                        .collect();
                }
                Err(error) => view.error = Some(error),
            }
        }
        Event::Changed(request, result) if request == view.request => match result {
            Ok(()) => {
                view.editor = None;
                view.removal = None;
                return load(backend, view.account, view.request);
            }
            Err(error) => {
                view.error = Some(error);
                view.busy = false;
            }
        },
        _ if view.busy => {}
        Event::Add => {
            view.editor = Some(Editor::new(None));
            view.removal = None;
            view.error = None;
        }
        Event::Edit(id) => {
            if let Some(identity) = view.items.iter().find(|identity| identity.id == id) {
                view.editor = Some(Editor::new(Some(identity.clone())));
                view.removal = None;
                view.error = None;
            }
        }
        Event::Field(field, value) => {
            if let Some(editor) = view.editor.as_mut() {
                match field {
                    Field::Address => editor.address = value,
                    Field::Name => editor.name = value,
                    Field::ReplyTo => editor.reply_to = value,
                }
            }
        }
        Event::SigningKey(key) => {
            if let Some(editor) = view.editor.as_mut() {
                editor.signing_key = key;
            }
        }
        Event::Default(value) => {
            if let Some(editor) = view.editor.as_mut() {
                editor.is_default = value;
            }
        }
        Event::Save => {
            let Some(editor) = view.editor.as_ref() else {
                return Task::none();
            };
            let optional =
                |value: &str| (!value.trim().is_empty()).then(|| value.trim().to_owned());
            let value = NewAccountIdentity {
                account_id: view.account,
                email_address: editor.address.trim().to_owned(),
                display_name: optional(&editor.name),
                reply_to: optional(&editor.reply_to),
                openpgp_fingerprint: editor.signing_key.0.clone(),
                is_default: editor.is_default,
            };
            let current = editor
                .original
                .as_ref()
                .map(|identity| (identity.id, identity.revision));
            view.busy = true;
            view.error = None;
            let request = view.request;
            return Task::perform(
                async move {
                    let identities = backend.account_identities();
                    match current {
                        Some((id, revision)) => identities.update(id, revision, value).await,
                        None => identities.add(value).await,
                    }
                    .map(|_| ())
                    .map_err(|error| error.to_string())
                },
                move |result| UiMessage::Identities(Event::Changed(request, result)),
            );
        }
        Event::Remove(id) if view.items.iter().any(|identity| identity.id == id) => {
            view.editor = None;
            view.removal = Some(id);
            view.error = None;
        }
        Event::ConfirmRemove => {
            let Some(id) = view.removal else {
                return Task::none();
            };
            view.busy = true;
            view.error = None;
            let request = view.request;
            return Task::perform(
                async move {
                    backend
                        .account_identities()
                        .remove(id)
                        .await
                        .map_err(|error| error.to_string())
                },
                move |result| UiMessage::Identities(Event::Changed(request, result)),
            );
        }
        Event::Cancel => {
            view.editor = None;
            view.removal = None;
            view.error = None;
        }
        _ => {}
    }
    Task::none()
}

fn load(backend: Backend, account: AccountId, request: u64) -> Task<UiMessage> {
    Task::perform(
        async move {
            let identities = backend.account_identities();
            let openpgp = backend.openpgp();
            tokio::try_join!(identities.list(account), openpgp.providers(account))
                .map(|(items, providers)| {
                    (
                        items,
                        providers
                            .into_iter()
                            .map(|provider| provider.fingerprint)
                            .collect(),
                    )
                })
                .map_err(|error| error.to_string())
        },
        move |result| UiMessage::Identities(Event::Loaded(request, result)),
    )
}

pub(super) fn label(identity: &AccountIdentity) -> String {
    let address = safe_single_line(&identity.email_address);
    match &identity.display_name {
        Some(name) => format!("{} <{address}>", safe_single_line(name)),
        None => address,
    }
}

pub(super) fn view(app: &App) -> Element<'_, UiMessage> {
    let Some(view) = app.identity_management.as_ref() else {
        return Space::with_height(Length::Fill).into();
    };
    let account_name = app
        .accounts
        .iter()
        .find(|account| account.id == view.account)
        .map_or("Account", |account| account.name.as_str());
    let allowed = |event| {
        (!view.busy)
            .then(|| app.action(UiMessage::Identities(event)))
            .flatten()
    };
    let mut content = column![row![
        small_button("← Accounts", MUTED, UiMessage::OpenAccounts),
        Space::with_width(Length::Fill),
        small_button("Add identity", SUCCESS, allowed(Event::Add)),
    ]
    .spacing(9)]
    .spacing(11);
    if let Some(error) = &view.error {
        content = content.push(text(error).size(13).color(DANGER));
    }
    for identity in &view.items {
        let mut detail = column![text(label(identity)).font(super::address_review::FONT).size(14).color(Color::WHITE)].spacing(3);
        if let Some(reply_to) = &identity.reply_to {
            detail = detail.push(
                text(format!("Reply-To · {}", safe_single_line(reply_to)))
                    .size(11)
                    .color(MUTED),
            );
        }
        if identity.is_default {
            detail = detail.push(text("Default From").size(11).color(SUCCESS));
        }
        content = content.push(
            container(
                row![
                    detail,
                    Space::with_width(Length::Fill),
                    small_button("Edit", COLD, allowed(Event::Edit(identity.id))),
                    small_button("Remove", DANGER, allowed(Event::Remove(identity.id))),
                ]
                .spacing(6),
            )
            .padding(10)
            .width(Length::Fill)
            .style(panel(LIST_BG, LINE)),
        );
    }
    if let Some(editor) = &view.editor {
        let input = |placeholder, value, field| {
            text_input(placeholder, value)
                .font(if matches!(field, Field::Address | Field::ReplyTo) { super::address_review::FONT } else { iced::Font::DEFAULT })
                .padding(8)
                .style(search_style)
                .on_input_maybe(
                    (!view.busy)
                        .then_some(move |value| UiMessage::Identities(Event::Field(field, value))),
                )
        };
        let mut fields = column![
            input("From address", &editor.address, Field::Address),
            input("Display name (optional)", &editor.name, Field::Name),
            input(
                "Reply-To address (optional)",
                &editor.reply_to,
                Field::ReplyTo
            ),
            checkbox("Default From for new drafts", editor.is_default).on_toggle_maybe(
                (!view.busy
                    && !editor
                        .original
                        .as_ref()
                        .is_some_and(|identity| identity.is_default))
                .then_some(|value| UiMessage::Identities(Event::Default(value)))
            ),
        ]
        .spacing(9);
        if !view.busy && (view.signing_keys.len() > 1 || editor.signing_key.0.is_some()) {
            fields = fields.push(
                row![
                    text("OpenPGP signing key").size(11).color(MUTED),
                    pick_list(
                        view.signing_keys.as_slice(),
                        Some(&editor.signing_key),
                        |key| UiMessage::Identities(Event::SigningKey(key))
                    ),
                ]
                .spacing(9),
            );
        }
        content = content.push(
            container(
                fields.push(
                    row![
                        small_button("Cancel", MUTED, allowed(Event::Cancel)),
                        small_button("Save identity", SUCCESS, allowed(Event::Save)),
                    ]
                    .spacing(6),
                ),
            )
            .padding(12)
            .width(Length::Fill)
            .style(panel(LIST_BG, LINE)),
        );
    } else if let Some(removed) = view
        .items
        .iter()
        .find(|identity| Some(identity.id) == view.removal)
    {
        content = content.push(
            row![
                text(format!("Remove {}?", label(removed)))
                    .size(13)
                    .color(DANGER),
                small_button("Cancel", MUTED, allowed(Event::Cancel)),
                small_button("Remove identity", DANGER, allowed(Event::ConfirmRemove)),
            ]
            .spacing(8),
        );
    }
    column![
        management_header(
            &format!("{account_name} · Sending identities"),
            "Use From addresses authorized by your mail provider."
        ),
        scrollable(
            container(content)
                .padding(22)
                .max_width(900)
                .width(Length::Fill)
        )
        .height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}
