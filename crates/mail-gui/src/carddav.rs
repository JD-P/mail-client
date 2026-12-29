use super::*;
use iced::widget::column;
use lizard_mail_backend::{
    CardDavChange as Change, CardDavDirectory as Directory, CardDavId as Id, CardDavMode as Mode,
};

#[derive(Default)]
pub(super) struct State {
    data: Directory,
    book: Option<Id>,
    screen: Panel,
    busy: bool,
    search: String,
    pending_only: bool,
    page: usize,
    generation: u64,
    pub(super) recipient: Option<usize>,
}

#[derive(Default)]
enum Panel {
    #[default]
    Books,
    Account(CalendarAccountEditor),
    Card {
        account: Id,
        book: Id,
        existing: Option<(Id, String)>,
        name: String,
        emails: String,
    },
    Confirm(String, Action),
}

#[derive(Clone)]
pub(super) enum Action {
    Sync(Id),
    Remove(Id),
    Review(Id, String, bool),
    Mode(Id, Mode),
    Change(Id, Change),
    Add(CalendarAccountEditor),
}

#[derive(Clone)]
pub(super) enum Event {
    Open,
    Back,
    Loaded(u64, Result<(Directory, Option<Vec<Contact>>), String>),
    Finished(Result<String, String>),
    Add,
    Form(usize, String),
    Toggle,
    Run(Action),
    Select(Id),
    Cancel,
    Edit(Id, Option<Id>),
    Save,
    Confirm(String, Action),
    Query(String),
    Pending,
    Page(usize),
    Complete(usize, String),
}
use Event::*;

fn msg(event: Event) -> UiMessage {
    UiMessage::CardDav(event)
}

impl State {
    pub(super) fn leave(&mut self) {
        self.screen = Panel::Books;
    }

    pub(super) fn escape(&self) -> UiMessage {
        msg(if matches!(self.screen, Panel::Books) {
            Back
        } else {
            Cancel
        })
    }
}

pub(super) fn refresh(app: &mut App, reload_contacts: bool) -> Task<UiMessage> {
    let Some(backend) = app.backend.clone() else {
        return Task::none();
    };
    app.carddav.generation += 1;
    let generation = app.carddav.generation;
    Task::perform(
        async move {
            let data = backend
                .carddav()
                .directory()
                .await
                .map_err(|e| e.to_string())?;
            let contacts = if reload_contacts {
                Some(backend.contacts().list().await.map_err(|e| e.to_string())?)
            } else {
                None
            };
            Ok((data, contacts))
        },
        move |result| msg(Loaded(generation, result)),
    )
}

async fn perform(backend: Backend, action: Action) -> Result<String, String> {
    let api = backend.carddav();
    let result = match action {
        Action::Add(mut editor) => {
            let credential = editor
                .authentication
                .credential(std::mem::take(&mut *editor.secret));
            let id = api
                .add_account(editor.name, editor.base_url, editor.username, credential)
                .await
                .map_err(|e| e.to_string())?;
            return Ok(match api.sync(id).await {
                Ok(()) => "Address books synchronized. Review each book’s trust settings.".into(),
                Err(error) => format!("Account saved. Sync failed. {error}"),
            });
        }
        Action::Sync(id) => api.sync(id).await,
        Action::Remove(id) => api.remove_account(id).await,
        Action::Review(id, address, approve) => api.review(id, address, approve).await,
        Action::Mode(id, mode) => api.set_mode(id, mode).await,
        Action::Change(id, change) => api.change(id, change).await,
    };
    result
        .map(|_| "Address book updated".into())
        .map_err(|e| e.to_string())
}

pub(super) fn update(app: &mut App, event: Event) -> Task<UiMessage> {
    let state = &mut app.carddav;
    match event {
        Back => return Task::done(UiMessage::OpenContacts),
        Open => {
            app.screen = Screen::CardDav;
            state.screen = Panel::Books;
            app.status = "Address books sync every five minutes".into();
            return refresh(app, false);
        }
        Loaded(generation, result) => {
            if generation != state.generation {
                return Task::none();
            }
            match result {
                Ok((data, contacts)) => {
                    if !data.books.iter().any(|b| Some(b.id) == state.book) {
                        state.book = data.books.first().map(|b| b.id);
                        state.page = 0;
                    }
                    state.data = data;
                    if let Some(contacts) = contacts {
                        app.contacts = contacts;
                    }
                }
                Err(e) if app.screen == Screen::CardDav => app.status = e,
                _ => (),
            }
        }
        Finished(result) => {
            state.busy = false;
            match result {
                Ok(s) => {
                    state.screen = Panel::Books;
                    app.status = s;
                }
                Err(e) => {
                    app.status = format!("CardDAV failed. {e}");
                }
            }
            let mut tasks = reload_all_queues(app);
            tasks.push(refresh(app, true));
            return Task::batch(tasks);
        }
        Complete(field, address) => {
            state.recipient = None;
            return update_composer_text(app, move |c| {
                let to = match field {
                    0 => &mut c.to,
                    1 => &mut c.cc,
                    _ => &mut c.bcc,
                };
                *to = Directory::complete(to, &address);
            });
        }
        _ if state.busy => {}
        Add => {
            let mut editor = CalendarAccountEditor::new();
            editor.name.clear();
            editor.base_url.clear();
            state.screen = Panel::Account(editor);
        }
        Toggle => {
            if let Panel::Account(a) = &mut state.screen {
                a.authentication = if a.authentication == AccountAuthentication::Password {
                    AccountAuthentication::OAuthAccessToken
                } else {
                    AccountAuthentication::Password
                };
            }
        }
        Form(i, v) => match &mut state.screen {
            Panel::Account(a) => match i {
                0 => a.name = v,
                1 => a.base_url = v,
                2 => a.username = v,
                _ => a.secret = Zeroizing::new(v),
            },
            Panel::Card { name, emails, .. } => {
                if i == 0 {
                    *name = v
                } else {
                    *emails = v
                }
            }
            _ => (),
        },
        Select(id) => {
            state.book = Some(id);
            state.page = 0;
            state.pending_only = false;
            state.search.clear();
        }
        Cancel => state.screen = Panel::Books,
        Confirm(label, action) => state.screen = Panel::Confirm(label, action),
        Query(v) => {
            state.search = v;
            state.page = 0;
        }
        Pending => {
            state.pending_only = !state.pending_only;
            state.page = 0;
        }
        Page(n) => state.page = n,
        Edit(book, id) => {
            let Some(b) = state.data.books.iter().find(|b| b.id == book) else {
                return Task::none();
            };
            let mut name = String::new();
            let mut emails = String::new();
            let existing = if let Some(id) = id {
                let Some(c) = state
                    .data
                    .cards
                    .iter()
                    .find(|c| c.id == id && c.book_id == book)
                else {
                    return Task::none();
                };
                name = c.name.clone();
                emails = c
                    .emails
                    .iter()
                    .map(|e| e.address.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                Some((c.id, c.etag.clone()))
            } else {
                None
            };
            state.screen = Panel::Card {
                account: b.account_id,
                book,
                existing,
                name,
                emails,
            };
        }
        Save => {
            let action = match &state.screen {
                Panel::Account(a) => {
                    if a.secret.is_empty() {
                        app.status = "Enter a password or OAuth token".into();
                        return Task::none();
                    }
                    Action::Add(a.clone())
                }
                Panel::Card {
                    account,
                    book,
                    existing,
                    name,
                    emails,
                } => {
                    let emails = emails
                        .split(',')
                        .map(str::trim)
                        .filter(|a| !a.is_empty())
                        .map(str::to_owned)
                        .collect();
                    let change = match existing {
                        Some((card, etag)) => Change::Edit {
                            card: *card,
                            etag: etag.clone(),
                            name: name.clone(),
                            emails,
                        },
                        None => Change::Create {
                            book: *book,
                            name: name.clone(),
                            emails,
                        },
                    };
                    Action::Change(*account, change)
                }
                Panel::Confirm(_, action) => action.clone(),
                _ => return Task::none(),
            };
            return update(app, Run(action));
        }
        Run(action) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            state.busy = true;
            app.status = "Updating address book…".into();
            return Task::perform(perform(backend, action), |result| msg(Finished(result)));
        }
    }
    Task::none()
}

fn cmd(
    label: impl Into<String>,
    event: Event,
    color: Color,
    enabled: bool,
) -> Element<'static, UiMessage> {
    button(text(label.into()).size(12))
        .on_press_maybe(enabled.then(|| msg(event)))
        .style(nav_button(false, color))
        .padding([7, 10])
        .into()
}
fn input<'a>(label: &'a str, value: &'a str, i: usize) -> Element<'a, UiMessage> {
    text_input(label, value)
        .on_input(move |v| msg(Form(i, v)))
        .secure(i == 3)
        .padding(10)
        .style(search_style)
        .into()
}
pub(super) fn view(app: &App) -> Element<'_, UiMessage> {
    let state = &app.carddav;
    let data = &state.data;
    let write = app.can_write() && !state.busy;
    let admin = write
        && app
            .backend
            .as_ref()
            .is_some_and(|b| b.access() == lizard_mail_backend::http_api::Access::Admin);
    let cancel = || cmd("Cancel", Cancel, MUTED, !state.busy);
    let mut rows = column![].spacing(10);
    match &state.screen {
        Panel::Account(a) => {
            rows=rows.push(text("Connect a CardDAV account").size(20))
                .push(text("Use the HTTPS address supplied by your provider. New books start in review mode.").size(12).color(MUTED))
                .push(input("Account name",&a.name,0))
                .push(input("https://server.example/.well-known/carddav",&a.base_url,1))
                .push(input("Username",&a.username,2))
                .push(cmd(format!("Authentication · {}  (change)",a.authentication.label()),Toggle,COLD,admin))
                .push(input(a.authentication.label(),&a.secret,3))
                .push(row![cancel(),cmd("Connect and sync",Save,SUCCESS,admin)].spacing(8));
        }
        Panel::Card {
            name,
            emails,
            existing,
            ..
        } => {
            rows=rows.push(text(if existing.is_some(){"Edit synced contact"}else{"New synced contact"}).size(20))
                .push(text("Saving updates this address book on the server and other devices. Local mail permissions stay in Parr Mail.").size(12).color(MUTED))
                .push(input("Display name",name,0)).push(input("Email addresses, separated by commas",emails,1))
                .push(row![cancel(),cmd("Save to server",Save,SUCCESS,write)].spacing(8));
        }
        Panel::Confirm(label, _) => {
            rows = rows
                .push(text(label).size(16))
                .push(row![cancel(), cmd("Confirm", Save, DANGER, write)].spacing(8));
        }
        Panel::Books => {
            rows = rows.push(
                row![
                    cmd("Back to contacts", Event::Back, MUTED, true),
                    cmd("+ Account", Add, SUCCESS, admin)
                ]
                .spacing(8),
            );
            if data.accounts.is_empty() {
                rows=rows.push(text("Connect an address book to look up recipients or review senders for Warm mail.").size(14));
            }
            for account in &data.accounts {
                let mut block=column![row![
                    column![text(&account.name).size(16),text(format!("{} · {}",account.username,account.base_url)).size(11).color(MUTED)].width(Length::Fill),
                    cmd("Sync now",Run(Action::Sync(account.id)),COLD,write),
                    cmd("Disconnect",Confirm(format!("Disconnect {}? This removes its local directory and automatic trust. The server and individually approved contacts are kept.",account.name),Action::Remove(account.id)),DANGER,admin)
                ].spacing(8)].spacing(5);
                if let Some(error) = &account.last_error {
                    block = block.push(text(error).size(12).color(FYI));
                } else if let Some(last) = account
                    .last_sync
                    .and_then(|t| DateTime::from_timestamp(t, 0))
                {
                    block = block.push(
                        text(format!(
                            "Last sync {}",
                            last.with_timezone(&Local).format("%b %d, %H:%M")
                        ))
                        .size(11)
                        .color(MUTED),
                    );
                }
                for book in data.books.iter().filter(|b| b.account_id == account.id) {
                    let count = data.cards.iter().filter(|c| c.book_id == book.id).count();
                    block = block.push(
                        button(
                            text(format!(
                                "{}   ·   {count} cards   ·   {}",
                                book.name,
                                book.mode.label()
                            ))
                            .size(13),
                        )
                        .on_press(msg(Select(book.id)))
                        .padding([8, 10])
                        .style(nav_button(state.book == Some(book.id), COLD)),
                    );
                }
                rows = rows.push(
                    container(block)
                        .width(Length::Fill)
                        .padding(12)
                        .style(panel(LIST_BG, LINE)),
                );
            }
            if let Some(book) = data.books.iter().find(|b| Some(b.id) == state.book) {
                let mut modes = row![].spacing(5);
                for mode in [Mode::Directory, Mode::Review, Mode::Automatic] {
                    let action = Action::Mode(book.id, mode);
                    let event = if mode == Mode::Automatic {
                        Confirm(format!("Trust all current and future addresses in {}? Anyone who can edit this book could grant Warm access. New senders enter FYI with remote images set to Ask.",book.name),action)
                    } else {
                        Run(action)
                    };
                    modes = modes.push(
                        button(text(mode.label()).size(12))
                            .on_press_maybe((admin && mode != book.mode).then(|| msg(event)))
                            .style(nav_button(
                                mode == book.mode,
                                if mode == Mode::Automatic { FYI } else { COLD },
                            ))
                            .padding([8, 10]),
                    );
                }
                let info=match book.mode {
                    Mode::Directory=>"Look up recipients in Compose. Directory membership grants no Warm access.",
                    Mode::Review=>"Approve each address you trust. Approved contacts remain in Warm even if removed from this book.",
                    Mode::Automatic=>"Current and future members enter Warm FYI automatically. This book cannot set remote image permissions.",
                };
                rows = rows
                    .push(text(&book.name).size(20))
                    .push(modes)
                    .push(text(info).size(12).color(MUTED));
                let mut actions = row![
                    text_input("Search names and addresses", &state.search)
                        .on_input(|v| msg(Query(v)))
                        .padding(8)
                        .size(13)
                        .style(search_style),
                    cmd("+ Synced contact", Edit(book.id, None), SUCCESS, write)
                ]
                .spacing(8);
                if book.mode == Mode::Review {
                    actions = actions.push(cmd(
                        if state.pending_only {
                            "All entries"
                        } else {
                            "Needs review"
                        },
                        Pending,
                        COLD,
                        true,
                    ));
                }
                rows = rows.push(actions);
                let needle = state.search.to_lowercase();
                let cards = data
                    .cards
                    .iter()
                    .filter(|c| c.book_id == book.id)
                    .filter(|c| {
                        book.mode != Mode::Review
                            || !state.pending_only
                            || c.emails.iter().any(|e| !e.trusted && !e.ignored)
                    })
                    .filter(|c| {
                        c.name.to_lowercase().contains(&needle)
                            || c.emails
                                .iter()
                                .any(|e| e.address.to_lowercase().contains(&needle))
                    })
                    .collect::<Vec<_>>();
                let pages = cards.len().div_ceil(50).max(1);
                let page = state.page.min(pages - 1);
                if pages > 1 {
                    rows = rows.push(
                        row![
                            cmd("Previous", Page(page.saturating_sub(1)), MUTED, page > 0),
                            text(format!("{} / {pages}", page + 1)).size(12),
                            cmd("Next", Page(page + 1), MUTED, page + 1 < pages)
                        ]
                        .spacing(8),
                    );
                }
                if cards.is_empty() {
                    rows = rows.push(text("No matching contacts").color(MUTED));
                }
                for card in cards.into_iter().skip(page * 50).take(50) {
                    let mut block = column![row![
                        text(&card.name).size(15).width(Length::Fill),
                        cmd("Edit", Edit(book.id, Some(card.id)), COLD, write),
                        cmd(
                            "Delete",
                            Confirm(
                                format!(
                                    "Delete {} from {} on the server and all synced devices?",
                                    card.name, book.name
                                ),
                                Action::Change(
                                    book.account_id,
                                    Change::Delete {
                                        card: card.id,
                                        etag: card.etag.clone()
                                    }
                                )
                            ),
                            DANGER,
                            write
                        )
                    ]
                    .spacing(6)]
                    .spacing(5);
                    for email in &card.emails {
                        let mut line =
                            row![text(&email.address).font(super::address_review::FONT).size(13).width(Length::Fill)].spacing(6);
                        if email.trusted {
                            line = line.push(text("Warm").size(12).color(SUCCESS));
                        } else if book.mode == Mode::Review {
                            line = line.push(cmd(
                                "Trust address",
                                Run(Action::Review(card.id, email.address.clone(), true)),
                                SUCCESS,
                                write,
                            ));
                            if !email.ignored {
                                line = line.push(cmd(
                                    "Skip",
                                    Run(Action::Review(card.id, email.address.clone(), false)),
                                    MUTED,
                                    write,
                                ));
                            } else {
                                line = line.push(text("Skipped").size(12).color(MUTED));
                            }
                        } else {
                            line = line.push(text("Directory only").size(11).color(MUTED));
                        }
                        block = block.push(line);
                    }
                    rows = rows.push(
                        container(block)
                            .width(Length::Fill)
                            .padding(12)
                            .style(panel(LIST_BG, LINE)),
                    );
                }
            }
        }
    }
    column![
        management_header(
            "CardDAV address books",
            "Sync contacts across devices. Your trust and mail preferences stay in Parr Mail."
        ),
        scrollable(container(rows).padding(22).width(Length::Fill))
            .id(account_focus::scroll_id())
            .height(Length::Fill)
    ]
    .into()
}

pub(super) fn suggestions<'a>(app: &'a App, composer: &'a Composer) -> Element<'a, UiMessage> {
    let mut rows = column![].spacing(2);
    if let Some(field) = app.carddav.recipient {
        let recipients = match field {
            0 => &composer.to,
            1 => &composer.cc,
            _ => &composer.bcc,
        };
        for (name, address) in app.carddav.data.suggestions(recipients) {
            rows = rows.push(
                button(text(format!("{name}   <{address}>   ·   CardDAV"))
                    .font(super::address_review::FONT).size(12))
                    .on_press(msg(Complete(field, address.into())))
                    .style(nav_button(false, COLD)).padding([7, 10])
            );
        }
    }
    rows.into()
}
