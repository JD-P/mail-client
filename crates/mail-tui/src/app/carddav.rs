use super::*;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use lizard_mail_backend::{
    CardDavChange as Change, CardDavDirectory as Directory, CardDavId as Id, CardDavMode as Mode,
};
use ratatui::{
    layout::Rect,
    style::{Color, Style},
    widgets::{Block, Borders, List, ListState, Paragraph, Wrap},
    Frame,
};

#[derive(Clone, PartialEq)]
enum Target {
    Account(Id),
    Book(Id, Id),
    Card(Id, Id, Option<String>),
}

enum Operation {
    Add(Vec<Zeroizing<String>>, AccountAuthentication),
    Sync(Id),
    Disconnect(Id),
    Review(Id, String, bool),
    Mode(Id, Mode),
    Modify(Id, Change),
}
enum Form {
    Account(AccountAuthentication),
    Contact(Id, Id, Option<(Id, String)>),
}
struct Editor {
    form: Form,
    values: Vec<Zeroizing<String>>,
    index: usize,
}

#[derive(Default)]
pub struct State {
    data: Directory,
    rows: Vec<(Target, String)>,
    selected: usize,
    editor: Option<Editor>,
    confirm: Option<(String, Operation)>,
    job: Option<JoinHandle<Result<String>>>,
}

impl State {
    pub(super) async fn open(backend: &Backend) -> Self {
        let mut state = Self::default();
        // Allow mail to open on older servers. Explicit navigation reports errors.
        let _ = state.reload(backend).await;
        state
    }

    pub(super) async fn reload(&mut self, backend: &Backend) -> Result<()> {
        let data = backend.carddav().directory().await?;
        let mut rows = vec![];
        for a in &data.accounts {
            let status = if let Some(error) = &a.last_error {
                error.clone()
            } else if let Some(stamp) = a.last_sync.and_then(|t| DateTime::from_timestamp(t, 0)) {
                format!(
                    "Synced {}",
                    stamp.with_timezone(&Local).format("%b %d, %H:%M")
                )
            } else {
                "Sync needed".into()
            };
            rows.push((
                Target::Account(a.id),
                format!("{}   {}   {status}", a.name, a.username),
            ));
            for b in data.books.iter().filter(|b| b.account_id == a.id) {
                rows.push((
                    Target::Book(a.id, b.id),
                    format!("  {}   [{}]", b.name, b.mode.label()),
                ));
                for c in data.cards.iter().filter(|c| c.book_id == b.id) {
                    if c.emails.is_empty() {
                        rows.push((
                            Target::Card(a.id, c.id, None),
                            format!("    {}   (no email)", c.name),
                        ));
                    }
                    for email in &c.emails {
                        let label = if email.trusted {
                            "Warm"
                        } else if email.ignored {
                            "Skipped"
                        } else if b.mode == Mode::Review {
                            "Review"
                        } else {
                            "Directory"
                        };
                        rows.push((
                            Target::Card(a.id, c.id, Some(email.address.clone())),
                            format!("    {label}   {}   {}", email.address, c.name),
                        ));
                    }
                }
            }
        }
        self.data = data;
        self.selected = self
            .rows
            .get(self.selected)
            .and_then(|(target, _)| rows.iter().position(|(item, _)| item == target))
            .unwrap_or_else(|| self.selected.min(rows.len().saturating_sub(1)));
        self.rows = rows;
        Ok(())
    }
    pub(super) fn paste(&mut self, value: &str) {
        if let Some(e) = self.editor.as_mut() {
            let field = &mut e.values[e.index];
            if value.len() + field.len() <= 16384 && !value.chars().any(char::is_control) {
                field.push_str(value);
            }
        }
    }
    fn can_review(&self, id: Id, address: &str) -> bool {
        let Some(card) = self.data.cards.iter().find(|card| card.id == id) else {
            return false;
        };
        self.data
            .books
            .iter()
            .any(|book| book.id == card.book_id && book.mode == Mode::Review)
            && card
                .emails
                .iter()
                .any(|e| e.address == address && !e.trusted)
    }

    pub fn help(&self) -> &'static str {
        if self.confirm.is_some() {
            return "y confirm · Esc cancel";
        }
        if self.editor.is_some() {
            return "Tab fields · F2 password/token · Enter save to server · Esc cancel";
        }
        match self.rows.get(self.selected).map(|r|&r.0) {
            Some(Target::Account(_))=>"s sync · a add account · d disconnect · j/k navigate · Esc contacts",
            Some(Target::Book(..))=>"1 directory · 2 review · 3 automatic · n new card · s sync · Esc contacts",
            Some(Target::Card(_, id, Some(address))) if self.can_review(*id, address) => {
                "t trust · x skip · e edit · d delete on server · s sync · j/k navigate · Esc contacts"
            }
            Some(Target::Card(..)) => "e edit · d delete on server · s sync · j/k navigate · Esc contacts",
            None=>"a add CardDAV account · Esc contacts",
        }
    }
    pub fn draw(&self, frame: &mut Frame<'_>, area: Rect) {
        let title = if self.job.is_some() {
            "Updating address book…"
        } else {
            "Address books · automatic sync every 5 minutes"
        };
        let block = Block::default().title(title).borders(Borders::ALL);
        if let Some((prompt, _)) = &self.confirm {
            frame.render_widget(
                Paragraph::new(prompt.as_str())
                    .wrap(Wrap { trim: false })
                    .block(block),
                area,
            );
        } else if let Some(e) = &self.editor {
            let labels = match &e.form {
                Form::Account(auth) => vec![
                    "Account name",
                    "HTTPS CardDAV URL",
                    "Username",
                    if *auth == AccountAuthentication::Password {
                        "Password / app password"
                    } else {
                        "OAuth access token"
                    },
                ],
                Form::Contact(..) => vec!["Name", "Email addresses (comma separated)"],
            };
            let mut text = String::new();
            for (i, label) in labels.iter().enumerate() {
                let value = if i == 3 {
                    "*".repeat(e.values[i].len().min(48))
                } else {
                    e.values[i].to_string()
                };
                text.push_str(&format!(
                    "{} {label}   {value}\n\n",
                    if i == e.index { ">" } else { " " }
                ));
            }
            text.push_str(if matches!(e.form, Form::Account(_)) {
                "New books require review before senders can enter Warm."
            } else {
                "Edits update the server. Local mail settings stay in Parr Mail."
            });
            frame.render_widget(
                Paragraph::new(text).block(block).wrap(Wrap { trim: false }),
                area,
            );
        } else if self.rows.is_empty() {
            frame.render_widget(
                Paragraph::new(
                    "Press a to connect a CardDAV account. New books start in review mode.",
                )
                .block(block)
                .wrap(Wrap { trim: false }),
                area,
            );
        } else {
            let items = self.rows.iter().map(|(_, label)| label.as_str());
            let mut selected = ListState::default().with_selected(Some(self.selected));
            frame.render_stateful_widget(
                List::new(items)
                    .block(block)
                    .highlight_style(Style::default().bg(Color::Blue).fg(Color::White))
                    .highlight_symbol("> "),
                area,
                &mut selected,
            );
        }
    }
    pub fn suggestions<'a>(&'a self, c: &ComposeEditor) -> Vec<(&'a str, &'a str)> {
        self.data.suggestions(match c.selected_field {
            ComposeField::To => &c.to,
            ComposeField::Cc => &c.cc,
            ComposeField::Bcc => &c.bcc,
            _ => return vec![],
        })
    }
}

impl MailApp {
    pub(super) fn complete_recipient(&mut self, n: usize) {
        let Some(c) = &mut self.compose_editor else {
            return;
        };
        if let Some((_, address)) = self.directory.suggestions(c).get(n) {
            let field = match c.selected_field {
                ComposeField::To => &mut c.to,
                ComposeField::Cc => &mut c.cc,
                ComposeField::Bcc => &mut c.bcc,
                _ => return,
            };
            *field = Directory::complete(field, address);
        }
    }
    pub(super) async fn poll_directory(&mut self) -> Result<()> {
        if self
            .directory
            .job
            .as_ref()
            .is_some_and(|job| job.is_finished())
        {
            let result = self
                .directory
                .job
                .take()
                .unwrap()
                .await
                .map_err(|e| BackendError::InvalidInput(e.to_string()))?;
            self.status = Some(match result {
                Ok(s) => s,
                Err(e) => format!("CardDAV failed. {e}"),
            });
            self.directory.reload(&self.backend).await?;
            self.refresh_contacts().await?;
        }
        Ok(())
    }
    fn run_directory(&mut self, operation: Operation) {
        let backend = self.backend.clone();
        self.directory.job = Some(tokio::spawn(async move {
            let api = backend.carddav();
            match operation {
                Operation::Add(mut fields, auth) => {
                    let secret = std::mem::take(&mut *fields[3]);
                    if secret.is_empty() {
                        return Err(BackendError::InvalidInput(
                            "Enter a password or token".into(),
                        ));
                    }
                    let id = api
                        .add_account(
                            fields[0].to_string(),
                            fields[1].to_string(),
                            fields[2].to_string(),
                            auth.credential(secret),
                        )
                        .await?;
                    if let Err(error) = api.sync(id).await {
                        return Ok(format!("Account saved. Sync failed. {error}"));
                    }
                }
                Operation::Sync(id) => api.sync(id).await?,
                Operation::Disconnect(id) => api.remove_account(id).await?,
                Operation::Mode(id, mode) => api.set_mode(id, mode).await?,
                Operation::Review(id, address, approve) => api.review(id, address, approve).await?,
                Operation::Modify(id, change) => api.change(id, change).await?,
            }
            Ok("Address book updated".into())
        }));
    }

    pub(super) async fn directory_key(&mut self, key: KeyEvent) -> Result<()> {
        use KeyCode::*;
        let state = &mut self.directory;
        if let Some((_, _)) = state.confirm.as_ref() {
            match key.code {
                Char('y' | 'Y') => {
                    let (_, op) = state.confirm.take().unwrap();
                    self.run_directory(op);
                }
                Esc | Char('n') => state.confirm = None,
                _ => (),
            }
            return Ok(());
        }
        if let Some(e) = &mut state.editor {
            match key.code {
                Tab | Down => e.index = (e.index + 1) % e.values.len(),
                BackTab | Up => e.index = (e.index + e.values.len() - 1) % e.values.len(),
                Backspace => {
                    e.values[e.index].pop();
                }
                F(2) => {
                    if let Form::Account(a) = &mut e.form {
                        *a = if *a == AccountAuthentication::Password {
                            AccountAuthentication::OAuthAccessToken
                        } else {
                            AccountAuthentication::Password
                        };
                    }
                }
                Char(c)
                    if !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                {
                    state.paste(&c.to_string())
                }
                Esc => state.editor = None,
                Enter => {
                    let e = state.editor.take().unwrap();
                    let op = match e.form {
                        Form::Account(auth) => Operation::Add(e.values, auth),
                        Form::Contact(id, book, existing) => {
                            let name = e.values[0].to_string();
                            let emails = e.values[1]
                                .split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .collect();
                            Operation::Modify(
                                id,
                                match existing {
                                    Some((card, etag)) => Change::Edit {
                                        card,
                                        etag,
                                        name,
                                        emails,
                                    },
                                    None => Change::Create { book, name, emails },
                                },
                            )
                        }
                    };
                    self.run_directory(op);
                }
                _ => (),
            }
            return Ok(());
        }
        let target = state.rows.get(state.selected).map(|r| r.0.clone());
        let disconnect = "Disconnect this account? This clears its local directory and automatic trust. Individually approved contacts and server data remain.";
        let automatic = "Trust current and future addresses in this book? Anyone who can edit it could grant Warm access. New contacts enter FYI with images set to Ask.";
        match (key.code, target) {
            (Esc, _) => self.screen = Screen::Contacts,
            (Down | Char('j'), _) => {
                state.selected = (state.selected + 1).min(state.rows.len().saturating_sub(1))
            }
            (Up | Char('k'), _) => state.selected = state.selected.saturating_sub(1),
            (PageDown, _) => {
                state.selected = (state.selected + 10).min(state.rows.len().saturating_sub(1))
            }
            (PageUp, _) => state.selected = state.selected.saturating_sub(10),
            (Home, _) => state.selected = 0,
            (End, _) => state.selected = state.rows.len().saturating_sub(1),
            _ if state.job.is_some() => {
                self.status = Some("An address book update is already running".into())
            }
            (Char('a'), _) => {
                state.editor = Some(Editor {
                    form: Form::Account(AccountAuthentication::Password),
                    values: vec![Zeroizing::new(String::new()); 4],
                    index: 0,
                })
            }
            (
                Char('s'),
                Some(Target::Account(id) | Target::Book(id, _) | Target::Card(id, _, _)),
            ) => self.run_directory(Operation::Sync(id)),
            (Char('d'), Some(Target::Account(id))) => {
                state.confirm = Some((disconnect.into(), Operation::Disconnect(id)));
            }
            (Char('1'), Some(Target::Book(_, book))) => {
                self.run_directory(Operation::Mode(book, Mode::Directory))
            }
            (Char('2'), Some(Target::Book(_, book))) => {
                self.run_directory(Operation::Mode(book, Mode::Review))
            }
            (Char('3'), Some(Target::Book(_, book))) => {
                state.confirm = Some((automatic.into(), Operation::Mode(book, Mode::Automatic)));
            }
            (Char('n'), Some(Target::Book(id, book))) => {
                state.editor = Some(Editor {
                    form: Form::Contact(id, book, None),
                    values: vec![Zeroizing::new(String::new()); 2],
                    index: 0,
                })
            }
            (Char('e' | 'd'), Some(Target::Card(id, card, _))) => {
                let Some(c) = state.data.cards.iter().find(|c| c.id == card) else {
                    return Ok(());
                };
                if key.code == Char('d') {
                    let prompt = format!("Delete {} on the server and all synced devices?", c.name);
                    let operation = Operation::Modify(
                        id,
                        Change::Delete {
                            card,
                            etag: c.etag.clone(),
                        },
                    );
                    state.confirm = Some((prompt, operation));
                } else {
                    let emails = c
                        .emails
                        .iter()
                        .map(|e| e.address.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    state.editor = Some(Editor {
                        form: Form::Contact(id, c.book_id, Some((card, c.etag.clone()))),
                        values: vec![Zeroizing::new(c.name.clone()), Zeroizing::new(emails)],
                        index: 0,
                    });
                }
            }
            (Char('x' | 't'), Some(Target::Card(_, card, Some(address))))
                if state.can_review(card, &address) =>
            {
                let approve = key.code == Char('t');
                self.run_directory(Operation::Review(card, address, approve));
            }
            _ => (),
        }
        Ok(())
    }
}
