use super::*;
use iced::widget::column;
use lizard_mail_backend::{
    ContactSuggestion, InitialImportProgress, InitialImportReport, InitialImportStep,
    NewContactRelationship,
};

#[derive(Clone)]
pub(super) enum SyncOutput {
    Regular(ImapAccountSyncReport),
    Jmap(lizard_mail_backend::JmapSyncReport),
    Import {
        step: InitialImportStep,
        report: InitialImportReport,
        continuing: bool,
        offer_contacts: bool,
    },
}

pub(super) async fn sync_account(backend: Backend, id: AccountId) -> Result<SyncOutput, String> {
    sync_account_inner(backend, id)
        .await
        .map_err(|error| error.to_string())
}

pub(super) async fn pending_review(
    backend: &Backend,
    accounts: &[Account],
) -> Result<Option<AccountId>, String> {
    for account in accounts {
        let id = account.id;
        let scheduled = backend
            .preferences()
            .get::<InitialImportProgress>(&format!("gui.imap.import.{id}"))
            .await
            .map_err(|error| error.to_string())?
            .is_some_and(|progress| {
                progress.offer_contacts
                    && !matches!(progress.step, Some(InitialImportStep::RecentHeaders { .. }))
            });
        if scheduled
            && backend
                .onboarding()
                .state(id)
                .await
                .map_err(|error| error.to_string())?
                .completed_at
                .is_none()
        {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

async fn sync_account_inner(
    backend: Backend,
    id: AccountId,
) -> lizard_mail_backend::Result<SyncOutput> {
    if backend.accounts().get(id).await?.kind == AccountKind::Jmap {
        return backend.jmap().sync_once(id).await.map(SyncOutput::Jmap);
    }
    let worker = backend.managed_imap_account_engine(ImapAccountEngineConfig::default())?;
    if backend.is_remote() { return worker.sync_once(id).await.map(SyncOutput::Regular); }
    let key = format!("gui.imap.import.{id}");
    let preferences = backend.preferences();
    let progress = preferences.get::<InitialImportProgress>(&key).await?;
    let mut progress = match progress {
        Some(progress) => progress,
        None if worker.state(id).await?.last_success_at.is_none() => {
            let since = Utc::now().date_naive() - chrono::Days::new(30);
            let offer_contacts = backend.accounts().list().await?.len() == 1
                && backend.contacts().list().await?.is_empty();
            let progress = InitialImportProgress {
                step: Some(InitialImportStep::RecentHeaders { since }),
                history_before: None,
                offer_contacts,
            };
            preferences.set(&key, &progress).await?;
            progress
        }
        None => return worker.sync_once(id).await.map(SyncOutput::Regular),
    };
    let Some(step) = progress.step else {
        return worker.sync_once(id).await.map(SyncOutput::Regular);
    };
    let report = worker.initial_import(id, step).await?;
    progress.step = match step {
        InitialImportStep::RecentHeaders { .. } => {
            progress.history_before = report.history_before;
            Some(InitialImportStep::RecentBodies)
        }
        InitialImportStep::RecentBodies => progress
            .history_before
            .map(|before| InitialImportStep::History { before }),
        InitialImportStep::History { .. } => report
            .history_before
            .map(|before| InitialImportStep::History { before }),
    };
    preferences.set(&key, &progress).await?;
    let offer_contacts =
        progress.offer_contacts && backend.onboarding().state(id).await?.completed_at.is_none();
    Ok(SyncOutput::Import {
        step,
        report,
        continuing: progress.step.is_some(),
        offer_contacts,
    })
}

pub(super) struct Review {
    account: AccountId,
    suggestions: Vec<ContactSuggestion>,
    names: HashMap<String, String>,
    routes: HashMap<String, WarmRoute>,
    revision: Option<NaiveDate>,
    request: u64,
    loading: bool,
    busy: bool,
}

#[derive(Clone)]
pub(super) enum Message {
    Open,
    Loaded(
        AccountId,
        u64,
        Result<Option<(Option<NaiveDate>, Vec<ContactSuggestion>)>, String>,
    ),
    Name(String, String),
    Route(String, WarmRoute),
    Decide(String, bool),
    Decided(AccountId, String, Result<Option<Contact>, String>),
    Finish(bool),
    Finished(AccountId, Result<(), String>),
}

pub(super) fn begin(app: &mut App, account: AccountId) -> Task<UiMessage> {
    if app.initial_contacts.is_some() {
        return Task::none();
    }
    app.initial_contacts = Some(Review {
        account,
        suggestions: Vec::new(),
        names: HashMap::new(),
        routes: HashMap::new(),
        revision: None,
        request: 0,
        loading: false,
        busy: false,
    });
    if matches!(app.screen, Screen::Accounts | Screen::Mail) && app.composer.is_none() {
        app.screen = Screen::InitialContacts;
    }
    refresh(app)
}

pub(super) fn refresh(app: &mut App) -> Task<UiMessage> {
    if app.screen != Screen::InitialContacts {
        return Task::none();
    }
    let (Some(backend), Some(review)) = (app.backend.clone(), app.initial_contacts.as_mut()) else {
        return Task::none();
    };
    if review.loading || review.busy {
        return Task::none();
    }
    review.loading = true;
    review.request += 1;
    let request = review.request;
    let account = review.account;
    let loaded = review.revision;
    Task::perform(
        async move {
            let revision = backend
                .preferences()
                .get::<NaiveDate>(&format!("imap.import.headers.{account}"))
                .await
                .map_err(|error| error.to_string())?;
            let oldest = Utc::now().date_naive() - chrono::Days::new(183);
            let revision = revision.map(|date| date.max(oldest));
            if loaded.is_some() && loaded == revision {
                return Ok(None);
            }
            let since = (Utc::now() - chrono::Duration::days(183)).timestamp();
            let suggestions = backend
                .onboarding()
                .contact_suggestions(account, since, 20)
                .await
                .map_err(|error| error.to_string())?;
            Ok(Some((revision, suggestions)))
        },
        move |result| UiMessage::InitialContacts(Message::Loaded(account, request, result)),
    )
}

pub(super) fn update(app: &mut App, message: Message) -> Task<UiMessage> {
    let Some(review) = app.initial_contacts.as_mut() else {
        return Task::none();
    };
    let account = review.account;
    match message {
        Message::Open => {
            app.screen = Screen::InitialContacts;
            return refresh(app);
        }
        Message::Loaded(id, request, result) if id == account && request == review.request => {
            review.loading = false;
            if !review.busy {
                match result {
                    Ok(Some((revision, suggestions))) => {
                        review.revision = revision;
                        review.suggestions = suggestions;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        app.status = format!("Could not load suggested contacts · {error}")
                    }
                }
            }
        }
        Message::Name(address, name) => {
            review
                .names
                .insert(address, name.chars().take(256).collect());
        }
        Message::Route(address, route) => {
            review.routes.insert(address, route);
        }
        Message::Decide(address, accept) if !review.busy => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            let Some(suggestion) = review
                .suggestions
                .iter()
                .find(|value| value.address == address)
            else {
                return Task::none();
            };
            let name = review
                .names
                .get(&address)
                .map(String::as_str)
                .or(suggestion.claimed_name.as_deref())
                .unwrap_or(&address)
                .trim()
                .to_owned();
            if accept && name.is_empty() {
                app.status = "Enter a name for the contact".into();
                return Task::none();
            }
            let route = review
                .routes
                .get(&address)
                .copied()
                .unwrap_or(suggestion.suggested_warm_route);
            let action = route == WarmRoute::Action;
            let relationship = NewContactRelationship {
                kind: suggestion.suggested_kind,
                warm_route: route,
                may_create_obligations: action,
                notify: action,
                remote_content: RemoteContentPolicy::Ask,
            };
            review.busy = true;
            review.request += 1;
            review.loading = false;
            let callback_address = address.clone();
            return Task::perform(
                async move {
                    let onboarding = backend.onboarding();
                    if accept {
                        onboarding
                            .accept_contact(
                                account,
                                &address,
                                NewContact {
                                    display_name: name.clone(),
                                    addresses: vec![ContactAddress {
                                        address: address.clone(),
                                        accepted_name: Some(name),
                                    }],
                                },
                                relationship,
                            )
                            .await
                            .map(Some)
                    } else {
                        onboarding
                            .dismiss_contact(account, &address)
                            .await
                            .map(|()| None)
                    }
                    .map_err(|error| error.to_string())
                },
                move |result| {
                    UiMessage::InitialContacts(Message::Decided(
                        account,
                        callback_address.clone(),
                        result,
                    ))
                },
            );
        }
        Message::Decided(id, address, result) if id == account => {
            review.busy = false;
            match result {
                Ok(contact) => {
                    review.suggestions.retain(|value| value.address != address);
                    review.names.remove(&address);
                    review.routes.remove(&address);
                    if let Some(contact) = contact {
                        app.contacts.push(contact);
                        app.contacts
                            .sort_by(|a, b| a.display_name.cmp(&b.display_name));
                    }
                    review.revision = None;
                    return refresh(app);
                }
                Err(error) => app.status = format!("Could not save contact decision · {error}"),
            }
        }
        Message::Finish(skipped) if !review.busy => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            review.busy = true;
            return Task::perform(
                async move {
                    backend
                        .onboarding()
                        .complete(account, skipped)
                        .await
                        .map(|_| ())
                        .map_err(|error| error.to_string())
                },
                move |result| UiMessage::InitialContacts(Message::Finished(account, result)),
            );
        }
        Message::Finished(id, result) if id == account => {
            review.busy = false;
            match result {
                Ok(()) => {
                    app.initial_contacts = None;
                    return Task::done(UiMessage::SelectQueue(app.queue));
                }
                Err(error) => app.status = format!("Could not finish contact setup · {error}"),
            }
        }
        _ => {}
    }
    Task::none()
}

pub(super) fn view(app: &App) -> Element<'_, UiMessage> {
    let Some(review) = &app.initial_contacts else {
        return empty_state("No contact suggestions", "Open Mail to see your inbox.");
    };
    let to_ui = UiMessage::InitialContacts;
    let review_rows = review
        .suggestions
        .iter()
        .fold(column![].spacing(8), |rows, suggestion| {
            let address = &suggestion.address;
            let name = review
                .names
                .get(address)
                .map(String::as_str)
                .or(suggestion.claimed_name.as_deref())
                .unwrap_or(address);
            let route = review
                .routes
                .get(address)
                .copied()
                .unwrap_or(suggestion.suggested_warm_route);
            let name_address = address.clone();
            let mut name_field = text_input("Contact name", name).padding([6, 8]).size(13);
            if !review.busy {
                name_field = name_field
                    .on_input(move |name| to_ui(Message::Name(name_address.clone(), name)));
            }
            rows.push(
                container(
                    column![
                        text(address).font(super::address_review::FONT).size(15).color(Color::WHITE),
                        text(suggestion.suggestion_reasons.join(" · "))
                            .size(12)
                            .color(MUTED),
                        row![
                            name_field,
                            button(text("Action").size(12))
                                .style(nav_button(route == WarmRoute::Action, ACTION))
                                .on_press_maybe((!review.busy).then(|| to_ui(Message::Route(
                                    address.clone(),
                                    WarmRoute::Action
                                )))),
                            button(text("FYI").size(12))
                                .style(nav_button(route == WarmRoute::Fyi, FYI))
                                .on_press_maybe((!review.busy).then(|| to_ui(Message::Route(
                                    address.clone(),
                                    WarmRoute::Fyi
                                )))),
                            button(text("Add contact").size(12))
                                .style(nav_button(true, SUCCESS))
                                .on_press_maybe(
                                    (!review.busy)
                                        .then(|| to_ui(Message::Decide(address.clone(), true)))
                                ),
                            button(text("Dismiss").size(12))
                                .style(nav_button(false, MUTED))
                                .on_press_maybe(
                                    (!review.busy)
                                        .then(|| to_ui(Message::Decide(address.clone(), false)))
                                ),
                        ]
                        .spacing(8)
                        .align_y(alignment::Vertical::Center),
                    ]
                    .spacing(5),
                )
                .padding(12)
                .width(Length::Fill)
                .style(panel(READER_CHROME, LINE)),
            )
        });
    let list: Element<'_, UiMessage> = if review.suggestions.is_empty() {
        empty_state(
            "No suggestions yet",
            "You can go to Mail while older messages continue importing.",
        )
    } else {
        scrollable(review_rows).height(Length::Fill).into()
    };
    column![
        management_header(
            "Starting contacts",
            "Check each address and claimed name before trusting the sender."
        ),
        container(list).padding([12, 24]).height(Length::Fill),
        container(
            row![
                button(text("Skip contact setup"))
                    .style(nav_button(false, MUTED))
                    .on_press_maybe((!review.busy).then_some(to_ui(Message::Finish(true)))),
                button(text("Finish and open Mail"))
                    .style(nav_button(true, SUCCESS))
                    .on_press_maybe((!review.busy).then_some(to_ui(Message::Finish(false)))),
            ]
            .spacing(10)
        )
        .padding([12, 24]),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_headers_open_contact_review_and_queue_body_download() {
        let (mut app, _) = App::new(PathBuf::new());
        app.screen = Screen::Accounts;
        let id = AccountId::new();
        app.syncing_accounts.insert(id);
        let since = Utc::now().date_naive() - chrono::Days::new(30);
        let _ = super::super::update(
            &mut app,
            UiMessage::AccountSynced(
                id,
                Ok(SyncOutput::Import {
                    step: InitialImportStep::RecentHeaders { since },
                    report: InitialImportReport {
                        headers: 3,
                        history_before: Some(since),
                        ..Default::default()
                    },
                    continuing: true,
                    offer_contacts: true,
                }),
            ),
        );
        assert_eq!(app.screen, Screen::InitialContacts);
        assert_eq!(app.initial_contacts.as_ref().unwrap().account, id);
        assert!(!app.syncing_accounts.contains(&id));
        assert!(app.status.contains("Downloading bodies"));
    }
}
