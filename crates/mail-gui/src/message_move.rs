use lizard_mail_backend::http_api::MailClient as Backend;
use super::{
    empty_state, load_folder_management, management_header, nav_button,
    refresh_active_filtered_list, reload_all_queues, start_next_account_sync, App, ListScope,
    Screen, UiMessage, COLD, DANGER, MUTED,
};
use iced::{
    alignment,
    widget::{button, column, container, row, scrollable, text, Space},
    Color, Element, Length, Task,
};
use lizard_mail_backend::{
    Account, AccountId, Folder, FolderId, FolderKind, Message, MessageId,
};
use std::collections::HashSet;

pub(super) struct Picker {
    messages: Vec<MessageId>,
    bulk: bool,
    source: Option<FolderId>,
    destinations: Option<Result<Vec<Folder>, String>>,
}

#[derive(Clone)]
pub(super) enum Event {
    Open(MessageId),
    OpenBulk,
    DestinationsLoaded(u64, Result<Vec<Folder>, String>),
    Confirm(FolderId),
    Finished(bool, Result<MoveOutcome, String>),
    ShowStatus(String),
}

#[derive(Clone)]
pub(super) struct MoveOutcome {
    moved: Vec<MessageId>,
    already_there: Vec<MessageId>,
    account_to_sync: Option<AccountId>,
    status: String,
}

pub(super) fn update_move(app: &mut App, event: Event) -> Task<UiMessage> {
    match event {
        Event::Open(id) => open_picker(app, vec![id], false),
        Event::OpenBulk if app.has_spam_selection() => Task::none(),
        Event::OpenBulk => {
            let mut messages = app.selected_messages.keys().copied().collect::<Vec<_>>();
            messages.sort_unstable();
            open_picker(app, messages, true)
        }
        Event::DestinationsLoaded(request, result) => {
            if app.screen == Screen::MessageMove && app.move_request == request {
                if let Some(picker) = &mut app.move_picker {
                    picker.destinations = Some(result);
                }
            }
            Task::none()
        }
        Event::Confirm(folder_id) => {
            if app.screen != Screen::MessageMove {
                return Task::none();
            }
            let (Some(backend), Some(picker)) = (app.backend.clone(), app.move_picker.as_ref())
            else {
                return Task::none();
            };
            if !picker
                .destinations
                .as_ref()
                .and_then(|result| result.as_ref().ok())
                .is_some_and(|folders| folders.iter().any(|folder| folder.id == folder_id))
            {
                return Task::none();
            }
            let picker = app.move_picker.take().unwrap();
            app.screen = Screen::Mail;
            app.status = "Moving mail…".into();
            Task::perform(
                move_messages(backend, picker.messages, picker.source, folder_id),
                move |result| UiMessage::Move(Event::Finished(picker.bulk, result)),
            )
        }
        Event::Finished(bulk, Ok(outcome)) => {
            if bulk {
                for id in outcome.moved.iter().chain(&outcome.already_there) {
                    app.selected_messages.remove(id);
                }
            }
            let mut refresh = vec![refresh_active_filtered_list(app)];
            refresh.extend(reload_all_queues(app));
            let mut tasks =
                vec![
                    Task::batch(refresh).chain(Task::done(UiMessage::Move(Event::ShowStatus(
                        outcome.status,
                    )))),
                ];
            if let Some(account) = outcome.account_to_sync {
                // An existing sync may have already processed its outbox.
                if !app.sync_queue.contains(&account) {
                    app.sync_queue.push_back(account);
                }
                tasks.push(start_next_account_sync(app));
            }
            Task::batch(tasks)
        }
        Event::Finished(_, Err(error)) => {
            app.status = format!("Move failed. {error}");
            Task::none()
        }
        Event::ShowStatus(status) => {
            app.status = status;
            Task::none()
        }
    }
}

fn open_picker(app: &mut App, messages: Vec<MessageId>, bulk: bool) -> Task<UiMessage> {
    let Some(backend) = app.backend.clone() else {
        return Task::none();
    };
    if messages.is_empty() {
        return Task::none();
    }
    let current_folder = match app.scope {
        ListScope::Folder(id, _) => Some(id),
        _ => None,
    };
    let source = current_folder.filter(|id| {
        app.folders
            .iter()
            .any(|folder| folder.id == *id && folder.kind == FolderKind::Remote)
    });
    app.move_request += 1;
    let request = app.move_request;
    app.move_picker = Some(Picker {
        messages: messages.clone(),
        bulk,
        source,
        destinations: None,
    });
    app.screen = Screen::MessageMove;
    Task::perform(
        load_destinations(
            backend,
            app.accounts.clone(),
            messages,
            current_folder,
            source,
        ),
        move |result| UiMessage::Move(Event::DestinationsLoaded(request, result)),
    )
}

#[derive(Clone, Copy, PartialEq)]
enum Placement {
    Local,
    Remote(FolderId),
    AlreadyThere,
}

fn placement(
    message: &Message,
    destination: &Folder,
    source: Option<FolderId>,
) -> Option<Placement> {
    match destination.kind {
        FolderKind::Local => Some(if message.local_folder_ids.as_slice() == [destination.id] {
            Placement::AlreadyThere
        } else {
            Placement::Local
        }),
        FolderKind::Remote => {
            let account = destination.account_id?;
            let instances = || {
                message
                    .instances
                    .iter()
                    .filter(|instance| instance.account_id == account)
            };
            if let Some(instance) = instances().find(|instance| {
                instance.folder_id != destination.id
                    && source.is_none_or(|source| instance.folder_id == source)
            }) {
                Some(Placement::Remote(instance.folder_id))
            } else if source.is_none_or(|source| source == destination.id)
                && instances().any(|instance| instance.folder_id == destination.id)
            {
                Some(Placement::AlreadyThere)
            } else {
                None
            }
        }
    }
}

async fn load_destinations(
    backend: Backend,
    accounts: Vec<Account>,
    messages: Vec<MessageId>,
    current_folder: Option<FolderId>,
    source: Option<FolderId>,
) -> Result<Vec<Folder>, String> {
    let data = load_folder_management(backend.clone(), accounts).await?;
    let mut folders = data.folders;
    folders.retain(|folder| {
        Some(folder.id) != current_folder
            && (folder.kind == FolderKind::Local
                || data
                    .states
                    .get(&folder.id)
                    .is_some_and(|state| state.remote_present && state.selectable))
    });
    let mut changed = HashSet::new();
    for id in messages {
        if folders.is_empty() {
            break;
        }
        let message = backend
            .messages()
            .get(id)
            .await
            .map_err(|error| error.to_string())?;
        folders.retain(|folder| match placement(&message, folder, source) {
            Some(Placement::AlreadyThere) => true,
            Some(_) => {
                changed.insert(folder.id);
                true
            }
            None => false,
        });
    }
    folders.retain(|folder| changed.contains(&folder.id));
    Ok(folders)
}

async fn move_messages(
    backend: Backend,
    messages: Vec<MessageId>,
    source: Option<FolderId>,
    folder_id: FolderId,
) -> Result<MoveOutcome, String> {
    let folder = backend
        .folders()
        .get(folder_id)
        .await
        .map_err(|error| error.to_string())?;
    let mut moved = Vec::new();
    let mut already_there = Vec::new();
    let mut failed = 0;
    let mut first_error = None;
    for id in messages {
        let result: Result<bool, String> = async {
            let message = backend
                .messages()
                .get(id)
                .await
                .map_err(|error| error.to_string())?;
            match placement(&message, &folder, source) {
                Some(Placement::Local) => {
                    backend
                        .messages()
                        .move_to_local_folder(id, folder_id)
                        .await
                        .map_err(|error| error.to_string())?;
                    Ok(true)
                }
                Some(Placement::Remote(source)) => {
                    backend
                        .imap_mutations()
                        .move_to(id, source, folder_id)
                        .await
                        .map_err(|error| error.to_string())?;
                    Ok(true)
                }
                Some(Placement::AlreadyThere) => Ok(false),
                None => Err("Message has no movable copy for that destination".into()),
            }
        }
        .await;
        match result {
            Ok(true) => moved.push(id),
            Ok(false) => already_there.push(id),
            Err(error) => {
                failed += 1;
                first_error.get_or_insert(error);
            }
        }
    }
    let verb = match folder.kind {
        FolderKind::Local => "Moved",
        FolderKind::Remote => "Queued moves for",
    };
    let mut status = format!("{verb} {} to {}", message_count(moved.len()), folder.name);
    if !already_there.is_empty() {
        status.push_str(&format!(" · {} already there", already_there.len()));
    }
    if let Some(error) = first_error {
        status.push_str(&format!(" · {failed} failed. {error}"));
    }
    let account_to_sync = folder
        .account_id
        .filter(|_| folder.kind == FolderKind::Remote && !moved.is_empty());
    Ok(MoveOutcome {
        moved,
        already_there,
        account_to_sync,
        status,
    })
}

fn message_count(count: usize) -> String {
    if count == 1 {
        "1 message".into()
    } else {
        format!("{count} messages")
    }
}

pub(super) fn view(app: &App) -> Element<'_, UiMessage> {
    let Some(picker) = &app.move_picker else {
        return empty_state("No messages selected", "Return to mail.");
    };
    let mut rows = column![].spacing(7);
    match &picker.destinations {
        None => rows = rows.push(text("Finding destinations…").color(MUTED)),
        Some(Err(error)) => {
            rows = rows.push(text(format!("Could not load destinations. {error}")).color(DANGER))
        }
        Some(Ok(folders)) if folders.is_empty() => {
            rows =
                rows.push(text("No other folder can accept all selected messages.").color(MUTED));
        }
        Some(Ok(folders)) => {
            for folder in folders {
                let account = folder
                    .account_id
                    .and_then(|id| app.accounts.iter().find(|account| account.id == id))
                    .map(|account| account.name.as_str());
                rows = rows.push(
                    button(
                        row![
                            column![
                                text(&folder.name).size(14).color(Color::WHITE),
                                text(account.unwrap_or("Local folder"))
                                    .size(10)
                                    .color(MUTED),
                            ],
                            Space::with_width(Length::Fill),
                            text("Move →").size(11),
                        ]
                        .align_y(alignment::Vertical::Center),
                    )
                    .padding(12)
                    .width(Length::Fill)
                    .style(nav_button(false, COLD))
                    .on_press(UiMessage::Move(Event::Confirm(folder.id))),
                );
            }
        }
    }
    column![
        management_header(
            &format!("Move {}", message_count(picker.messages.len())),
            "Local moves take effect immediately. Server moves sync with the account.",
        ),
        container(
            button(text("Cancel").size(12))
                .padding([8, 12])
                .style(nav_button(false, MUTED))
                .on_press(UiMessage::ReturnToMail)
        )
        .padding([10, 24]),
        scrollable(container(rows).padding([0, 24])).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}
