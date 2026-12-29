//! Display-server-free driver for the real Iced application state machine.
//!
//! This module is feature-gated so production packages do not expose test
//! controls or depend directly on `iced_runtime`. It executes every async
//! [`Task`] emitted by `update`, then feeds its output back through `update`
//! exactly as the native event loop does. Window, clipboard, and widget
//! effects are intentionally ignored; protocol, storage, keyboard, and
//! security-policy effects are not.

use super::*;
use iced::futures::StreamExt;
use iced::keyboard::{key, Key, Location, Modifiers};
use iced_runtime::{task::into_stream, Action};
use std::collections::VecDeque;
use std::path::Path;

const MAX_TASK_OUTPUTS: usize = 16_384;

/// Result of copying ordinary rendered body text with a pointer drag.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DragSelectionCopy {
    pub selected: String,
    pub primary_clipboard: Option<String>,
    pub standard_clipboard: Option<String>,
}

/// Drive the production reader hit-testing and clipboard path with a literal pointer drag.
/// Integration tests feed this function geometry emitted by the disposable
/// renderer worker, so the assertion covers ordinary HTML text all the way
/// from layout metadata through the selection copied by the GUI.
pub fn drag_select_rendered_text(
    source_width: u32,
    source_height: u32,
    selection_text: String,
    fragments: Vec<SelectionFragment>,
    start: (f32, f32),
    end: (f32, f32),
) -> Option<DragSelectionCopy> {
    let (selected, primary_clipboard, standard_clipboard) =
        selectable_image::drag_selection_for_test(
            source_width,
            source_height,
            selection_text,
            fragments,
            start,
            end,
        )?;
    Some(DragSelectionCopy {
        selected,
        primary_clipboard,
        standard_clipboard,
    })
}

/// Stable, assertion-friendly view of security-sensitive GUI state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub screen: &'static str,
    pub queue: &'static str,
    pub mode: &'static str,
    pub status: String,
    pub subjects: Vec<String>,
    pub selected_count: usize,
    pub active_subject: Option<String>,
    pub active_sender: Option<String>,
    pub active_finding_codes: Vec<String>,
    pub active_message_blocked: bool,
    pub security_interstitial_visible: bool,
    pub restricted_override: bool,
    pub calendar_accounts: usize,
    pub calendars: usize,
    pub calendar_events: usize,
    pub outbox: usize,
    pub sent_submissions: usize,
}

/// Keys understood by the application's global keyboard handler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TestKey {
    Character(char),
    Enter,
    Escape,
    ArrowUp,
    ArrowDown,
    PageUp,
    PageDown,
}

/// Bulk commands correspond to the actual toolbar actions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TestBulkAction {
    MarkRead,
    MarkUnread,
    Done,
    ReportSpam,
    Trash,
}

/// Headless owner of the real GUI model and update loop.
pub struct GuiHarness {
    app: App,
}

impl GuiHarness {
    /// Open a profile and run startup exactly as the native application does,
    /// including its initial background synchronization attempt.
    pub async fn open(profile: impl AsRef<Path>) -> Result<Self, String> {
        let (app, _) = App::new(profile.as_ref().to_path_buf());
        let backend = Backend::open(lizard_mail_backend::BackendConfig::new(profile.as_ref())).await.map_err(|error| error.to_string())?;
        let mut harness = Self { app };
        let tasks = update(&mut harness.app, UiMessage::Bootstrapped(bootstrap_backend(backend).await));
        harness.run_task(tasks).await?;
        Ok(harness)
    }

    /// Stop autonomous workers when a test needs to deterministically drive
    /// a single SMTP or synchronization attempt itself. Durable state and
    /// backend-event handling remain available.
    pub fn stop_smtp_worker(&mut self) {
        self.app.smtp_worker = None;
    }

    /// Feed a literal keyboard press through the application's keyboard
    /// handler and settle every async task it produces.
    pub async fn press(&mut self, key: TestKey) -> Result<(), String> {
        let logical = match key {
            TestKey::Character(value) => Key::Character(value.to_string().into()),
            TestKey::Enter => Key::Named(key::Named::Enter),
            TestKey::Escape => Key::Named(key::Named::Escape),
            TestKey::ArrowUp => Key::Named(key::Named::ArrowUp),
            TestKey::ArrowDown => Key::Named(key::Named::ArrowDown),
            TestKey::PageUp => Key::Named(key::Named::PageUp),
            TestKey::PageDown => Key::Named(key::Named::PageDown),
        };
        let text = match key {
            TestKey::Character(value) => Some(value.to_string().into()),
            _ => None,
        };
        let event = keyboard::Event::KeyPressed {
            key: logical.clone(),
            modified_key: logical,
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers: Modifiers::default(),
            text,
        };
        self.dispatch(UiMessage::Keyboard(event)).await
    }

    /// Select every row currently visible using the same `a` shortcut a user
    /// presses in the native client.
    pub async fn select_all_visible(&mut self) -> Result<(), String> {
        self.press(TestKey::Character('a')).await
    }

    pub async fn search(&mut self, query: &str) -> Result<(), String> {
        self.dispatch(UiMessage::SearchChanged(query.into()))
            .await?;
        self.dispatch(UiMessage::SearchSubmit).await
    }

    pub async fn run_saved_search(&mut self, id: SavedSearchId) -> Result<(), String> {
        self.dispatch(UiMessage::RunSavedSearch(id)).await
    }

    pub async fn report_active_message_as_spam(&mut self) -> Result<(), String> {
        let id = self
            .app
            .active_tab
            .ok_or_else(|| "no active message".to_owned())?;
        self.dispatch(UiMessage::ReportSpam(id)).await
    }

    /// Activate one of the visible bulk-action toolbar commands.
    pub async fn apply_bulk(&mut self, action: TestBulkAction) -> Result<(), String> {
        let action = match action {
            TestBulkAction::MarkRead => BulkAction::MarkRead,
            TestBulkAction::MarkUnread => BulkAction::MarkUnread,
            TestBulkAction::Done => BulkAction::Done,
            TestBulkAction::ReportSpam => BulkAction::ReportSpam,
            TestBulkAction::Trash => BulkAction::Trash,
        };
        self.dispatch(UiMessage::BulkApply(action)).await
    }

    /// Compose through the GUI draft/review/outbox flow. Test code supplies
    /// text directly to the editor model because Iced's native text widget is
    /// the one display-server effect the headless runtime cannot execute.
    pub async fn compose_and_enqueue(
        &mut self,
        account_id: AccountId,
        to: impl Into<String>,
        subject: impl Into<String>,
        body: impl Into<String>,
    ) -> Result<(), String> {
        self.compose_and_enqueue_as(account_id, None, to, subject, body)
            .await
    }

    pub async fn compose_and_enqueue_as(
        &mut self,
        account_id: AccountId,
        identity: Option<AccountIdentityId>,
        to: impl Into<String>,
        subject: impl Into<String>,
        body: impl Into<String>,
    ) -> Result<(), String> {
        self.dispatch(UiMessage::StartCompose).await?;
        if self.app.screen == Screen::ComposeAccount {
            self.dispatch(UiMessage::ChooseComposeAccount(account_id))
                .await?;
        }
        if self.app.screen != Screen::Compose {
            return Err(format!("composer did not open: {}", self.app.status));
        }
        if let Some(identity) = identity {
            self.dispatch(UiMessage::ComposeIdentityChanged(identity))
                .await?;
        }
        self.dispatch(UiMessage::ComposeToChanged(to.into()))
            .await?;
        self.dispatch(UiMessage::ComposeSubjectChanged(subject.into()))
            .await?;
        if let Some(composer) = self.app.composer.as_mut() {
            composer.body = text_editor::Content::with_text(&body.into());
            composer.dirty = true;
            composer.last_edit = Instant::now();
        }
        self.dispatch(UiMessage::ComposeSave(DraftSaveIntent::Review))
            .await?;
        if self.app.screen != Screen::ComposeReview {
            return Err(format!("compose review did not open: {}", self.app.status));
        }
        if identity.is_some_and(|id| {
            self.app
                .composer
                .as_ref()
                .and_then(Composer::identity)
                .map(|identity| identity.id)
                != Some(id)
        }) {
            return Err("the reviewed From identity does not match the selected alias".into());
        }
        self.dispatch(UiMessage::ComposeSend).await
    }

    pub async fn create_sending_alias(
        &mut self,
        account: AccountId,
        address: &str,
        name: &str,
        reply_to: &str,
    ) -> Result<AccountIdentityId, String> {
        use identities::{Event, Field};
        for event in [
            Event::Open(account),
            Event::Add,
            Event::Field(Field::Address, address.into()),
            Event::Field(Field::Name, name.into()),
            Event::Field(Field::ReplyTo, reply_to.into()),
            Event::Save,
        ] {
            self.dispatch(UiMessage::Identities(event)).await?;
        }
        self.app
            .backend
            .as_ref()
            .ok_or("no backend")?
            .account_identities()
            .list(account)
            .await
            .map_err(|error| error.to_string())?
            .into_iter()
            .find(|identity| identity.email_address == address)
            .map(|identity| identity.id)
            .ok_or_else(|| "the sending identity was not saved by the GUI".into())
    }

    pub async fn open_outgoing_sent(&mut self) -> Result<(), String> {
        self.dispatch(UiMessage::OpenSent).await
    }

    /// Continue past a security interstitial through the explicit restricted
    /// reader command. This never weakens link policy.
    pub async fn read_restricted(&mut self) -> Result<(), String> {
        let id = self
            .app
            .active_tab
            .ok_or_else(|| "no active message".to_owned())?;
        self.dispatch(UiMessage::ReadRestricted(id)).await
    }

    /// Exercise the Contacts entry point and the CardDAV account form.
    pub async fn open_address_books(&mut self) -> Result<(), String> {
        self.dispatch(UiMessage::OpenContacts).await?;
        self.dispatch(UiMessage::CardDav(carddav::Event::Open))
            .await
    }

    pub async fn start_carddav_account(&mut self) -> Result<(), String> {
        self.dispatch(UiMessage::CardDav(carddav::Event::Add))
            .await?;
        self.dispatch(UiMessage::CardDav(carddav::Event::Save))
            .await
    }

    /// Open the calendar-management screen and settle its backend load.
    pub async fn open_calendars(&mut self) -> Result<(), String> {
        self.dispatch(UiMessage::OpenCalendars).await
    }

    /// Override only transport trust and resource bounds for a controlled
    /// test server. Production clients retain the fail-closed defaults.
    pub fn set_caldav_config(&mut self, config: CalDavEngineConfig) {
        self.app.caldav_config = config;
    }

    /// Use the explicit in-process adapter after a test has independently
    /// proved that the production worker failed closed on this kernel.
    pub fn use_in_process_caldav_for_test(&mut self) {
        self.app.caldav_in_process_test_adapter = true;
    }

    /// Run discovery for an already-configured calendar account.
    pub async fn discover_calendar_account(&mut self, id: CalendarAccountId) -> Result<(), String> {
        self.dispatch(UiMessage::CalendarDiscover(id)).await
    }

    /// Synchronize an already-discovered calendar through the GUI action.
    pub async fn sync_calendar(&mut self, id: CalendarId) -> Result<(), String> {
        self.dispatch(UiMessage::CalendarSync(id)).await
    }

    pub async fn open_calendar(&mut self, id: CalendarId) -> Result<(), String> {
        self.dispatch(UiMessage::OpenCalendar(id)).await
    }

    /// Reopen queue state from durable storage, equivalent to the refresh
    /// caused by a backend event or mutation completion.
    pub async fn refresh_mail(&mut self) -> Result<(), String> {
        let tasks = reload_all_queues(&mut self.app);
        self.run_task(Task::batch(tasks)).await
    }

    pub fn backend(&self) -> Option<lizard_mail_backend::Backend> {
        match &self.app.backend {
            Some(Backend::Embedded(backend)) => Some(backend.clone()),
            _ => None,
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        let active = self.app.active_message();
        let mut finding_codes = active
            .map(|message| {
                message
                    .findings
                    .iter()
                    .filter(|finding| finding.dismissed_at.is_none())
                    .map(|finding| finding.code.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        finding_codes.sort();
        let active_message_blocked = active.is_some_and(message_is_blocked);
        let restricted_override = self
            .app
            .active_tab
            .is_some_and(|id| self.app.restricted_overrides.contains(&id));
        Snapshot {
            screen: if self.app.screen == Screen::Mail && self.app.scope == ListScope::Sent {
                "sent"
            } else {
                screen_name(self.app.screen)
            },
            queue: self.app.queue.label(),
            mode: self.app.mode.label(),
            status: self.app.status.clone(),
            subjects: self
                .app
                .messages
                .iter()
                .map(|message| {
                    message
                        .subject
                        .clone()
                        .unwrap_or_else(|| "(no subject)".into())
                })
                .collect(),
            selected_count: self.app.selected_messages.len(),
            active_subject: active.and_then(|message| message.summary.subject.clone()),
            active_sender: active.and_then(|message| message.summary.from_address.clone()),
            active_finding_codes: finding_codes,
            active_message_blocked,
            security_interstitial_visible: active_message_blocked && !restricted_override,
            restricted_override,
            calendar_accounts: self.app.calendar_accounts.len(),
            calendars: self.app.calendars.len(),
            calendar_events: self.app.calendar_events.len(),
            outbox: self.app.submissions.len(),
            sent_submissions: self
                .app
                .submissions
                .iter()
                .filter(|submission| submission.status == SubmissionStatus::Sent)
                .count(),
        }
    }

    async fn dispatch(&mut self, message: UiMessage) -> Result<(), String> {
        let task = update(&mut self.app, message);
        self.run_task(task).await
    }

    async fn run_task(&mut self, task: Task<UiMessage>) -> Result<(), String> {
        let mut tasks = VecDeque::from([task]);
        let mut outputs = 0_usize;
        while let Some(task) = tasks.pop_front() {
            let Some(mut stream) = into_stream(task) else {
                continue;
            };
            loop {
                let action = tokio::time::timeout(Duration::from_secs(30), stream.next())
                    .await
                    .map_err(|_| "GUI task did not settle within 30 seconds".to_owned())?;
                let Some(action) = action else {
                    break;
                };
                match action {
                    Action::Output(message) => {
                        outputs += 1;
                        if outputs > MAX_TASK_OUTPUTS {
                            return Err("GUI task output limit exceeded".into());
                        }
                        tasks.push_back(update(&mut self.app, message));
                    }
                    Action::LoadFont { channel, .. } => {
                        let _ = channel.send(Ok(()));
                    }
                    Action::Widget(_)
                    | Action::Clipboard(_)
                    | Action::Window(_)
                    | Action::System(_)
                    | Action::Exit => {}
                }
            }
        }
        Ok(())
    }
}

fn screen_name(screen: Screen) -> &'static str {
    match screen {
        Screen::Connection => "connection",
        Screen::Identities => "identities",
        Screen::Mail => "mail",
        Screen::Accounts => "accounts",
        Screen::AccountEdit => "account_edit",
        Screen::InitialContacts => "initial_contacts",
        Screen::ComposeAccount => "compose_account",
        Screen::Compose => "compose",
        Screen::ComposeReview => "compose_review",
        Screen::Outgoing(OutgoingView::Drafts) => "drafts",
        Screen::Outgoing(OutgoingView::Outbox) => "outbox",
        Screen::RawMessage => "raw_message",
        Screen::MessageMove => "move",
        Screen::TrashConfirm => "trash_confirm",
        Screen::AttachmentReview => "attachment_review",
        Screen::MessageTags => "tags",
        Screen::SecurityEvidence => "security_evidence",
        Screen::LinkReview => "link_review",
        Screen::Waiting => "waiting",
        Screen::Folders => "folders",
        Screen::FolderEdit => "folder_edit",
        Screen::Contacts => "contacts",
        Screen::ContactEdit => "contact_edit",
        Screen::ContactHistory => "contact_history",
        Screen::ContactKeys => "contact_keys",
        Screen::ContactMerge => "contact_merge",
        Screen::ContactTransfer => "contact_transfer",
        Screen::ContactGroups => "contact_groups",
        Screen::MetaContacts => "meta_contacts",
        Screen::MetaContactEdit => "meta_contact_edit",
        Screen::MetaContactMembers => "meta_contact_members",
        Screen::MailingListSuggestions => "mailing_list_suggestions",
        Screen::Organization => "organization",
        Screen::SavedSearchEdit => "saved_search_edit",
        Screen::FilterRuleEdit => "filter_rule_edit",
        Screen::HeuristicEdit => "heuristic_edit",
        Screen::TaskEdit => "task_edit",
        Screen::Calendars => "calendars",
        Screen::CalendarAccountEdit => "calendar_account_edit",
        Screen::CalendarEvents => "calendar_events",
        Screen::CalendarEventEdit => "calendar_event_edit",
        Screen::OpenPgpSettings => "openpgp",
        Screen::Storage => "storage",
        Screen::Preferences => "preferences",
        Screen::Help => "help",
        Screen::CardDav => "carddav",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lizard_mail_backend::{CredentialStoragePolicy, IngestMessage};
    use sender_table::Column;

    #[tokio::test]
    async fn attachment_picker_applies_only_to_its_draft() {
        let profile = tempfile::tempdir().unwrap();
        let mut gui = GuiHarness::open(profile.path()).await.unwrap();
        let backend = gui.backend().unwrap();
        let account = backend
            .accounts()
            .add(NewAccount {
                name: "Attachment picker fixture".into(),
                kind: AccountKind::Imap,
                credential_ref: None,
                imap: Some(ImapSettings {
                    host: "127.0.0.1".into(),
                    port: 9,
                    username: "reader@example.test".into(),
                    security: ImapSecurity::ImplicitTls,
                }),
            })
            .await
            .unwrap();
        gui.app.accounts.push(account);
        gui.dispatch(UiMessage::StartCompose).await.unwrap();
        let composer = gui.app.composer.as_mut().unwrap();
        let draft = composer.draft.id;
        composer.busy = true;

        let path = profile.path().join("report with spaces.txt");
        std::fs::write(&path, b"attachment fixture").unwrap();
        gui.dispatch(UiMessage::ComposeAttachmentPicked(
            DraftId::new(),
            Some(path.clone()),
        ))
        .await
        .unwrap();
        assert!(gui
            .app
            .composer
            .as_ref()
            .unwrap()
            .draft
            .attachments
            .is_empty());
        gui.dispatch(UiMessage::ComposeAttachmentPicked(draft, None))
            .await
            .unwrap();
        assert!(!gui.app.composer.as_ref().unwrap().busy);
        gui.app.composer.as_mut().unwrap().busy = true;
        gui.dispatch(UiMessage::ComposeAttachmentPicked(draft, Some(path)))
            .await
            .unwrap();
        assert_eq!(
            backend.drafts().get(draft).await.unwrap().attachments[0].name,
            "report with spaces.txt"
        );
    }

    #[tokio::test]
    async fn reader_controls_load_workflow_and_tags_and_open_raw_from_security() {
        use lizard_mail_backend::RemoteMessageIdentity;

        let profile = tempfile::tempdir().unwrap();
        let mut gui = GuiHarness::open(profile.path()).await.unwrap();
        gui.press(TestKey::Escape).await.unwrap();
        let backend = gui.backend().unwrap();
        let account = backend
            .accounts()
            .add(NewAccount {
                name: "Fixture".into(),
                kind: AccountKind::Imap,
                credential_ref: None,
                imap: Some(ImapSettings {
                    host: "127.0.0.1".into(),
                    port: 9,
                    username: "reader@example.test".into(),
                    security: ImapSecurity::ImplicitTls,
                }),
            })
            .await
            .unwrap();
        let folder = backend
            .folders()
            .add(NewFolder {
                account_id: Some(account.id),
                name: "Inbox".into(),
                kind: FolderKind::Remote,
                remote_name: Some("INBOX".into()),
            })
            .await
            .unwrap();
        let id = backend.messages().ingest(IngestMessage {
            raw: b"From: sam@example.test\r\nTo: reader@example.test\r\nSubject: Invitation quote\r\n\r\nHello.".to_vec(),
            remote: Some(RemoteMessageIdentity {
                account_id: account.id,
                folder_id: folder.id,
                uid_validity: 1,
                uid: 1,
                mod_sequence: None,
                flags: Vec::new(),
            }),
            received_at: None,
            user_classification: Some(UserClassification::NotSpam),
        }).await.unwrap();
        let summary = backend.messages().get(id).await.unwrap().summary;
        gui.dispatch(UiMessage::OpenMessage(summary.clone()))
            .await
            .unwrap();
        assert_eq!(
            gui.app.loaded[&id].toolbar.workflow,
            Some(WorkflowView::ColdReview)
        );
        assert!(gui.app.loaded[&id].toolbar.tags.is_empty());

        gui.dispatch(UiMessage::OpenMessageTags(id)).await.unwrap();
        assert_eq!(gui.app.screen, Screen::MessageTags);
        gui.dispatch(UiMessage::TagNameChanged("Quote".into()))
            .await
            .unwrap();
        gui.dispatch(UiMessage::CreateMessageTag).await.unwrap();
        let tag = &gui.app.loaded[&id].toolbar.tags[0];
        assert_eq!(tag.name, "Quote");
        let tag_id = tag.id;
        gui.dispatch(UiMessage::ToggleMessageTag(tag_id))
            .await
            .unwrap();
        assert!(gui.app.loaded[&id].toolbar.tags.is_empty());
        gui.dispatch(UiMessage::ReturnToMail).await.unwrap();

        gui.dispatch(UiMessage::OpenSecurityEvidence(id))
            .await
            .unwrap();
        gui.dispatch(UiMessage::OpenRawMessage(id)).await.unwrap();
        assert_eq!(gui.app.screen, Screen::RawMessage);
        assert!(gui
            .app
            .raw_message
            .as_ref()
            .unwrap()
            .text
            .contains("Subject: Invitation quote"));
        gui.press(TestKey::Escape).await.unwrap();
        assert_eq!(gui.app.screen, Screen::SecurityEvidence);
        gui.press(TestKey::Escape).await.unwrap();

        backend
            .threads()
            .set_work_state(summary.thread_id, ThreadWorkStatus::Done, None)
            .await
            .unwrap();
        gui.dispatch(UiMessage::SelectTab(id)).await.unwrap();
        assert_eq!(
            gui.app.loaded[&id].toolbar.workflow,
            Some(WorkflowView::Done)
        );
    }

    #[tokio::test]
    async fn keyboard_browsing_replaces_the_active_tab_and_resumes_at_the_current_row() {
        let profile = tempfile::tempdir().unwrap();
        let mut gui = GuiHarness::open(profile.path()).await.unwrap();
        gui.press(TestKey::Escape).await.unwrap();
        let backend = gui.backend().unwrap();
        for index in 0..4 {
            backend
                .messages()
                .ingest(IngestMessage {
                    raw: format!(
                        "From: sender@example.test\r\nSubject: Invitation {index}\r\nMessage-ID: <keyboard-{index}@example.test>\r\n\r\nHello."
                    )
                    .into_bytes(),
                    remote: None,
                    received_at: Some(1_790_000_000 + index),
                    user_classification: Some(UserClassification::NotSpam),
                })
                .await
                .unwrap();
        }
        drop(backend);
        gui.refresh_mail().await.unwrap();
        for key in [
            TestKey::ArrowDown,
            TestKey::ArrowUp,
            TestKey::Character('j'),
            TestKey::Character('k'),
        ] {
            gui.press(TestKey::Character('3')).await.unwrap();
            assert_eq!(gui.app.messages.len(), 4);
            assert_eq!(gui.app.message_cursor, None);
            assert_eq!(gui.app.active_tab, None);
            gui.press(key).await.unwrap();
            assert_eq!(gui.app.message_cursor, Some(0));
            assert_eq!(gui.app.active_tab, None);
        }

        let rows = gui.app.messages.clone();
        gui.press(TestKey::ArrowDown).await.unwrap();
        gui.press(TestKey::Enter).await.unwrap();
        assert_eq!(gui.app.active_tab, Some(rows[1].id));
        gui.press(TestKey::ArrowDown).await.unwrap();
        assert_eq!(gui.app.active_tab, Some(rows[2].id));
        assert_eq!(gui.app.message_cursor, Some(2));
        assert_eq!(gui.app.tabs.len(), 1);
        assert!(!gui.app.loaded.contains_key(&rows[1].id));
        gui.press(TestKey::Character('k')).await.unwrap();
        assert_eq!(gui.app.active_tab, Some(rows[1].id));
        assert_eq!(gui.app.tabs.len(), 1);

        // Keep an explicitly opened tab while replacing the tab being read.
        gui.dispatch(UiMessage::OpenMessage(rows[3].clone()))
            .await
            .unwrap();
        gui.dispatch(UiMessage::SelectTab(rows[1].id)).await.unwrap();
        gui.press(TestKey::Character('j')).await.unwrap();
        assert_eq!(
            gui.app.tabs.iter().map(|tab| tab.id).collect::<Vec<_>>(),
            [rows[2].id, rows[3].id]
        );
        gui.press(TestKey::ArrowDown).await.unwrap();
        assert_eq!(gui.app.active_tab, Some(rows[3].id));
        assert_eq!(gui.app.tabs.len(), 1);
        gui.press(TestKey::ArrowDown).await.unwrap();
        assert_eq!(gui.app.active_tab, Some(rows[3].id));
        assert_eq!(gui.app.tabs.len(), 1);

        gui.press(TestKey::Escape).await.unwrap();
        assert_eq!(gui.app.active_tab, None);
        assert_eq!(gui.app.message_cursor, Some(3));
        gui.press(TestKey::ArrowUp).await.unwrap();
        gui.press(TestKey::Enter).await.unwrap();
        assert_eq!(gui.app.active_tab, Some(rows[2].id));
    }

    #[tokio::test]
    async fn select_visible_moves_the_search_selection_and_refreshes_open_folders() {
        let profile = tempfile::tempdir().unwrap();
        let mut gui = GuiHarness::open(profile.path()).await.unwrap();
        gui.press(TestKey::Escape).await.unwrap();
        let backend = gui.backend().unwrap();
        let mut folders = Vec::new();
        for name in ["Triage", "Archive"] {
            folders.push(
                backend
                    .folders()
                    .add(NewFolder {
                        name: name.into(),
                        kind: FolderKind::Local,
                        account_id: None,
                        remote_name: None,
                    })
                    .await
                    .unwrap()
                    .id,
            );
        }
        let (triage, archive) = (folders[0], folders[1]);
        let mut messages = Vec::new();
        for (i, subject) in ["Budget first", "Budget second", "Keep here"]
            .into_iter()
            .enumerate()
        {
            let mut input = IngestMessage::local(format!(
                "From: sender@example.test\r\nTo: reader@example.test\r\nSubject: {subject}\r\nMessage-ID: <bulk-move-{i}@example.test>\r\n\r\nHello."
            ).into_bytes());
            input.user_classification = Some(UserClassification::NotSpam);
            let message = backend.ingest(input).await.unwrap();
            backend
                .messages()
                .add_to_local_folder(message, triage)
                .await
                .unwrap();
            messages.push(message);
        }
        // The destination can already hold a copy of the first selected message.
        backend
            .messages()
            .add_to_local_folder(messages[0], archive)
            .await
            .unwrap();
        gui.dispatch(UiMessage::FoldersReloaded(
            load_folders(backend.clone().into()).await,
        ))
        .await
        .unwrap();
        let query = "in:triage subject:budget";
        gui.search(query).await.unwrap();
        assert_eq!(gui.app.messages.len(), 2, "{}", gui.app.status);
        gui.dispatch(UiMessage::BulkSelectVisible).await.unwrap();
        gui.dispatch(UiMessage::Move(message_move::Event::OpenBulk))
            .await
            .unwrap();
        assert_eq!(gui.app.screen, Screen::MessageMove);
        gui.press(TestKey::Escape).await.unwrap();
        assert_eq!(gui.app.screen, Screen::Mail);
        assert_eq!(gui.app.selected_messages.len(), 2);
        gui.dispatch(UiMessage::Move(message_move::Event::OpenBulk))
            .await
            .unwrap();
        gui.dispatch(UiMessage::Move(message_move::Event::Confirm(archive)))
            .await
            .unwrap();
        assert_eq!(gui.app.scope, ListScope::Search(query.into()));
        assert!(gui.app.messages.is_empty());
        assert!(gui.app.selected_messages.is_empty());
        assert_eq!(gui.app.status, "Moved 2 messages to Archive");

        for message in &messages[..2] {
            assert_eq!(
                backend
                    .messages()
                    .get(*message)
                    .await
                    .unwrap()
                    .local_folder_ids,
                [archive]
            );
        }
        assert_eq!(
            backend
                .messages()
                .get(messages[2])
                .await
                .unwrap()
                .local_folder_ids,
            [triage]
        );

        gui.dispatch(UiMessage::OpenFolder(triage)).await.unwrap();
        assert_eq!(gui.app.messages.len(), 1);
        gui.dispatch(UiMessage::BulkSelectVisible).await.unwrap();
        gui.dispatch(UiMessage::Move(message_move::Event::OpenBulk))
            .await
            .unwrap();
        gui.dispatch(UiMessage::Move(message_move::Event::Confirm(archive)))
            .await
            .unwrap();
        assert_eq!(gui.app.scope, ListScope::Folder(triage, "Triage".into()));
        assert!(gui.app.messages.is_empty());
        assert_eq!(
            backend
                .messages()
                .get(messages[2])
                .await
                .unwrap()
                .local_folder_ids,
            [archive]
        );
    }

    #[tokio::test]
    async fn spam_rescue_uses_exact_sender_scopes_and_reaches_unloaded_search_results() {
        let profile = tempfile::tempdir().unwrap();
        let mut config = BackendConfig::new(profile.path());
        config.credential_storage = CredentialStoragePolicy::ProfileOnly;
        let backend = Backend::open(config).await.unwrap();
        let spam = UserClassification::Spam;
        let ham = UserClassification::NotSpam;
        let many = MESSAGE_PAGE_SIZE + 1;
        let fixture = std::iter::repeat_n(("sender@review.example.test", "Quartz review", spam), many)
            .chain([
                ("alerts@domain.example.test", "Domain first", spam),
                ("post@domain.example.test", "Domain second", spam),
                ("alerts@sub.domain.example.test", "Subdomain", spam),
                ("alerts@otherdomain.example.test", "Similar domain", spam),
                ("sender@review.example.test", "Quartz legitimate", ham),
            ]);
        let ids = backend
            .messages()
            .ingest_batch(
                fixture
                    .enumerate()
                    .map(|(index, (address, subject, classification))| IngestMessage {
                        raw: format!(
                            "From: Claimed Name <{address}>\r\nTo: reader@example.test\r\n\
                             Subject: {subject} {index}\r\nMessage-ID: <rescue-{index}@example.test>\r\n\r\nHello.\r\n"
                        )
                        .into_bytes(),
                        remote: None,
                        received_at: Some(1_790_000_000 + index as i64),
                        user_classification: Some(classification),
                    })
                    .collect(),
            )
            .await
            .unwrap();
        let hidden = backend.messages().get(ids[many + 1]).await.unwrap();
        backend
            .threads()
            .set_work_state(hidden.summary.thread_id, ThreadWorkStatus::Done, None)
            .await
            .unwrap();
        drop(backend);

        let mut gui = GuiHarness::open(profile.path()).await.unwrap();
        gui.press(TestKey::Escape).await.unwrap();
        gui.dispatch(UiMessage::SelectQueue(Queue::Spam)).await.unwrap();
        gui.dispatch(UiMessage::SelectMode(ViewMode::Addresses)).await.unwrap();
        assert!(gui.app.sender_addresses.rows.iter().any(|row| {
            row.name == "sender@review.example.test" && row.total == many as u64
        }));
        gui.dispatch(UiMessage::OpenSenderAddress("sender@review.example.test".into()))
            .await
            .unwrap();
        assert_eq!(gui.app.messages.len(), MESSAGE_PAGE_SIZE);
        gui.dispatch(UiMessage::BulkSelectAll).await.unwrap();
        assert_eq!(gui.app.selected_messages.len(), many);
        gui.dispatch(UiMessage::BulkClear).await.unwrap();

        gui.dispatch(UiMessage::SelectMode(ViewMode::Addresses)).await.unwrap();
        gui.dispatch(UiMessage::OpenSenderAddress("alerts@domain.example.test".into()))
            .await
            .unwrap();
        let message = gui.app.messages[0].clone();
        gui.dispatch(UiMessage::OpenMessage(message.clone())).await.unwrap();
        gui.dispatch(UiMessage::RescueSpam(message.id)).await.unwrap();
        assert_eq!(gui.app.screen, Screen::Mail);
        let backend = gui.backend().unwrap();
        assert_eq!(
            backend.messages().get(ids[many]).await.unwrap().user_classification,
            Some(ham)
        );
        assert_eq!(
            backend.messages().get(ids[many + 1]).await.unwrap().user_classification,
            Some(spam)
        );
        gui.dispatch(UiMessage::ApplySpamRescue(SpamRescueTarget::Domain(
            "domain.example.test".into(),
        )))
        .await
        .unwrap();
        assert_eq!(gui.app.mode, ViewMode::Addresses);
        for (id, expected) in ids[many..many + 4].iter().zip([ham, ham, spam, spam]) {
            assert_eq!(
                backend.messages().get(*id).await.unwrap().user_classification,
                Some(expected)
            );
        }

        gui.search("subject:quartz").await.unwrap();
        assert!(gui.app.messages.iter().all(|mail| mail.inbox_class == InboxClass::Spam));
        gui.dispatch(UiMessage::SelectQueue(Queue::Action)).await.unwrap();
        gui.search("(subject:quartz is:spam) OR subject:\"Quartz legitimate\"")
            .await
            .unwrap();
        assert_eq!(gui.app.messages.len(), MESSAGE_PAGE_SIZE);
        assert!(gui.app.next_cursor.is_some());
        gui.dispatch(UiMessage::BulkSelectAll).await.unwrap();
        assert_eq!(gui.app.selected_messages.len(), many + 1);
        assert_eq!(gui.app.selected_messages.get(ids.last().unwrap()), Some(&InboxClass::Cold));
        gui.dispatch(UiMessage::Move(message_move::Event::OpenBulk))
            .await
            .unwrap();
        assert_eq!(gui.app.screen, Screen::Mail);
        gui.dispatch(UiMessage::BulkRescue).await.unwrap();
        assert_eq!(gui.app.messages.iter().map(|mail| mail.id).collect::<Vec<_>>(), [*ids.last().unwrap()]);
        assert_eq!(gui.app.queue_count(Queue::Spam), 2);
        for id in &ids[..many] {
            assert_eq!(
                backend.messages().get(*id).await.unwrap().user_classification,
                Some(ham)
            );
        }
    }

    #[tokio::test]
    async fn sender_addresses_group_the_full_queue_and_page_by_exact_from_address() {
        let profile = tempfile::tempdir().unwrap();
        let mut config = BackendConfig::new(profile.path());
        config.credential_storage = CredentialStoragePolicy::ProfileOnly;
        let backend = Backend::open(config).await.unwrap();
        let input = (0..104)
            .map(|index| {
                let address = match index {
                    0 => "older@example.test",
                    1 => "sender+alias@example.test",
                    2 => "SENDER@example.test",
                    _ => "sender@example.test",
                };
                IngestMessage {
                    raw: format!(
                        "From: Claimed Name <{address}>\r\nTo: reader@example.test\r\n\
                         Subject: Address fixture {index}\r\nMessage-ID: <address-{index}@example.test>\r\n\r\nHello.\r\n"
                    )
                    .into_bytes(),
                    remote: None,
                    received_at: Some(1_790_000_000 + index),
                    user_classification: Some(UserClassification::NotSpam),
                }
            })
            .collect();
        let ids = backend.messages().ingest_batch(input).await.unwrap();
        let done = backend.messages().get(ids[103]).await.unwrap();
        backend
            .threads()
            .set_work_state(done.summary.thread_id, ThreadWorkStatus::Done, None)
            .await
            .unwrap();
        drop(backend);

        let mut gui = GuiHarness::open(profile.path()).await.unwrap();
        gui.press(TestKey::Escape).await.unwrap();
        gui.press(TestKey::Character('3')).await.unwrap();
        assert_eq!(gui.app.messages.len(), MESSAGE_PAGE_SIZE);
        assert_eq!(gui.app.queue_count(Queue::Cold), 103);
        assert_eq!(gui.app.queue_count(Queue::Done), 1);

        gui.dispatch(UiMessage::SelectMode(ViewMode::Tasks))
            .await
            .unwrap();
        assert_eq!(gui.app.mode, ViewMode::Inbox);
        gui.dispatch(UiMessage::SelectMode(ViewMode::Addresses))
            .await
            .unwrap();
        let groups = gui
            .app
            .sender_addresses
            .rows
            .iter()
            .map(|group| (group.name.as_str(), group.unread, group.total))
            .collect::<Vec<_>>();
        assert_eq!(
            groups,
            [
                ("sender@example.test", 100, 100),
                ("SENDER@example.test", 1, 1),
                ("sender+alias@example.test", 1, 1),
                ("older@example.test", 1, 1),
            ]
        );

        gui.press(TestKey::Enter).await.unwrap();
        assert_eq!(
            gui.app.scope,
            ListScope::Address("sender@example.test".into())
        );
        assert_eq!(gui.app.messages.len(), MESSAGE_PAGE_SIZE);
        gui.press(TestKey::PageDown).await.unwrap();
        assert_eq!(gui.app.messages.len(), 100);
        assert_eq!(gui.app.queue_count(Queue::Cold), 103);
        assert!(gui.app.messages.iter().all(|message| {
            message
                .from_address
                .as_deref()
                .is_some_and(|address| address == "sender@example.test")
                && message.id != ids[103]
        }));

        gui.press(TestKey::Escape).await.unwrap();
        assert_eq!(gui.app.mode, ViewMode::Addresses);
        while gui.app.sender_addresses.rows[gui.app.list_selected].name
            != "sender+alias@example.test"
        {
            gui.press(TestKey::ArrowDown).await.unwrap();
        }
        gui.press(TestKey::Enter).await.unwrap();
        assert_eq!(gui.app.messages.len(), 1);
        assert_eq!(gui.app.messages[0].id, ids[1]);

        gui.press(TestKey::Enter).await.unwrap();
        gui.dispatch(UiMessage::ReadRestricted(ids[1]))
            .await
            .unwrap();
        gui.dispatch(UiMessage::EditReaderContact(ids[1]))
            .await
            .unwrap();
        assert_eq!(gui.app.screen, Screen::Mail);
        gui.dispatch(UiMessage::AddSenderContact(ids[1]))
            .await
            .unwrap();
        assert_eq!(gui.app.screen, Screen::ContactEdit);
        let comparisons = gui.app.contact_editor.as_ref().unwrap().comparisons.as_ref().unwrap().as_ref().unwrap();
        assert!(comparisons.blue.iter().any(|row| row.address == "sender@example.test"));
        assert!(comparisons.blue.iter().all(|row| row.address != "sender+alias@example.test"));
        assert_eq!(
            gui.app.contact_editor.as_ref().unwrap().display_name,
            "Claimed Name"
        );
        gui.dispatch(UiMessage::ContactSave).await.unwrap();
        let contact = gui
            .app
            .contact_for_address("sender+alias@example.test")
            .unwrap();
        assert_eq!(contact.display_name, "Claimed Name");

        assert_eq!(gui.app.screen, Screen::Mail);
        assert_eq!(gui.app.queue, Queue::Cold);
        assert_eq!(gui.app.mode, ViewMode::Addresses);
        assert_eq!(gui.app.scope, ListScope::Queue);
        assert_eq!(
            gui.app
                .sender_addresses
                .rows
                .iter()
                .map(|group| group.name.as_str())
                .collect::<Vec<_>>(),
            [
                "sender@example.test",
                "SENDER@example.test",
                "older@example.test"
            ]
        );
        assert_eq!(gui.app.queue_count(Queue::Cold), 102);
        assert_eq!(gui.app.queue_count(Queue::Fyi), 1);

        for (column, first) in [
            (Column::Sender, "older@example.test"),
            (Column::Sender, "sender@example.test"),
            (Column::Unread, "sender@example.test"),
            (Column::Unread, "SENDER@example.test"),
            (Column::LastMessage, "sender@example.test"),
            (Column::LastMessage, "older@example.test"),
        ] {
            gui.dispatch(UiMessage::SortSenders(column)).await.unwrap();
            let rows = &gui.app.sender_addresses.rows;
            assert_eq!(rows[0].name, first);
            assert_eq!(rows[gui.app.list_selected].name, "sender@example.test");
        }
        gui.press(TestKey::Enter).await.unwrap();
        assert_eq!(
            gui.app.scope,
            ListScope::Address("sender@example.test".into())
        );
    }

    #[tokio::test]
    async fn editing_a_warm_sender_preserves_settings_and_the_open_email() {
        let profile = tempfile::tempdir().unwrap();
        let mut config = BackendConfig::new(profile.path());
        config.credential_storage = CredentialStoragePolicy::ProfileOnly;
        let backend = Backend::open(config).await.unwrap();
        let address = "known@example.test";
        let contact = backend
            .contacts()
            .add_with_relationship(
                NewContact {
                    display_name: "Saved Name".into(),
                    addresses: vec![ContactAddress {
                        address: address.into(),
                        accepted_name: None,
                    }],
                },
                lizard_mail_backend::NewContactRelationship {
                    remote_content: RemoteContentPolicy::Block,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let id = backend
            .messages()
            .ingest(IngestMessage {
                raw: format!(
                    "From: {address}\r\nTo: reader@example.test\r\nSubject: Hello\r\n\r\nHello."
                )
                .into_bytes(),
                remote: None,
                received_at: None,
                user_classification: Some(UserClassification::NotSpam),
            })
            .await
            .unwrap();
        drop(backend);

        let mut gui = GuiHarness::open(profile.path()).await.unwrap();
        gui.press(TestKey::Escape).await.unwrap();
        gui.press(TestKey::Enter).await.unwrap();
        assert_eq!(gui.app.active_tab, Some(id));
        gui.dispatch(UiMessage::EditReaderContact(id))
            .await
            .unwrap();
        assert_eq!(gui.app.screen, Screen::ContactEdit);
        let editor = gui.app.contact_editor.as_ref().unwrap();
        assert_eq!(editor.id, Some(contact.id));
        assert_eq!(editor.display_name, "Saved Name");
        assert_eq!(editor.addresses, address);
        assert_eq!(
            editor.relationship.remote_content,
            RemoteContentPolicy::Block
        );

        gui.dispatch(UiMessage::ContactEditCancel).await.unwrap();
        assert_eq!(gui.app.screen, Screen::Mail);
        assert_eq!(gui.app.active_tab, Some(id));
        gui.dispatch(UiMessage::EditReaderContact(id))
            .await
            .unwrap();
        gui.dispatch(UiMessage::ContactNameChanged("Edited Name".into()))
            .await
            .unwrap();
        gui.dispatch(UiMessage::ContactSave).await.unwrap();
        assert_eq!(gui.app.screen, Screen::Mail);
        assert_eq!(gui.app.active_tab, Some(id));
        let message = gui.app.active_message().unwrap();
        let contact = gui.app.warm_sender_contact(message);
        assert_eq!(
            identity_presentation(message, contact).primary,
            "Edited Name"
        );
        assert_eq!(
            gui.app.loaded[&id].remote.preference.policy,
            RemoteContentPolicy::Block
        );
    }

    #[tokio::test]
    async fn routing_mail_returns_to_people_when_the_contact_view_empties() {
        let profile = tempfile::tempdir().unwrap();
        let mut config = BackendConfig::new(profile.path());
        config.credential_storage = CredentialStoragePolicy::ProfileOnly;
        let backend = Backend::open(config).await.unwrap();
        let contact = backend
            .contacts()
            .add(NewContact {
                display_name: "Known sender".into(),
                addresses: vec![ContactAddress {
                    address: "known@example.test".into(),
                    accepted_name: None,
                }],
            })
            .await
            .unwrap();
        for index in 0..2 {
            backend
                .messages()
                .ingest(IngestMessage {
                    raw: format!(
                        "From: known@example.test\r\nSubject: Conversation {index}\r\nMessage-ID: <route-{index}@example.test>\r\n\r\nHello."
                    )
                    .into_bytes(),
                    remote: None,
                    received_at: Some(1_790_000_000 + index),
                    user_classification: Some(UserClassification::NotSpam),
                })
                .await
                .unwrap();
        }
        drop(backend);

        let mut gui = GuiHarness::open(profile.path()).await.unwrap();
        for (source, destination) in [(Queue::Action, Queue::Fyi), (Queue::Fyi, Queue::Action)] {
            gui.dispatch(UiMessage::SelectQueue(source)).await.unwrap();
            gui.dispatch(UiMessage::SelectMode(ViewMode::People))
                .await
                .unwrap();
            gui.press(TestKey::Enter).await.unwrap();
            assert!(matches!(gui.app.scope, ListScope::Person(..)));
            assert_eq!(gui.app.messages.len(), 2);

            let message = gui.app.messages[0].clone();
            gui.dispatch(UiMessage::OpenMessage(message.clone()))
                .await
                .unwrap();
            gui.dispatch(UiMessage::EditReaderContact(message.id))
                .await
                .unwrap();
            gui.dispatch(UiMessage::ContactToggleRoute).await.unwrap();
            gui.dispatch(UiMessage::ContactSave).await.unwrap();
            assert_eq!(gui.app.queue, source);
            assert_eq!(gui.app.mode, ViewMode::People);
            assert_eq!(gui.app.scope, ListScope::Queue);
            assert!(gui.app.people.rows.is_empty());
            assert_eq!(gui.app.queue_count(destination), 2);
        }

        gui.dispatch(UiMessage::SelectQueue(Queue::Action))
            .await
            .unwrap();
        gui.dispatch(UiMessage::SelectMode(ViewMode::People))
            .await
            .unwrap();
        gui.dispatch(UiMessage::OpenPerson(contact.id))
            .await
            .unwrap();
        let scope = gui.app.scope.clone();
        let conversations = gui.app.messages.clone();

        gui.dispatch(UiMessage::RouteThread(
            conversations[0].thread_id,
            WarmRoute::Fyi,
        ))
        .await
        .unwrap();
        assert_eq!(gui.app.mode, ViewMode::Inbox);
        assert_eq!(gui.app.scope, scope);
        assert_eq!(gui.app.messages.len(), 1);
        assert_eq!(gui.app.messages[0].id, conversations[1].id);

        gui.dispatch(UiMessage::RouteThread(
            conversations[1].thread_id,
            WarmRoute::Fyi,
        ))
        .await
        .unwrap();
        assert_eq!(gui.app.queue, Queue::Action);
        assert_eq!(gui.app.mode, ViewMode::People);
        assert_eq!(gui.app.scope, ListScope::Queue);
        assert!(gui.app.people.rows.is_empty());
    }

    #[tokio::test]
    async fn done_advances_while_the_reader_is_loading_or_rendering() {
        let profile = tempfile::tempdir().unwrap();
        let mut config = BackendConfig::new(profile.path());
        config.credential_storage = CredentialStoragePolicy::ProfileOnly;
        let backend = Backend::open(config).await.unwrap();
        backend
            .contacts()
            .add(NewContact {
                display_name: "Known sender".into(),
                addresses: vec![ContactAddress {
                    address: "known@example.test".into(),
                    accepted_name: None,
                }],
            })
            .await
            .unwrap();
        for n in 0..3 {
            backend
                .messages()
                .ingest(IngestMessage {
                    raw: format!(
                        "From: Known sender <known@example.test>\r\nTo: reader@example.test\r\nDate: Mon, 21 Sep 2026 14:13:20 +0000\r\nSubject: Message {n}\r\nMessage-ID: <triage-{n}@example.test>\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hello.</p>"
                    ).into_bytes(),
                    remote: None,
                    received_at: Some(1_790_000_000 + n),
                    user_classification: Some(UserClassification::NotSpam),
                })
                .await
                .unwrap();
        }
        drop(backend);

        let mut gui = GuiHarness::open(profile.path()).await.unwrap();
        gui.press(TestKey::Escape).await.unwrap();
        let rows = gui.app.messages.clone();
        let body_load = update(&mut gui.app, UiMessage::OpenMessage(rows[0].clone()));
        assert!(!gui.app.loaded.contains_key(&rows[0].id));

        let save = update(&mut gui.app, UiMessage::DoneFromTab(rows[0].id));
        let Some(Action::Output(saved)) = into_stream(save).unwrap().next().await else {
            panic!("Done should save even while the body is loading");
        };
        let advance = update(&mut gui.app, saved);
        assert_eq!(gui.app.active_tab, Some(rows[1].id));
        let mut body_load = into_stream(body_load).unwrap();
        while let Some(action) = body_load.next().await {
            assert!(!matches!(action, Action::Output(_)));
        }

        let mut advance = into_stream(advance).unwrap();
        let loaded = loop {
            match advance.next().await {
                Some(Action::Output(loaded)) => break loaded,
                Some(_) => {}
                None => panic!("expected the next message to load"),
            }
        };
        let pending_render = update(&mut gui.app, loaded);
        let _pending_render = if gui.app.reader_work.is_none() {
            update(&mut gui.app, UiMessage::ReadRestricted(rows[1].id))
        } else {
            pending_render
        };
        let work = gui.app.reader_work.as_ref().expect("a render request");
        let ReaderOperation::Render(cancellation) = &work.operation else {
            panic!("expected the next message to start rendering");
        };
        let cancellation = cancellation.clone();
        let request = work.request;
        assert!(!cancellation.is_cancelled());

        gui.press(TestKey::Character('d')).await.unwrap();
        assert!(cancellation.is_cancelled());
        assert_eq!(gui.app.active_tab, Some(rows[2].id));
        assert_eq!(gui.app.queue_count(Queue::Done), 2);

        let status = gui.app.status.clone();
        let _ = update(
            &mut gui.app,
            UiMessage::MessageRendered(rows[1].id, request, false, Err("stale result".into())),
        );
        assert_eq!(gui.app.status, status);
        assert_eq!(gui.app.active_tab, Some(rows[2].id));
    }

    #[tokio::test]
    async fn done_advances_when_an_inbox_refresh_arrives_before_the_save_callback() {
        let profile = tempfile::tempdir().unwrap();
        let mut config = BackendConfig::new(profile.path());
        config.credential_storage = CredentialStoragePolicy::ProfileOnly;
        let backend = Backend::open(config).await.unwrap();
        backend
            .contacts()
            .add(NewContact {
                display_name: "Known sender".into(),
                addresses: vec![ContactAddress {
                    address: "known@example.test".into(),
                    accepted_name: None,
                }],
            })
            .await
            .unwrap();
        let mut ids = Vec::new();
        for (index, (subject, references)) in [
            ("Last", ""),
            ("Next", ""),
            ("Finish this", ""),
            ("Above", ""),
            (
                "Re: Finish this",
                "In-Reply-To: <overlap-2@example.test>\r\nReferences: <overlap-2@example.test>\r\n",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            ids.push(
                backend
                    .messages()
                    .ingest(IngestMessage {
                        raw: format!(
                            "From: known@example.test\r\nSubject: {subject}\r\nMessage-ID: <overlap-{index}@example.test>\r\n{references}\r\nHello."
                        ).into_bytes(),
                        remote: None,
                        received_at: Some(1_790_000_000 + index as i64),
                        user_classification: Some(UserClassification::NotSpam),
                    })
                    .await
                    .unwrap(),
            );
        }
        drop(backend);

        let mut gui = GuiHarness::open(profile.path()).await.unwrap();
        gui.press(TestKey::Escape).await.unwrap();
        assert_eq!(gui.app.messages[0].thread_id, gui.app.messages[2].thread_id);
        let mut events = gui.app.backend.as_ref().unwrap().events().subscribe();
        let target = gui.app.messages[2].clone();
        let _pending_reader = update(&mut gui.app, UiMessage::OpenMessage(target));

        let mut advance = Task::none();
        for (current, next) in [(ids[2], ids[1]), (ids[1], ids[0])] {
            let save = update(&mut gui.app, UiMessage::DoneFromTab(current));
            let Some(Action::Output(saved)) = into_stream(save).unwrap().next().await else {
                panic!("expected Done to save");
            };
            // Let the live update refresh the list from the committed state
            // before the reader receives its own completion callback.
            let event = tokio::time::timeout(Duration::from_secs(5), events.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(event.kind, "thread_work_state_changed");
            gui.dispatch(UiMessage::BackendEvents(vec![event]))
                .await
                .unwrap();
            assert!(!gui.app.messages.iter().any(|message| message.id == current));
            assert_eq!(gui.app.active_tab, Some(current));
            gui.press(TestKey::Character('d')).await.unwrap();

            advance = update(&mut gui.app, saved);
            assert_eq!(gui.app.active_tab, Some(next));
        }
        gui.run_task(advance).await.unwrap();
        assert_eq!(gui.app.queue_count(Queue::Done), 3);
        assert_eq!(gui.snapshot().subjects, ["Above", "Last"]);
    }

    #[tokio::test]
    async fn lowercase_d_marks_the_open_conversation_done() {
        let profile = tempfile::tempdir().unwrap();
        let mut config = BackendConfig::new(profile.path());
        config.credential_storage = CredentialStoragePolicy::ProfileOnly;
        let backend = Backend::open(config).await.unwrap();
        backend
            .contacts()
            .add(NewContact {
                display_name: "Known sender".into(),
                addresses: vec![ContactAddress {
                    address: "known@example.test".into(),
                    accepted_name: None,
                }],
            })
            .await
            .unwrap();
        let warm = backend
            .messages()
            .ingest(IngestMessage::local(
                b"From: known@example.test\r\nSubject: Warm mail\r\n\r\nHello.".to_vec(),
            ))
            .await
            .unwrap();
        let blue = backend
            .messages()
            .ingest(IngestMessage::local(
                b"From: new@example.test\r\nSubject: Blue mail\r\n\r\nHello.".to_vec(),
            ))
            .await
            .unwrap();
        drop(backend);

        let mut gui = GuiHarness::open(profile.path()).await.unwrap();
        gui.press(TestKey::Escape).await.unwrap();
        gui.press(TestKey::Character('d')).await.unwrap();
        assert_eq!(gui.app.queue_count(Queue::Done), 0);
        gui.press(TestKey::Enter).await.unwrap();
        assert_eq!(gui.app.active_tab, Some(warm));

        gui.dispatch(UiMessage::Keyboard(keyboard::Event::KeyPressed {
            key: Key::Character("d".into()),
            modified_key: Key::Character("D".into()),
            physical_key: key::Physical::Code(key::Code::KeyD),
            location: Location::Standard,
            modifiers: Modifiers::SHIFT,
            text: Some("D".into()),
        }))
        .await
        .unwrap();
        gui.app.screen = Screen::Compose;
        gui.press(TestKey::Character('d')).await.unwrap();
        assert_eq!(gui.app.screen, Screen::Compose);
        assert_eq!(gui.app.queue_count(Queue::Done), 0);
        gui.press(TestKey::Escape).await.unwrap();

        let thread = gui.app.loaded[&warm].message.summary.thread_id;
        let stale_page = gui.app.queue_cache[&Queue::Action].clone();
        let revision = gui.app.workflow_revision;
        let save = update(
            &mut gui.app,
            UiMessage::SetWork(thread, ThreadWorkStatus::Done),
        );
        let repeated = update(
            &mut gui.app,
            UiMessage::SetWork(thread, ThreadWorkStatus::Done),
        );
        assert!(into_stream(repeated).is_none());
        let mut saved = into_stream(save).unwrap();
        let Some(Action::Output(completed)) = saved.next().await else {
            panic!("expected the saved workflow state");
        };
        let refresh = update(&mut gui.app, completed);
        assert!(gui.app.messages.is_empty());
        assert!(gui.app.tabs.is_empty());
        assert_eq!(gui.app.active_tab, None);
        assert!(!gui.app.loading_list);
        let _ = update(
            &mut gui.app,
            UiMessage::QueueLoaded(revision, Queue::Action, MESSAGE_PAGE_SIZE, Ok(stale_page)),
        );
        assert!(gui.app.messages.is_empty());
        gui.run_task(refresh).await.unwrap();
        assert_eq!(gui.app.queue_count(Queue::Action), 0);
        assert_eq!(gui.app.queue_count(Queue::Done), 1);

        gui.press(TestKey::Character('3')).await.unwrap();
        gui.press(TestKey::Enter).await.unwrap();
        assert_eq!(gui.app.active_tab, Some(blue));
        gui.press(TestKey::Character('d')).await.unwrap();
        assert_eq!(gui.app.queue_count(Queue::Cold), 0);
        assert_eq!(gui.app.queue_count(Queue::Done), 2);
        assert_ne!(gui.app.active_tab, Some(blue));
    }

    #[tokio::test]
    async fn waiting_editor_saves_reply_and_slider_rules_and_can_return_early() {
        use waiting::{Event, Picker, Preset};

        let profile = tempfile::tempdir().unwrap();
        let mut config = BackendConfig::new(profile.path());
        config.credential_storage = CredentialStoragePolicy::ProfileOnly;
        let backend = Backend::open(config).await.unwrap();
        backend
            .contacts()
            .add(NewContact {
                display_name: "Support".into(),
                addresses: vec![ContactAddress {
                    address: "support@example.test".into(),
                    accepted_name: None,
                }],
            })
            .await
            .unwrap();
        let id = backend
            .messages()
            .ingest(IngestMessage::local(
                b"From: support@example.test\r\nSubject: Ticket 123\r\n\r\nWe are looking into it."
                    .to_vec(),
            ))
            .await
            .unwrap();
        drop(backend);

        let mut gui = GuiHarness::open(profile.path()).await.unwrap();
        gui.press(TestKey::Escape).await.unwrap();
        gui.press(TestKey::Enter).await.unwrap();
        assert_eq!(gui.app.active_tab, Some(id));
        gui.dispatch(UiMessage::Waiting(Event::Open(id)))
            .await
            .unwrap();
        assert_eq!(gui.app.screen, Screen::Waiting);
        gui.dispatch(UiMessage::Waiting(Event::Save)).await.unwrap();
        assert_eq!(gui.app.screen, Screen::Mail);
        assert_eq!(gui.app.queue_count(Queue::Action), 0);
        assert_eq!(gui.app.queue_count(Queue::Waiting), 1);

        gui.dispatch(UiMessage::Waiting(Event::Open(id)))
            .await
            .unwrap();
        gui.dispatch(UiMessage::Waiting(Event::Preset(Preset::OneDay)))
            .await
            .unwrap();
        gui.dispatch(UiMessage::Waiting(Event::ShowPicker(Picker::Time)))
            .await
            .unwrap();
        gui.dispatch(UiMessage::Waiting(Event::PickTime(15 * 60 + 37)))
            .await
            .unwrap();
        gui.press(TestKey::Escape).await.unwrap();
        assert_eq!(gui.app.screen, Screen::Waiting);
        gui.dispatch(UiMessage::Waiting(Event::Save)).await.unwrap();
        assert_eq!(gui.app.screen, Screen::Mail);

        let thread = gui.app.active_message().unwrap().summary.thread_id;
        let rule = gui
            .app
            .backend
            .as_ref()
            .unwrap()
            .threads()
            .waiting_rule(thread)
            .await
            .unwrap()
            .unwrap();
        let time = Local.timestamp_opt(rule.until_at.unwrap(), 0).unwrap();
        assert!(rule.on_reply);
        assert_eq!(time.format("%H:%M").to_string(), "15:37");

        gui.dispatch(UiMessage::Waiting(Event::Open(id)))
            .await
            .unwrap();
        gui.dispatch(UiMessage::Waiting(Event::ReturnNow))
            .await
            .unwrap();
        assert_eq!(gui.app.queue_count(Queue::Waiting), 0);
        assert_eq!(gui.app.queue_count(Queue::Action), 1);
    }

    #[tokio::test]
    async fn people_sorts_by_contact_name_and_workflow_badges_exclude_completed_mail() {
        let profile = tempfile::tempdir().unwrap();
        let mut config = BackendConfig::new(profile.path());
        config.credential_storage = CredentialStoragePolicy::ProfileOnly;
        let backend = Backend::open(config).await.unwrap();
        for (address, name, received_at) in [
            ("a@example.test", "Zebra", 1_790_000_001),
            ("z@example.test", "alice", 1_790_000_000),
        ] {
            backend
                .contacts()
                .add(NewContact {
                    display_name: name.into(),
                    addresses: vec![ContactAddress {
                        address: address.into(),
                        accepted_name: None,
                    }],
                })
                .await
                .unwrap();
            backend.messages().ingest(IngestMessage {
                raw: format!("From: {address}\r\nTo: reader@example.test\r\nSubject: From {name}\r\n\r\nHello.")
                    .into_bytes(),
                remote: None,
                received_at: Some(received_at),
                user_classification: Some(UserClassification::NotSpam),
            }).await.unwrap();
        }
        drop(backend);

        let mut gui = GuiHarness::open(profile.path()).await.unwrap();
        gui.press(TestKey::Escape).await.unwrap();
        assert_eq!(gui.app.queue_count(Queue::Action), 2);
        gui.dispatch(UiMessage::SelectMode(ViewMode::People))
            .await
            .unwrap();
        assert_eq!(gui.app.people.rows[0].name, "Zebra");
        assert_eq!(gui.app.people.rows[0].total, 1);
        gui.dispatch(UiMessage::SortSenders(Column::Sender))
            .await
            .unwrap();
        assert_eq!(gui.app.people.rows[0].name, "alice");
        gui.press(TestKey::ArrowUp).await.unwrap();
        gui.press(TestKey::Enter).await.unwrap();
        assert_eq!(gui.app.messages[0].subject.as_deref(), Some("From alice"));

        gui.select_all_visible().await.unwrap();
        gui.apply_bulk(TestBulkAction::Done).await.unwrap();
        assert_eq!(gui.app.queue_count(Queue::Action), 1);
        assert_eq!(gui.app.queue_count(Queue::Done), 1);
        assert!(gui.app.messages.is_empty());
        gui.press(TestKey::Character('1')).await.unwrap();
        assert_eq!(gui.snapshot().subjects, ["From Zebra"]);
        gui.dispatch(UiMessage::SelectMode(ViewMode::People))
            .await
            .unwrap();
        assert_eq!(gui.app.people.rows.len(), 1);
        assert_eq!(gui.app.people.rows[0].name, "Zebra");
    }

    #[tokio::test]
    async fn blue_mail_stays_plain_and_requires_promotion_before_image_consent() {
        let profile = tempfile::tempdir().unwrap();
        let mut config = BackendConfig::new(profile.path());
        config.credential_storage = CredentialStoragePolicy::ProfileOnly;
        let backend = Backend::open(config).await.unwrap();
        use lizard_mail_backend::{NewFolder, RemoteMessageIdentity};
        let account = backend
            .accounts()
            .add(NewAccount {
                name: "Image fixture".into(),
                kind: AccountKind::Imap,
                credential_ref: None,
                imap: Some(ImapSettings {
                    host: "127.0.0.1".into(),
                    port: 9,
                    username: "reader@example.test".into(),
                    security: ImapSecurity::ImplicitTls,
                }),
            })
            .await
            .unwrap();
        backend
            .accounts()
            .set_trusted_authserv_ids(account.id, vec!["mx.fixture.test".into()])
            .await
            .unwrap();
        let folder = backend
            .folders()
            .add(NewFolder {
                account_id: Some(account.id),
                name: "INBOX".into(),
                kind: FolderKind::Remote,
                remote_name: Some("INBOX".into()),
            })
            .await
            .unwrap();
        const IMAGE: &str = "http://127.0.0.1/photo.png";
        let id = backend.messages().ingest(IngestMessage {
            raw: format!(
                "From: sender@outside.example\r\nTo: reader@example.test\r\nSubject: Show image\r\nAuthentication-Results: mx.fixture.test; dmarc=pass header.from=outside.example; spf=pass smtp.mailfrom=outside.example\r\nContent-Type: text/html\r\n\r\n<p>Readable prose</p><img src='{IMAGE}'>"
            ).into_bytes(),
            remote: Some(RemoteMessageIdentity {account_id: account.id, folder_id: folder.id, uid_validity: 1, uid: 1, mod_sequence: None, flags: Vec::new()}),
            received_at: None,
            user_classification: None,
        }).await.unwrap();
        backend
            .messages()
            .classify(id, Some(UserClassification::NotSpam))
            .await
            .unwrap();
        drop(backend);

        let mut gui = GuiHarness::open(profile.path()).await.unwrap();
        gui.press(TestKey::Character('3')).await.unwrap();
        gui.press(TestKey::Enter).await.unwrap();
        assert!(!gui.snapshot().security_interstitial_visible);
        assert!(!gui.app.loading_reader);
        assert!(!gui.app.rendered.contains_key(&id));
        assert!(gui.app.loaded[&id].remote.sources.is_empty());
        assert!(reader_remote::footer(&gui.app.loaded[&id]).is_none());
        gui.dispatch(UiMessage::LoadRemoteImages(id)).await.unwrap();
        let backend = gui.backend().unwrap();
        assert!(
            !backend
                .remote_image_preference(id)
                .await
                .unwrap()
                .manual_override
        );

        // Drive the same promotion and image-action handlers. A separate
        // worker integration test covers the manifest and pixels.
        gui.dispatch(UiMessage::ReviewBlueMessage(id, BlueDecision::TrustOnce))
            .await
            .unwrap();
        assert_eq!(gui.app.queue, Queue::Action);
        assert!(reader_remote::eligible(&gui.app.loaded[&id]));
        gui.app.loaded.get_mut(&id).unwrap().remote.sources = vec![IMAGE.into()];
        assert!(reader_remote::footer(&gui.app.loaded[&id]).is_some());
        gui.dispatch(UiMessage::LoadRemoteImages(id)).await.unwrap();
        assert!(
            backend
                .remote_image_preference(id)
                .await
                .unwrap()
                .manual_override
        );
        assert!(matches!(
            gui.app.loaded[&id].remote.phase,
            reader_remote::ImagePhase::Failed
        ));
    }
}
