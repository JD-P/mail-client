use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime, Utc};
use lizard_mail_backend::{
    Account, AccountId, AccountKind, ArchiveInspection, ArchiveLimits, Attachment, Backend,
    BackendError, CalDavEngineConfig, CalendarAccount, CalendarAccountId, CalendarCollection,
    CalendarDiscoveryReport, CalendarEvent, CalendarEventDraft, CalendarEventFilter, CalendarId,
    CalendarMoment, CalendarSyncReport, Contact, ContactAddress, ContactId, ContactRelationship,
    ContactSuggestion, Draft, DraftAttachmentDisposition, FindingPresentation, FindingSeverity,
    Folder, FolderId, FolderKind, ImapAccountEngineConfig, ImapAccountSyncReport,
    ImapAccountSyncState, ImapCredential, ImapMailboxSyncState, ImapSecurity, InboxClass, Message,
    MessageContentAvailability, MessageFilter, MessageId, MessageInstance, MessageSummary,
    MimeStructure, NewAccount, NewCalendarAccount, NewContact, NewContactRelationship,
    NewDraftAttachment, NewFolder, RelationshipKind, RemoteContentPolicy, ReplyAudience, Result,
    SearchRequest, SecretValue, SendingLimits, SimilarityPreview, SmtpAccount, SmtpAuthMethod,
    SmtpEngineConfig, SmtpSecurity, SmtpSettings, SubmissionId, SubmissionStatus, Thread,
    ThreadFilter, ThreadId, ThreadSummary, ThreadWorkStatus, UserClassification, WarmRoute,
    WorkflowView, DEFAULT_SIMILARITY_CUTOFF_MILLIS,
};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet, VecDeque},
    hash::{DefaultHasher, Hash, Hasher},
    path::{Path, PathBuf},
    time::{Duration as StdDuration, Instant},
};
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use url::Url;
use zeroize::Zeroizing;

use crate::{IsolatedHtmlRenderer, RenderedPage};

/// Default interval between automatic background synchronizations.
const DEFAULT_AUTO_SYNC_INTERVAL: StdDuration = StdDuration::from_secs(5 * 60);
const SYNC_PROGRESS_REFRESH_INTERVAL: StdDuration = StdDuration::from_secs(1);
const SIMILARITY_PREVIEW_LIMIT: usize = 5_000;
const RAW_VIEW_MAX_BYTES: usize = 2 * 1024 * 1024;
const EXPORT_MAX_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Screen {
    Accounts,
    AccountEdit,
    AccountDeleteConfirm,
    Onboarding,
    OnboardingEdit,
    SimilarityPreview,
    Queue(WorkflowView),
    Reader,
    MessageAttachments,
    MessageExport,
    RawMessage,
    ComposeAccount,
    Compose,
    ComposeAttachments,
    ComposeAttachmentPath,
    ComposeReview,
    SearchInput,
    SearchResults,
    Folders,
    FolderBind,
    FolderMessages,
    MessageMove,
    FolderEdit,
    FolderDeleteConfirm,
    Contacts,
    ContactEdit,
    SpamExplanation,
    CalendarAccounts,
    CalendarAccountEdit,
    CalendarAccountDeleteConfirm,
    Calendars,
    CalendarEvents,
    CalendarEventEdit,
    CalendarEventCreated,
    Help,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountAuthentication {
    Password,
    OAuthAccessToken,
}

impl AccountAuthentication {
    fn credential(self, secret: String) -> ImapCredential {
        match self {
            Self::Password => ImapCredential::Password(SecretValue::new(secret)),
            Self::OAuthAccessToken => ImapCredential::OAuth2 {
                access_token: SecretValue::new(secret),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountField {
    Name,
    Username,
    Host,
    Port,
    Security,
    Authentication,
    Secret,
    AuthservIds,
    SmtpHost,
    SmtpPort,
    SmtpSecurity,
}

impl AccountField {
    const ALL: [Self; 11] = [
        Self::Name,
        Self::Username,
        Self::Host,
        Self::Port,
        Self::Security,
        Self::Authentication,
        Self::Secret,
        Self::AuthservIds,
        Self::SmtpHost,
        Self::SmtpPort,
        Self::SmtpSecurity,
    ];
}

pub struct AccountEditor {
    pub account_id: Option<AccountId>,
    pub name: String,
    pub username: String,
    pub host: String,
    pub port: String,
    pub security: ImapSecurity,
    pub authentication: AccountAuthentication,
    pub trusted_authserv_ids: String,
    pub smtp_host: String,
    pub smtp_port: String,
    pub smtp_security: SmtpSecurity,
    pub selected_field: AccountField,
    pub secret_entered: bool,
    secret: Zeroizing<String>,
    original_authentication: Option<AccountAuthentication>,
    credential_ref: Option<String>,
    original_smtp_settings: Option<SmtpSettings>,
    original_smtp_credential_ref: Option<String>,
}

impl AccountEditor {
    fn new() -> Self {
        Self {
            account_id: None,
            name: "Personal".into(),
            username: String::new(),
            host: String::new(),
            port: "993".into(),
            security: ImapSecurity::ImplicitTls,
            authentication: AccountAuthentication::Password,
            trusted_authserv_ids: String::new(),
            smtp_host: String::new(),
            smtp_port: "465".into(),
            smtp_security: SmtpSecurity::ImplicitTls,
            selected_field: AccountField::Username,
            secret_entered: false,
            secret: Zeroizing::new(String::new()),
            original_authentication: None,
            credential_ref: None,
            original_smtp_settings: None,
            original_smtp_credential_ref: None,
        }
    }

    fn from_account(
        account: &Account,
        authentication: AccountAuthentication,
        smtp: Option<&SmtpAccount>,
    ) -> Result<Self> {
        let settings = account
            .imap
            .as_ref()
            .ok_or_else(|| BackendError::InvalidInput("account is missing IMAP settings".into()))?;
        Ok(Self {
            account_id: Some(account.id),
            name: account.name.clone(),
            username: settings.username.clone(),
            host: settings.host.clone(),
            port: settings.port.to_string(),
            security: settings.security,
            authentication,
            trusted_authserv_ids: account.trusted_authserv_ids.join(", "),
            smtp_host: smtp
                .map(|smtp| smtp.settings.host.clone())
                .unwrap_or_default(),
            smtp_port: smtp
                .map(|smtp| smtp.settings.port.to_string())
                .unwrap_or_else(|| "465".into()),
            smtp_security: smtp
                .map(|smtp| smtp.settings.security)
                .unwrap_or(SmtpSecurity::ImplicitTls),
            selected_field: AccountField::Name,
            secret_entered: false,
            secret: Zeroizing::new(String::new()),
            original_authentication: Some(authentication),
            credential_ref: account.credential_ref.clone(),
            original_smtp_settings: smtp.map(|smtp| smtp.settings.clone()),
            original_smtp_credential_ref: smtp.map(|smtp| smtp.credential_ref.clone()),
        })
    }

    pub fn secret_label(&self) -> &'static str {
        if self.secret_entered {
            "entered — hidden"
        } else if self.account_id.is_some() {
            "unchanged"
        } else {
            "required"
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComposeField {
    To,
    Cc,
    Bcc,
    Subject,
    Body,
}

impl ComposeField {
    const ALL: [Self; 5] = [Self::To, Self::Cc, Self::Bcc, Self::Subject, Self::Body];
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComposeMode {
    New,
    Reply,
    Forward,
}

pub struct ComposeEditor {
    pub draft: Draft,
    pub mode: ComposeMode,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub subject: String,
    pub body: String,
    pub selected_field: ComposeField,
}

pub struct SearchEditor {
    pub query: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FolderEditorMode {
    Create,
    Rename,
}

pub struct FolderEditor {
    pub mode: FolderEditorMode,
    pub folder_id: Option<FolderId>,
    pub account_id: Option<AccountId>,
    pub kind: FolderKind,
    pub name: String,
}

pub struct FolderDeleteEditor {
    pub folder_id: FolderId,
    pub expected_name: String,
    pub typed_name: String,
}

impl ComposeEditor {
    fn new(draft: Draft, mode: ComposeMode) -> Self {
        Self {
            mode,
            to: draft.content.to_addresses.join(", "),
            cc: draft.content.cc_addresses.join(", "),
            bcc: draft.content.bcc_addresses.join(", "),
            subject: draft.content.subject.clone(),
            body: draft.content.body_text.clone(),
            draft,
            selected_field: ComposeField::Body,
        }
    }
}

pub struct MessageAttachmentView {
    pub message_id: MessageId,
    pub subject: String,
    pub attachments: Vec<Attachment>,
    pub findings: Vec<lizard_mail_backend::HeuristicFinding>,
    pub mime_structure: MimeStructure,
    pub archive_inspection: Option<ArchiveInspection>,
    pub text_preview: Option<String>,
    pub selected: usize,
    pub return_screen: Screen,
}

#[derive(Clone, Debug)]
pub enum ExportTarget {
    Attachment { attachment_id: String },
    RawMessage,
}

pub struct FileExportEditor {
    pub message_id: MessageId,
    pub target: ExportTarget,
    pub destination: String,
    pub return_screen: Screen,
}

pub struct RawMessageView {
    pub message_id: MessageId,
    pub text: String,
    pub truncated: bool,
    pub return_screen: Screen,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CalendarAccountField {
    Name,
    BaseUrl,
    Username,
    Authentication,
    Secret,
}

impl CalendarAccountField {
    pub const ALL: [Self; 5] = [
        Self::Name,
        Self::BaseUrl,
        Self::Username,
        Self::Authentication,
        Self::Secret,
    ];
}

pub struct CalendarAccountEditor {
    pub account_id: Option<CalendarAccountId>,
    pub name: String,
    pub base_url: String,
    pub username: String,
    pub authentication: AccountAuthentication,
    pub selected_field: CalendarAccountField,
    pub secret_entered: bool,
    secret: Zeroizing<String>,
    credential_ref: Option<String>,
    original_authentication: Option<AccountAuthentication>,
}

impl CalendarAccountEditor {
    fn new() -> Self {
        Self {
            account_id: None,
            name: "Calendar".into(),
            base_url: "https://apidata.googleusercontent.com/caldav/v2/".into(),
            username: String::new(),
            authentication: AccountAuthentication::Password,
            selected_field: CalendarAccountField::Username,
            secret_entered: false,
            secret: Zeroizing::new(String::new()),
            credential_ref: None,
            original_authentication: None,
        }
    }

    fn from_account(account: &CalendarAccount) -> Self {
        Self {
            account_id: Some(account.id),
            name: account.name.clone(),
            base_url: account.base_url.clone(),
            username: account.username.clone(),
            authentication: AccountAuthentication::Password,
            selected_field: CalendarAccountField::Name,
            secret_entered: false,
            secret: Zeroizing::new(String::new()),
            credential_ref: Some(account.credential_ref.clone()),
            original_authentication: None,
        }
    }

    pub fn secret_label(&self) -> &'static str {
        if self.secret_entered {
            "entered — hidden"
        } else if self.account_id.is_some() {
            "unchanged"
        } else {
            "required"
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CalendarEventField {
    Calendar,
    Summary,
    Start,
    End,
    Location,
    Description,
}

impl CalendarEventField {
    pub const ALL: [Self; 6] = [
        Self::Calendar,
        Self::Summary,
        Self::Start,
        Self::End,
        Self::Location,
        Self::Description,
    ];
}

pub struct CalendarEventEditor {
    pub draft: CalendarEventDraft,
    pub calendar_id: CalendarId,
    pub starts_at: String,
    pub ends_at: String,
    pub location: String,
    pub description: String,
    pub selected_field: CalendarEventField,
    pub return_screen: Screen,
    pub source_thread_id: Option<ThreadId>,
}

pub struct CalendarEventCompletion {
    pub summary: String,
    pub thread_id: Option<ThreadId>,
    pub return_screen: Screen,
}

struct SmtpWorkerTask {
    cancellation: CancellationToken,
    handle: JoinHandle<Result<()>>,
}

struct AccountSyncTask {
    account_id: AccountId,
    announce: bool,
    begin_contact_onboarding: bool,
    handle: JoinHandle<Result<ImapAccountSyncReport>>,
}

enum CalendarTaskOutput {
    Discovery {
        account_id: CalendarAccountId,
        selected_account: usize,
        report: CalendarDiscoveryReport,
    },
    Sync(CalendarSyncReport),
    Event {
        event: CalendarEvent,
        return_screen: Screen,
        source_thread_id: Option<ThreadId>,
    },
}

struct CalendarTask {
    handle: JoinHandle<Result<CalendarTaskOutput>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct QueuedSync {
    account_id: AccountId,
    announce: bool,
    begin_contact_onboarding: bool,
}

#[derive(Clone, Debug)]
pub struct OnboardingEdit {
    pub display_name: String,
    pub relationship: NewContactRelationship,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContactField {
    Name,
    Addresses,
    Kind,
    Route,
    Notifications,
    RemoteContent,
}

impl ContactField {
    const ALL: [Self; 6] = [
        Self::Name,
        Self::Addresses,
        Self::Kind,
        Self::Route,
        Self::Notifications,
        Self::RemoteContent,
    ];
}

pub struct ContactEditor {
    pub contact_id: Option<ContactId>,
    pub display_name: String,
    /// Comma-separated bare mailbox addresses. The backend remains the
    /// authority for normalization, uniqueness, and cross-contact conflicts.
    pub addresses: String,
    pub relationship: ContactRelationship,
    pub selected_field: ContactField,
    original_addresses: Vec<ContactAddress>,
}

impl ContactEditor {
    fn new(contact: Contact, relationship: ContactRelationship) -> Self {
        let addresses = contact
            .addresses
            .iter()
            .map(|address| address.address.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        Self {
            contact_id: Some(contact.id),
            display_name: contact.display_name,
            addresses,
            relationship,
            selected_field: ContactField::Name,
            original_addresses: contact.addresses,
        }
    }

    fn from_unknown_sender(address: String, claimed_name: Option<String>) -> Self {
        let display_name = claimed_name
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| address.clone());
        Self {
            contact_id: None,
            display_name,
            addresses: address,
            relationship: ContactRelationship::personal(ContactId::new()),
            selected_field: ContactField::Name,
            original_addresses: Vec::new(),
        }
    }

    fn empty() -> Self {
        Self {
            contact_id: None,
            display_name: String::new(),
            addresses: String::new(),
            relationship: ContactRelationship::personal(ContactId::new()),
            selected_field: ContactField::Name,
            original_addresses: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct MessageMoveDestination {
    pub folder: Folder,
    pub account_name: Option<String>,
}

pub struct MessageMoveEditor {
    pub message_id: MessageId,
    pub thread_id: ThreadId,
    pub subject: String,
    pub instances: Vec<MessageInstance>,
    pub destinations: Vec<MessageMoveDestination>,
    pub selected: usize,
    pub return_screen: Screen,
    preferred_source_folder: Option<FolderId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReaderHtmlKey {
    message_id: MessageId,
    content_hash: u64,
    width: u16,
}

struct ReaderLoadTask {
    thread_id: ThreadId,
    handle: JoinHandle<Result<Thread>>,
}

struct ReaderContentTask {
    thread_id: ThreadId,
    handle: JoinHandle<Result<Thread>>,
}

struct ReaderHtmlTask {
    key: ReaderHtmlKey,
    handle: JoinHandle<std::result::Result<RenderedPage, String>>,
}

pub enum AppCommand {
    Quit,
    Next,
    Previous,
    ReaderNext,
    ReaderPrevious,
    ReaderScrollDown,
    ReaderScrollUp,
    ReaderPageDown,
    ReaderPageUp,
    ReaderScrollTop,
    ReaderScrollBottom,
    ReaderNextLink,
    ReaderPreviousLink,
    ReaderOpenLink,
    ShowAttachments,
    ExportSelectedAttachment,
    InspectSelectedAttachment,
    PreviewSelectedAttachment,
    ShowRawMessage,
    ExportRawMessage,
    ConfirmFileExport,
    Forward,
    Reply,
    ReplyAll,
    ComposeNew,
    ComposeChooseAccount,
    ComposeAttachments,
    ComposeAttachmentAdd,
    ComposeAttachmentConfirm,
    ComposeAttachmentRemove,
    ComposeSave,
    ComposeSend,
    ComposeConfirmSend,
    ComposeNewline,
    SearchStart,
    SearchSubmit,
    SearchCancel,
    Folders,
    FolderOpenShortcut(u8),
    FolderBeginBind,
    FolderBind(u8),
    FolderNew,
    FolderRename,
    FolderSave,
    FolderDelete,
    FolderConfirmDelete,
    MessageMoveStart,
    MessageMoveConfirm,
    TrashMessage,
    ReportMalicious,
    RescueSpam,
    ExplainSpam,
    Open,
    Back,
    WarmAction,
    WarmFyi,
    Cold,
    Spam,
    Waiting,
    Snoozed,
    Done,
    Contacts,
    Accounts,
    Help,
    MarkDone,
    Reopen,
    MarkWaiting,
    SnoozeOneDay,
    MakeActionableOnce,
    MoveToAction,
    MoveToFyi,
    PreviewSimilarFyi,
    SimilarityBroader,
    SimilarityStricter,
    SimilarityConfirm,
    SimilarityCancel,
    RestrictedOpen,
    OnboardingAccept,
    OnboardingDismiss,
    OnboardingEdit,
    OnboardingSaveEdit,
    OnboardingToggleRoute,
    OnboardingCycleKind,
    AccountNew,
    AccountEdit,
    AccountSave,
    AccountSync,
    AccountDelete,
    AccountConfirmDelete,
    AccountCancelDelete,
    ContactEdit,
    ContactNew,
    ContactAddSender,
    ContactSave,
    Calendars,
    CalendarAccountNew,
    CalendarAccountEdit,
    CalendarAccountSave,
    CalendarAccountDiscover,
    CalendarAccountDelete,
    CalendarAccountConfirmDelete,
    CalendarAccountCancelDelete,
    CalendarOpenAccount,
    CalendarSync,
    CalendarOpenEvents,
    CalendarEventFromMessage,
    CalendarEventSave,
    CalendarEventMarkDone,
    CalendarEventKeepOpen,
    EditNextField,
    EditPreviousField,
    EditToggleChoice,
    EditSpace,
    EditBackspace,
    EditCharacter(char),
    EditPaste(Zeroizing<String>),
}

pub struct MailApp {
    pub backend: Backend,
    pub screen: Screen,
    pub previous_screen: Screen,
    pub threads: Vec<ThreadSummary>,
    pub selected: usize,
    pub current_thread: Option<Thread>,
    pub accounts: Vec<Account>,
    pub account_states: HashMap<AccountId, ImapAccountSyncState>,
    pub smtp_accounts: HashMap<AccountId, SmtpAccount>,
    pub account_editor: Option<AccountEditor>,
    pub compose_editor: Option<ComposeEditor>,
    pub compose_account_candidates: Vec<AccountId>,
    pub compose_attachment_path: Option<String>,
    pub compose_attachment_selected: usize,
    compose_return_screen: Screen,
    compose_return_selected: usize,
    pub message_attachment_view: Option<MessageAttachmentView>,
    pub file_export_editor: Option<FileExportEditor>,
    pub raw_message_view: Option<RawMessageView>,
    pub search_editor: Option<SearchEditor>,
    pub search_query: String,
    pub search_results: Vec<MessageSummary>,
    pub search_has_more: bool,
    pub search_index_complete: bool,
    pub search_content_complete: bool,
    search_return_screen: Screen,
    search_return_selected: usize,
    pub folders: Vec<Folder>,
    pub folder_states: HashMap<FolderId, ImapMailboxSyncState>,
    pub folder_shortcuts: HashMap<u8, FolderId>,
    pub folder_messages: Vec<MessageSummary>,
    pub folder_messages_has_more: bool,
    pub current_folder_id: Option<FolderId>,
    pub folder_editor: Option<FolderEditor>,
    pub folder_delete_editor: Option<FolderDeleteEditor>,
    pub message_move_editor: Option<MessageMoveEditor>,
    folder_return_screen: Screen,
    folder_return_selected: usize,
    folder_list_selected: usize,
    pub pending_account_delete: Option<AccountId>,
    pub onboarding_account: Option<AccountId>,
    pub suggestions: Vec<ContactSuggestion>,
    pub onboarding_edit: Option<OnboardingEdit>,
    pub similarity_preview: Option<SimilarityPreview>,
    pub similarity_selected: usize,
    similarity_return_screen: Option<Screen>,
    pub contacts: Vec<Contact>,
    pub contact_relationships: HashMap<ContactId, ContactRelationship>,
    pub contact_editor: Option<ContactEditor>,
    contact_return_screen: Screen,
    contact_source_thread_id: Option<ThreadId>,
    pub spam_explanation: Option<Message>,
    spam_explanation_return_screen: Screen,
    pub calendar_accounts: Vec<CalendarAccount>,
    pub calendar_collections: Vec<CalendarCollection>,
    pub calendar_events: Vec<CalendarEvent>,
    pub calendar_account_editor: Option<CalendarAccountEditor>,
    pub calendar_event_editor: Option<CalendarEventEditor>,
    pub calendar_event_completion: Option<CalendarEventCompletion>,
    pub pending_calendar_account_delete: Option<CalendarAccountId>,
    pub current_calendar_account_id: Option<CalendarAccountId>,
    pub current_calendar_id: Option<CalendarId>,
    calendar_return_screen: Screen,
    calendar_return_selected: usize,
    calendar_account_list_selected: usize,
    calendar_collection_list_selected: usize,
    calendar_task: Option<CalendarTask>,
    pub calendar_background_status: Option<String>,
    pub contact_names: HashMap<String, String>,
    pub status: Option<String>,
    pub background_status: Option<String>,
    pub security_override: bool,
    pub reader_scroll: usize,
    reader_selected_link: Option<usize>,
    reader_link_rows: RefCell<Vec<usize>>,
    pending_external_url: Option<String>,
    reader_scroll_max: Cell<usize>,
    reader_viewport_rows: Cell<usize>,
    reader_html: Option<RenderedPage>,
    reader_html_error: Option<String>,
    reader_html_key: Option<ReaderHtmlKey>,
    reader_html_task: Option<ReaderHtmlTask>,
    reader_thread_id: Option<ThreadId>,
    reader_load_task: Option<ReaderLoadTask>,
    reader_content_task: Option<ReaderContentTask>,
    reader_target_message_id: Option<MessageId>,
    html_renderer: IsolatedHtmlRenderer,
    account_sync_task: Option<AccountSyncTask>,
    sync_queue: VecDeque<QueuedSync>,
    auto_sync: bool,
    auto_sync_interval: StdDuration,
    last_auto_sync: Option<Instant>,
    last_sync_progress_refresh: Option<Instant>,
    smtp_worker: Option<SmtpWorkerTask>,
    pending_submission: Option<SubmissionId>,
    last_submission_refresh: Option<Instant>,
    pub quit: bool,
}

impl MailApp {
    pub async fn open(backend: Backend) -> Result<Self> {
        let accounts = backend.accounts().list().await?;
        let contacts = backend.contacts().list().await?;
        let contact_relationships = backend
            .contacts()
            .relationships()
            .await?
            .into_iter()
            .map(|relationship| (relationship.contact_id, relationship))
            .collect();
        let onboarding_account = accounts.first().map(|account| account.id);
        let suggestions = if contacts.is_empty() {
            if let Some(account_id) = onboarding_account {
                backend
                    .onboarding()
                    .contact_suggestions(
                        account_id,
                        (Utc::now() - Duration::days(183)).timestamp(),
                        20,
                    )
                    .await?
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        let screen = if accounts.is_empty() {
            Screen::AccountEdit
        } else if suggestions.is_empty() {
            Screen::Queue(WorkflowView::WarmAction)
        } else {
            Screen::Onboarding
        };
        let mut smtp_accounts = HashMap::new();
        for account in &accounts {
            match backend.sending().smtp_account(account.id).await {
                Ok(smtp) => {
                    smtp_accounts.insert(account.id, smtp);
                }
                Err(BackendError::NotFound { .. }) => {}
                Err(error) => return Err(error),
            }
        }
        let smtp_config = SmtpEngineConfig {
            polling_interval: StdDuration::from_secs(2),
            ..SmtpEngineConfig::default()
        };
        let smtp_engine = backend.managed_smtp_engine(smtp_config).await?;
        let smtp_cancellation = CancellationToken::new();
        let worker_cancellation = smtp_cancellation.clone();
        let smtp_worker = SmtpWorkerTask {
            cancellation: smtp_cancellation,
            handle: tokio::spawn(async move { smtp_engine.run(worker_cancellation).await }),
        };
        let mut app = Self {
            backend,
            screen,
            previous_screen: Screen::Queue(WorkflowView::WarmAction),
            threads: Vec::new(),
            selected: 0,
            current_thread: None,
            account_editor: accounts.is_empty().then(AccountEditor::new),
            accounts,
            account_states: HashMap::new(),
            smtp_accounts,
            pending_account_delete: None,
            compose_editor: None,
            compose_account_candidates: Vec::new(),
            compose_attachment_path: None,
            compose_attachment_selected: 0,
            compose_return_screen: Screen::Queue(WorkflowView::WarmAction),
            compose_return_selected: 0,
            message_attachment_view: None,
            file_export_editor: None,
            raw_message_view: None,
            search_editor: None,
            search_query: String::new(),
            search_results: Vec::new(),
            search_has_more: false,
            search_index_complete: true,
            search_content_complete: true,
            search_return_screen: Screen::Queue(WorkflowView::WarmAction),
            search_return_selected: 0,
            folders: Vec::new(),
            folder_states: HashMap::new(),
            folder_shortcuts: HashMap::new(),
            folder_messages: Vec::new(),
            folder_messages_has_more: false,
            current_folder_id: None,
            folder_editor: None,
            folder_delete_editor: None,
            message_move_editor: None,
            folder_return_screen: Screen::Queue(WorkflowView::WarmAction),
            folder_return_selected: 0,
            folder_list_selected: 0,
            onboarding_account,
            suggestions,
            onboarding_edit: None,
            similarity_preview: None,
            similarity_selected: 0,
            similarity_return_screen: None,
            contacts,
            contact_relationships,
            contact_editor: None,
            contact_return_screen: Screen::Contacts,
            contact_source_thread_id: None,
            spam_explanation: None,
            spam_explanation_return_screen: Screen::Queue(WorkflowView::SpamQuarantine),
            calendar_accounts: Vec::new(),
            calendar_collections: Vec::new(),
            calendar_events: Vec::new(),
            calendar_account_editor: None,
            calendar_event_editor: None,
            calendar_event_completion: None,
            pending_calendar_account_delete: None,
            current_calendar_account_id: None,
            current_calendar_id: None,
            calendar_return_screen: Screen::Queue(WorkflowView::WarmAction),
            calendar_return_selected: 0,
            calendar_account_list_selected: 0,
            calendar_collection_list_selected: 0,
            calendar_task: None,
            calendar_background_status: None,
            contact_names: HashMap::new(),
            status: None,
            background_status: None,
            security_override: false,
            reader_scroll: 0,
            reader_selected_link: None,
            reader_link_rows: RefCell::new(Vec::new()),
            pending_external_url: None,
            reader_scroll_max: Cell::new(0),
            reader_viewport_rows: Cell::new(1),
            reader_html: None,
            reader_html_error: None,
            reader_html_key: None,
            reader_html_task: None,
            reader_thread_id: None,
            reader_load_task: None,
            reader_content_task: None,
            reader_target_message_id: None,
            html_renderer: IsolatedHtmlRenderer::default(),
            account_sync_task: None,
            sync_queue: VecDeque::new(),
            auto_sync: false,
            auto_sync_interval: DEFAULT_AUTO_SYNC_INTERVAL,
            last_auto_sync: None,
            last_sync_progress_refresh: None,
            smtp_worker: Some(smtp_worker),
            pending_submission: None,
            last_submission_refresh: None,
            quit: false,
        };
        app.rebuild_contact_names();
        app.refresh_folders().await?;
        app.initialize_default_folder_shortcuts().await?;
        app.refresh().await?;
        Ok(app)
    }

    pub async fn refresh(&mut self) -> Result<()> {
        match self.screen {
            Screen::Queue(workflow) => {
                self.threads = self
                    .backend
                    .threads()
                    .list(ThreadFilter {
                        workflow: Some(workflow),
                        page_size: 200,
                        ..ThreadFilter::default()
                    })
                    .await?
                    .items;
                self.clamp_selection();
            }
            Screen::Contacts => {
                self.refresh_contacts().await?;
                self.clamp_selection();
            }
            Screen::Folders | Screen::FolderBind => {
                self.refresh_folders().await?;
                self.clamp_selection();
            }
            Screen::FolderMessages => self.refresh_folder_messages().await?,
            Screen::Reader => {
                if let Some(thread_id) = self
                    .reader_thread_id
                    .or_else(|| self.current_thread.as_ref().map(|thread| thread.summary.id))
                {
                    self.start_reader_load(thread_id);
                }
            }
            Screen::Accounts => self.refresh_accounts().await?,
            Screen::CalendarAccounts => self.refresh_calendar_accounts().await?,
            Screen::Calendars => self.refresh_calendars().await?,
            Screen::CalendarEvents => self.refresh_calendar_events().await?,
            Screen::Compose
            | Screen::ComposeAccount
            | Screen::ComposeAttachments
            | Screen::ComposeAttachmentPath
            | Screen::ComposeReview
            | Screen::MessageAttachments
            | Screen::MessageExport
            | Screen::RawMessage
            | Screen::MessageMove
            | Screen::SpamExplanation
            | Screen::SearchInput
            | Screen::SearchResults
            | Screen::FolderEdit
            | Screen::FolderDeleteConfirm
            | Screen::AccountEdit
            | Screen::AccountDeleteConfirm
            | Screen::CalendarAccountEdit
            | Screen::CalendarAccountDeleteConfirm
            | Screen::CalendarEventEdit
            | Screen::CalendarEventCreated
            | Screen::Onboarding
            | Screen::OnboardingEdit
            | Screen::ContactEdit
            | Screen::SimilarityPreview
            | Screen::Help => {}
        }
        Ok(())
    }

    pub async fn dispatch(&mut self, command: AppCommand) -> Result<()> {
        self.status = None;
        match command {
            AppCommand::Quit => {
                if let Some(worker) = &self.smtp_worker {
                    worker.cancellation.cancel();
                }
                if let Some(task) = &self.calendar_task {
                    task.handle.abort();
                }
                self.quit = true;
            }
            AppCommand::Next => self.move_selection(1),
            AppCommand::Previous => self.move_selection(-1),
            AppCommand::ReaderNext => self.open_adjacent_reader(1),
            AppCommand::ReaderPrevious => self.open_adjacent_reader(-1),
            AppCommand::ReaderScrollDown => self.scroll_reader(1),
            AppCommand::ReaderScrollUp => self.scroll_reader(-1),
            AppCommand::ReaderPageDown => self.page_reader(1),
            AppCommand::ReaderPageUp => self.page_reader(-1),
            AppCommand::ReaderScrollTop => self.reader_scroll = 0,
            AppCommand::ReaderScrollBottom => self.reader_scroll = self.reader_scroll_max.get(),
            AppCommand::ReaderNextLink => self.move_reader_link(1),
            AppCommand::ReaderPreviousLink => self.move_reader_link(-1),
            AppCommand::ReaderOpenLink => self.open_reader_link(),
            AppCommand::ShowAttachments => self.show_message_attachments().await?,
            AppCommand::ExportSelectedAttachment => self.begin_attachment_export(),
            AppCommand::InspectSelectedAttachment => self.inspect_selected_attachment().await?,
            AppCommand::PreviewSelectedAttachment => self.preview_selected_attachment().await?,
            AppCommand::ShowRawMessage => self.show_raw_message().await?,
            AppCommand::ExportRawMessage => self.begin_raw_message_export(),
            AppCommand::ConfirmFileExport => self.confirm_file_export().await?,
            AppCommand::Forward => self.begin_forward().await?,
            AppCommand::Reply => self.begin_reply(ReplyAudience::Sender).await?,
            AppCommand::ReplyAll => self.begin_reply(ReplyAudience::All).await?,
            AppCommand::ComposeNew => self.begin_new_message().await?,
            AppCommand::ComposeChooseAccount => self.choose_compose_account().await?,
            AppCommand::ComposeAttachments => self.open_compose_attachments(),
            AppCommand::ComposeAttachmentAdd => self.begin_compose_attachment_add(),
            AppCommand::ComposeAttachmentConfirm => self.add_compose_attachment().await?,
            AppCommand::ComposeAttachmentRemove => self.remove_compose_attachment().await?,
            AppCommand::ComposeSave => self.save_compose_draft(true).await?,
            AppCommand::ComposeSend => self.review_compose().await?,
            AppCommand::ComposeConfirmSend => self.send_compose().await?,
            AppCommand::ComposeNewline => self.compose_newline(),
            AppCommand::SearchStart => self.begin_search(),
            AppCommand::SearchSubmit => self.submit_search().await?,
            AppCommand::SearchCancel => self.cancel_search().await?,
            AppCommand::Folders => self.open_folders().await?,
            AppCommand::FolderOpenShortcut(digit) => self.open_folder_shortcut(digit).await?,
            AppCommand::FolderBeginBind => self.begin_folder_bind(),
            AppCommand::FolderBind(digit) => self.bind_selected_folder(digit).await?,
            AppCommand::FolderNew => self.begin_new_folder(),
            AppCommand::FolderRename => self.begin_folder_rename(),
            AppCommand::FolderSave => self.save_folder().await?,
            AppCommand::FolderDelete => self.begin_folder_delete(),
            AppCommand::FolderConfirmDelete => self.confirm_folder_delete().await?,
            AppCommand::MessageMoveStart => self.begin_message_move().await?,
            AppCommand::MessageMoveConfirm => self.confirm_message_move().await?,
            AppCommand::TrashMessage => self.trash_selected_message().await?,
            AppCommand::ReportMalicious => self.report_selected_malicious().await?,
            AppCommand::RescueSpam => self.rescue_selected_spam().await?,
            AppCommand::ExplainSpam => self.explain_selected_spam().await?,
            AppCommand::Back => self.go_back().await?,
            AppCommand::Open => self.open_selected().await?,
            AppCommand::WarmAction => self.switch_queue(WorkflowView::WarmAction).await?,
            AppCommand::WarmFyi => self.switch_queue(WorkflowView::WarmFyi).await?,
            AppCommand::Cold => self.switch_queue(WorkflowView::ColdReview).await?,
            AppCommand::Spam => self.switch_queue(WorkflowView::SpamQuarantine).await?,
            AppCommand::Waiting => self.switch_queue(WorkflowView::Waiting).await?,
            AppCommand::Snoozed => self.switch_queue(WorkflowView::Snoozed).await?,
            AppCommand::Done => self.switch_queue(WorkflowView::Done).await?,
            AppCommand::Contacts => {
                self.previous_screen = self.screen;
                self.screen = Screen::Contacts;
                self.contact_editor = None;
                self.selected = 0;
                self.refresh().await?;
            }
            AppCommand::Accounts => self.open_accounts().await?,
            AppCommand::Help => {
                self.previous_screen = self.screen;
                self.screen = Screen::Help;
            }
            AppCommand::MarkDone => self.set_selected_work_state(ThreadWorkStatus::Done).await?,
            AppCommand::Reopen => {
                self.set_selected_work_state(ThreadWorkStatus::Active)
                    .await?
            }
            AppCommand::MarkWaiting => {
                self.set_selected_work_state(ThreadWorkStatus::Waiting)
                    .await?
            }
            AppCommand::SnoozeOneDay => self.snooze_selected().await?,
            AppCommand::MakeActionableOnce => self.make_actionable_once().await?,
            AppCommand::MoveToAction => self.move_selected_route(WarmRoute::Action).await?,
            AppCommand::MoveToFyi => self.move_selected_route(WarmRoute::Fyi).await?,
            AppCommand::PreviewSimilarFyi => self.begin_similarity_preview().await?,
            AppCommand::SimilarityBroader => self.adjust_similarity_cutoff(-50).await?,
            AppCommand::SimilarityStricter => self.adjust_similarity_cutoff(50).await?,
            AppCommand::SimilarityConfirm => self.confirm_similarity_rule().await?,
            AppCommand::SimilarityCancel => self.cancel_similarity_preview(),
            AppCommand::RestrictedOpen => {
                if self.screen == Screen::Reader {
                    self.security_override = true;
                    self.reset_reader_scroll();
                }
            }
            AppCommand::OnboardingAccept => self.accept_suggestion(None).await?,
            AppCommand::OnboardingDismiss => self.dismiss_suggestion().await?,
            AppCommand::OnboardingEdit => self.begin_suggestion_edit(),
            AppCommand::OnboardingSaveEdit => {
                let edit = self.onboarding_edit.take();
                self.accept_suggestion(edit).await?;
            }
            AppCommand::OnboardingToggleRoute => self.toggle_onboarding_route(),
            AppCommand::OnboardingCycleKind => self.cycle_onboarding_kind(),
            AppCommand::AccountNew => self.begin_new_account(),
            AppCommand::AccountEdit => self.begin_selected_account_edit().await?,
            AppCommand::AccountSave => self.save_account().await?,
            AppCommand::AccountSync => self.sync_selected_account()?,
            AppCommand::AccountDelete => self.begin_account_delete(),
            AppCommand::AccountConfirmDelete => self.confirm_account_delete().await?,
            AppCommand::AccountCancelDelete => self.cancel_account_delete(),
            AppCommand::ContactEdit => self.begin_selected_contact_edit().await?,
            AppCommand::ContactNew => self.begin_new_contact(),
            AppCommand::ContactAddSender => self.begin_sender_contact().await?,
            AppCommand::ContactSave => self.save_contact().await?,
            AppCommand::Calendars => self.open_calendar_accounts().await?,
            AppCommand::CalendarAccountNew => self.begin_new_calendar_account(),
            AppCommand::CalendarAccountEdit => self.begin_calendar_account_edit().await?,
            AppCommand::CalendarAccountSave => self.save_calendar_account().await?,
            AppCommand::CalendarAccountDiscover => self.discover_calendar_account().await?,
            AppCommand::CalendarAccountDelete => self.begin_calendar_account_delete(),
            AppCommand::CalendarAccountConfirmDelete => {
                self.confirm_calendar_account_delete().await?
            }
            AppCommand::CalendarAccountCancelDelete => self.cancel_calendar_account_delete(),
            AppCommand::CalendarOpenAccount => self.open_selected_calendar_account().await?,
            AppCommand::CalendarSync => self.sync_selected_calendar().await?,
            AppCommand::CalendarOpenEvents => self.open_selected_calendar_events().await?,
            AppCommand::CalendarEventFromMessage => self.begin_calendar_event().await?,
            AppCommand::CalendarEventSave => self.save_calendar_event().await?,
            AppCommand::CalendarEventMarkDone => self.finish_calendar_event(true).await?,
            AppCommand::CalendarEventKeepOpen => self.finish_calendar_event(false).await?,
            AppCommand::EditNextField => self.move_editor_field(1),
            AppCommand::EditPreviousField => self.move_editor_field(-1),
            AppCommand::EditToggleChoice => self.toggle_editor_choice(),
            AppCommand::EditSpace => self.edit_space(),
            AppCommand::EditBackspace => self.edit_backspace(),
            AppCommand::EditCharacter(character) => self.edit_character(character),
            AppCommand::EditPaste(value) => self.edit_paste(&value),
        }
        Ok(())
    }

    /// Reaps a completed background synchronization without blocking terminal
    /// input while the isolated worker connects to a remote provider.
    /// Collect a finished synchronization, schedule the next automatic sync
    /// when its interval has elapsed, and start the next queued account.
    pub async fn poll_background_tasks(&mut self) -> Result<()> {
        self.collect_finished_reader_tasks().await;
        self.collect_smtp_worker().await;
        self.refresh_pending_submission(Instant::now()).await?;
        self.refresh_running_sync_progress(Instant::now()).await?;
        self.collect_finished_sync().await?;
        self.collect_finished_calendar_task().await?;
        self.schedule_auto_sync(Instant::now());
        self.start_next_queued_sync()
    }

    async fn collect_finished_calendar_task(&mut self) -> Result<()> {
        let Some(task) = self.calendar_task.take() else {
            return Ok(());
        };
        if !task.handle.is_finished() {
            self.calendar_task = Some(task);
            return Ok(());
        }
        self.calendar_background_status = None;
        match task.handle.await {
            Ok(Ok(CalendarTaskOutput::Discovery {
                account_id,
                selected_account,
                report,
            })) => {
                self.current_calendar_account_id = Some(account_id);
                self.calendar_collections = report.calendars;
                self.calendar_account_list_selected = selected_account;
                if self.screen == Screen::CalendarAccounts {
                    self.selected = 0;
                    self.screen = Screen::Calendars;
                }
                self.status = Some(format!(
                    "Discovered {} calendar{}",
                    self.calendar_collections.len(),
                    if self.calendar_collections.len() == 1 {
                        ""
                    } else {
                        "s"
                    }
                ));
            }
            Ok(Ok(CalendarTaskOutput::Sync(report))) => {
                self.status = Some(format!(
                    "Calendar synchronized: {} new, {} updated, {} removed",
                    report.created, report.updated, report.deleted
                ));
                if self.screen == Screen::Calendars {
                    self.refresh_calendars().await?;
                } else if self.screen == Screen::CalendarEvents {
                    self.refresh_calendar_events().await?;
                }
            }
            Ok(Ok(CalendarTaskOutput::Event {
                event,
                return_screen,
                source_thread_id,
            })) => {
                self.calendar_event_editor = None;
                if self.screen == Screen::CalendarEventEdit {
                    self.screen = Screen::CalendarEventCreated;
                }
                self.calendar_event_completion = Some(CalendarEventCompletion {
                    summary: event.summary.unwrap_or_else(|| "(untitled)".into()),
                    thread_id: source_thread_id,
                    return_screen,
                });
                self.status = Some("Calendar event created".into());
            }
            Ok(Err(error)) => {
                self.status = Some(format!("Calendar operation failed: {error}"));
            }
            Err(error) if error.is_cancelled() => {}
            Err(error) => {
                self.status = Some(format!("Calendar operation stopped unexpectedly: {error}"));
            }
        }
        Ok(())
    }

    async fn collect_smtp_worker(&mut self) {
        let Some(worker) = self.smtp_worker.take() else {
            return;
        };
        if !worker.handle.is_finished() {
            self.smtp_worker = Some(worker);
            return;
        }
        match worker.handle.await {
            Ok(Ok(())) if self.quit => {}
            Ok(Ok(())) => self.status = Some("Outgoing-mail worker stopped".into()),
            Ok(Err(error)) => {
                self.status = Some(format!("Outgoing-mail worker failed: {error}"));
            }
            Err(error) if error.is_cancelled() && self.quit => {}
            Err(error) => self.status = Some(format!("Outgoing-mail worker failed: {error}")),
        }
    }

    async fn refresh_pending_submission(&mut self, now: Instant) -> Result<()> {
        let Some(submission_id) = self.pending_submission else {
            self.last_submission_refresh = None;
            return Ok(());
        };
        if self
            .last_submission_refresh
            .is_some_and(|last| now.duration_since(last) < StdDuration::from_secs(1))
        {
            return Ok(());
        }
        self.last_submission_refresh = Some(now);
        let submission = self.backend.outbox().get(submission_id).await?;
        match submission.status {
            SubmissionStatus::Pending | SubmissionStatus::InFlight => {
                self.status = Some("Sending message…".into());
            }
            SubmissionStatus::RetryScheduled => {
                self.status = Some(format!(
                    "Message could not be sent yet; retry scheduled{}",
                    submission
                        .last_error
                        .as_deref()
                        .map(|error| format!(": {error}"))
                        .unwrap_or_default()
                ));
            }
            SubmissionStatus::Sent => {
                self.status = Some("Message sent".into());
                self.pending_submission = None;
            }
            SubmissionStatus::Failed | SubmissionStatus::Ambiguous => {
                self.status = Some(format!(
                    "Message delivery failed{}",
                    submission
                        .last_error
                        .as_deref()
                        .map(|error| format!(": {error}"))
                        .unwrap_or_default()
                ));
                self.pending_submission = None;
            }
            SubmissionStatus::Cancelled => {
                self.status = Some("Message delivery was cancelled".into());
                self.pending_submission = None;
            }
        }
        Ok(())
    }

    async fn refresh_running_sync_progress(&mut self, now: Instant) -> Result<()> {
        let Some(account_id) = self.account_sync_task.as_ref().map(|task| task.account_id) else {
            self.last_sync_progress_refresh = None;
            return Ok(());
        };
        if self
            .last_sync_progress_refresh
            .is_some_and(|last| now.duration_since(last) < SYNC_PROGRESS_REFRESH_INTERVAL)
        {
            return Ok(());
        }
        self.last_sync_progress_refresh = Some(now);
        let state_reader = self
            .backend
            .managed_imap_account_engine_in_process(ImapAccountEngineConfig::default())?;
        let state = state_reader.state(account_id).await?;
        let previous_status = self
            .account_states
            .get(&account_id)
            .map(|state| state.status);
        self.background_status = Some(sync_background_status(&state));
        let refresh_headers = state.status
            == lizard_mail_backend::ImapAccountSyncStatus::Synchronizing
            || (state.status == lizard_mail_backend::ImapAccountSyncStatus::Hydrating
                && previous_status != Some(lizard_mail_backend::ImapAccountSyncStatus::Hydrating));
        self.account_states.insert(account_id, state);
        if refresh_headers
            && matches!(
                self.screen,
                Screen::Queue(_) | Screen::Folders | Screen::FolderMessages
            )
        {
            self.refresh().await?;
        }
        Ok(())
    }

    async fn collect_finished_reader_tasks(&mut self) {
        if let Some(task) = self.reader_load_task.take() {
            if task.handle.is_finished() {
                let result = task.handle.await;
                if self.screen == Screen::Reader && self.reader_thread_id == Some(task.thread_id) {
                    match result {
                        Ok(Ok(thread)) => self.install_loaded_thread(task.thread_id, thread),
                        Ok(Err(error)) => {
                            self.status = Some(format!("Could not open conversation: {error}"));
                        }
                        Err(error) if error.is_cancelled() => {}
                        Err(error) => {
                            self.status = Some(format!("Conversation loading failed: {error}"));
                        }
                    }
                }
            } else {
                self.reader_load_task = Some(task);
            }
        }

        if let Some(task) = self.reader_content_task.take() {
            if task.handle.is_finished() {
                let result = task.handle.await;
                if self.screen == Screen::Reader && self.reader_thread_id == Some(task.thread_id) {
                    match result {
                        Ok(Ok(thread)) => {
                            let complete = thread.messages.last().is_some_and(|message| {
                                message.summary.content_availability
                                    == MessageContentAvailability::Complete
                            });
                            self.current_thread = Some(thread);
                            self.clear_reader_html();
                            self.status = if complete {
                                None
                            } else {
                                Some("Message content and identity evidence are incomplete".into())
                            };
                        }
                        Ok(Err(error)) => {
                            self.status = Some(format!(
                                "Could not download and verify message content: {error}"
                            ));
                        }
                        Err(error) if error.is_cancelled() => {}
                        Err(error) => {
                            self.status = Some(format!("Message download failed: {error}"));
                        }
                    }
                }
            } else {
                self.reader_content_task = Some(task);
            }
        }
    }

    fn install_loaded_thread(&mut self, thread_id: ThreadId, thread: Thread) {
        let message_id = thread.messages.last().map(|message| message.summary.id);
        let needs_content = thread.messages.last().is_some_and(|message| {
            message.summary.content_availability != MessageContentAvailability::Complete
        });
        self.current_thread = Some(thread);
        self.clear_reader_html();
        if needs_content {
            let Some(message_id) = message_id else {
                self.status = Some("Conversation contains no messages".into());
                return;
            };
            self.start_reader_content_load(thread_id, message_id);
        } else {
            self.status = None;
        }
    }

    fn start_reader_load(&mut self, thread_id: ThreadId) {
        if let Some(task) = self.reader_load_task.take() {
            task.handle.abort();
        }
        let backend = self.backend.clone();
        let target_message_id = self.reader_target_message_id;
        self.reader_thread_id = Some(thread_id);
        self.reader_load_task = Some(ReaderLoadTask {
            thread_id,
            handle: tokio::spawn(async move {
                let mut thread = backend.threads().get_latest(thread_id).await?;
                if let Some(message_id) = target_message_id {
                    if thread.messages.last().map(|message| message.summary.id) != Some(message_id)
                    {
                        thread.messages = vec![backend.messages().get(message_id).await?];
                    }
                }
                Ok(thread)
            }),
        });
    }

    fn start_reader_content_load(&mut self, thread_id: ThreadId, message_id: MessageId) {
        if let Some(task) = self.reader_content_task.take() {
            task.handle.abort();
        }
        let backend = self.backend.clone();
        let target_message_id = self.reader_target_message_id;
        self.reader_content_task = Some(ReaderContentTask {
            thread_id,
            handle: tokio::spawn(async move {
                backend
                    .managed_imap_account_engine(ImapAccountEngineConfig::default())?
                    .fetch_message_content(message_id)
                    .await?;
                let mut thread = backend.threads().get_latest(thread_id).await?;
                if let Some(target) = target_message_id {
                    if thread.messages.last().map(|message| message.summary.id) != Some(target) {
                        thread.messages = vec![backend.messages().get(target).await?];
                    }
                }
                Ok(thread)
            }),
        });
    }

    async fn collect_finished_sync(&mut self) -> Result<()> {
        let Some(task) = self.account_sync_task.take() else {
            return Ok(());
        };
        if !task.handle.is_finished() {
            self.account_sync_task = Some(task);
            return Ok(());
        }
        let outcome = task.handle.await.map_err(|error| {
            BackendError::Imap(format!("account synchronization task failed: {error}"))
        })?;
        self.refresh_accounts().await?;
        self.refresh_folders().await?;
        self.initialize_default_folder_shortcuts().await?;
        match outcome {
            Ok(report) => {
                let fetched = report
                    .folders
                    .iter()
                    .map(|folder| folder.fetched_messages)
                    .sum::<usize>();
                if !report.offline_copy_complete {
                    self.background_status = Some(format!(
                        "Headers are current; local copy incomplete ({} downloaded, {} failed this pass)",
                        report.offline_downloaded_messages,
                        report.offline_download_failures
                    ));
                } else if fetched > 0 {
                    self.background_status = Some(format!(
                        "Synchronization complete: {fetched} new message headers and {} verified local messages across {} folders",
                        report.offline_downloaded_messages,
                        report.folders.len(),
                    ));
                } else if task.announce {
                    self.background_status =
                        Some("Headers and local mail copy are up to date".into());
                } else {
                    self.background_status = None;
                }
                if task.begin_contact_onboarding {
                    self.begin_contact_onboarding(task.account_id).await?;
                } else if matches!(self.screen, Screen::Queue(_)) {
                    self.refresh().await?;
                }
            }
            Err(error) => {
                self.background_status = Some(format!("Synchronization failed: {error}"));
            }
        }
        Ok(())
    }

    /// Queue one isolated header synchronization per configured IMAP account
    /// at startup and then once per interval.
    fn schedule_auto_sync(&mut self, now: Instant) {
        if !self.auto_sync {
            return;
        }
        if self
            .last_auto_sync
            .is_some_and(|last| now.duration_since(last) < self.auto_sync_interval)
        {
            return;
        }
        self.last_auto_sync = Some(now);
        let accounts = self
            .accounts
            .iter()
            .filter(|account| account.kind == AccountKind::Imap)
            .map(|account| account.id)
            .collect::<Vec<_>>();
        for account_id in accounts {
            self.enqueue_sync(account_id, false, false);
        }
    }

    fn enqueue_sync(
        &mut self,
        account_id: AccountId,
        announce: bool,
        begin_contact_onboarding: bool,
    ) -> bool {
        if self
            .account_sync_task
            .as_ref()
            .is_some_and(|task| task.account_id == account_id)
            || self
                .sync_queue
                .iter()
                .any(|request| request.account_id == account_id)
        {
            return false;
        }
        self.sync_queue.push_back(QueuedSync {
            account_id,
            announce,
            begin_contact_onboarding,
        });
        true
    }

    fn start_next_queued_sync(&mut self) -> Result<()> {
        if self.account_sync_task.is_some() {
            return Ok(());
        }
        let Some(request) = self.sync_queue.pop_front() else {
            return Ok(());
        };
        let engine = self
            .backend
            .managed_imap_account_engine(ImapAccountEngineConfig::default())?;
        self.background_status = Some("Synchronizing in an isolated worker…".into());
        self.account_sync_task = Some(AccountSyncTask {
            account_id: request.account_id,
            announce: request.announce,
            begin_contact_onboarding: request.begin_contact_onboarding,
            handle: tokio::spawn(async move { engine.sync_once(request.account_id).await }),
        });
        Ok(())
    }

    /// Enable background synchronization: each configured IMAP account syncs
    /// once at startup and again every automatic-sync interval.
    pub fn enable_auto_sync(&mut self) {
        self.auto_sync = true;
        self.last_auto_sync = None;
    }

    pub fn disable_auto_sync(&mut self) {
        self.auto_sync = false;
    }

    pub fn auto_sync_enabled(&self) -> bool {
        self.auto_sync
    }

    /// Accounts with a background synchronization waiting behind the running
    /// one, in execution order.
    pub fn queued_sync_accounts(&self) -> Vec<AccountId> {
        self.sync_queue
            .iter()
            .map(|request| request.account_id)
            .collect()
    }

    pub fn account_syncing(&self, account_id: AccountId) -> bool {
        self.account_sync_task
            .as_ref()
            .is_some_and(|task| task.account_id == account_id)
    }

    pub fn selected_thread(&self) -> Option<&ThreadSummary> {
        self.threads.get(self.selected)
    }

    pub fn selected_suggestion(&self) -> Option<&ContactSuggestion> {
        self.suggestions.get(self.selected)
    }

    pub fn reader_is_blocked(&self) -> bool {
        if self.security_override {
            return false;
        }
        self.current_thread
            .as_ref()
            .and_then(|thread| thread.messages.last())
            .is_some_and(|message| {
                message.findings.iter().any(|finding| {
                    finding.dismissed_at.is_none()
                        && finding.presentation == FindingPresentation::OpenInterstitial
                        && finding.severity >= FindingSeverity::Warning
                })
            })
    }

    pub fn reader_load_status(&self) -> Option<&'static str> {
        if self.reader_load_task.is_some() && self.current_thread.is_none() {
            Some("Opening conversation…")
        } else if self.reader_content_task.is_some() {
            Some("Downloading and verifying message content…")
        } else {
            None
        }
    }

    /// Prepares the current HTML body outside the terminal drawing closure.
    ///
    /// The renderer is a disposable Linux worker. Failure is deliberately not
    /// fatal to the mail client: the UI falls back to the backend's bounded
    /// plain-text body and never retries the same failed content every frame.
    /// Rendering is scheduled in the background so even a worker timeout can
    /// never delay the reader's first frame or terminal input.
    pub async fn prepare_reader_html(&mut self, width: u16) {
        self.collect_finished_html_render().await;
        if self.screen != Screen::Reader || self.reader_is_blocked() {
            self.clear_reader_html();
            return;
        }
        let Some(message) = self
            .current_thread
            .as_ref()
            .and_then(|thread| thread.messages.last())
        else {
            self.clear_reader_html();
            return;
        };
        if message.summary.content_availability != MessageContentAvailability::Complete {
            self.clear_reader_html();
            return;
        }
        let Some(html) = message.body_html.as_deref() else {
            self.clear_reader_html();
            return;
        };
        let mut hasher = DefaultHasher::new();
        html.hash(&mut hasher);
        let key = ReaderHtmlKey {
            message_id: message.summary.id,
            content_hash: hasher.finish(),
            width,
        };
        if self.reader_html_key == Some(key) {
            return;
        }
        let html = html.as_bytes().to_vec();
        if let Some(task) = self.reader_html_task.take() {
            task.handle.abort();
        }
        self.reader_html = None;
        self.reader_html_error = None;
        self.reader_html_key = Some(key);
        let renderer = self.html_renderer.clone();
        self.reader_html_task = Some(ReaderHtmlTask {
            key,
            handle: tokio::spawn(async move {
                renderer
                    .render(&html, width)
                    .await
                    .map_err(|error| error.to_string())
            }),
        });
    }

    async fn collect_finished_html_render(&mut self) {
        let Some(task) = self.reader_html_task.take() else {
            return;
        };
        if !task.handle.is_finished() {
            self.reader_html_task = Some(task);
            return;
        }
        let result = task.handle.await;
        if self.reader_html_key != Some(task.key) {
            return;
        }
        match result {
            Ok(Ok(page)) => self.reader_html = Some(page),
            Ok(Err(error)) => self.reader_html_error = Some(error),
            Err(error) if error.is_cancelled() => {}
            Err(error) => {
                self.reader_html_error = Some(format!("HTML rendering task failed: {error}"));
            }
        }
    }

    /// Overrides the worker command for embedders and isolation failure tests.
    pub fn set_html_renderer(&mut self, renderer: IsolatedHtmlRenderer) {
        self.html_renderer = renderer;
        self.clear_reader_html();
    }

    pub fn reader_html(&self) -> Option<&RenderedPage> {
        self.reader_html.as_ref()
    }

    pub fn reader_html_error(&self) -> Option<&str> {
        self.reader_html_error.as_deref()
    }

    pub fn display_sender(&self, address: Option<&str>, claimed_name: Option<&str>) -> String {
        let Some(address) = address else {
            return "unknown sender".into();
        };
        if let Some(name) = self.contact_names.get(&address.to_lowercase()) {
            return format!("{name} <{address}>");
        }
        match claimed_name.filter(|name| !name.trim().is_empty()) {
            Some(name) => format!("{address} claims to be {name}"),
            None => address.to_owned(),
        }
    }

    pub fn contact_name(&self, address: &str) -> Option<&str> {
        self.contact_names
            .get(&address.to_lowercase())
            .map(String::as_str)
    }

    fn selected_account(&self) -> Option<&Account> {
        self.accounts.get(self.selected)
    }

    fn selected_contact(&self) -> Option<&Contact> {
        self.contacts.get(self.selected)
    }

    async fn refresh_contacts(&mut self) -> Result<()> {
        self.contacts = self.backend.contacts().list().await?;
        self.contact_relationships = self
            .backend
            .contacts()
            .relationships()
            .await?
            .into_iter()
            .map(|relationship| (relationship.contact_id, relationship))
            .collect();
        self.rebuild_contact_names();
        Ok(())
    }

    async fn refresh_folders(&mut self) -> Result<()> {
        self.folders = self.backend.folders().list(None).await?;
        self.folder_shortcuts = self
            .backend
            .folders()
            .shortcuts()
            .await?
            .into_iter()
            .map(|shortcut| (shortcut.digit, shortcut.folder_id))
            .collect();
        self.folder_states.clear();
        let state_reader = self
            .backend
            .managed_imap_account_engine_in_process(ImapAccountEngineConfig::default())?;
        for account in &self.accounts {
            if account.kind != AccountKind::Imap {
                continue;
            }
            for state in state_reader.mailbox_states(account.id).await? {
                self.folder_states.insert(state.folder_id, state);
            }
        }
        Ok(())
    }

    async fn initialize_default_folder_shortcuts(&mut self) -> Result<()> {
        if !self.folder_shortcuts.is_empty() || self.folders.is_empty() {
            return Ok(());
        }
        let mut candidates = self.folders.iter().collect::<Vec<_>>();
        candidates.sort_by_key(|folder| {
            let name = folder
                .remote_name
                .as_deref()
                .unwrap_or(&folder.name)
                .to_ascii_lowercase();
            let priority = if name == "inbox" {
                0
            } else if name.ends_with("sent") || name.ends_with("sent items") {
                1
            } else if name.ends_with("drafts") {
                2
            } else if name.ends_with("archive") || name.ends_with("all mail") {
                3
            } else if name.ends_with("trash") || name.ends_with("deleted items") {
                4
            } else {
                5
            };
            (priority, name)
        });
        for (digit, folder) in [5, 6, 7, 8, 9, 0].into_iter().zip(candidates) {
            self.backend
                .folders()
                .bind_shortcut(digit, folder.id)
                .await?;
            self.folder_shortcuts.insert(digit, folder.id);
        }
        Ok(())
    }

    async fn refresh_folder_messages(&mut self) -> Result<()> {
        let Some(folder_id) = self.current_folder_id else {
            self.folder_messages.clear();
            self.folder_messages_has_more = false;
            return Ok(());
        };
        let page = self
            .backend
            .messages()
            .list(MessageFilter {
                folder_id: Some(folder_id),
                page_size: 200,
                ..MessageFilter::default()
            })
            .await?;
        self.folder_messages_has_more = page.next_cursor.is_some();
        self.folder_messages = page.items;
        self.clamp_selection();
        Ok(())
    }

    async fn open_folders(&mut self) -> Result<()> {
        if !matches!(
            self.screen,
            Screen::Folders
                | Screen::FolderBind
                | Screen::FolderMessages
                | Screen::FolderEdit
                | Screen::FolderDeleteConfirm
        ) {
            self.folder_return_screen = if self.screen == Screen::Reader {
                self.previous_screen
            } else {
                self.screen
            };
            self.folder_return_selected = self.selected;
        }
        self.cancel_reader_tasks();
        self.screen = Screen::Folders;
        self.selected = self.folder_list_selected;
        self.current_thread = None;
        self.security_override = false;
        self.reset_reader_scroll();
        self.clear_reader_html();
        self.refresh_folders().await?;
        self.clamp_selection();
        Ok(())
    }

    async fn open_folder_shortcut(&mut self, digit: u8) -> Result<()> {
        let Some(folder_id) = self.folder_shortcuts.get(&digit).copied() else {
            self.status = Some(format!("No folder is assigned to {digit}"));
            return Ok(());
        };
        if !matches!(self.screen, Screen::Folders | Screen::FolderMessages)
            && !(self.screen == Screen::Reader && self.previous_screen == Screen::FolderMessages)
        {
            self.folder_return_screen = if self.screen == Screen::Reader {
                self.previous_screen
            } else {
                self.screen
            };
            self.folder_return_selected = self.selected;
        }
        self.cancel_reader_tasks();
        self.current_folder_id = Some(folder_id);
        self.folder_list_selected = self
            .folders
            .iter()
            .position(|folder| folder.id == folder_id)
            .unwrap_or(0);
        self.screen = Screen::FolderMessages;
        self.selected = 0;
        self.current_thread = None;
        self.security_override = false;
        self.reset_reader_scroll();
        self.clear_reader_html();
        self.refresh_folder_messages().await
    }

    fn begin_folder_bind(&mut self) {
        if self.screen == Screen::Folders && self.folders.get(self.selected).is_some() {
            self.screen = Screen::FolderBind;
            self.status = Some("Press 5, 6, 7, 8, 9, or 0 to replace that shortcut".into());
        }
    }

    async fn bind_selected_folder(&mut self, digit: u8) -> Result<()> {
        let Some(folder) = self.folders.get(self.selected).cloned() else {
            return Ok(());
        };
        self.backend
            .folders()
            .bind_shortcut(digit, folder.id)
            .await?;
        self.folder_shortcuts.retain(|_, id| *id != folder.id);
        self.folder_shortcuts.insert(digit, folder.id);
        self.screen = Screen::Folders;
        self.status = Some(format!("{digit} now opens {}", folder.name));
        Ok(())
    }

    fn begin_new_folder(&mut self) {
        let selected = self.folders.get(self.selected);
        let (account_id, kind) = selected
            .map(|folder| (folder.account_id, folder.kind))
            .unwrap_or_else(|| {
                self.accounts
                    .iter()
                    .find(|account| account.kind == AccountKind::Imap)
                    .map_or((None, FolderKind::Local), |account| {
                        (Some(account.id), FolderKind::Remote)
                    })
            });
        if kind == FolderKind::Remote && self.account_sync_task.is_some() {
            self.status = Some("Wait for the current account synchronization to finish".into());
            return;
        }
        self.folder_editor = Some(FolderEditor {
            mode: FolderEditorMode::Create,
            folder_id: None,
            account_id,
            kind,
            name: String::new(),
        });
        self.screen = Screen::FolderEdit;
    }

    fn begin_folder_rename(&mut self) {
        let Some(folder) = self.folders.get(self.selected).cloned() else {
            return;
        };
        if folder.kind == FolderKind::Remote && self.account_sync_task.is_some() {
            self.status = Some("Wait for the current account synchronization to finish".into());
            return;
        }
        self.folder_editor = Some(FolderEditor {
            mode: FolderEditorMode::Rename,
            folder_id: Some(folder.id),
            account_id: folder.account_id,
            kind: folder.kind,
            name: folder
                .remote_name
                .clone()
                .unwrap_or_else(|| folder.name.clone()),
        });
        self.screen = Screen::FolderEdit;
    }

    async fn save_folder(&mut self) -> Result<()> {
        let Some(editor) = self.folder_editor.take() else {
            return Ok(());
        };
        if editor.kind == FolderKind::Remote && self.account_sync_task.is_some() {
            self.status = Some("Wait for the current account synchronization to finish".into());
            self.folder_editor = Some(editor);
            return Ok(());
        }
        let name = editor.name.trim().to_owned();
        if name.is_empty() {
            self.status = Some("A folder needs a name".into());
            self.folder_editor = Some(editor);
            return Ok(());
        }
        let saved = match (editor.mode, editor.kind) {
            (FolderEditorMode::Create, FolderKind::Local) => {
                self.backend
                    .folders()
                    .add(NewFolder {
                        account_id: editor.account_id,
                        name,
                        kind: FolderKind::Local,
                        remote_name: None,
                    })
                    .await?
            }
            (FolderEditorMode::Create, FolderKind::Remote) => {
                let account_id = editor.account_id.ok_or_else(|| {
                    BackendError::InvalidInput("remote folder is missing an account".into())
                })?;
                self.backend
                    .managed_imap_account_engine(ImapAccountEngineConfig::default())?
                    .create_mailbox(account_id, name)
                    .await?
            }
            (FolderEditorMode::Rename, FolderKind::Local) => {
                let folder_id = editor.folder_id.ok_or_else(|| {
                    BackendError::InvalidInput("folder rename is missing a folder".into())
                })?;
                self.backend
                    .folders()
                    .update(
                        folder_id,
                        NewFolder {
                            account_id: editor.account_id,
                            name,
                            kind: FolderKind::Local,
                            remote_name: None,
                        },
                    )
                    .await?
            }
            (FolderEditorMode::Rename, FolderKind::Remote) => {
                let account_id = editor.account_id.ok_or_else(|| {
                    BackendError::InvalidInput("remote folder is missing an account".into())
                })?;
                let folder_id = editor.folder_id.ok_or_else(|| {
                    BackendError::InvalidInput("folder rename is missing a folder".into())
                })?;
                self.backend
                    .managed_imap_account_engine(ImapAccountEngineConfig::default())?
                    .rename_mailbox(account_id, folder_id, name)
                    .await?
            }
        };
        self.refresh_folders().await?;
        self.selected = self
            .folders
            .iter()
            .position(|folder| folder.id == saved.id)
            .unwrap_or(0);
        self.folder_list_selected = self.selected;
        self.screen = Screen::Folders;
        self.status = Some(match editor.mode {
            FolderEditorMode::Create => "Folder created".into(),
            FolderEditorMode::Rename => "Folder renamed".into(),
        });
        Ok(())
    }

    fn begin_folder_delete(&mut self) {
        let Some(folder) = self.folders.get(self.selected) else {
            return;
        };
        if folder.kind == FolderKind::Remote && self.account_sync_task.is_some() {
            self.status = Some("Wait for the current account synchronization to finish".into());
            return;
        }
        let expected_name = folder
            .remote_name
            .clone()
            .unwrap_or_else(|| folder.name.clone());
        self.folder_delete_editor = Some(FolderDeleteEditor {
            folder_id: folder.id,
            expected_name,
            typed_name: String::new(),
        });
        self.screen = Screen::FolderDeleteConfirm;
    }

    async fn confirm_folder_delete(&mut self) -> Result<()> {
        let Some(editor) = self.folder_delete_editor.take() else {
            return Ok(());
        };
        if editor.typed_name != editor.expected_name {
            self.status = Some("The folder name does not match exactly".into());
            self.folder_delete_editor = Some(editor);
            return Ok(());
        }
        let folder = self.backend.folders().get(editor.folder_id).await?;
        if folder.kind == FolderKind::Remote && self.account_sync_task.is_some() {
            self.status = Some("Wait for the current account synchronization to finish".into());
            self.folder_delete_editor = Some(editor);
            return Ok(());
        }
        match folder.kind {
            FolderKind::Local => self.backend.folders().remove(folder.id).await?,
            FolderKind::Remote => {
                let account_id = folder.account_id.ok_or_else(|| {
                    BackendError::InvalidInput("remote folder is missing an account".into())
                })?;
                self.backend
                    .managed_imap_account_engine(ImapAccountEngineConfig::default())?
                    .delete_mailbox(account_id, folder.id)
                    .await?;
            }
        }
        self.current_folder_id = None;
        self.refresh_folders().await?;
        self.selected = self.selected.min(self.folders.len().saturating_sub(1));
        self.folder_list_selected = self.selected;
        self.screen = Screen::Folders;
        self.status = Some(format!("Deleted {}", editor.expected_name));
        Ok(())
    }

    fn selected_message_identity(&self) -> Option<(MessageId, ThreadId)> {
        match self.screen {
            Screen::Reader => self.current_thread.as_ref().and_then(|thread| {
                thread
                    .messages
                    .last()
                    .map(|message| (message.summary.id, message.summary.thread_id))
            }),
            Screen::Queue(_) => self
                .selected_thread()
                .map(|thread| (thread.latest_message_id, thread.id)),
            Screen::SearchResults => self
                .search_results
                .get(self.selected)
                .map(|message| (message.id, message.thread_id)),
            Screen::FolderMessages => self
                .folder_messages
                .get(self.selected)
                .map(|message| (message.id, message.thread_id)),
            _ => None,
        }
    }

    fn preferred_source_folder(&self) -> Option<FolderId> {
        match self.screen {
            Screen::FolderMessages => self.current_folder_id,
            Screen::Reader if self.previous_screen == Screen::FolderMessages => {
                self.current_folder_id
            }
            _ => None,
        }
    }

    fn folder_is_special_use(&self, folder_id: FolderId, special_use: &str) -> bool {
        self.folder_states.get(&folder_id).is_some_and(|state| {
            state
                .attributes
                .iter()
                .any(|attribute| attribute.eq_ignore_ascii_case(special_use))
        })
    }

    fn preferred_remote_instance(
        &self,
        instances: &[MessageInstance],
        account_id: AccountId,
        destination_folder_id: FolderId,
        preferred_source_folder: Option<FolderId>,
    ) -> Option<MessageInstance> {
        let candidates = instances
            .iter()
            .filter(|instance| {
                instance.account_id == account_id && instance.folder_id != destination_folder_id
            })
            .collect::<Vec<_>>();
        preferred_source_folder
            .and_then(|preferred| {
                candidates
                    .iter()
                    .find(|instance| instance.folder_id == preferred)
                    .copied()
            })
            .or_else(|| {
                candidates
                    .iter()
                    .find(|instance| {
                        self.folders.iter().any(|folder| {
                            folder.id == instance.folder_id
                                && folder
                                    .remote_name
                                    .as_deref()
                                    .is_some_and(|name| name.eq_ignore_ascii_case("INBOX"))
                        })
                    })
                    .copied()
            })
            .or_else(|| candidates.first().copied())
            .cloned()
    }

    async fn begin_message_move(&mut self) -> Result<()> {
        let Some((message_id, thread_id)) = self.selected_message_identity() else {
            self.status = Some("Select a message before choosing a folder".into());
            return Ok(());
        };
        let message = self.backend.messages().get(message_id).await?;
        let remote_accounts = message
            .instances
            .iter()
            .map(|instance| instance.account_id)
            .collect::<HashSet<_>>();
        let destinations = self
            .folders
            .iter()
            .filter(|folder| match folder.kind {
                FolderKind::Local => !message.local_folder_ids.contains(&folder.id),
                FolderKind::Remote => folder.account_id.is_some_and(|account_id| {
                    remote_accounts.contains(&account_id)
                        && message.instances.iter().any(|instance| {
                            instance.account_id == account_id && instance.folder_id != folder.id
                        })
                        && self
                            .folder_states
                            .get(&folder.id)
                            .is_some_and(|state| state.remote_present && state.selectable)
                }),
            })
            .cloned()
            .map(|folder| MessageMoveDestination {
                account_name: folder.account_id.and_then(|account_id| {
                    self.accounts
                        .iter()
                        .find(|account| account.id == account_id)
                        .map(|account| account.name.clone())
                }),
                folder,
            })
            .collect::<Vec<_>>();
        if destinations.is_empty() {
            self.status = Some("No other compatible folder is available for this message".into());
            return Ok(());
        }
        let return_screen = self.screen;
        let preferred_source_folder = self.preferred_source_folder();
        self.message_move_editor = Some(MessageMoveEditor {
            message_id,
            thread_id,
            subject: message
                .summary
                .subject
                .unwrap_or_else(|| "(no subject)".into()),
            instances: message.instances,
            destinations,
            selected: 0,
            return_screen,
            preferred_source_folder,
        });
        self.screen = Screen::MessageMove;
        Ok(())
    }

    async fn confirm_message_move(&mut self) -> Result<()> {
        let Some(editor) = self.message_move_editor.as_ref() else {
            return Ok(());
        };
        let Some(destination) = editor.destinations.get(editor.selected).cloned() else {
            return Ok(());
        };
        let message_id = editor.message_id;
        let instances = editor.instances.clone();
        let preferred_source_folder = editor.preferred_source_folder;
        let return_screen = editor.return_screen;
        match destination.folder.kind {
            FolderKind::Local => {
                self.backend
                    .messages()
                    .add_to_local_folder(message_id, destination.folder.id)
                    .await?;
            }
            FolderKind::Remote => {
                let account_id = destination.folder.account_id.ok_or_else(|| {
                    BackendError::InvalidInput("remote folder is missing an account".into())
                })?;
                let source = self
                    .preferred_remote_instance(
                        &instances,
                        account_id,
                        destination.folder.id,
                        preferred_source_folder,
                    )
                    .ok_or_else(|| {
                        BackendError::InvalidInput(
                            "message has no movable instance in that account".into(),
                        )
                    })?;
                self.backend
                    .imap_mutations()
                    .move_to(message_id, source.folder_id, destination.folder.id)
                    .await?;
                self.enqueue_sync(account_id, false, false);
            }
        }
        self.message_move_editor = None;
        self.screen = return_screen;
        self.status = Some(format!("Message queued for {}", destination.folder.name));
        Ok(())
    }

    fn trash_destination(&self, account_id: AccountId) -> Result<FolderId> {
        let matches = self
            .folders
            .iter()
            .filter(|folder| {
                folder.account_id == Some(account_id)
                    && folder.kind == FolderKind::Remote
                    && self.folder_is_special_use(folder.id, "\\Trash")
                    && self
                        .folder_states
                        .get(&folder.id)
                        .is_some_and(|state| state.remote_present && state.selectable)
            })
            .map(|folder| folder.id)
            .collect::<Vec<_>>();
        match matches.as_slice() {
            [folder_id] => Ok(*folder_id),
            [] => Err(BackendError::Conflict(
                "the account does not advertise a unique Trash mailbox".into(),
            )),
            _ => Err(BackendError::Conflict(
                "the account advertises more than one Trash mailbox".into(),
            )),
        }
    }

    async fn trash_selected_message(&mut self) -> Result<()> {
        let Some((message_id, thread_id)) = self.selected_message_identity() else {
            return Ok(());
        };
        let message = self.backend.messages().get(message_id).await?;
        let preferred_source_folder = self.preferred_source_folder();
        let accounts = message
            .instances
            .iter()
            .map(|instance| instance.account_id)
            .collect::<HashSet<_>>();
        let mut operations = Vec::new();
        for account_id in accounts {
            let destination = self.trash_destination(account_id)?;
            if message.instances.iter().any(|instance| {
                instance.account_id == account_id && instance.folder_id == destination
            }) {
                continue;
            }
            if let Some(source) = self.preferred_remote_instance(
                &message.instances,
                account_id,
                destination,
                preferred_source_folder,
            ) {
                operations.push((source, destination));
            }
        }
        if operations.is_empty() {
            self.status = Some(if message.instances.is_empty() {
                "This local-only message has no server copy to move to Trash".into()
            } else {
                "This message is already in Trash".into()
            });
            return Ok(());
        }
        let mut queued_accounts = HashSet::new();
        for (source, destination) in operations {
            self.backend
                .imap_mutations()
                .move_to(message_id, source.folder_id, destination)
                .await?;
            queued_accounts.insert(source.account_id);
        }
        for account_id in queued_accounts {
            self.enqueue_sync(account_id, false, false);
        }
        self.status = Some("Message moved to Trash; server synchronization is queued".into());
        self.remove_selected_result_and_advance(thread_id, message_id)
            .await
    }

    async fn report_selected_malicious(&mut self) -> Result<()> {
        let Some((message_id, thread_id)) = self.selected_message_identity() else {
            return Ok(());
        };
        self.backend
            .messages()
            .classify(message_id, Some(UserClassification::Spam))
            .await?;
        self.status =
            Some("Reported as spam; the local classifier learned from this message".into());
        self.remove_selected_result_and_advance(thread_id, message_id)
            .await
    }

    async fn rescue_selected_spam(&mut self) -> Result<()> {
        let Some((message_id, thread_id)) = self.selected_message_identity() else {
            return Ok(());
        };
        let message = self.backend.messages().get(message_id).await?;
        if message.summary.inbox_class != InboxClass::Spam {
            self.status = Some("This message is not currently classified as spam".into());
            return Ok(());
        }
        self.backend
            .messages()
            .classify(message_id, Some(UserClassification::NotSpam))
            .await?;
        self.status =
            Some("Rescued from Spam; the local classifier learned that this is legitimate".into());
        self.remove_selected_result_and_advance(thread_id, message_id)
            .await
    }

    async fn explain_selected_spam(&mut self) -> Result<()> {
        let Some((message_id, _)) = self.selected_message_identity() else {
            return Ok(());
        };
        self.spam_explanation = Some(self.backend.messages().get(message_id).await?);
        self.spam_explanation_return_screen = self.screen;
        self.reset_reader_scroll();
        self.screen = Screen::SpamExplanation;
        Ok(())
    }

    async fn remove_selected_result_and_advance(
        &mut self,
        thread_id: ThreadId,
        message_id: MessageId,
    ) -> Result<()> {
        match self.screen {
            Screen::Reader => self.remove_current_reader_and_advance(thread_id).await?,
            Screen::Queue(_) => {
                self.threads.retain(|thread| thread.id != thread_id);
                self.clamp_selection();
            }
            Screen::SearchResults => {
                self.search_results
                    .retain(|message| message.id != message_id);
                self.clamp_selection();
            }
            Screen::FolderMessages => {
                self.folder_messages
                    .retain(|message| message.id != message_id);
                self.clamp_selection();
            }
            _ => {}
        }
        Ok(())
    }

    async fn begin_selected_contact_edit(&mut self) -> Result<()> {
        let Some(contact) = self.selected_contact().cloned() else {
            return Ok(());
        };
        let relationship = self.backend.contacts().relationship(contact.id).await?;
        self.contact_editor = Some(ContactEditor::new(contact, relationship));
        self.contact_return_screen = Screen::Contacts;
        self.contact_source_thread_id = None;
        self.screen = Screen::ContactEdit;
        Ok(())
    }

    fn begin_new_contact(&mut self) {
        self.contact_editor = Some(ContactEditor::empty());
        self.contact_return_screen = Screen::Contacts;
        self.contact_source_thread_id = None;
        self.screen = Screen::ContactEdit;
    }

    async fn begin_sender_contact(&mut self) -> Result<()> {
        let Some((message_id, thread_id)) = self.selected_message_identity() else {
            return Ok(());
        };
        let message = self.backend.messages().get(message_id).await?;
        let Some(address) = message.summary.from_address.clone() else {
            self.status = Some("This message has no usable From address".into());
            return Ok(());
        };
        if self.contact_names.contains_key(&address.to_lowercase()) {
            self.status = Some("This sender is already in Contacts".into());
            return Ok(());
        }
        self.contact_editor = Some(ContactEditor::from_unknown_sender(
            address,
            message.summary.from_name,
        ));
        self.contact_return_screen = self.screen;
        self.contact_source_thread_id = Some(thread_id);
        self.screen = Screen::ContactEdit;
        Ok(())
    }

    async fn save_contact(&mut self) -> Result<()> {
        let Some(mut editor) = self.contact_editor.take() else {
            return Ok(());
        };
        let display_name = editor.display_name.trim().to_owned();
        if display_name.is_empty() {
            self.status = Some("A contact needs a display name".into());
            self.contact_editor = Some(editor);
            return Ok(());
        }
        let addresses = editor
            .addresses
            .split([',', ';'])
            .map(str::trim)
            .filter(|address| !address.is_empty())
            .map(|address| {
                let accepted_name = editor
                    .original_addresses
                    .iter()
                    .find(|existing| existing.address.eq_ignore_ascii_case(address))
                    .and_then(|existing| existing.accepted_name.clone());
                ContactAddress {
                    address: address.to_owned(),
                    accepted_name,
                }
            })
            .collect::<Vec<_>>();
        if addresses.is_empty() {
            self.status = Some("A contact needs at least one email address".into());
            self.contact_editor = Some(editor);
            return Ok(());
        }
        let new_contact = NewContact {
            display_name,
            addresses,
        };
        let contact_id = if let Some(contact_id) = editor.contact_id {
            if let Err(error) = self
                .backend
                .contacts()
                .update(contact_id, new_contact)
                .await
            {
                self.contact_editor = Some(editor);
                return Err(error);
            }
            contact_id
        } else {
            match self.backend.contacts().add(new_contact).await {
                Ok(contact) => contact.id,
                Err(error) => {
                    self.contact_editor = Some(editor);
                    return Err(error);
                }
            }
        };
        editor.contact_id = Some(contact_id);
        editor.relationship.contact_id = contact_id;
        if let Err(error) = self
            .backend
            .contacts()
            .set_relationship(contact_id, editor.relationship.clone())
            .await
        {
            self.contact_editor = Some(editor);
            return Err(error);
        }
        self.refresh_contacts().await?;
        self.selected = self
            .contacts
            .iter()
            .position(|contact| contact.id == contact_id)
            .unwrap_or(0);
        if let Some(thread_id) = self.contact_source_thread_id.take() {
            let return_screen = self.contact_return_screen;
            self.contact_editor = None;
            self.status = Some("Sender added to Contacts with the selected workflow".into());
            if return_screen == Screen::Reader {
                self.screen = Screen::Reader;
                self.remove_current_reader_and_advance(thread_id).await?;
            } else {
                self.screen = return_screen;
                self.refresh().await?;
            }
        } else {
            self.screen = Screen::Contacts;
            self.status = Some("Contact and future-mail workflow updated".into());
        }
        Ok(())
    }

    async fn open_accounts(&mut self) -> Result<()> {
        if !matches!(
            self.screen,
            Screen::Accounts | Screen::AccountEdit | Screen::AccountDeleteConfirm
        ) {
            self.previous_screen = self.screen;
        }
        self.screen = Screen::Accounts;
        self.account_editor = None;
        self.pending_account_delete = None;
        self.selected = 0;
        self.refresh_accounts().await
    }

    fn begin_search(&mut self) {
        if self.screen == Screen::SearchInput {
            return;
        }
        if self.screen != Screen::SearchResults
            && !(self.screen == Screen::Reader && self.previous_screen == Screen::SearchResults)
        {
            self.search_return_selected = self.selected;
        }
        self.search_return_screen = match self.screen {
            Screen::Reader if self.previous_screen == Screen::SearchResults => {
                self.search_return_screen
            }
            Screen::Reader => Screen::Reader,
            Screen::SearchResults => self.search_return_screen,
            screen => screen,
        };
        self.search_editor = Some(SearchEditor {
            query: self.search_query.clone(),
        });
        self.screen = Screen::SearchInput;
        self.status = Some(
            "Search supports Gmail-style fields such as from:, to:, subject:, has:attachment, and after:"
                .into(),
        );
    }

    async fn submit_search(&mut self) -> Result<()> {
        let Some(editor) = self.search_editor.take() else {
            return Ok(());
        };
        let query = editor.query.trim().to_owned();
        if query.is_empty() {
            self.status = Some("Enter at least one search term".into());
            self.search_editor = Some(editor);
            return Ok(());
        }
        if let Err(error) = self.execute_search(query).await {
            self.search_editor = Some(editor);
            return Err(error);
        }
        Ok(())
    }

    async fn execute_search(&mut self, query: String) -> Result<()> {
        let page = self
            .backend
            .search()
            .search(SearchRequest {
                query: query.clone(),
                page_size: 200,
                cursor: None,
            })
            .await?;
        self.search_query = query;
        self.search_has_more = page.next_cursor.is_some();
        self.search_results = page.items;
        self.search_index_complete = page.index_results_complete;
        self.search_content_complete = page.content_results_complete;
        self.search_editor = None;
        if self.search_return_screen == Screen::Reader {
            self.search_return_screen = self.previous_screen;
        }
        self.screen = Screen::SearchResults;
        self.selected = 0;
        let count = self.search_results.len();
        let mut status = if self.search_has_more {
            format!("Showing the first {count} results; refine the query to narrow them")
        } else {
            format!("{count} search results")
        };
        if !self.search_index_complete {
            status.push_str("; the search index is still catching up");
        } else if !self.search_content_complete {
            status.push_str("; some message bodies are not downloaded");
        }
        self.status = Some(status);
        Ok(())
    }

    async fn cancel_search(&mut self) -> Result<()> {
        self.search_editor = None;
        self.screen = self.search_return_screen;
        self.selected = self.search_return_selected;
        self.refresh().await
    }

    async fn show_message_attachments(&mut self) -> Result<()> {
        let Some((message_id, _)) = self.selected_message_identity() else {
            return Ok(());
        };
        let message = self.backend.messages().get(message_id).await?;
        if message.attachments.is_empty() {
            self.status = Some("This message has no attachments".into());
            return Ok(());
        }
        let mime_structure = self.backend.mime().structure(message_id).await?;
        self.message_attachment_view = Some(MessageAttachmentView {
            message_id,
            subject: message
                .summary
                .subject
                .unwrap_or_else(|| "(no subject)".into()),
            attachments: message.attachments,
            findings: message.findings,
            mime_structure,
            archive_inspection: None,
            text_preview: None,
            selected: 0,
            return_screen: self.screen,
        });
        self.screen = Screen::MessageAttachments;
        Ok(())
    }

    fn begin_attachment_export(&mut self) {
        let Some(view) = &self.message_attachment_view else {
            return;
        };
        let Some(attachment) = view.attachments.get(view.selected) else {
            return;
        };
        if attachment_export_blocked(attachment) {
            self.status = Some(
                "Executable attachments are blocked. Use raw-message export only if forensic preservation is required."
                    .into(),
            );
            return;
        }
        let name = safe_attachment_name(attachment);
        self.file_export_editor = Some(FileExportEditor {
            message_id: view.message_id,
            target: ExportTarget::Attachment {
                attachment_id: attachment.id.clone(),
            },
            destination: default_export_destination(&name)
                .to_string_lossy()
                .into_owned(),
            return_screen: Screen::MessageAttachments,
        });
        self.screen = Screen::MessageExport;
    }

    async fn inspect_selected_attachment(&mut self) -> Result<()> {
        let Some(view) = &self.message_attachment_view else {
            return Ok(());
        };
        let Some(attachment) = view.attachments.get(view.selected) else {
            return Ok(());
        };
        let message_id = view.message_id;
        let attachment_id = attachment.id.clone();
        let inspection = self
            .backend
            .mime()
            .inspect_archive(message_id, &attachment_id, ArchiveLimits::default())
            .await?;
        if let Some(view) = &mut self.message_attachment_view {
            view.text_preview = None;
            view.archive_inspection = Some(inspection);
        }
        Ok(())
    }

    async fn preview_selected_attachment(&mut self) -> Result<()> {
        const MAX_PREVIEW_BYTES: u64 = 256 * 1024;
        let Some(view) = &self.message_attachment_view else {
            return Ok(());
        };
        let Some(attachment) = view.attachments.get(view.selected) else {
            return Ok(());
        };
        let media_type = attachment
            .detected_media_type
            .as_deref()
            .or(attachment.declared_media_type.as_deref())
            .unwrap_or("application/octet-stream");
        let textual = media_type.starts_with("text/")
            || matches!(
                media_type,
                "application/json" | "application/xml" | "application/ld+json"
            );
        if !textual {
            self.status = Some(
                "Only bounded text attachments are previewed in-process; export other files for an appropriate sandboxed viewer"
                    .into(),
            );
            return Ok(());
        }
        if attachment.decoded_size > MAX_PREVIEW_BYTES {
            self.status = Some("Text attachment is larger than the 256 KiB preview limit".into());
            return Ok(());
        }
        let message_id = view.message_id;
        let attachment_id = attachment.id.clone();
        let mut bytes = Vec::with_capacity(attachment.decoded_size as usize);
        self.backend
            .mime()
            .stream_attachment(message_id, &attachment_id, &mut bytes, MAX_PREVIEW_BYTES)
            .await?;
        if let Some(view) = &mut self.message_attachment_view {
            view.archive_inspection = None;
            view.text_preview = Some(String::from_utf8_lossy(&bytes).into_owned());
        }
        Ok(())
    }

    async fn show_raw_message(&mut self) -> Result<()> {
        let (message_id, return_screen) = match self.screen {
            Screen::MessageAttachments => {
                let Some(view) = &self.message_attachment_view else {
                    return Ok(());
                };
                (view.message_id, Screen::MessageAttachments)
            }
            _ => {
                let Some((message_id, _)) = self.selected_message_identity() else {
                    return Ok(());
                };
                (message_id, self.screen)
            }
        };
        let raw = self.backend.messages().raw(message_id).await?;
        let truncated = raw.len() > RAW_VIEW_MAX_BYTES;
        let shown = &raw[..raw.len().min(RAW_VIEW_MAX_BYTES)];
        self.raw_message_view = Some(RawMessageView {
            message_id,
            text: String::from_utf8_lossy(shown).into_owned(),
            truncated,
            return_screen,
        });
        self.reset_reader_scroll();
        self.screen = Screen::RawMessage;
        Ok(())
    }

    fn begin_raw_message_export(&mut self) {
        let Some(view) = &self.raw_message_view else {
            return;
        };
        self.file_export_editor = Some(FileExportEditor {
            message_id: view.message_id,
            target: ExportTarget::RawMessage,
            destination: default_export_destination(&format!("{}.eml", view.message_id))
                .to_string_lossy()
                .into_owned(),
            return_screen: Screen::RawMessage,
        });
        self.screen = Screen::MessageExport;
    }

    async fn confirm_file_export(&mut self) -> Result<()> {
        let Some(editor) = self.file_export_editor.take() else {
            return Ok(());
        };
        if editor.destination.trim().is_empty() {
            self.file_export_editor = Some(editor);
            return Err(BackendError::InvalidInput(
                "choose an explicit export destination".into(),
            ));
        }
        let destination = match resolve_user_path(&editor.destination) {
            Ok(destination) => destination,
            Err(error) => {
                self.file_export_editor = Some(editor);
                return Err(error);
            }
        };
        let result = match &editor.target {
            ExportTarget::Attachment { attachment_id } => {
                self.backend
                    .mime()
                    .export_attachment(
                        editor.message_id,
                        attachment_id,
                        &destination,
                        EXPORT_MAX_BYTES,
                    )
                    .await
            }
            ExportTarget::RawMessage => {
                let raw = self.backend.messages().raw(editor.message_id).await?;
                if raw.len() as u64 > EXPORT_MAX_BYTES {
                    Err(BackendError::MessageTooLarge {
                        actual: raw.len(),
                        limit: EXPORT_MAX_BYTES as usize,
                    })
                } else {
                    export_new_file(&destination, &raw)
                        .await
                        .map(|_| raw.len() as u64)
                }
            }
        };
        match result {
            Ok(bytes) => {
                self.screen = editor.return_screen;
                self.status = Some(format!(
                    "Exported {bytes} bytes to {}",
                    destination.display()
                ));
                Ok(())
            }
            Err(error) => {
                self.file_export_editor = Some(editor);
                Err(error)
            }
        }
    }

    async fn begin_reply(&mut self, audience: ReplyAudience) -> Result<()> {
        if self.screen != Screen::Reader {
            return Ok(());
        }
        if self.reader_is_blocked() && !self.security_override {
            self.status = Some(
                "Review the security warning and press O before choosing reply recipients".into(),
            );
            return Ok(());
        }
        let Some(message) = self
            .current_thread
            .as_ref()
            .and_then(|thread| thread.messages.last())
        else {
            self.status = Some("Wait for the message to finish loading before replying".into());
            return Ok(());
        };
        let account_id = message
            .instances
            .first()
            .map(|instance| instance.account_id)
            .or_else(|| (self.accounts.len() == 1).then(|| self.accounts[0].id));
        let Some(account_id) = account_id else {
            self.status = Some(
                "Could not determine which account received this message; reply was not created"
                    .into(),
            );
            return Ok(());
        };
        let existing = self
            .backend
            .drafts()
            .editing_reply(account_id, message.summary.id)
            .await?;
        let resumed = existing.is_some();
        let draft = match existing {
            Some(draft) => draft,
            None => {
                self.backend
                    .drafts()
                    .create_reply(account_id, message.summary.id, audience)
                    .await?
            }
        };
        let recipient_summary = draft.content.to_addresses.join(", ");
        self.compose_return_screen = Screen::Reader;
        self.compose_return_selected = self.selected;
        self.compose_editor = Some(ComposeEditor::new(draft, ComposeMode::Reply));
        self.screen = Screen::Compose;
        self.status = Some(if self.smtp_accounts.contains_key(&account_id) {
            if resumed {
                format!("Resumed saved reply to {recipient_summary}")
            } else {
                format!("Replying to {recipient_summary}")
            }
        } else {
            format!(
                "Draft created for {recipient_summary}; configure the SMTP server under Accounts before sending"
            )
        });
        Ok(())
    }

    async fn begin_new_message(&mut self) -> Result<()> {
        if self.compose_editor.is_some() {
            self.status = Some("Finish or close the current draft before starting another".into());
            return Ok(());
        }
        self.compose_return_screen = self.screen;
        self.compose_return_selected = self.selected;
        self.compose_account_candidates = self
            .accounts
            .iter()
            .filter(|account| account.kind == AccountKind::Imap && account.imap.is_some())
            .map(|account| account.id)
            .collect();
        if self.compose_account_candidates.is_empty() {
            self.status = Some("Connect a mail account before composing a message".into());
            return Ok(());
        }
        if self.compose_account_candidates.len() == 1 {
            return self
                .create_new_message_for_account(self.compose_account_candidates[0])
                .await;
        }
        self.selected = 0;
        self.screen = Screen::ComposeAccount;
        Ok(())
    }

    async fn choose_compose_account(&mut self) -> Result<()> {
        let Some(account_id) = self.compose_account_candidates.get(self.selected).copied() else {
            return Ok(());
        };
        self.create_new_message_for_account(account_id).await
    }

    async fn create_new_message_for_account(&mut self, account_id: AccountId) -> Result<()> {
        let draft = self
            .backend
            .drafts()
            .create(lizard_mail_backend::DraftContent {
                account_id,
                identity_id: None,
                thread_id: ThreadId::new(),
                parent_message_id: None,
                to_addresses: Vec::new(),
                cc_addresses: Vec::new(),
                bcc_addresses: Vec::new(),
                subject: String::new(),
                body_text: String::new(),
                body_html: None,
                in_reply_to: None,
                references: Vec::new(),
            })
            .await?;
        self.compose_account_candidates.clear();
        self.compose_editor = Some(ComposeEditor::new(draft, ComposeMode::New));
        self.screen = Screen::Compose;
        self.status = Some(if self.smtp_accounts.contains_key(&account_id) {
            "New message draft created".into()
        } else {
            "Draft created; configure this account's SMTP server before sending".into()
        });
        Ok(())
    }

    async fn begin_forward(&mut self) -> Result<()> {
        if self.screen != Screen::Reader {
            return Ok(());
        }
        if self.reader_is_blocked() && !self.security_override {
            self.status = Some(
                "Review the security warning and press O before forwarding this message".into(),
            );
            return Ok(());
        }
        let Some(message) = self
            .current_thread
            .as_ref()
            .and_then(|thread| thread.messages.last())
        else {
            self.status = Some("Wait for the message to finish loading before forwarding".into());
            return Ok(());
        };
        let account_id = message
            .instances
            .first()
            .map(|instance| instance.account_id)
            .or_else(|| (self.accounts.len() == 1).then(|| self.accounts[0].id));
        let Some(account_id) = account_id else {
            self.status = Some("Could not determine which account should send this forward".into());
            return Ok(());
        };
        let draft = self
            .backend
            .drafts()
            .create_forward(account_id, message.summary.id, SendingLimits::default())
            .await?;
        self.compose_return_screen = Screen::Reader;
        self.compose_return_selected = self.selected;
        self.compose_editor = Some(ComposeEditor::new(draft, ComposeMode::Forward));
        self.screen = Screen::Compose;
        self.status = Some("Forward created with the original message attached".into());
        Ok(())
    }

    fn open_compose_attachments(&mut self) {
        if self.compose_editor.is_none() {
            return;
        }
        self.compose_attachment_selected = 0;
        self.screen = Screen::ComposeAttachments;
    }

    fn begin_compose_attachment_add(&mut self) {
        if self.compose_editor.is_none() {
            return;
        }
        self.compose_attachment_path = Some(String::new());
        self.screen = Screen::ComposeAttachmentPath;
    }

    async fn add_compose_attachment(&mut self) -> Result<()> {
        let Some(path_text) = self.compose_attachment_path.take() else {
            return Ok(());
        };
        let path = match resolve_user_path(&path_text) {
            Ok(path) => path,
            Err(error) => {
                self.compose_attachment_path = Some(path_text);
                return Err(error);
            }
        };
        let Some((draft_id, revision)) = self
            .compose_editor
            .as_ref()
            .map(|editor| (editor.draft.id, editor.draft.revision))
        else {
            return Ok(());
        };
        let name = match path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
        {
            Some(name) => name.to_owned(),
            None => {
                self.compose_attachment_path = Some(path_text);
                return Err(BackendError::InvalidInput(
                    "attachment path has no file name".into(),
                ));
            }
        };
        let mut file = match tokio::fs::File::open(&path).await {
            Ok(file) => file,
            Err(source) => {
                self.compose_attachment_path = Some(path_text);
                return Err(BackendError::Io {
                    path: path.clone(),
                    source,
                });
            }
        };
        let result = self
            .backend
            .drafts()
            .add_attachment(
                draft_id,
                revision,
                NewDraftAttachment {
                    name,
                    media_type: media_type_for_path(&path).into(),
                    disposition: DraftAttachmentDisposition::Attachment,
                    content_id: None,
                },
                &mut file,
                SendingLimits::default(),
            )
            .await;
        let draft = match result {
            Ok(draft) => draft,
            Err(error) => {
                self.compose_attachment_path = Some(path_text);
                return Err(error);
            }
        };
        let Some(editor) = self.compose_editor.as_mut() else {
            return Ok(());
        };
        editor.draft = draft;
        self.compose_attachment_selected = editor.draft.attachments.len().saturating_sub(1);
        self.screen = Screen::ComposeAttachments;
        self.status = Some("Attachment added to the draft".into());
        Ok(())
    }

    async fn remove_compose_attachment(&mut self) -> Result<()> {
        let Some(editor) = self.compose_editor.as_mut() else {
            return Ok(());
        };
        let Some(attachment) = editor
            .draft
            .attachments
            .get(self.compose_attachment_selected)
            .cloned()
        else {
            self.status = Some("This draft has no attachment to remove".into());
            return Ok(());
        };
        editor.draft = self
            .backend
            .drafts()
            .remove_attachment(editor.draft.id, editor.draft.revision, attachment.id)
            .await?;
        self.compose_attachment_selected = self
            .compose_attachment_selected
            .min(editor.draft.attachments.len().saturating_sub(1));
        self.status = Some(format!("Removed {}", attachment.name));
        Ok(())
    }

    async fn review_compose(&mut self) -> Result<()> {
        self.save_compose_draft(false).await?;
        let Some(editor) = &self.compose_editor else {
            return Ok(());
        };
        if editor.draft.content.to_addresses.is_empty()
            && editor.draft.content.cc_addresses.is_empty()
            && editor.draft.content.bcc_addresses.is_empty()
        {
            self.status = Some("Add at least one recipient before reviewing the send".into());
            return Ok(());
        }
        self.screen = Screen::ComposeReview;
        Ok(())
    }

    async fn save_compose_draft(&mut self, announce: bool) -> Result<()> {
        let Some(mut editor) = self.compose_editor.take() else {
            return Ok(());
        };
        let to_addresses = match parse_recipient_list(&editor.to) {
            Ok(addresses) => addresses,
            Err(error) => {
                self.compose_editor = Some(editor);
                return Err(error);
            }
        };
        let cc_addresses = match parse_recipient_list(&editor.cc) {
            Ok(addresses) => addresses,
            Err(error) => {
                self.compose_editor = Some(editor);
                return Err(error);
            }
        };
        let bcc_addresses = match parse_recipient_list(&editor.bcc) {
            Ok(addresses) => addresses,
            Err(error) => {
                self.compose_editor = Some(editor);
                return Err(error);
            }
        };
        let mut content = editor.draft.content.clone();
        content.to_addresses = to_addresses;
        content.cc_addresses = cc_addresses;
        content.bcc_addresses = bcc_addresses;
        content.subject = editor.subject.clone();
        content.body_text = editor.body.clone();
        content.body_html = None;
        match self
            .backend
            .drafts()
            .save(editor.draft.id, editor.draft.revision, content)
            .await
        {
            Ok(draft) => {
                editor.draft = draft;
                self.compose_editor = Some(editor);
                if announce {
                    self.status = Some("Draft saved".into());
                }
                Ok(())
            }
            Err(error) => {
                self.compose_editor = Some(editor);
                Err(error)
            }
        }
    }

    async fn send_compose(&mut self) -> Result<()> {
        self.save_compose_draft(false).await?;
        let Some(editor) = self.compose_editor.take() else {
            return Ok(());
        };
        let submission = match self
            .backend
            .outbox()
            .enqueue(
                editor.draft.id,
                editor.draft.revision,
                SendingLimits::default(),
            )
            .await
        {
            Ok(submission) => submission,
            Err(error) => {
                self.compose_editor = Some(editor);
                return Err(error);
            }
        };
        self.pending_submission = Some(submission.id);
        self.last_submission_refresh = None;
        self.screen = self.compose_return_screen;
        self.selected = self.compose_return_selected;
        self.status = Some("Message queued for encrypted SMTP submission".into());
        Ok(())
    }

    fn compose_newline(&mut self) {
        let Some(editor) = &mut self.compose_editor else {
            return;
        };
        if editor.selected_field == ComposeField::Body {
            if editor.body.len() < 10 * 1024 * 1024 {
                editor.body.push('\n');
            }
        } else {
            self.move_compose_field(1);
        }
    }

    fn move_compose_field(&mut self, delta: isize) {
        let Some(editor) = &mut self.compose_editor else {
            return;
        };
        let index = ComposeField::ALL
            .iter()
            .position(|field| *field == editor.selected_field)
            .unwrap_or(0);
        let last = ComposeField::ALL.len().saturating_sub(1);
        editor.selected_field = ComposeField::ALL[index.saturating_add_signed(delta).min(last)];
    }

    async fn refresh_accounts(&mut self) -> Result<()> {
        self.accounts = self.backend.accounts().list().await?;
        self.account_states.clear();
        self.smtp_accounts.clear();
        // Reading durable sync state does not touch the network or parse any
        // server input, so this does not bypass the isolated production sync
        // path used below.
        let state_reader = self
            .backend
            .managed_imap_account_engine_in_process(ImapAccountEngineConfig::default())?;
        for account in &self.accounts {
            match self.backend.sending().smtp_account(account.id).await {
                Ok(smtp) => {
                    self.smtp_accounts.insert(account.id, smtp);
                }
                Err(BackendError::NotFound { .. }) => {}
                Err(error) => return Err(error),
            }
            if account.kind == AccountKind::Imap {
                let state = state_reader.state(account.id).await?;
                self.account_states.insert(account.id, state);
            }
        }
        self.clamp_selection();
        Ok(())
    }

    async fn open_calendar_accounts(&mut self) -> Result<()> {
        self.calendar_return_screen = self.screen;
        self.calendar_return_selected = self.selected;
        self.screen = Screen::CalendarAccounts;
        self.selected = 0;
        self.refresh_calendar_accounts().await
    }

    async fn refresh_calendar_accounts(&mut self) -> Result<()> {
        self.calendar_accounts = self.backend.calendar_accounts().list().await?;
        self.clamp_selection();
        Ok(())
    }

    async fn refresh_calendars(&mut self) -> Result<()> {
        self.calendar_collections = self
            .backend
            .calendars()
            .list(self.current_calendar_account_id)
            .await?;
        self.clamp_selection();
        Ok(())
    }

    async fn refresh_calendar_events(&mut self) -> Result<()> {
        let Some(calendar_id) = self.current_calendar_id else {
            self.calendar_events.clear();
            return Ok(());
        };
        self.calendar_events = self
            .backend
            .calendars()
            .list_events(CalendarEventFilter {
                calendar_id,
                page_size: 200,
                cursor: None,
            })
            .await?
            .items;
        self.clamp_selection();
        Ok(())
    }

    fn begin_new_calendar_account(&mut self) {
        if self.calendar_task.is_some() {
            self.status = Some("Wait for the current calendar operation to finish".into());
            return;
        }
        self.calendar_account_editor = Some(CalendarAccountEditor::new());
        self.screen = Screen::CalendarAccountEdit;
    }

    async fn begin_calendar_account_edit(&mut self) -> Result<()> {
        if self.calendar_task.is_some() {
            self.status = Some("Wait for the current calendar operation to finish".into());
            return Ok(());
        }
        let Some(account) = self.calendar_accounts.get(self.selected).cloned() else {
            return Ok(());
        };
        let authentication = match self
            .backend
            .credentials()
            .resolve(&account.credential_ref)
            .await?
        {
            ImapCredential::Password(_) => AccountAuthentication::Password,
            ImapCredential::OAuth2 { .. } => AccountAuthentication::OAuthAccessToken,
        };
        let mut editor = CalendarAccountEditor::from_account(&account);
        editor.authentication = authentication;
        editor.original_authentication = Some(authentication);
        self.calendar_account_editor = Some(editor);
        self.screen = Screen::CalendarAccountEdit;
        Ok(())
    }

    async fn save_calendar_account(&mut self) -> Result<()> {
        let Some(mut editor) = self.calendar_account_editor.take() else {
            return Ok(());
        };
        let name = editor.name.trim().to_owned();
        let base_url = editor.base_url.trim().to_owned();
        let username = editor.username.trim().to_owned();
        if name.is_empty() || base_url.is_empty() || username.is_empty() {
            self.status = Some("Calendar name, HTTPS CalDAV URL, and username are required".into());
            self.calendar_account_editor = Some(editor);
            return Ok(());
        }
        let parsed = match Url::parse(&base_url) {
            Ok(parsed) => parsed,
            Err(error) => {
                self.status = Some(format!("CalDAV URL is invalid: {error}"));
                self.calendar_account_editor = Some(editor);
                return Ok(());
            }
        };
        if parsed.scheme() != "https" || parsed.host_str().is_none() {
            self.status = Some("CalDAV requires an absolute HTTPS URL".into());
            self.calendar_account_editor = Some(editor);
            return Ok(());
        }
        let authentication_changed = editor
            .original_authentication
            .is_some_and(|original| original != editor.authentication);
        let needs_credential = editor.account_id.is_none()
            || editor.credential_ref.is_none()
            || authentication_changed;
        if needs_credential && editor.secret.is_empty() {
            self.status = Some(
                match editor.authentication {
                    AccountAuthentication::Password => {
                        "Enter the calendar password or app password"
                    }
                    AccountAuthentication::OAuthAccessToken => "Enter a CalDAV OAuth access token",
                }
                .into(),
            );
            self.calendar_account_editor = Some(editor);
            return Ok(());
        }
        let credential = (!editor.secret.is_empty()).then(|| {
            editor
                .authentication
                .credential(std::mem::take(&mut *editor.secret))
        });
        let result: Result<CalendarAccount> = async {
            if let Some(account_id) = editor.account_id {
                let credential_ref = editor.credential_ref.clone().ok_or_else(|| {
                    BackendError::InvalidInput(
                        "calendar account has no credential reference".into(),
                    )
                })?;
                let account = self
                    .backend
                    .calendar_accounts()
                    .update(
                        account_id,
                        NewCalendarAccount {
                            name,
                            base_url,
                            username,
                            credential_ref,
                        },
                    )
                    .await?;
                if let Some(credential) = credential {
                    self.backend
                        .calendar_accounts()
                        .set_credential(account.id, credential)
                        .await
                } else {
                    Ok(account)
                }
            } else {
                self.backend
                    .calendar_accounts()
                    .add_with_credential(
                        name,
                        base_url,
                        username,
                        credential.expect("new accounts require a credential"),
                    )
                    .await
            }
        }
        .await;
        match result {
            Ok(account) => {
                self.calendar_account_editor = None;
                self.refresh_calendar_accounts().await?;
                self.selected = self
                    .calendar_accounts
                    .iter()
                    .position(|candidate| candidate.id == account.id)
                    .unwrap_or(0);
                self.screen = Screen::CalendarAccounts;
                self.status = Some("Calendar account saved; press S to discover calendars".into());
                Ok(())
            }
            Err(error) => {
                editor.secret_entered = false;
                self.calendar_account_editor = Some(editor);
                Err(error)
            }
        }
    }

    async fn discover_calendar_account(&mut self) -> Result<()> {
        if self.calendar_task.is_some() {
            self.status = Some("A calendar operation is already running".into());
            return Ok(());
        }
        let Some(account_id) = self
            .calendar_accounts
            .get(self.selected)
            .map(|account| account.id)
        else {
            return Ok(());
        };
        let selected_account = self.selected;
        let engine = self
            .backend
            .managed_caldav_engine(CalDavEngineConfig::default())?;
        self.status = Some("Discovering CalDAV calendars…".into());
        self.calendar_background_status = Some("Discovering CalDAV calendars…".into());
        self.calendar_task = Some(CalendarTask {
            handle: tokio::spawn(async move {
                let report = engine.discover(account_id).await?;
                Ok(CalendarTaskOutput::Discovery {
                    account_id,
                    selected_account,
                    report,
                })
            }),
        });
        Ok(())
    }

    async fn open_selected_calendar_account(&mut self) -> Result<()> {
        if self.calendar_task.is_some() {
            self.status = Some("Wait for the current calendar operation to finish".into());
            return Ok(());
        }
        let Some(account_id) = self
            .calendar_accounts
            .get(self.selected)
            .map(|account| account.id)
        else {
            return Ok(());
        };
        self.current_calendar_account_id = Some(account_id);
        self.calendar_account_list_selected = self.selected;
        self.selected = 0;
        self.screen = Screen::Calendars;
        self.refresh_calendars().await?;
        if self.calendar_collections.is_empty() {
            self.status = Some("No calendars have been discovered; go back and press S".into());
        }
        Ok(())
    }

    async fn sync_selected_calendar(&mut self) -> Result<()> {
        if self.calendar_task.is_some() {
            self.status = Some("A calendar operation is already running".into());
            return Ok(());
        }
        let Some(calendar_id) = self
            .calendar_collections
            .get(self.selected)
            .map(|calendar| calendar.id)
        else {
            return Ok(());
        };
        let engine = self
            .backend
            .managed_caldav_engine(CalDavEngineConfig::default())?;
        self.status = Some("Synchronizing calendar…".into());
        self.calendar_background_status = Some("Synchronizing calendar…".into());
        self.calendar_task = Some(CalendarTask {
            handle: tokio::spawn(async move {
                Ok(CalendarTaskOutput::Sync(
                    engine.sync_calendar(calendar_id).await?,
                ))
            }),
        });
        Ok(())
    }

    async fn open_selected_calendar_events(&mut self) -> Result<()> {
        let Some(calendar_id) = self
            .calendar_collections
            .get(self.selected)
            .map(|calendar| calendar.id)
        else {
            return Ok(());
        };
        self.current_calendar_id = Some(calendar_id);
        self.calendar_collection_list_selected = self.selected;
        self.selected = 0;
        self.screen = Screen::CalendarEvents;
        self.refresh_calendar_events().await
    }

    fn begin_calendar_account_delete(&mut self) {
        if self.calendar_task.is_some() {
            self.status = Some("Wait for the current calendar operation to finish".into());
            return;
        }
        if let Some(account_id) = self
            .calendar_accounts
            .get(self.selected)
            .map(|account| account.id)
        {
            self.pending_calendar_account_delete = Some(account_id);
            self.screen = Screen::CalendarAccountDeleteConfirm;
        }
    }

    async fn confirm_calendar_account_delete(&mut self) -> Result<()> {
        let Some(account_id) = self.pending_calendar_account_delete.take() else {
            return Ok(());
        };
        self.backend.calendar_accounts().remove(account_id).await?;
        self.current_calendar_account_id = None;
        self.current_calendar_id = None;
        self.calendar_collections.clear();
        self.calendar_events.clear();
        self.screen = Screen::CalendarAccounts;
        self.refresh_calendar_accounts().await?;
        self.status = Some("Calendar account and its local calendar cache were removed".into());
        Ok(())
    }

    fn cancel_calendar_account_delete(&mut self) {
        self.pending_calendar_account_delete = None;
        self.screen = Screen::CalendarAccounts;
    }

    async fn begin_calendar_event(&mut self) -> Result<()> {
        if self.screen != Screen::Reader {
            return Ok(());
        }
        let Some(message_id) = self
            .current_thread
            .as_ref()
            .and_then(|thread| thread.messages.last())
            .map(|message| message.summary.id)
        else {
            self.status = Some("Wait for the message to finish loading".into());
            return Ok(());
        };
        self.calendar_collections = self.backend.calendars().list(None).await?;
        let Some(calendar_id) = self
            .calendar_collections
            .iter()
            .find(|calendar| calendar.supports_events && calendar.writable)
            .map(|calendar| calendar.id)
        else {
            self.status = Some(
                "Configure and discover a writable CalDAV calendar before creating an event".into(),
            );
            return Ok(());
        };
        let draft = self
            .backend
            .calendars()
            .draft_from_message(message_id)
            .await?;
        self.calendar_event_editor = Some(CalendarEventEditor {
            starts_at: draft
                .starts_at
                .as_ref()
                .map(format_calendar_moment)
                .unwrap_or_default(),
            ends_at: draft
                .ends_at
                .as_ref()
                .map(format_calendar_moment)
                .unwrap_or_default(),
            location: draft.location.clone().unwrap_or_default(),
            description: draft.description.clone().unwrap_or_default(),
            draft,
            calendar_id,
            selected_field: CalendarEventField::Summary,
            return_screen: Screen::Reader,
            source_thread_id: self.current_thread.as_ref().map(|thread| thread.summary.id),
        });
        self.screen = Screen::CalendarEventEdit;
        Ok(())
    }

    async fn save_calendar_event(&mut self) -> Result<()> {
        if self.calendar_task.is_some() {
            self.status = Some("A calendar operation is already running".into());
            return Ok(());
        }
        let Some(mut editor) = self.calendar_event_editor.take() else {
            return Ok(());
        };
        let summary = editor.draft.summary.trim().to_owned();
        if summary.is_empty() {
            self.status = Some("Calendar event summary is required".into());
            self.calendar_event_editor = Some(editor);
            return Ok(());
        }
        let starts_at = match parse_calendar_moment(&editor.starts_at) {
            Ok(value) => value,
            Err(error) => {
                self.calendar_event_editor = Some(editor);
                return Err(error);
            }
        };
        let ends_at = match parse_calendar_moment(&editor.ends_at) {
            Ok(value) => value,
            Err(error) => {
                self.calendar_event_editor = Some(editor);
                return Err(error);
            }
        };
        if starts_at.is_none() || ends_at.is_none() {
            self.status = Some("Enter both the event start and end".into());
            self.calendar_event_editor = Some(editor);
            return Ok(());
        }
        editor.draft.summary = summary;
        editor.draft.starts_at = starts_at;
        editor.draft.ends_at = ends_at;
        editor.draft.location = nonempty_value(&editor.location);
        editor.draft.description = nonempty_value(&editor.description);
        let return_screen = editor.return_screen;
        let engine = match self
            .backend
            .managed_caldav_engine(CalDavEngineConfig::default())
        {
            Ok(engine) => engine,
            Err(error) => {
                self.calendar_event_editor = Some(editor);
                return Err(error);
            }
        };
        let calendar_id = editor.calendar_id;
        let draft = editor.draft.clone();
        let source_thread_id = editor.source_thread_id;
        self.calendar_event_editor = Some(editor);
        self.status = Some("Creating calendar event…".into());
        self.calendar_background_status = Some("Creating calendar event…".into());
        self.calendar_task = Some(CalendarTask {
            handle: tokio::spawn(async move {
                let event = engine.create_event(calendar_id, draft).await?;
                Ok(CalendarTaskOutput::Event {
                    event,
                    return_screen,
                    source_thread_id,
                })
            }),
        });
        Ok(())
    }

    async fn finish_calendar_event(&mut self, mark_done: bool) -> Result<()> {
        let Some(completion) = self.calendar_event_completion.take() else {
            return Ok(());
        };
        if mark_done {
            if let Some(thread_id) = completion.thread_id {
                self.backend
                    .threads()
                    .set_work_state(thread_id, ThreadWorkStatus::Done, None)
                    .await?;
                self.screen = completion.return_screen;
                if self.screen == Screen::Reader {
                    self.remove_current_reader_and_advance(thread_id).await?;
                } else {
                    self.refresh().await?;
                }
                self.status = Some("Event created and conversation marked done".into());
                return Ok(());
            }
        }
        self.screen = completion.return_screen;
        self.status = Some(if mark_done {
            "Event created; this item is not linked to a conversation".into()
        } else {
            "Event created; conversation left active".into()
        });
        Ok(())
    }

    fn begin_new_account(&mut self) {
        if self.account_sync_task.is_some() {
            self.status = Some("Wait for the current account synchronization to finish".into());
            return;
        }
        self.account_editor = Some(AccountEditor::new());
        self.screen = Screen::AccountEdit;
    }

    async fn begin_selected_account_edit(&mut self) -> Result<()> {
        if self.account_sync_task.is_some() {
            self.status = Some("Wait for the current account synchronization to finish".into());
            return Ok(());
        }
        let Some(account) = self.selected_account().cloned() else {
            return Ok(());
        };
        let authentication = match account.credential_ref.as_deref() {
            Some(reference) => match self.backend.credentials().resolve(reference).await? {
                ImapCredential::Password(_) => AccountAuthentication::Password,
                ImapCredential::OAuth2 { .. } => AccountAuthentication::OAuthAccessToken,
            },
            None => AccountAuthentication::Password,
        };
        self.account_editor = Some(AccountEditor::from_account(
            &account,
            authentication,
            self.smtp_accounts.get(&account.id),
        )?);
        self.screen = Screen::AccountEdit;
        Ok(())
    }

    async fn save_account(&mut self) -> Result<()> {
        if self.account_sync_task.is_some() {
            self.status = Some("Wait for the current account synchronization to finish".into());
            return Ok(());
        }
        let Some(mut editor) = self.account_editor.take() else {
            return Ok(());
        };
        let port = match editor.port.parse::<u16>() {
            Ok(port) if port > 0 => port,
            _ => {
                self.status = Some("IMAP port must be a number from 1 through 65535".into());
                self.account_editor = Some(editor);
                return Ok(());
            }
        };
        let name = editor.name.trim().to_owned();
        let username = editor.username.trim().to_owned();
        let host = editor.host.trim().to_owned();
        if name.is_empty() || username.is_empty() || host.is_empty() {
            self.status = Some("Account name, email/username, and IMAP server are required".into());
            self.account_editor = Some(editor);
            return Ok(());
        }
        let smtp_host = editor.smtp_host.trim().to_owned();
        let smtp_settings = if smtp_host.is_empty() {
            None
        } else {
            let smtp_port = match editor.smtp_port.parse::<u16>() {
                Ok(port) if port > 0 => port,
                _ => {
                    self.status = Some("SMTP port must be a number from 1 through 65535".into());
                    self.account_editor = Some(editor);
                    return Ok(());
                }
            };
            Some(SmtpSettings {
                host: smtp_host,
                port: smtp_port,
                username: username.clone(),
                security: editor.smtp_security,
                auth: match editor.authentication {
                    AccountAuthentication::Password => SmtpAuthMethod::Password,
                    AccountAuthentication::OAuthAccessToken => SmtpAuthMethod::XOAuth2,
                },
            })
        };
        let trusted_authserv_ids = match parse_trusted_authserv_ids(&editor.trusted_authserv_ids) {
            Ok(values) => values,
            Err(detail) => {
                self.status = Some(detail);
                self.account_editor = Some(editor);
                return Ok(());
            }
        };
        let authentication_changed = editor
            .original_authentication
            .is_some_and(|original| original != editor.authentication);
        let needs_credential = editor.account_id.is_none()
            || editor.credential_ref.is_none()
            || authentication_changed;
        if needs_credential && editor.secret.is_empty() {
            self.status = Some(
                match editor.authentication {
                    AccountAuthentication::Password => "Enter the account password or app password",
                    AccountAuthentication::OAuthAccessToken => "Enter an OAuth access token",
                }
                .into(),
            );
            self.account_editor = Some(editor);
            return Ok(());
        }
        let first_account = self.accounts.is_empty();
        let value = NewAccount {
            name,
            kind: AccountKind::Imap,
            credential_ref: editor.credential_ref.clone(),
            imap: Some(lizard_mail_backend::ImapSettings {
                host,
                port,
                username: username.clone(),
                security: editor.security,
            }),
        };
        let replacement = if editor.secret.is_empty() {
            None
        } else {
            editor.secret_entered = false;
            Some(
                editor
                    .authentication
                    .credential(std::mem::take(&mut *editor.secret)),
            )
        };
        let save_result: Result<Account> = async {
            if let Some(account_id) = editor.account_id {
                let updated = self.backend.accounts().update(account_id, value).await?;
                if let Some(credential) = replacement {
                    self.backend
                        .accounts()
                        .set_credential(account_id, credential)
                        .await
                } else {
                    Ok(updated)
                }
            } else {
                let credential = replacement.ok_or_else(|| {
                    BackendError::InvalidInput("a new IMAP account needs a credential".into())
                })?;
                self.backend
                    .accounts()
                    .add_with_credential(
                        NewAccount {
                            credential_ref: None,
                            ..value
                        },
                        credential,
                    )
                    .await
            }
        }
        .await;
        let saved = match save_result {
            Ok(saved) => match self
                .backend
                .accounts()
                .set_trusted_authserv_ids(saved.id, trusted_authserv_ids)
                .await
            {
                Ok(saved) => saved,
                Err(error) => {
                    // The account and credential have already committed. Keep
                    // editing that exact account rather than letting a retry
                    // create a duplicate.
                    editor.account_id = Some(saved.id);
                    editor.credential_ref = saved.credential_ref;
                    editor.secret_entered = false;
                    self.account_editor = Some(editor);
                    return Err(error);
                }
            },
            Err(error) => {
                // A failed credential write has consumed and zeroized the
                // attempted secret. Keep the non-secret fields for correction,
                // but require the user to enter the secret again.
                editor.secret_entered = false;
                self.account_editor = Some(editor);
                return Err(error);
            }
        };
        let smtp_followed_imap_credential = editor.original_smtp_credential_ref.is_some()
            && editor.original_smtp_credential_ref == editor.credential_ref;
        let smtp_result = match (&smtp_settings, &editor.original_smtp_settings) {
            (Some(settings), original)
                if original.as_ref() != Some(settings)
                    || (smtp_followed_imap_credential
                        && editor.original_smtp_credential_ref != saved.credential_ref) =>
            {
                if let Some(credential_ref) = saved.credential_ref.clone() {
                    self.backend
                        .sending()
                        .configure_smtp(saved.id, settings.clone(), credential_ref)
                        .await
                        .map(|_| ())
                } else {
                    Err(BackendError::InvalidInput(
                        "the IMAP account has no reusable credential for SMTP".into(),
                    ))
                }
            }
            (None, Some(_)) => self.backend.sending().remove_smtp(saved.id).await,
            _ => Ok(()),
        };
        if let Err(error) = smtp_result {
            editor.account_id = Some(saved.id);
            editor.credential_ref = saved.credential_ref;
            editor.secret_entered = false;
            self.account_editor = Some(editor);
            return Err(error);
        }
        self.screen = Screen::Accounts;
        self.account_editor = None;
        self.refresh_accounts().await?;
        if let Some(index) = self
            .accounts
            .iter()
            .position(|account| account.id == saved.id)
        {
            self.selected = index;
        }
        self.status = Some("Account saved; starting isolated synchronization…".into());
        self.enqueue_sync(saved.id, true, first_account);
        if let Err(error) = self.start_next_queued_sync() {
            self.status = Some(format!(
                "Account saved, but synchronization could not start: {error}"
            ));
        }
        Ok(())
    }

    fn sync_selected_account(&mut self) -> Result<()> {
        let Some(account_id) = self.selected_account().map(|account| account.id) else {
            return Ok(());
        };
        let newly_queued = self.enqueue_sync(account_id, true, false);
        if self.account_sync_task.is_some() {
            self.status = Some(
                if newly_queued {
                    "Synchronization queued behind the running account"
                } else {
                    "This account is already synchronizing"
                }
                .into(),
            );
            return Ok(());
        }
        self.start_next_queued_sync()
    }

    async fn begin_contact_onboarding(&mut self, account_id: AccountId) -> Result<()> {
        self.onboarding_account = Some(account_id);
        self.contacts = self.backend.contacts().list().await?;
        self.suggestions = if self.contacts.is_empty() {
            self.backend
                .onboarding()
                .contact_suggestions(
                    account_id,
                    (Utc::now() - Duration::days(183)).timestamp(),
                    20,
                )
                .await?
        } else {
            Vec::new()
        };
        self.selected = 0;
        if self.suggestions.is_empty() {
            self.switch_queue(WorkflowView::WarmAction).await
        } else {
            self.screen = Screen::Onboarding;
            Ok(())
        }
    }

    fn begin_account_delete(&mut self) {
        if self.account_sync_task.is_some() {
            self.status = Some("Wait for the current account synchronization to finish".into());
            return;
        }
        if let Some(account_id) = self.selected_account().map(|account| account.id) {
            self.pending_account_delete = Some(account_id);
            self.screen = Screen::AccountDeleteConfirm;
        }
    }

    async fn confirm_account_delete(&mut self) -> Result<()> {
        let Some(account_id) = self.pending_account_delete.take() else {
            return Ok(());
        };
        self.backend.accounts().remove(account_id).await?;
        self.sync_queue
            .retain(|request| request.account_id != account_id);
        self.refresh_accounts().await?;
        if self.accounts.is_empty() {
            self.account_editor = Some(AccountEditor::new());
            self.screen = Screen::AccountEdit;
            self.status = Some("Account and its local cached data were removed".into());
        } else {
            self.screen = Screen::Accounts;
            self.status = Some("Account and its local cached data were removed".into());
        }
        Ok(())
    }

    fn cancel_account_delete(&mut self) {
        self.pending_account_delete = None;
        self.screen = Screen::Accounts;
    }

    fn move_editor_field(&mut self, delta: isize) {
        if let Some(editor) = &mut self.calendar_event_editor {
            let index = CalendarEventField::ALL
                .iter()
                .position(|field| *field == editor.selected_field)
                .unwrap_or(0);
            let last = CalendarEventField::ALL.len().saturating_sub(1);
            editor.selected_field =
                CalendarEventField::ALL[index.saturating_add_signed(delta).min(last)];
        } else if let Some(editor) = &mut self.calendar_account_editor {
            let index = CalendarAccountField::ALL
                .iter()
                .position(|field| *field == editor.selected_field)
                .unwrap_or(0);
            let last = CalendarAccountField::ALL.len().saturating_sub(1);
            editor.selected_field =
                CalendarAccountField::ALL[index.saturating_add_signed(delta).min(last)];
        } else if self.compose_editor.is_some() {
            self.move_compose_field(delta);
        } else if let Some(editor) = &mut self.contact_editor {
            let index = ContactField::ALL
                .iter()
                .position(|field| *field == editor.selected_field)
                .unwrap_or(0);
            let last = ContactField::ALL.len().saturating_sub(1);
            editor.selected_field = ContactField::ALL[index.saturating_add_signed(delta).min(last)];
        } else {
            self.move_account_field(delta);
        }
    }

    fn move_account_field(&mut self, delta: isize) {
        let Some(editor) = &mut self.account_editor else {
            return;
        };
        let index = AccountField::ALL
            .iter()
            .position(|field| *field == editor.selected_field)
            .unwrap_or(0);
        let last = AccountField::ALL.len().saturating_sub(1);
        let next = index.saturating_add_signed(delta).min(last);
        editor.selected_field = AccountField::ALL[next];
    }

    fn toggle_account_choice(&mut self) {
        let Some(editor) = &mut self.account_editor else {
            return;
        };
        match editor.selected_field {
            AccountField::Security => {
                editor.security = match editor.security {
                    ImapSecurity::ImplicitTls => {
                        if editor.port == "993" {
                            editor.port = "143".into();
                        }
                        ImapSecurity::StartTls
                    }
                    ImapSecurity::StartTls => {
                        if editor.port == "143" {
                            editor.port = "993".into();
                        }
                        ImapSecurity::ImplicitTls
                    }
                };
            }
            AccountField::Authentication => {
                editor.authentication = match editor.authentication {
                    AccountAuthentication::Password => AccountAuthentication::OAuthAccessToken,
                    AccountAuthentication::OAuthAccessToken => AccountAuthentication::Password,
                };
            }
            AccountField::SmtpSecurity => {
                editor.smtp_security = match editor.smtp_security {
                    SmtpSecurity::ImplicitTls => {
                        if editor.smtp_port == "465" {
                            editor.smtp_port = "587".into();
                        }
                        SmtpSecurity::StartTls
                    }
                    SmtpSecurity::StartTls => {
                        if editor.smtp_port == "587" {
                            editor.smtp_port = "465".into();
                        }
                        SmtpSecurity::ImplicitTls
                    }
                };
            }
            _ => {}
        }
    }

    fn toggle_editor_choice(&mut self) {
        if let Some(editor) = &mut self.calendar_event_editor {
            if editor.selected_field == CalendarEventField::Calendar {
                cycle_event_calendar(editor, &self.calendar_collections, 1);
            }
            return;
        }
        if let Some(editor) = &mut self.calendar_account_editor {
            if editor.selected_field == CalendarAccountField::Authentication {
                editor.authentication = match editor.authentication {
                    AccountAuthentication::Password => AccountAuthentication::OAuthAccessToken,
                    AccountAuthentication::OAuthAccessToken => AccountAuthentication::Password,
                };
            }
            return;
        }
        let Some(editor) = &mut self.contact_editor else {
            self.toggle_account_choice();
            return;
        };
        match editor.selected_field {
            ContactField::Kind => cycle_relationship_kind(&mut editor.relationship.kind),
            ContactField::Route => {
                let action = editor.relationship.warm_route != WarmRoute::Action;
                editor.relationship.warm_route = if action {
                    WarmRoute::Action
                } else {
                    WarmRoute::Fyi
                };
                editor.relationship.may_create_obligations = action;
            }
            ContactField::Notifications => {
                editor.relationship.notify = !editor.relationship.notify;
            }
            ContactField::RemoteContent => {
                editor.relationship.remote_content = match editor.relationship.remote_content {
                    RemoteContentPolicy::Ask => RemoteContentPolicy::Allow,
                    RemoteContentPolicy::Allow => RemoteContentPolicy::Block,
                    RemoteContentPolicy::Block => RemoteContentPolicy::Ask,
                };
            }
            ContactField::Name | ContactField::Addresses => {}
        }
    }

    fn edit_space(&mut self) {
        if self
            .calendar_event_editor
            .as_ref()
            .is_some_and(|editor| editor.selected_field == CalendarEventField::Calendar)
            || self
                .calendar_account_editor
                .as_ref()
                .is_some_and(|editor| editor.selected_field == CalendarAccountField::Authentication)
        {
            self.toggle_editor_choice();
            return;
        }
        if self.contact_editor.as_ref().is_some_and(|editor| {
            !matches!(
                editor.selected_field,
                ContactField::Name | ContactField::Addresses
            )
        }) {
            self.toggle_editor_choice();
            return;
        }
        if self.account_editor.as_ref().is_some_and(|editor| {
            matches!(
                editor.selected_field,
                AccountField::Security | AccountField::Authentication | AccountField::SmtpSecurity
            )
        }) {
            self.toggle_account_choice();
        } else {
            self.edit_character(' ');
        }
    }

    fn edit_backspace(&mut self) {
        if let Some(editor) = &mut self.file_export_editor {
            editor.destination.pop();
            return;
        }
        if let Some(path) = &mut self.compose_attachment_path {
            path.pop();
            return;
        }
        if let Some(editor) = &mut self.calendar_event_editor {
            match editor.selected_field {
                CalendarEventField::Summary => {
                    editor.draft.summary.pop();
                }
                CalendarEventField::Start => {
                    editor.starts_at.pop();
                }
                CalendarEventField::End => {
                    editor.ends_at.pop();
                }
                CalendarEventField::Location => {
                    editor.location.pop();
                }
                CalendarEventField::Description => {
                    editor.description.pop();
                }
                CalendarEventField::Calendar => {}
            }
            return;
        }
        if let Some(editor) = &mut self.calendar_account_editor {
            match editor.selected_field {
                CalendarAccountField::Name => {
                    editor.name.pop();
                }
                CalendarAccountField::BaseUrl => {
                    editor.base_url.pop();
                }
                CalendarAccountField::Username => {
                    editor.username.pop();
                }
                CalendarAccountField::Secret => {
                    editor.secret.pop();
                    editor.secret_entered = !editor.secret.is_empty();
                }
                CalendarAccountField::Authentication => {}
            }
            return;
        }
        if let Some(editor) = &mut self.folder_delete_editor {
            editor.typed_name.pop();
            return;
        }
        if let Some(editor) = &mut self.folder_editor {
            editor.name.pop();
            return;
        }
        if let Some(editor) = &mut self.search_editor {
            editor.query.pop();
            return;
        }
        if let Some(editor) = &mut self.compose_editor {
            match editor.selected_field {
                ComposeField::To => {
                    editor.to.pop();
                }
                ComposeField::Cc => {
                    editor.cc.pop();
                }
                ComposeField::Bcc => {
                    editor.bcc.pop();
                }
                ComposeField::Subject => {
                    editor.subject.pop();
                }
                ComposeField::Body => {
                    editor.body.pop();
                }
            }
            return;
        }
        if let Some(edit) = &mut self.onboarding_edit {
            edit.display_name.pop();
            return;
        }
        if let Some(editor) = &mut self.contact_editor {
            match editor.selected_field {
                ContactField::Name => {
                    editor.display_name.pop();
                }
                ContactField::Addresses => {
                    editor.addresses.pop();
                }
                ContactField::Kind
                | ContactField::Route
                | ContactField::Notifications
                | ContactField::RemoteContent => {}
            }
            return;
        }
        let Some(editor) = &mut self.account_editor else {
            return;
        };
        match editor.selected_field {
            AccountField::Name => {
                editor.name.pop();
            }
            AccountField::Username => {
                editor.username.pop();
            }
            AccountField::Host => {
                editor.host.pop();
            }
            AccountField::Port => {
                editor.port.pop();
            }
            AccountField::AuthservIds => {
                editor.trusted_authserv_ids.pop();
            }
            AccountField::SmtpHost => {
                editor.smtp_host.pop();
            }
            AccountField::SmtpPort => {
                editor.smtp_port.pop();
            }
            AccountField::Secret => {
                editor.secret.pop();
                editor.secret_entered = !editor.secret.is_empty();
            }
            AccountField::Security | AccountField::Authentication | AccountField::SmtpSecurity => {}
        }
    }

    fn edit_character(&mut self, character: char) {
        if character.is_control() {
            return;
        }
        if let Some(editor) = &mut self.file_export_editor {
            if editor.destination.len() < 32 * 1024 {
                editor.destination.push(character);
            }
            return;
        }
        if let Some(path) = &mut self.compose_attachment_path {
            if path.len() < 32 * 1024 {
                path.push(character);
            }
            return;
        }
        if let Some(editor) = &mut self.calendar_event_editor {
            match editor.selected_field {
                CalendarEventField::Summary if editor.draft.summary.len() < 8 * 1024 => {
                    editor.draft.summary.push(character)
                }
                CalendarEventField::Start if editor.starts_at.len() < 64 => {
                    editor.starts_at.push(character)
                }
                CalendarEventField::End if editor.ends_at.len() < 64 => {
                    editor.ends_at.push(character)
                }
                CalendarEventField::Location if editor.location.len() < 8 * 1024 => {
                    editor.location.push(character)
                }
                CalendarEventField::Description if editor.description.len() < 256 * 1024 => {
                    editor.description.push(character)
                }
                CalendarEventField::Calendar
                | CalendarEventField::Summary
                | CalendarEventField::Start
                | CalendarEventField::End
                | CalendarEventField::Location
                | CalendarEventField::Description => {}
            }
            return;
        }
        if let Some(editor) = &mut self.calendar_account_editor {
            match editor.selected_field {
                CalendarAccountField::Name if editor.name.len() < 512 => {
                    editor.name.push(character)
                }
                CalendarAccountField::BaseUrl
                    if editor.base_url.len() < 8 * 1024 && !character.is_whitespace() =>
                {
                    editor.base_url.push(character)
                }
                CalendarAccountField::Username if editor.username.len() < 2 * 1024 => {
                    editor.username.push(character)
                }
                CalendarAccountField::Secret if editor.secret.len() < 16 * 1024 => {
                    editor.secret.push(character);
                    editor.secret_entered = true;
                }
                CalendarAccountField::Name
                | CalendarAccountField::BaseUrl
                | CalendarAccountField::Username
                | CalendarAccountField::Authentication
                | CalendarAccountField::Secret => {}
            }
            return;
        }
        if let Some(editor) = &mut self.folder_delete_editor {
            if editor.typed_name.len() < 8 * 1024 {
                editor.typed_name.push(character);
            }
            return;
        }
        if let Some(editor) = &mut self.folder_editor {
            if editor.name.len() < 8 * 1024 {
                editor.name.push(character);
            }
            return;
        }
        if let Some(editor) = &mut self.search_editor {
            if editor.query.len() < 8 * 1024 {
                editor.query.push(character);
            }
            return;
        }
        if let Some(editor) = &mut self.compose_editor {
            match editor.selected_field {
                ComposeField::To if editor.to.len() < 16 * 1024 => editor.to.push(character),
                ComposeField::Cc if editor.cc.len() < 16 * 1024 => editor.cc.push(character),
                ComposeField::Bcc if editor.bcc.len() < 16 * 1024 => editor.bcc.push(character),
                ComposeField::Subject if editor.subject.len() < 998 => {
                    editor.subject.push(character)
                }
                ComposeField::Body if editor.body.len() < 10 * 1024 * 1024 => {
                    editor.body.push(character)
                }
                ComposeField::To
                | ComposeField::Cc
                | ComposeField::Bcc
                | ComposeField::Subject
                | ComposeField::Body => {}
            }
            return;
        }
        if let Some(edit) = &mut self.onboarding_edit {
            if edit.display_name.len() < 200 {
                edit.display_name.push(character);
            }
            return;
        }
        if let Some(editor) = &mut self.contact_editor {
            match editor.selected_field {
                ContactField::Name if editor.display_name.len() < 200 => {
                    editor.display_name.push(character)
                }
                ContactField::Addresses
                    if editor.addresses.len() < 16 * 1024 && !character.is_whitespace() =>
                {
                    editor.addresses.push(character)
                }
                ContactField::Name
                | ContactField::Addresses
                | ContactField::Kind
                | ContactField::Route
                | ContactField::Notifications
                | ContactField::RemoteContent => {}
            }
            return;
        }
        let Some(editor) = &mut self.account_editor else {
            return;
        };
        match editor.selected_field {
            AccountField::Name if editor.name.len() < 200 => editor.name.push(character),
            AccountField::Username if editor.username.len() < 320 => {
                editor.username.push(character)
            }
            AccountField::Host if editor.host.len() < 253 && !character.is_whitespace() => {
                editor.host.push(character)
            }
            AccountField::Port if editor.port.len() < 5 && character.is_ascii_digit() => {
                editor.port.push(character)
            }
            AccountField::AuthservIds
                if editor.trusted_authserv_ids.len() < 8 * 1024
                    && !matches!(character, '\r' | '\n' | '\t') =>
            {
                editor.trusted_authserv_ids.push(character)
            }
            AccountField::SmtpHost
                if editor.smtp_host.len() < 253 && !character.is_whitespace() =>
            {
                editor.smtp_host.push(character)
            }
            AccountField::SmtpPort if editor.smtp_port.len() < 5 && character.is_ascii_digit() => {
                editor.smtp_port.push(character)
            }
            AccountField::Secret if editor.secret.len() < 16 * 1024 => {
                editor.secret.push(character);
                editor.secret_entered = true;
            }
            AccountField::Name
            | AccountField::Username
            | AccountField::Host
            | AccountField::Port
            | AccountField::Security
            | AccountField::Authentication
            | AccountField::AuthservIds
            | AccountField::SmtpHost
            | AccountField::SmtpPort
            | AccountField::SmtpSecurity
            | AccountField::Secret => {}
        }
    }

    fn edit_paste(&mut self, value: &str) {
        if self.search_editor.is_some()
            || self.folder_editor.is_some()
            || self.folder_delete_editor.is_some()
            || self.file_export_editor.is_some()
            || self.compose_attachment_path.is_some()
            || self.calendar_account_editor.is_some()
            || self.calendar_event_editor.is_some()
        {
            for character in value.chars() {
                if !character.is_control() || character == '\t' {
                    self.edit_character(if character == '\t' { ' ' } else { character });
                }
            }
            return;
        }
        if let Some(field) = self
            .compose_editor
            .as_ref()
            .map(|editor| editor.selected_field)
        {
            for character in value.chars() {
                match field {
                    ComposeField::Body if matches!(character, '\n' | '\t') => {
                        if let Some(editor) = &mut self.compose_editor {
                            if editor.body.len() < 10 * 1024 * 1024 {
                                editor.body.push(character);
                            }
                        }
                    }
                    ComposeField::Body if character == '\r' => {}
                    ComposeField::To
                    | ComposeField::Cc
                    | ComposeField::Bcc
                    | ComposeField::Subject
                        if matches!(character, '\r' | '\n' | '\t') =>
                    {
                        if field != ComposeField::Subject {
                            self.edit_character(',');
                        }
                    }
                    _ if !character.is_control() => self.edit_character(character),
                    _ => {}
                }
            }
            return;
        }
        let contact_addresses = self
            .contact_editor
            .as_ref()
            .is_some_and(|editor| editor.selected_field == ContactField::Addresses);
        for character in value.chars() {
            if contact_addresses && matches!(character, '\r' | '\n' | '\t') {
                self.edit_character(',');
            } else if !character.is_control() {
                self.edit_character(character);
            }
        }
    }

    async fn switch_queue(&mut self, workflow: WorkflowView) -> Result<()> {
        self.cancel_reader_tasks();
        self.screen = Screen::Queue(workflow);
        self.previous_screen = self.screen;
        self.selected = 0;
        self.current_thread = None;
        self.security_override = false;
        self.reset_reader_scroll();
        self.clear_reader_html();
        self.refresh().await
    }

    async fn open_selected(&mut self) -> Result<()> {
        match self.screen {
            Screen::Queue(_) => {
                if let Some(id) = self.selected_thread().map(|summary| summary.id) {
                    self.previous_screen = self.screen;
                    self.screen = Screen::Reader;
                    self.current_thread = None;
                    self.reader_target_message_id = None;
                    self.security_override = false;
                    self.reset_reader_scroll();
                    self.clear_reader_html();
                    self.start_reader_load(id);
                }
            }
            Screen::SearchResults => {
                if let Some(result) = self.search_results.get(self.selected).cloned() {
                    self.previous_screen = Screen::SearchResults;
                    self.screen = Screen::Reader;
                    self.current_thread = None;
                    self.reader_target_message_id = Some(result.id);
                    self.security_override = false;
                    self.reset_reader_scroll();
                    self.clear_reader_html();
                    self.start_reader_load(result.thread_id);
                }
            }
            Screen::Folders => {
                if let Some(folder) = self.folders.get(self.selected) {
                    self.current_folder_id = Some(folder.id);
                    self.folder_list_selected = self.selected;
                    self.screen = Screen::FolderMessages;
                    self.selected = 0;
                    self.refresh_folder_messages().await?;
                }
            }
            Screen::FolderMessages => {
                if let Some(result) = self.folder_messages.get(self.selected).cloned() {
                    self.previous_screen = Screen::FolderMessages;
                    self.screen = Screen::Reader;
                    self.current_thread = None;
                    self.reader_target_message_id = Some(result.id);
                    self.security_override = false;
                    self.reset_reader_scroll();
                    self.clear_reader_html();
                    self.start_reader_load(result.thread_id);
                }
            }
            Screen::Onboarding => self.begin_suggestion_edit(),
            Screen::Accounts => self.begin_selected_account_edit().await?,
            Screen::Contacts => self.begin_selected_contact_edit().await?,
            _ => {}
        }
        Ok(())
    }

    async fn go_back(&mut self) -> Result<()> {
        match self.screen {
            Screen::SimilarityPreview => self.cancel_similarity_preview(),
            Screen::SearchInput => self.cancel_search().await?,
            Screen::SearchResults => self.cancel_search().await?,
            Screen::FolderBind => {
                self.screen = Screen::Folders;
                self.status = None;
            }
            Screen::FolderMessages => {
                self.screen = Screen::Folders;
                self.selected = self.folder_list_selected;
                self.refresh_folders().await?;
                self.clamp_selection();
            }
            Screen::Folders => {
                self.screen = self.folder_return_screen;
                self.selected = self.folder_return_selected;
                self.refresh().await?;
            }
            Screen::FolderEdit => {
                self.folder_editor = None;
                self.screen = Screen::Folders;
            }
            Screen::FolderDeleteConfirm => {
                self.folder_delete_editor = None;
                self.screen = Screen::Folders;
            }
            Screen::MessageAttachments => {
                let return_screen = self
                    .message_attachment_view
                    .as_ref()
                    .map_or(Screen::Reader, |view| view.return_screen);
                self.message_attachment_view = None;
                self.screen = return_screen;
            }
            Screen::MessageExport => {
                let return_screen = self
                    .file_export_editor
                    .as_ref()
                    .map_or(Screen::Reader, |editor| editor.return_screen);
                self.file_export_editor = None;
                self.screen = return_screen;
            }
            Screen::RawMessage => {
                let return_screen = self
                    .raw_message_view
                    .as_ref()
                    .map_or(Screen::Reader, |view| view.return_screen);
                self.raw_message_view = None;
                self.reset_reader_scroll();
                self.screen = return_screen;
            }
            Screen::ComposeAccount => {
                self.compose_account_candidates.clear();
                self.screen = self.compose_return_screen;
                self.selected = self.compose_return_selected;
            }
            Screen::ComposeAttachments => self.screen = Screen::Compose,
            Screen::ComposeAttachmentPath => {
                self.compose_attachment_path = None;
                self.screen = Screen::ComposeAttachments;
            }
            Screen::ComposeReview => self.screen = Screen::Compose,
            Screen::Compose => {
                self.save_compose_draft(false).await?;
                self.compose_editor = None;
                self.screen = self.compose_return_screen;
                self.selected = self.compose_return_selected;
                self.status = Some("Draft saved".into());
            }
            Screen::Reader | Screen::Contacts | Screen::Help | Screen::Accounts => {
                if self.screen == Screen::Reader {
                    self.cancel_reader_tasks();
                }
                self.screen = self.previous_screen;
                self.current_thread = None;
                self.security_override = false;
                self.reset_reader_scroll();
                self.clear_reader_html();
                self.refresh().await?;
            }
            Screen::AccountEdit => {
                self.account_editor = None;
                self.screen = Screen::Accounts;
                self.refresh_accounts().await?;
            }
            Screen::ContactEdit => {
                self.contact_editor = None;
                self.contact_source_thread_id = None;
                self.screen = self.contact_return_screen;
                if self.screen == Screen::Contacts {
                    self.refresh_contacts().await?;
                }
            }
            Screen::MessageMove => {
                let return_screen = self
                    .message_move_editor
                    .as_ref()
                    .map_or(Screen::Reader, |editor| editor.return_screen);
                self.message_move_editor = None;
                self.screen = return_screen;
            }
            Screen::SpamExplanation => {
                self.spam_explanation = None;
                self.reset_reader_scroll();
                self.screen = self.spam_explanation_return_screen;
            }
            Screen::AccountDeleteConfirm => self.cancel_account_delete(),
            Screen::CalendarAccounts => {
                self.screen = self.calendar_return_screen;
                self.selected = self.calendar_return_selected;
                self.refresh().await?;
            }
            Screen::CalendarAccountEdit => {
                self.calendar_account_editor = None;
                self.screen = Screen::CalendarAccounts;
            }
            Screen::CalendarAccountDeleteConfirm => self.cancel_calendar_account_delete(),
            Screen::Calendars => {
                self.screen = Screen::CalendarAccounts;
                self.selected = self.calendar_account_list_selected;
                self.refresh_calendar_accounts().await?;
            }
            Screen::CalendarEvents => {
                self.screen = Screen::Calendars;
                self.selected = self.calendar_collection_list_selected;
                self.refresh_calendars().await?;
            }
            Screen::CalendarEventEdit => {
                if self.calendar_task.is_some() {
                    self.status = Some("Wait for the calendar event to finish saving".into());
                    return Ok(());
                }
                let return_screen = self
                    .calendar_event_editor
                    .as_ref()
                    .map_or(Screen::Reader, |editor| editor.return_screen);
                self.calendar_event_editor = None;
                self.screen = return_screen;
            }
            Screen::CalendarEventCreated => self.finish_calendar_event(false).await?,
            Screen::OnboardingEdit => {
                self.onboarding_edit = None;
                self.screen = Screen::Onboarding;
            }
            _ => {}
        }
        Ok(())
    }

    async fn set_selected_work_state(&mut self, status: ThreadWorkStatus) -> Result<()> {
        let was_reader = self.screen == Screen::Reader;
        let current_status = match self.screen {
            Screen::Reader => self
                .current_thread
                .as_ref()
                .map(|thread| thread.summary.work_state.status),
            Screen::Queue(_) => self
                .selected_thread()
                .map(|thread| thread.work_state.status),
            _ => None,
        };
        if status == ThreadWorkStatus::Active
            && current_status.is_some_and(|current| current != ThreadWorkStatus::Done)
        {
            self.status = Some("Conversation is already active".into());
            return Ok(());
        }
        let id = match self.screen {
            Screen::Reader => self.current_thread.as_ref().map(|thread| thread.summary.id),
            Screen::Queue(_) => self.selected_thread().map(|thread| thread.id),
            _ => None,
        };
        if let Some(id) = id {
            self.backend
                .threads()
                .set_work_state(id, status, None)
                .await?;
            self.status = Some(match status {
                ThreadWorkStatus::Done => "Conversation marked done".into(),
                ThreadWorkStatus::Active => "Conversation reopened".into(),
                ThreadWorkStatus::Waiting => "Conversation moved to Waiting".into(),
                ThreadWorkStatus::Snoozed => "Conversation work state changed".into(),
            });
            if was_reader && status == ThreadWorkStatus::Done {
                self.remove_current_reader_and_advance(id).await?;
            } else if was_reader {
                self.cancel_reader_tasks();
                self.screen = self.previous_screen;
                self.current_thread = None;
                self.clear_reader_html();
                self.refresh().await?;
            } else {
                self.refresh().await?;
            }
        }
        Ok(())
    }

    async fn snooze_selected(&mut self) -> Result<()> {
        let id = match self.screen {
            Screen::Reader => self.current_thread.as_ref().map(|thread| thread.summary.id),
            Screen::Queue(_) => self.selected_thread().map(|thread| thread.id),
            _ => None,
        };
        if let Some(id) = id {
            let until = (Utc::now() + Duration::days(1)).timestamp();
            self.backend
                .threads()
                .set_work_state(id, ThreadWorkStatus::Snoozed, Some(until))
                .await?;
            self.status = Some("Conversation snoozed for one day".into());
            if self.screen == Screen::Reader {
                self.cancel_reader_tasks();
                self.screen = self.previous_screen;
                self.current_thread = None;
                self.clear_reader_html();
            }
            self.refresh().await?;
        }
        Ok(())
    }

    async fn make_actionable_once(&mut self) -> Result<()> {
        let id = match self.screen {
            Screen::Reader => self.current_thread.as_ref().map(|thread| thread.summary.id),
            Screen::Queue(WorkflowView::ColdReview) => {
                self.selected_thread().map(|thread| thread.id)
            }
            _ => None,
        };
        if let Some(id) = id {
            self.backend.threads().set_actionable_once(id, true).await?;
            self.status = Some("Conversation admitted to Warm Action once".into());
            self.switch_queue(WorkflowView::WarmAction).await?;
        }
        Ok(())
    }

    async fn move_selected_route(&mut self, route: WarmRoute) -> Result<()> {
        let Some(source) = self.active_workflow() else {
            return Ok(());
        };
        let allowed = matches!(
            (source, route),
            (WorkflowView::WarmAction, WarmRoute::Fyi) | (WorkflowView::WarmFyi, WarmRoute::Action)
        );
        if !allowed {
            self.status = Some(match (source, route) {
                (WorkflowView::WarmAction, WarmRoute::Action) => {
                    "Conversation is already in Action".into()
                }
                (WorkflowView::WarmFyi, WarmRoute::Fyi) => "Conversation is already in FYI".into(),
                (WorkflowView::SpamQuarantine, _) => {
                    "Spam must be rescued before assigning an Action/FYI workflow".into()
                }
                _ => "Action/FYI routing is available from the Action and FYI inboxes".into(),
            });
            return Ok(());
        }
        let was_reader = self.screen == Screen::Reader;
        let id = match self.screen {
            Screen::Reader => self.current_thread.as_ref().map(|thread| thread.summary.id),
            Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi) => {
                self.selected_thread().map(|thread| thread.id)
            }
            _ => None,
        };
        if let Some(id) = id {
            self.backend
                .threads()
                .set_route_override(id, Some(route))
                .await?;
            self.status = Some(match route {
                WarmRoute::Action => "Conversation moved to Action".into(),
                WarmRoute::Fyi => "Conversation moved to FYI".into(),
            });
            if was_reader {
                self.remove_current_reader_and_advance(id).await?;
            } else {
                self.refresh().await?;
            }
        }
        Ok(())
    }

    fn active_workflow(&self) -> Option<WorkflowView> {
        match self.screen {
            Screen::Queue(workflow) => Some(workflow),
            Screen::Reader => match self.previous_screen {
                Screen::Queue(workflow) => Some(workflow),
                _ => None,
            },
            _ => None,
        }
    }

    async fn remove_current_reader_and_advance(&mut self, id: ThreadId) -> Result<()> {
        if self.previous_screen == Screen::FolderMessages {
            let next = self.selected.saturating_add(1);
            if let Some(result) = self.folder_messages.get(next).cloned() {
                self.selected = next;
                self.cancel_reader_tasks();
                self.reader_target_message_id = Some(result.id);
                self.current_thread = None;
                self.security_override = false;
                self.reset_reader_scroll();
                self.clear_reader_html();
                self.start_reader_load(result.thread_id);
            } else {
                self.cancel_reader_tasks();
                self.screen = Screen::FolderMessages;
                self.current_thread = None;
                self.security_override = false;
                self.reset_reader_scroll();
                self.clear_reader_html();
                self.refresh_folder_messages().await?;
            }
            return Ok(());
        }
        if self.previous_screen == Screen::SearchResults {
            let selected = self.selected;
            let messages = &mut self.search_results;
            messages.retain(|message| message.thread_id != id);
            if messages.is_empty() {
                self.cancel_reader_tasks();
                self.screen = self.previous_screen;
                self.current_thread = None;
                self.selected = 0;
                self.clear_reader_html();
                return Ok(());
            }
            self.selected = selected.min(messages.len().saturating_sub(1));
            let result = messages[self.selected].clone();
            self.cancel_reader_tasks();
            self.reader_target_message_id = Some(result.id);
            self.current_thread = None;
            self.security_override = false;
            self.reset_reader_scroll();
            self.clear_reader_html();
            self.start_reader_load(result.thread_id);
            return Ok(());
        }
        if matches!(
            self.previous_screen,
            Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi)
        ) {
            let origin = self.previous_screen;
            let next_index = self.selected;
            self.cancel_reader_tasks();
            self.screen = origin;
            self.current_thread = None;
            self.security_override = false;
            self.reset_reader_scroll();
            self.clear_reader_html();
            self.refresh().await?;
            let active_count = self
                .threads
                .iter()
                .take_while(|thread| thread.work_state.status != ThreadWorkStatus::Done)
                .count();
            if next_index < active_count {
                self.selected = next_index;
                let next_id = self.threads[next_index].id;
                self.previous_screen = origin;
                self.screen = Screen::Reader;
                self.start_reader_load(next_id);
            } else {
                self.selected = active_count.saturating_sub(1);
            }
            return Ok(());
        }
        let removed_index = self
            .threads
            .iter()
            .position(|thread| thread.id == id)
            .unwrap_or(self.selected.min(self.threads.len()));
        if removed_index < self.threads.len() {
            self.threads.remove(removed_index);
        }

        if let Some(next) = self.threads.get(removed_index) {
            self.selected = removed_index;
            let next_id = next.id;
            self.cancel_reader_tasks();
            self.current_thread = None;
            self.security_override = false;
            self.reset_reader_scroll();
            self.clear_reader_html();
            self.start_reader_load(next_id);
        } else {
            self.cancel_reader_tasks();
            self.screen = self.previous_screen;
            self.current_thread = None;
            self.security_override = false;
            self.reset_reader_scroll();
            self.clear_reader_html();
            self.refresh().await?;
        }
        Ok(())
    }

    async fn begin_similarity_preview(&mut self) -> Result<()> {
        if self.screen == Screen::Queue(WorkflowView::SpamQuarantine)
            || (self.screen == Screen::Reader
                && self.previous_screen == Screen::Queue(WorkflowView::SpamQuarantine))
        {
            self.status = Some("Spam must be rescued before creating a routing rule".into());
            return Ok(());
        }
        let thread = match self.screen {
            Screen::Reader => {
                if let Some(id) = self.current_thread.as_ref().map(|thread| thread.summary.id) {
                    Some(self.backend.threads().get(id).await?)
                } else {
                    None
                }
            }
            Screen::Queue(_) => {
                if let Some(id) = self.selected_thread().map(|thread| thread.id) {
                    Some(self.backend.threads().get(id).await?)
                } else {
                    None
                }
            }
            _ => None,
        };
        let seed_message_id = thread.as_ref().and_then(|thread| {
            thread.messages.iter().rev().find_map(|message| {
                let address = message.summary.from_address.as_deref()?.to_lowercase();
                self.contact_names
                    .contains_key(&address)
                    .then_some(message.summary.id)
            })
        });
        let Some(seed_message_id) = seed_message_id else {
            self.status = Some(
                "Similar-mail routing needs a message from a known contact in this conversation"
                    .into(),
            );
            return Ok(());
        };
        let preview = self
            .backend
            .similarity_rules()
            .preview(
                seed_message_id,
                WarmRoute::Fyi,
                DEFAULT_SIMILARITY_CUTOFF_MILLIS,
                SIMILARITY_PREVIEW_LIMIT,
            )
            .await?;
        self.similarity_return_screen = Some(self.screen);
        self.similarity_preview = Some(preview);
        self.similarity_selected = 0;
        self.screen = Screen::SimilarityPreview;
        Ok(())
    }

    async fn adjust_similarity_cutoff(&mut self, delta: i16) -> Result<()> {
        let Some(current) = self.similarity_preview.as_ref() else {
            return Ok(());
        };
        let seed = current.seed_message_id;
        let cutoff = i32::from(current.cutoff_millis)
            .saturating_add(i32::from(delta))
            .clamp(100, 1_000) as u16;
        self.similarity_preview = Some(
            self.backend
                .similarity_rules()
                .preview(seed, WarmRoute::Fyi, cutoff, SIMILARITY_PREVIEW_LIMIT)
                .await?,
        );
        self.similarity_selected = self.similarity_selected.min(
            self.similarity_preview
                .as_ref()
                .map_or(0, |preview| preview.matches.len().saturating_sub(1)),
        );
        Ok(())
    }

    async fn confirm_similarity_rule(&mut self) -> Result<()> {
        let Some(preview) = self.similarity_preview.clone() else {
            return Ok(());
        };
        let refreshed = self
            .backend
            .similarity_rules()
            .preview(
                preview.seed_message_id,
                preview.route,
                preview.cutoff_millis,
                SIMILARITY_PREVIEW_LIMIT,
            )
            .await?;
        if refreshed.match_set_digest != preview.match_set_digest {
            self.similarity_preview = Some(refreshed);
            self.similarity_selected = 0;
            self.status = Some(
                "New matching mail arrived; review the refreshed list, then confirm again".into(),
            );
            return Ok(());
        }
        self.similarity_preview = Some(refreshed.clone());
        let application = self
            .backend
            .similarity_rules()
            .create_from_preview(&refreshed)
            .await?;
        self.similarity_preview = None;
        self.similarity_return_screen = None;
        self.status = Some(format!(
            "FYI rule saved: {} messages across {} conversations",
            application.matching_messages, application.affected_threads
        ));
        self.switch_queue(WorkflowView::WarmFyi).await
    }

    fn cancel_similarity_preview(&mut self) {
        self.similarity_preview = None;
        self.screen = self
            .similarity_return_screen
            .take()
            .unwrap_or(Screen::Queue(WorkflowView::WarmAction));
    }

    fn begin_suggestion_edit(&mut self) {
        let Some(suggestion) = self.selected_suggestion() else {
            return;
        };
        self.onboarding_edit = Some(OnboardingEdit {
            display_name: suggestion
                .claimed_name
                .clone()
                .unwrap_or_else(|| suggestion.address.clone()),
            relationship: suggestion_relationship(suggestion),
        });
        self.screen = Screen::OnboardingEdit;
    }

    async fn accept_suggestion(&mut self, edit: Option<OnboardingEdit>) -> Result<()> {
        let Some(account_id) = self.onboarding_account else {
            return Ok(());
        };
        let Some(suggestion) = self.selected_suggestion().cloned() else {
            return Ok(());
        };
        let edit = edit.unwrap_or_else(|| OnboardingEdit {
            display_name: suggestion
                .claimed_name
                .clone()
                .unwrap_or_else(|| suggestion.address.clone()),
            relationship: suggestion_relationship(&suggestion),
        });
        let name = edit.display_name.trim();
        if name.is_empty() {
            self.status = Some("A contact needs a display name".into());
            self.onboarding_edit = Some(edit);
            self.screen = Screen::OnboardingEdit;
            return Ok(());
        }
        self.backend
            .onboarding()
            .accept_contact(
                account_id,
                &suggestion.address,
                NewContact {
                    display_name: name.to_owned(),
                    addresses: vec![ContactAddress {
                        address: suggestion.address.clone(),
                        accepted_name: suggestion.claimed_name.clone(),
                    }],
                },
                edit.relationship,
            )
            .await?;
        self.suggestions.remove(self.selected);
        self.contacts = self.backend.contacts().list().await?;
        self.rebuild_contact_names();
        self.finish_onboarding_step().await
    }

    async fn dismiss_suggestion(&mut self) -> Result<()> {
        let Some(account_id) = self.onboarding_account else {
            return Ok(());
        };
        let Some(suggestion) = self.selected_suggestion().cloned() else {
            return Ok(());
        };
        self.backend
            .onboarding()
            .dismiss_contact(account_id, &suggestion.address)
            .await?;
        self.suggestions.remove(self.selected);
        self.finish_onboarding_step().await
    }

    async fn finish_onboarding_step(&mut self) -> Result<()> {
        self.onboarding_edit = None;
        if self.suggestions.is_empty() {
            self.status = Some("Contact bootstrap complete".into());
            self.switch_queue(WorkflowView::WarmAction).await
        } else {
            self.screen = Screen::Onboarding;
            self.clamp_selection();
            Ok(())
        }
    }

    fn toggle_onboarding_route(&mut self) {
        if let Some(edit) = &mut self.onboarding_edit {
            let action = edit.relationship.warm_route != WarmRoute::Action;
            edit.relationship.warm_route = if action {
                WarmRoute::Action
            } else {
                WarmRoute::Fyi
            };
            edit.relationship.may_create_obligations = action;
            edit.relationship.notify = action;
        }
    }

    fn cycle_onboarding_kind(&mut self) {
        if let Some(edit) = &mut self.onboarding_edit {
            cycle_relationship_kind(&mut edit.relationship.kind);
        }
    }

    fn move_selection(&mut self, delta: isize) {
        if self.screen == Screen::SimilarityPreview {
            let length = self
                .similarity_preview
                .as_ref()
                .map_or(0, |preview| preview.matches.len());
            if length == 0 {
                self.similarity_selected = 0;
            } else {
                self.similarity_selected = self
                    .similarity_selected
                    .saturating_add_signed(delta)
                    .min(length.saturating_sub(1));
            }
            return;
        }
        if self.screen == Screen::MessageMove {
            let Some(editor) = &mut self.message_move_editor else {
                return;
            };
            if editor.destinations.is_empty() {
                editor.selected = 0;
            } else {
                editor.selected = editor
                    .selected
                    .saturating_add_signed(delta)
                    .min(editor.destinations.len().saturating_sub(1));
            }
            return;
        }
        if self.screen == Screen::MessageAttachments {
            let Some(view) = &mut self.message_attachment_view else {
                return;
            };
            let selected = view
                .selected
                .saturating_add_signed(delta)
                .min(view.attachments.len().saturating_sub(1));
            if selected != view.selected {
                view.selected = selected;
                view.archive_inspection = None;
                view.text_preview = None;
            }
            return;
        }
        if self.screen == Screen::ComposeAttachments {
            let length = self
                .compose_editor
                .as_ref()
                .map_or(0, |editor| editor.draft.attachments.len());
            self.compose_attachment_selected = self
                .compose_attachment_selected
                .saturating_add_signed(delta)
                .min(length.saturating_sub(1));
            return;
        }
        let length = match self.screen {
            Screen::Accounts => self.accounts.len(),
            Screen::ComposeAccount => self.compose_account_candidates.len(),
            Screen::Onboarding => self.suggestions.len(),
            Screen::Contacts => self.contacts.len(),
            Screen::CalendarAccounts => self.calendar_accounts.len(),
            Screen::Calendars => self.calendar_collections.len(),
            Screen::CalendarEvents => self.calendar_events.len(),
            Screen::Queue(_) => self.threads.len(),
            Screen::SearchResults => self.search_results.len(),
            Screen::Folders | Screen::FolderBind => self.folders.len(),
            Screen::FolderMessages => self.folder_messages.len(),
            Screen::MessageMove => self
                .message_move_editor
                .as_ref()
                .map_or(0, |editor| editor.destinations.len()),
            _ => 0,
        };
        if length == 0 {
            self.selected = 0;
            return;
        }
        self.selected = self
            .selected
            .saturating_add_signed(delta)
            .min(length.saturating_sub(1));
    }

    fn open_adjacent_reader(&mut self, delta: isize) {
        if self.screen != Screen::Reader {
            return;
        }
        if matches!(
            self.previous_screen,
            Screen::SearchResults | Screen::FolderMessages
        ) {
            let messages = if self.previous_screen == Screen::SearchResults {
                &self.search_results
            } else {
                &self.folder_messages
            };
            if messages.is_empty() {
                return;
            }
            let next = self
                .selected
                .saturating_add_signed(delta)
                .min(messages.len().saturating_sub(1));
            if next == self.selected {
                self.status = Some(if delta < 0 {
                    "Already at the first message".into()
                } else {
                    "Already at the last message".into()
                });
                return;
            }
            self.selected = next;
            let result = messages[next].clone();
            self.cancel_reader_tasks();
            self.reader_target_message_id = Some(result.id);
            self.current_thread = None;
            self.security_override = false;
            self.reset_reader_scroll();
            self.clear_reader_html();
            self.start_reader_load(result.thread_id);
            return;
        }
        if self.threads.is_empty() {
            return;
        }
        let next = self
            .selected
            .saturating_add_signed(delta)
            .min(self.threads.len().saturating_sub(1));
        if next == self.selected {
            self.status = Some(if delta < 0 {
                "Already at the first conversation in this inbox".into()
            } else {
                "Already at the last conversation in this inbox".into()
            });
            return;
        }
        self.selected = next;
        let thread_id = self.threads[next].id;
        self.cancel_reader_tasks();
        self.current_thread = None;
        self.security_override = false;
        self.reset_reader_scroll();
        self.clear_reader_html();
        self.start_reader_load(thread_id);
    }

    fn scroll_reader(&mut self, delta: isize) {
        if matches!(
            self.screen,
            Screen::Reader | Screen::SpamExplanation | Screen::RawMessage
        ) {
            self.reader_scroll = self
                .reader_scroll
                .saturating_add_signed(delta)
                .min(self.reader_scroll_max.get());
        }
    }

    fn page_reader(&mut self, delta: isize) {
        let page = self.reader_viewport_rows.get().saturating_sub(1).max(1);
        self.scroll_reader(delta.saturating_mul(isize::try_from(page).unwrap_or(isize::MAX)));
    }

    fn reader_browser_links(&self) -> Vec<String> {
        if self.screen != Screen::Reader || self.security_override || self.reader_is_blocked() {
            return Vec::new();
        }
        if let Some(page) = self.reader_html() {
            return page
                .links
                .iter()
                .filter_map(|link| link.destination.as_deref())
                .filter_map(browser_url)
                .collect();
        }
        self.current_thread
            .as_ref()
            .and_then(|thread| thread.messages.last())
            .into_iter()
            .flat_map(|message| message.links.iter())
            .filter_map(|link| browser_url(&link.destination))
            .collect()
    }

    fn move_reader_link(&mut self, delta: isize) {
        if self.security_override || self.reader_is_blocked() {
            self.reader_selected_link = None;
            self.status = Some("Links are disabled in the restricted message view".into());
            return;
        }
        let links = self.reader_browser_links();
        if links.is_empty() {
            self.reader_selected_link = None;
            self.status = Some("This message has no browser links".into());
            return;
        }
        let length = isize::try_from(links.len()).unwrap_or(isize::MAX);
        let selected = self.reader_selected_link.map_or_else(
            || if delta < 0 { links.len() - 1 } else { 0 },
            |selected| {
                usize::try_from(
                    (isize::try_from(selected).unwrap_or_default() + delta).rem_euclid(length),
                )
                .unwrap_or_default()
            },
        );
        self.reader_selected_link = Some(selected);
        self.reveal_reader_link(selected);
        self.status = Some(format!(
            "Link {}/{} · {}",
            selected + 1,
            links.len(),
            links[selected]
        ));
    }

    fn open_reader_link(&mut self) {
        if self.security_override || self.reader_is_blocked() {
            self.pending_external_url = None;
            self.status = Some("Links are disabled in the restricted message view".into());
            return;
        }
        let Some(selected) = self.reader_selected_link else {
            self.status = Some("Press Tab to select a link before opening it".into());
            return;
        };
        let links = self.reader_browser_links();
        let Some(destination) = links.get(selected).cloned() else {
            self.reader_selected_link = None;
            self.status = Some("That link is no longer present in this message".into());
            return;
        };
        self.pending_external_url = Some(destination.clone());
        self.status = Some(format!("Opening {destination} in the default browser"));
    }

    fn reveal_reader_link(&mut self, selected: usize) {
        let row = self.reader_link_rows.borrow().get(selected).copied();
        let Some(row) = row else {
            self.reader_scroll = self.reader_scroll_max.get();
            return;
        };
        let viewport = self.reader_viewport_rows.get().max(1);
        if row < self.reader_scroll {
            self.reader_scroll = row;
        } else if row >= self.reader_scroll.saturating_add(viewport) {
            self.reader_scroll = row
                .saturating_add(1)
                .saturating_sub(viewport)
                .min(self.reader_scroll_max.get());
        }
    }

    pub fn reader_selected_link(&self) -> Option<usize> {
        self.reader_selected_link
    }

    pub(crate) fn update_reader_link_rows(&self, rows: Vec<usize>) {
        *self.reader_link_rows.borrow_mut() = rows;
    }

    pub fn take_external_url_request(&mut self) -> Option<String> {
        self.pending_external_url.take()
    }

    pub(crate) fn update_reader_scroll_bounds(
        &self,
        content_rows: usize,
        viewport_rows: usize,
    ) -> usize {
        self.reader_viewport_rows.set(viewport_rows.max(1));
        self.reader_scroll_max
            .set(content_rows.saturating_sub(self.reader_viewport_rows.get()));
        self.reader_scroll.min(self.reader_scroll_max.get())
    }

    fn reset_reader_scroll(&mut self) {
        self.reader_scroll = 0;
        self.reader_selected_link = None;
        self.reader_link_rows.get_mut().clear();
        self.pending_external_url = None;
        self.reader_scroll_max.set(0);
        self.reader_viewport_rows.set(1);
    }

    fn clamp_selection(&mut self) {
        let length = match self.screen {
            Screen::Accounts => self.accounts.len(),
            Screen::ComposeAccount => self.compose_account_candidates.len(),
            Screen::Onboarding => self.suggestions.len(),
            Screen::Contacts => self.contacts.len(),
            Screen::CalendarAccounts => self.calendar_accounts.len(),
            Screen::Calendars => self.calendar_collections.len(),
            Screen::CalendarEvents => self.calendar_events.len(),
            Screen::Queue(_) => self.threads.len(),
            Screen::SearchResults => self.search_results.len(),
            Screen::Folders | Screen::FolderBind => self.folders.len(),
            Screen::FolderMessages => self.folder_messages.len(),
            Screen::MessageMove => self
                .message_move_editor
                .as_ref()
                .map_or(0, |editor| editor.destinations.len()),
            _ => 0,
        };
        self.selected = self.selected.min(length.saturating_sub(1));
    }

    fn rebuild_contact_names(&mut self) {
        self.contact_names.clear();
        for contact in &self.contacts {
            for address in &contact.addresses {
                self.contact_names
                    .insert(address.address.to_lowercase(), contact.display_name.clone());
            }
        }
    }

    fn clear_reader_html(&mut self) {
        if let Some(task) = self.reader_html_task.take() {
            task.handle.abort();
        }
        self.reader_html = None;
        self.reader_html_error = None;
        self.reader_html_key = None;
    }

    fn cancel_reader_tasks(&mut self) {
        if let Some(task) = self.reader_load_task.take() {
            task.handle.abort();
        }
        if let Some(task) = self.reader_content_task.take() {
            task.handle.abort();
        }
        self.reader_thread_id = None;
        self.reader_target_message_id = None;
    }
}

impl Drop for MailApp {
    fn drop(&mut self) {
        if let Some(worker) = self.smtp_worker.take() {
            worker.cancellation.cancel();
            worker.handle.abort();
        }
        if let Some(task) = self.account_sync_task.take() {
            // The isolated engine configures its child with kill_on_drop, so
            // aborting the supervisor task cannot orphan a network worker.
            task.handle.abort();
        }
        if let Some(task) = self.calendar_task.take() {
            task.handle.abort();
        }
        self.cancel_reader_tasks();
        self.clear_reader_html();
    }
}

fn browser_url(value: &str) -> Option<String> {
    let parsed = Url::parse(value.trim()).ok()?;
    (matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some())
        .then(|| parsed.into())
}

fn parse_recipient_list(value: &str) -> Result<Vec<String>> {
    let mut recipients = Vec::new();
    for raw in value.split([',', ';']) {
        let address = raw.trim();
        if address.is_empty() {
            continue;
        }
        if address.len() > 320 || address.chars().any(char::is_control) || !address.contains('@') {
            return Err(BackendError::InvalidInput(format!(
                "invalid recipient address: {address:?}"
            )));
        }
        if !recipients
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(address))
        {
            recipients.push(address.to_owned());
        }
    }
    Ok(recipients)
}

fn parse_trusted_authserv_ids(value: &str) -> std::result::Result<Vec<String>, String> {
    let mut values = Vec::new();
    for raw in value.split(',') {
        let normalized = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            continue;
        }
        if normalized.len() > 255
            || !normalized.is_ascii()
            || normalized
                .bytes()
                .any(|byte| !byte.is_ascii_alphanumeric() && !matches!(byte, b'.' | b'-' | b'_'))
        {
            return Err(format!(
                "Trusted authentication service ID {raw:?} is invalid"
            ));
        }
        if !values.contains(&normalized) {
            values.push(normalized);
        }
    }
    if values.len() > 32 {
        return Err("At most 32 trusted authentication service IDs may be configured".into());
    }
    values.sort_unstable();
    Ok(values)
}

fn sync_background_status(state: &ImapAccountSyncState) -> String {
    match state.status {
        lizard_mail_backend::ImapAccountSyncStatus::Connecting => {
            "Connecting securely to the mail server…".into()
        }
        lizard_mail_backend::ImapAccountSyncStatus::Authenticating => {
            "Authenticating to the mail server…".into()
        }
        lizard_mail_backend::ImapAccountSyncStatus::Discovering => {
            "Discovering remote mailboxes…".into()
        }
        lizard_mail_backend::ImapAccountSyncStatus::Synchronizing => {
            "Synchronizing message headers…".into()
        }
        lizard_mail_backend::ImapAccountSyncStatus::Hydrating => {
            if state.hydration_total_messages > 0 {
                format!(
                    "({}/{}) Downloading/verifying newest mail first",
                    state.hydration_completed_messages, state.hydration_total_messages
                )
            } else {
                "Headers are current; preparing local mail validation…".into()
            }
        }
        _ => "Synchronizing in an isolated worker…".into(),
    }
}

fn suggestion_relationship(suggestion: &ContactSuggestion) -> NewContactRelationship {
    NewContactRelationship {
        kind: suggestion.suggested_kind,
        warm_route: suggestion.suggested_warm_route,
        may_create_obligations: suggestion.suggested_may_create_obligations,
        notify: suggestion.suggested_may_create_obligations,
        remote_content: RemoteContentPolicy::Ask,
    }
}

fn cycle_relationship_kind(kind: &mut RelationshipKind) {
    *kind = match *kind {
        RelationshipKind::Person => RelationshipKind::Organization,
        RelationshipKind::Organization => RelationshipKind::Merchant,
        RelationshipKind::Merchant => RelationshipKind::Newsletter,
        RelationshipKind::Newsletter => RelationshipKind::AutomatedService,
        RelationshipKind::AutomatedService => RelationshipKind::Other,
        RelationshipKind::Other => RelationshipKind::Person,
    };
}

fn safe_attachment_name(attachment: &Attachment) -> String {
    let candidate = attachment
        .name
        .as_deref()
        .and_then(|name| name.rsplit(['/', '\\']).next())
        .map(str::trim)
        .filter(|name| !name.is_empty() && !matches!(*name, "." | ".."))
        .map(|name| {
            name.chars()
                .map(|character| {
                    if character.is_control() || matches!(character, '/' | '\\') {
                        '_'
                    } else {
                        character
                    }
                })
                .collect::<String>()
        });
    candidate.unwrap_or_else(|| format!("attachment-{}.bin", attachment.ordinal + 1))
}

fn attachment_export_blocked(attachment: &Attachment) -> bool {
    attachment
        .detected_media_type
        .iter()
        .chain(attachment.declared_media_type.iter())
        .any(|media_type| {
            matches!(
                media_type.to_ascii_lowercase().as_str(),
                "application/x-dosexec"
                    | "application/x-executable"
                    | "application/x-msdownload"
                    | "application/vnd.microsoft.portable-executable"
            )
        })
}

fn default_export_destination(name: &str) -> PathBuf {
    let home = if cfg!(target_os = "windows") {
        std::env::var_os("USERPROFILE").map(PathBuf::from)
    } else {
        std::env::var_os("HOME").map(PathBuf::from)
    };
    home.map(|home| home.join("Downloads"))
        .filter(|downloads| downloads.is_dir())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."))
        .join(name)
}

fn resolve_user_path(value: &str) -> Result<PathBuf> {
    let value = value.trim();
    if value.is_empty() {
        return Err(BackendError::InvalidInput(
            "choose an explicit file path".into(),
        ));
    }
    let path = if let Some(relative) = value.strip_prefix("~/") {
        let variable = if cfg!(target_os = "windows") {
            "USERPROFILE"
        } else {
            "HOME"
        };
        let home = std::env::var_os(variable).ok_or_else(|| {
            BackendError::InvalidInput("the home directory could not be determined".into())
        })?;
        PathBuf::from(home).join(relative)
    } else {
        PathBuf::from(value)
    };
    Ok(path)
}

async fn export_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await
        .map_err(|source| BackendError::Io {
            path: path.to_owned(),
            source,
        })?;
    let result = async {
        file.write_all(bytes).await?;
        file.flush().await
    }
    .await;
    if let Err(source) = result {
        drop(file);
        let _ = tokio::fs::remove_file(path).await;
        return Err(BackendError::Io {
            path: path.to_owned(),
            source,
        });
    }
    Ok(())
}

fn media_type_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("txt" | "log" | "md") => "text/plain",
        Some("html" | "htm") => "text/html",
        Some("csv") => "text/csv",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("ics") => "text/calendar",
        Some("eml") => "message/rfc822",
        Some("doc") => "application/msword",
        Some("docx") => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        Some("xls") => "application/vnd.ms-excel",
        Some("xlsx") => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        Some("ppt") => "application/vnd.ms-powerpoint",
        Some("pptx") => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _ => "application/octet-stream",
    }
}

fn cycle_event_calendar(
    editor: &mut CalendarEventEditor,
    calendars: &[CalendarCollection],
    delta: isize,
) {
    let writable = calendars
        .iter()
        .filter(|calendar| calendar.supports_events && calendar.writable)
        .collect::<Vec<_>>();
    if writable.is_empty() {
        return;
    }
    let current = writable
        .iter()
        .position(|calendar| calendar.id == editor.calendar_id)
        .unwrap_or(0);
    let length = isize::try_from(writable.len()).unwrap_or(isize::MAX);
    let next =
        usize::try_from((isize::try_from(current).unwrap_or_default() + delta).rem_euclid(length))
            .unwrap_or_default();
    editor.calendar_id = writable[next].id;
}

fn parse_calendar_moment(value: &str) -> Result<Option<CalendarMoment>> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if let Ok(date) = NaiveDate::parse_from_str(value, "%Y-%m-%d") {
        return Ok(Some(CalendarMoment::Date { value: date }));
    }
    if let Ok(value) = DateTime::parse_from_rfc3339(value) {
        return Ok(Some(CalendarMoment::Utc {
            value: value.with_timezone(&Utc),
        }));
    }
    if let Ok(value) = NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%MZ") {
        return Ok(Some(CalendarMoment::Utc {
            value: DateTime::from_naive_utc_and_offset(value, Utc),
        }));
    }
    if let Ok(value) = NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M") {
        return Ok(Some(CalendarMoment::Floating { value }));
    }
    Err(BackendError::InvalidInput(format!(
        "invalid calendar time {value:?}; use YYYY-MM-DD, YYYY-MM-DD HH:MM, or RFC 3339"
    )))
}

fn format_calendar_moment(moment: &CalendarMoment) -> String {
    match moment {
        CalendarMoment::Date { value } => value.format("%Y-%m-%d").to_string(),
        CalendarMoment::Utc { value } => value.to_rfc3339(),
        CalendarMoment::Local { value, timezone } => {
            format!("{} [{}]", value.format("%Y-%m-%d %H:%M"), timezone)
        }
        CalendarMoment::Floating { value } => value.format("%Y-%m-%d %H:%M").to_string(),
    }
}

fn nonempty_value(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lizard_mail_backend::{AccountKind, Backend, BackendConfig, ImapSecurity, ImapSettings};

    async fn backend_with_imap_account() -> (tempfile::TempDir, Backend, AccountId) {
        let profile = tempfile::tempdir().unwrap();
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let account = backend
            .accounts()
            .add(NewAccount {
                name: "Remote".into(),
                kind: AccountKind::Imap,
                credential_ref: Some("test:automatic-sync".into()),
                imap: Some(ImapSettings {
                    host: "imap.example.test".into(),
                    port: 993,
                    username: "reader@example.test".into(),
                    security: ImapSecurity::ImplicitTls,
                }),
            })
            .await
            .unwrap();
        (profile, backend, account.id)
    }

    #[test]
    fn browser_actions_accept_only_absolute_http_destinations() {
        assert_eq!(
            browser_url("https://example.com/path").as_deref(),
            Some("https://example.com/path")
        );
        assert_eq!(
            browser_url("http://example.com/").as_deref(),
            Some("http://example.com/")
        );
        assert_eq!(browser_url("mailto:person@example.com"), None);
        assert_eq!(browser_url("javascript:alert(1)"), None);
        assert_eq!(browser_url("/relative/path"), None);
        assert_eq!(browser_url("https://"), None);
    }

    #[tokio::test]
    async fn automatic_sync_schedules_imap_accounts_once_per_interval() {
        let (_profile, backend, imap_id) = backend_with_imap_account().await;
        let local = backend
            .accounts()
            .add(NewAccount {
                name: "Local".into(),
                kind: AccountKind::Local,
                credential_ref: None,
                imap: None,
            })
            .await
            .unwrap();
        let mut app = MailApp::open(backend).await.unwrap();

        assert!(!app.auto_sync_enabled());
        app.schedule_auto_sync(Instant::now());
        assert!(
            app.queued_sync_accounts().is_empty(),
            "disabled automatic sync must not queue work"
        );

        app.enable_auto_sync();
        let start = Instant::now();
        app.schedule_auto_sync(start);
        assert_eq!(app.queued_sync_accounts(), vec![imap_id]);

        app.schedule_auto_sync(start + StdDuration::from_secs(1));
        assert_eq!(
            app.queued_sync_accounts(),
            vec![imap_id],
            "a call inside the interval must not duplicate the queue"
        );

        app.sync_queue.clear();
        app.schedule_auto_sync(start + app.auto_sync_interval + StdDuration::from_millis(1));
        assert_eq!(
            app.queued_sync_accounts(),
            vec![imap_id],
            "the next interval re-queues the configured IMAP account"
        );
        assert!(!app.queued_sync_accounts().contains(&local.id));
    }

    #[tokio::test]
    async fn queued_sync_deduplicates_requests() {
        let (_profile, backend, imap_id) = backend_with_imap_account().await;
        let mut app = MailApp::open(backend).await.unwrap();
        assert!(app.enqueue_sync(imap_id, true, false));
        assert!(!app.enqueue_sync(imap_id, false, false));
        assert_eq!(app.queued_sync_accounts(), vec![imap_id]);
    }

    #[test]
    fn hydration_status_reports_exact_newest_first_progress() {
        let state = ImapAccountSyncState {
            account_id: AccountId::new(),
            capabilities: Vec::new(),
            status: lizard_mail_backend::ImapAccountSyncStatus::Hydrating,
            last_attempt_at: None,
            last_success_at: None,
            next_retry_at: None,
            failure_count: 0,
            last_error: None,
            organization_sync: lizard_mail_backend::ImapOrganizationSync::Unknown,
            hydration_completed_messages: 17,
            hydration_total_messages: 2_345,
        };
        assert_eq!(
            sync_background_status(&state),
            "(17/2345) Downloading/verifying newest mail first"
        );
    }

    #[test]
    fn trusted_authserv_editor_normalizes_without_learning_from_mail() {
        assert_eq!(
            parse_trusted_authserv_ids(" MX.Provider.Example., mx.provider.example ").unwrap(),
            ["mx.provider.example"]
        );
        assert!(parse_trusted_authserv_ids("mx.example; dkim=pass").is_err());
    }

    #[test]
    fn calendar_time_editor_preserves_date_floating_and_utc_forms() {
        assert!(matches!(
            parse_calendar_moment("2026-12-04").unwrap(),
            Some(CalendarMoment::Date { .. })
        ));
        assert!(matches!(
            parse_calendar_moment("2026-12-04 14:30").unwrap(),
            Some(CalendarMoment::Floating { .. })
        ));
        assert!(matches!(
            parse_calendar_moment("2026-12-04T14:30:00Z").unwrap(),
            Some(CalendarMoment::Utc { .. })
        ));
        assert!(parse_calendar_moment("next Thursday afternoon").is_err());
    }

    #[test]
    fn attachment_paths_do_not_control_names_or_executable_policy() {
        let mut attachment = Attachment {
            id: "attachment:0".into(),
            ordinal: 0,
            mime_part_id: 1,
            name: Some("../../escape.txt".into()),
            declared_media_type: Some("text/plain".into()),
            detected_media_type: Some("text/plain".into()),
            decoded_size: 4,
            inline: false,
            content_id: None,
            decode_state: lizard_mail_backend::MimeDecodeState::Complete,
        };
        assert_eq!(safe_attachment_name(&attachment), "escape.txt");
        assert!(!attachment_export_blocked(&attachment));
        attachment.detected_media_type = Some("application/x-dosexec".into());
        assert!(attachment_export_blocked(&attachment));
        assert_eq!(media_type_for_path(Path::new("event.ics")), "text/calendar");
    }
}
