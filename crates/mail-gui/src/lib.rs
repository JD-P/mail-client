use chrono::{DateTime, Local, NaiveDate, NaiveDateTime, TimeZone, Utc};
mod initial_setup;
mod carddav;
mod address_review;
mod account_focus;
mod account_text_menu;
use iced::{
    alignment, border, event, font, keyboard, time, window,
    widget::{
        button, column, container, horizontal_rule, image as image_widget, keyed_column,
        mouse_area, row, scrollable, stack, text, text_editor, text_input, tooltip, Space,
    },
    Background, Border, Color, Element, Font, Length, Padding, Shadow, Size, Subscription, Task,
    Theme,
};
use lizard::runtime::{
    render_gui_isolated_cancellable, EncodedRemoteImage, ReaderLink, RenderCancellation, RenderJob,
    SelectionFragment,
};
use lizard_mail_backend::http_api::MailClient as Backend;
use lizard_mail_backend::remote_images::{RemoteImagePreference, RemoteImagePromptAnswer};
use lizard_mail_backend::security_explanations::{
    finding_summary, OPENPGP_KEY_GENERATION_HINT, OPENPGP_KEY_GENERATION_INPUT_LIMIT,
};
#[cfg(test)]
use lizard_mail_backend::BackendConfig;
use lizard_mail_backend::{
    attachment_export_decision, parse_query, restore_profile_backup, Account, AccountBodyPolicy,
    AccountId, AccountIdentity, AccountIdentityId, AccountKind, AccountRemovalImpact,
    AddressMessageGroup, Attachment, AttachmentExportDecision, AutomationEvaluationStatus,
    BackendEvent, BodyRetentionPolicy, CalDavEngineConfig, CalendarAccount, CalendarAccountId,
    CalendarAttendee, CalendarCollection, CalendarEvent, CalendarEventDraft, CalendarEventFilter,
    CalendarEventId, CalendarId, CalendarMoment, Contact, ContactAddress,
    ContactAddressHistoryEntry, ContactId, ContactMessageGroup, ContactMessageGroupFilter,
    ContactRelationship, DkimAuthenticationStatus, DkimSignatureStatus, Draft,
    DraftAttachmentDisposition, DraftContent, DraftId, DraftSendReview, DraftStatus, FilterAction,
    FilterCondition, FilterRule, FilterRuleApplication, FilterRuleId, FilterRulePreview,
    FilterRuleReplay, FindingPresentation, FindingSeverity, FindingTargetKind, Folder,
    FolderDeleteDisposition, FolderDeletionImpact, FolderId, FolderKind, Heuristic, HeuristicId,
    HeuristicPreview, HeuristicSourceKind, ImapAccountEngineConfig, ImapAccountSyncReport,
    ImapAccountSyncState, ImapAccountSyncStatus, ImapCredential, ImapMailboxSyncState,
    ImapSecurity, ImapSettings, InboxClass, IntegrityAuditOptions, IntegrityAuditReport,
    MailExportFormat, MailSelection, MailTask, MailTaskId, MailTaskStatus, MailTransferLimits,
    MailingListSuggestion, Message, MessageFilter, MessageId, MessageSummary, MetaContact,
    MetaContactId, MetaContactKind, NewAccount, NewCalendarAccount, NewContact, NewDraftAttachment,
    NewFilterRule, NewFolder, NewHeuristic, NewMailTask, NewMetaContact, NewSavedSearch,
    NewUserTag, OAuthAccountSetup, OAuthMailConfig, OAuthMailRegistration, OAuthProvider,
    OfflineDownloadPolicy, OpenPgpBindingState, OpenPgpCertificate, OpenPgpCertificateSource,
    OpenPgpDraftMode, OpenPgpDraftSecurity, OpenPgpSearchStatus, OpenPgpSecretKeyProvider,
    OpenPgpSigningKeyState, OpenPgpSigningProfile, Page, ProfileRestoreReport, QueryExpr,
    RelationshipKind, RemoteContentPolicy, ReplyAudience, SavedSearch, SavedSearchId,
    SearchRequest, SendingLimits, SmtpAccount, SmtpAuthMethod, SmtpEngineConfig, SmtpSecurity,
    SmtpSettings, StorageUsage, Submission, SubmissionId, SubmissionStatus, TagId, ThreadId,
    ThreadWorkStatus, UninspectableArchiveWarning, UserClassification, UserTag, WarmRoute,
    WorkflowView, ALLOW_EXECUTABLE_ATTACHMENTS_PREFERENCE, MAX_TASK_DESCRIPTION_BYTES,
};
use std::{
    cell::OnceCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    env, fmt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex as StdMutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::io::AsyncWriteExt;
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;
use unicode_segmentation::UnicodeSegmentation;
use zeroize::{Zeroize, Zeroizing};

mod connection;
mod delayed_tooltip;
mod double_click;
mod file_picker;
mod identities;
mod keyboard_row_outline;
mod keyboard_button;
mod message_list_scroll;
mod message_move;
mod notifications;
mod permissions;
mod reader_copy_menu;
mod reader_fonts;
mod reader_hover;
mod reader_links;
mod reader_menu;
mod reader_remote;
mod reader_security;
mod reader_tabs;
mod reader_toolbar;
mod selectable_image;
mod sender_table;
mod sync_icon;
mod waiting;

use sender_table::{Sender, SenderRow, SenderTable};

#[cfg(feature = "test-harness")]
pub mod test_harness;

const MESSAGE_PAGE_SIZE: usize = 100;
const MAX_OPEN_TABS: usize = 8;
const DEFAULT_WINDOW_WIDTH: u32 = 1_480;
const MAIL_SIDEBAR_WIDTH: u32 = 220;
const MESSAGE_LIST_WIDTH: u32 = 400;
const DEFAULT_RENDER_WIDTH: u32 = DEFAULT_WINDOW_WIDTH - MAIL_SIDEBAR_WIDTH - MESSAGE_LIST_WIDTH;
const RENDER_HEIGHT: u32 = 3_200;
const READER_CLASSIFICATION_EDGE_HEIGHT: f32 = 5.0;
const RAW_VIEW_MAX_BYTES: usize = 2 * 1024 * 1024;
const EXPORT_MAX_BYTES: u64 = 256 * 1024 * 1024;
const OPENPGP_IMPORT_MAX_BYTES: u64 = 16 * 1024 * 1024;

fn reader_trace_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| env::var_os("LIZARD_MAIL_READER_TRACE").is_some_and(|v| v == "1"))
}

fn trace_reader(event: fmt::Arguments<'_>) {
    if reader_trace_enabled() {
        eprintln!("[lizard-reader] {event}");
    }
}

const CANVAS: Color = Color::from_rgb(0.047, 0.059, 0.078);
const SIDEBAR: Color = Color::from_rgb(0.067, 0.082, 0.110);
const LIST_BG: Color = Color::from_rgb(0.078, 0.098, 0.129);
const READER_CHROME: Color = Color::from_rgb(0.055, 0.067, 0.090);
const PAPER: Color = Color::from_rgb(0.969, 0.957, 0.925);
const INK: Color = Color::from_rgb(0.105, 0.118, 0.137);
const MUTED: Color = Color::from_rgb(0.56, 0.60, 0.67);
const LINE: Color = Color::from_rgb(0.145, 0.169, 0.208);
const ACTION: Color = Color::from_rgb(0.88, 0.20, 0.27);
const FYI: Color = Color::from_rgb(0.94, 0.55, 0.20);
const COLD: Color = Color::from_rgb(0.20, 0.52, 0.93);
const SPAM: Color = Color::from_rgb(0.69, 0.49, 0.87);
const SUCCESS: Color = Color::from_rgb(0.21, 0.68, 0.47);
const DANGER: Color = Color::from_rgb(0.83, 0.14, 0.18);
const PARR_LOGO_PNG: &[u8] = include_bytes!("../assets/parr-mail.png");

fn parr_logo_handle() -> image_widget::Handle {
    static HANDLE: OnceLock<image_widget::Handle> = OnceLock::new();
    HANDLE
        .get_or_init(|| image_widget::Handle::from_bytes(PARR_LOGO_PNG))
        .clone()
}

const fn folder_shortcut_rank(digit: u8) -> u8 {
    if digit == 0 {
        10
    } else {
        digit
    }
}

pub fn run() -> iced::Result {
    let profile = profile_from_args();
    let icon = window::icon::from_file_data(PARR_LOGO_PNG, None)
        .expect("the embedded Parr Mail icon must be a valid PNG");
    iced::application("Parr Mail", update_session, view_session)
        .settings(iced::Settings {
            id: Some("io.github.jd_p.LizardMail".into()),
            ..iced::Settings::default()
        })
        .theme(|app: &App| app.appearance.theme())
        .antialiasing(true)
        .font(include_bytes!("../assets/NotoSans-Regular.ttf").as_slice())
        .font(include_bytes!("../assets/NotoSans-SemiBold.ttf").as_slice())
        .font(include_bytes!("../assets/AtkinsonHyperlegibleMono-Regular.ttf").as_slice())
        .font(include_bytes!("../assets/AtkinsonHyperlegibleMono-SemiBold.ttf").as_slice())
        .window(window::Settings {
            size: Size::new(DEFAULT_WINDOW_WIDTH as f32, 920.0),
            icon: Some(icon),
            ..window::Settings::default()
        })
        .centered()
        .subscription(session_subscription)
        .run_with(move || {
            let (app, task) = App::new(profile);
            (app, session_task(0, task))
        })
}

#[derive(Clone, Debug)]
struct SessionMessage {
    session: u64,
    message: UiMessage,
}

fn session_task(session: u64, task: Task<UiMessage>) -> Task<SessionMessage> {
    task.map(move |message| SessionMessage { session, message })
}

fn update_session(app: &mut App, event: SessionMessage) -> Task<SessionMessage> {
    if event.session != app.session {
        return Task::none();
    }
    let task = update(app, event.message);
    session_task(app.session, task)
}

fn view_session(app: &App) -> Element<'_, SessionMessage> {
    let session = app.session;
    view(app).map(move |message| SessionMessage { session, message })
}

fn session_subscription(app: &App) -> Subscription<SessionMessage> {
    subscription(app)
        .with(app.session)
        .map(|(session, message)| SessionMessage { session, message })
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Queue {
    Action,
    Fyi,
    Cold,
    Spam,
    Waiting,
    Done,
}

impl Queue {
    const ALL: [Self; 6] = [
        Self::Action,
        Self::Fyi,
        Self::Cold,
        Self::Spam,
        Self::Waiting,
        Self::Done,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Action => "Action",
            Self::Fyi => "FYI",
            Self::Cold => "Cold",
            Self::Spam => "Spam",
            Self::Waiting => "Waiting",
            Self::Done => "Done",
        }
    }

    const fn workflow(self) -> WorkflowView {
        match self {
            Self::Action => WorkflowView::WarmAction,
            Self::Fyi => WorkflowView::WarmFyi,
            Self::Cold => WorkflowView::ColdReview,
            Self::Spam => WorkflowView::SpamQuarantine,
            Self::Waiting => WorkflowView::Deferred,
            Self::Done => WorkflowView::Done,
        }
    }

    const fn excludes_done(self) -> bool {
        matches!(self, Self::Action | Self::Fyi)
    }

    const fn accent(self) -> Color {
        match self {
            Self::Action => ACTION,
            Self::Fyi => FYI,
            Self::Cold => COLD,
            Self::Spam => SPAM,
            Self::Waiting => FYI,
            Self::Done => SUCCESS,
        }
    }

    const fn subtitle(self) -> &'static str {
        match self {
            Self::Action => "People you know, asking something of you",
            Self::Fyi => "Known senders, without an implied obligation",
            Self::Cold => "Unknown senders — verify the address before acting",
            Self::Spam => "Likely junk — rescue only what belongs",
            Self::Waiting => "Conversations set to return on a reply or at a chosen time",
            Self::Done => "Completed conversations, newest first",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ViewMode {
    Inbox,
    People,
    Addresses,
    Tasks,
}

impl ViewMode {
    const fn label(self) -> &'static str {
        match self {
            Self::Inbox => "Inbox",
            Self::People => "People",
            Self::Addresses => "Addresses",
            Self::Tasks => "To-do",
        }
    }

    const fn available_in(self, queue: Queue) -> bool {
        match self {
            Self::Inbox => true,
            Self::People => matches!(queue, Queue::Action | Queue::Fyi),
            Self::Addresses => matches!(queue, Queue::Cold | Queue::Spam),
            Self::Tasks => !matches!(queue, Queue::Cold),
        }
    }

    const fn is_sender_table(self) -> bool {
        matches!(self, Self::People | Self::Addresses)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Screen {
    Mail,
    Connection,
    TrashConfirm,
    Accounts,
    Identities,
    AccountEdit,
    InitialContacts,
    ComposeAccount,
    Compose,
    ComposeReview,
    Outgoing(OutgoingView),
    RawMessage,
    MessageMove,
    MessageTags,
    SecurityEvidence,
    LinkReview,
    AttachmentReview,
    Waiting,
    Folders,
    FolderEdit,
    Contacts,
    CardDav,
    ContactEdit,
    ContactHistory,
    ContactKeys,
    ContactMerge,
    ContactTransfer,
    ContactGroups,
    MetaContacts,
    MetaContactEdit,
    MetaContactMembers,
    MailingListSuggestions,
    Organization,
    SavedSearchEdit,
    FilterRuleEdit,
    HeuristicEdit,
    TaskEdit,
    Calendars,
    CalendarAccountEdit,
    CalendarEvents,
    CalendarEventEdit,
    OpenPgpSettings,
    Storage,
    Preferences,
    Help,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OutgoingView {
    Drafts,
    Outbox,
}

impl OutgoingView {
    const fn label(self) -> &'static str {
        match self {
            Self::Drafts => "Drafts",
            Self::Outbox => "Outbox",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AccountAuthentication {
    Password,
    OAuthAccessToken,
}

impl AccountAuthentication {
    const fn label(self) -> &'static str {
        match self {
            Self::Password => "Password / app password",
            Self::OAuthAccessToken => "OAuth access token",
        }
    }

    fn credential(self, secret: String) -> ImapCredential {
        match self {
            Self::Password => {
                ImapCredential::Password(lizard_mail_backend::SecretValue::new(secret))
            }
            Self::OAuthAccessToken => ImapCredential::OAuth2 {
                access_token: lizard_mail_backend::SecretValue::new(secret),
            },
        }
    }
}

fn build_identity(component: &str, version: &str, commit: &str) -> String {
    format!("{component}: {version} ({commit})")
}

#[derive(Clone)]
struct AccountEditor {
    account_id: Option<AccountId>,
    original_kind: Option<AccountKind>,
    name: String,
    sender_name: String,
    username: String,
    kind: AccountKind,
    jmap_url: String,
    imap_host: String,
    imap_port: String,
    imap_security: ImapSecurity,
    authentication: AccountAuthentication,
    original_authentication: Option<AccountAuthentication>,
    oauth_provider: Option<OAuthProvider>,
    oauth_client_id: String,
    oauth_reconnect: bool,
    had_managed_oauth: bool,
    secret: Zeroizing<String>,
    credential_ref: Option<String>,
    trusted_authserv_ids: String,
    smtp_host: String,
    smtp_port: String,
    smtp_security: SmtpSecurity,
    original_smtp_settings: Option<SmtpSettings>,
}

impl AccountEditor {
    fn switching_connection(&self) -> bool {
        self.original_kind.is_some_and(|kind| kind != self.kind)
    }

    fn new() -> Self {
        Self {
            account_id: None,
            original_kind: None,
            name: "Personal".into(),
            sender_name: String::new(),
            username: String::new(),
            kind: AccountKind::Imap,
            jmap_url: String::new(),
            imap_host: String::new(),
            imap_port: "993".into(),
            imap_security: ImapSecurity::ImplicitTls,
            authentication: AccountAuthentication::Password,
            original_authentication: None,
            oauth_provider: None,
            oauth_client_id: String::new(),
            oauth_reconnect: false,
            had_managed_oauth: false,
            secret: Zeroizing::new(String::new()),
            credential_ref: None,
            trusted_authserv_ids: String::new(),
            smtp_host: String::new(),
            smtp_port: "465".into(),
            smtp_security: SmtpSecurity::ImplicitTls,
            original_smtp_settings: None,
        }
    }

    fn from_account(
        account: &Account,
        authentication: AccountAuthentication,
        smtp: Option<&SmtpAccount>,
    ) -> Option<Self> {
        if let Some(settings) = &account.jmap {
            return Some(Self {
                account_id: Some(account.id),
                original_kind: Some(AccountKind::Jmap),
                name: account.name.clone(),
                username: settings.username.clone(),
                kind: AccountKind::Jmap,
                jmap_url: settings.session_url.clone(),
                authentication,
                original_authentication: Some(authentication),
                credential_ref: account.credential_ref.clone(),
                trusted_authserv_ids: account.trusted_authserv_ids.join(", "),
                smtp_host: smtp.map(|value| value.settings.host.clone()).unwrap_or_default(),
                smtp_port: smtp.map(|value| value.settings.port.to_string()).unwrap_or_else(|| "465".into()),
                smtp_security: smtp.map(|value| value.settings.security).unwrap_or(SmtpSecurity::ImplicitTls),
                original_smtp_settings: smtp.map(|value| value.settings.clone()),
                ..Self::new()
            });
        }
        let imap = account.imap.as_ref()?;
        Some(Self {
            account_id: Some(account.id),
            original_kind: Some(AccountKind::Imap),
            name: account.name.clone(),
            sender_name: String::new(),
            username: imap.username.clone(),
            kind: AccountKind::Imap,
            jmap_url: String::new(),
            imap_host: imap.host.clone(),
            imap_port: imap.port.to_string(),
            imap_security: imap.security,
            authentication,
            original_authentication: Some(authentication),
            oauth_provider: None,
            oauth_client_id: String::new(),
            oauth_reconnect: false,
            had_managed_oauth: false,
            secret: Zeroizing::new(String::new()),
            credential_ref: account.credential_ref.clone(),
            trusted_authserv_ids: account.trusted_authserv_ids.join(", "),
            smtp_host: smtp
                .map(|value| value.settings.host.clone())
                .unwrap_or_default(),
            smtp_port: smtp
                .map(|value| value.settings.port.to_string())
                .unwrap_or_else(|| "465".into()),
            smtp_security: smtp
                .map(|value| value.settings.security)
                .unwrap_or(SmtpSecurity::ImplicitTls),
            original_smtp_settings: smtp.map(|value| value.settings.clone()),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AccountField {
    Name,
    SenderName,
    Username,
    JmapUrl,
    ImapHost,
    ImapPort,
    Secret,
    TrustedAuthservIds,
    SmtpHost,
    SmtpPort,
    OAuthClientId,
}

impl AccountField {
    const fn key(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::SenderName => "sender-name",
            Self::Username => "username",
            Self::JmapUrl => "jmap-url",
            Self::ImapHost => "imap-host",
            Self::ImapPort => "imap-port",
            Self::Secret => "secret",
            Self::TrustedAuthservIds => "trusted-authserv-ids",
            Self::SmtpHost => "smtp-host",
            Self::SmtpPort => "smtp-port",
            Self::OAuthClientId => "oauth-client-id",
        }
    }
}

fn account_field_value(editor: &AccountEditor, field: AccountField) -> &str {
    match field {
        AccountField::Name => &editor.name,
        AccountField::SenderName => &editor.sender_name,
        AccountField::Username => &editor.username,
        AccountField::JmapUrl => &editor.jmap_url,
        AccountField::ImapHost => &editor.imap_host,
        AccountField::ImapPort => &editor.imap_port,
        AccountField::Secret => editor.secret.as_str(),
        AccountField::TrustedAuthservIds => &editor.trusted_authserv_ids,
        AccountField::SmtpHost => &editor.smtp_host,
        AccountField::SmtpPort => &editor.smtp_port,
        AccountField::OAuthClientId => &editor.oauth_client_id,
    }
}

fn set_account_field(editor: &mut AccountEditor, field: AccountField, value: String) {
    match field {
        AccountField::Name => editor.name = value,
        AccountField::SenderName => editor.sender_name = value,
        AccountField::Username => editor.username = value,
        AccountField::JmapUrl => editor.jmap_url = value,
        AccountField::ImapHost => editor.imap_host = value,
        AccountField::ImapPort => editor.imap_port = value,
        AccountField::Secret => editor.secret = Zeroizing::new(value),
        AccountField::TrustedAuthservIds => editor.trusted_authserv_ids = value,
        AccountField::SmtpHost => editor.smtp_host = value,
        AccountField::SmtpPort => editor.smtp_port = value,
        AccountField::OAuthClientId => editor.oauth_client_id = value,
    }
}

fn account_field_input_id(field: AccountField) -> text_input::Id {
    text_input::Id::new(format!("account-field-{}", field.key()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ComposeMode {
    New,
    Reply,
    ReplyAll,
    Forward,
    Resumed,
}

impl ComposeMode {
    const fn title(self) -> &'static str {
        match self {
            Self::New => "New message",
            Self::Reply => "Reply",
            Self::ReplyAll => "Reply all",
            Self::Forward => "Forward",
            Self::Resumed => "Saved draft",
        }
    }
}

struct Composer {
    draft: Draft,
    mode: ComposeMode,
    identity_id: Option<AccountIdentityId>,
    identities: Vec<AccountIdentity>,
    to: String,
    cc: String,
    bcc: String,
    subject: String,
    body: text_editor::Content,
    attachment_path: String,
    dirty: bool,
    busy: bool,
    last_edit: Instant,
}

impl Composer {
    fn from_draft(draft: Draft, mode: ComposeMode) -> Self {
        Self {
            to: draft.content.to_addresses.join(", "),
            cc: draft.content.cc_addresses.join(", "),
            bcc: draft.content.bcc_addresses.join(", "),
            subject: draft.content.subject.clone(),
            body: text_editor::Content::with_text(&draft.content.body_text),
            identity_id: draft.content.identity_id,
            identities: Vec::new(),
            draft,
            mode,
            attachment_path: String::new(),
            dirty: false,
            busy: false,
            last_edit: Instant::now(),
        }
    }

    fn identity(&self) -> Option<&AccountIdentity> {
        match self.identity_id {
            Some(id) => self.identities.iter().find(|identity| identity.id == id),
            None => self.identities.first(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DraftSaveIntent {
    Stay,
    Review,
    Close,
}

struct BackgroundWorker(AbortHandle);

impl Drop for BackgroundWorker {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ListScope {
    Queue,
    Folder(FolderId, String),
    Sent,
    Person(String, Vec<String>),
    Address(String),
    Search(String),
}

#[derive(Clone, Copy)]
enum EmptyPersonScope {
    Stay,
    ReturnToPeople,
}

#[derive(Clone, Debug)]
struct ReaderTab {
    id: MessageId,
    thread_id: ThreadId,
    inbox_class: InboxClass,
    subject: String,
}

struct ReaderWork {
    id: MessageId,
    request: u64,
    operation: ReaderOperation,
}

enum ReaderOperation {
    Load(iced::task::Handle),
    Render(RenderCancellation),
}

impl Drop for ReaderWork {
    fn drop(&mut self) {
        match &self.operation {
            ReaderOperation::Load(task) => task.abort(),
            ReaderOperation::Render(cancellation) => cancellation.cancel(),
        }
    }
}

#[derive(Clone)]
struct ReaderPosition {
    id: MessageId,
    queue: Queue,
    scope: ListScope,
    list_position: Option<ReaderListPosition>,
}

#[derive(Clone)]
struct ReaderListPosition {
    previous: Option<MessageId>,
    next: Option<MessageId>,
    offset: usize,
}

impl ReaderPosition {
    fn capture(app: &App, id: MessageId, thread: ThreadId) -> Self {
        let list_position = app
            .messages
            .iter()
            .position(|message| message.id == id && message.thread_id == thread)
            .map(|index| {
                let mut preceding = app.messages[..index]
                    .iter()
                    .rev()
                    .filter(|message| message.thread_id != thread)
                    .peekable();
                let previous = preceding.peek().map(|message| message.id);
                let next = app.messages[index + 1..]
                    .iter()
                    .find(|message| message.thread_id != thread)
                    .map(|message| message.id);
                ReaderListPosition {
                    previous,
                    next,
                    offset: preceding.count(),
                }
            });
        Self {
            id,
            queue: app.queue,
            scope: app.scope.clone(),
            list_position,
        }
    }

    fn following_index(&self, messages: &[MessageSummary], thread: ThreadId) -> Option<usize> {
        if let Some(index) = messages
            .iter()
            .position(|message| message.id == self.id && message.thread_id == thread)
        {
            return Some(index + 1);
        }

        // A live refresh may omit a committed conversation before its
        // completion reaches the reader. Find its former place by its neighbors.
        let position = self.list_position.as_ref()?;
        let locate = |id| messages.iter().position(|message| message.id == id);
        Some(
            position
                .next
                .and_then(locate)
                .or_else(|| position.previous.and_then(locate).map(|index| index + 1))
                .unwrap_or_else(|| position.offset.min(messages.len())),
        )
    }
}

struct LoadedMail {
    message: Message,
    actionable_once: bool,
    fallback_text: OnceCell<text_editor::Content>,
    remote: reader_remote::RemoteImages,
    links: Vec<Arc<reader_links::Details>>,
    toolbar: reader_toolbar::Metadata,
    toolbar_request: u64,
}

impl LoadedMail {
    fn needs_sender_review(&self) -> bool {
        self.message.summary.inbox_class == InboxClass::Cold && !self.actionable_once
    }

    fn uses_plaintext_reader(&self) -> bool {
        self.needs_sender_review() || self.message.summary.inbox_class == InboxClass::Spam
    }

    fn can_add_task(&self) -> bool {
        !self.needs_sender_review() && self.message.summary.inbox_class != InboxClass::Spam
    }
}

#[derive(Clone, Copy)]
enum BlueDecision {
    TrustOnce,
    Dismiss,
    Restore,
}

#[derive(Clone)]
struct RenderedMail {
    handle: iced::widget::image::Handle,
    viewport: ReaderViewport,
    display_size: Size,
    selection_text: Arc<String>,
    selection_fragments: Arc<Vec<SelectionFragment>>,
    links: Arc<Vec<reader_links::HitTarget>>,
    with_remote_images: bool,
}

#[derive(Clone)]
struct RenderedPixels {
    rgba: Vec<u8>,
    width: u32,
    height: u32,
    raster_scale: f32,
    viewport: ReaderViewport,
    selection_text: String,
    selection_fragments: Vec<SelectionFragment>,
    selection_complete: bool,
    links: Vec<ReaderLink>,
    remote_image_sources: Vec<String>,
    remote_images_decoded: usize,
}

#[derive(Clone, Copy, PartialEq)]
struct ReaderViewport {
    width: u32,
    scale: f32,
}

#[derive(Clone)]
struct AccountSaveOutput {
    account: Account,
    smtp: Option<SmtpAccount>,
    warning: Option<String>,
}

#[derive(Clone)]
struct OutgoingData {
    drafts: Vec<Draft>,
    submissions: Vec<Submission>,
}

#[derive(Clone)]
struct RawMessageView {
    message_id: MessageId,
    text: String,
    truncated: bool,
}

#[derive(Clone)]
enum ExportTarget {
    RawMessage(MessageId),
    Attachment {
        message_id: MessageId,
        attachment_id: String,
    },
    PublicCertificate(String),
    SoftwareSecretKey {
        account_id: AccountId,
        fingerprint: String,
        passphrase: Zeroizing<String>,
    },
}

struct KeyExport {
    account_id: AccountId,
    fingerprint: String,
    passphrase: Zeroizing<String>,
    confirmation: Zeroizing<String>,
}

impl KeyExport {
    fn ready(&self) -> bool {
        !self.passphrase.trim().is_empty() && self.passphrase == self.confirmation
    }
}

#[derive(Clone)]
struct FolderManagementData {
    folders: Vec<Folder>,
    states: HashMap<FolderId, ImapMailboxSyncState>,
    shortcuts: HashMap<u8, FolderId>,
}

#[derive(Clone)]
struct FolderEditor {
    id: Option<FolderId>,
    account_id: Option<AccountId>,
    kind: FolderKind,
    name: String,
}

impl FolderEditor {
    fn local() -> Self {
        Self {
            id: None,
            account_id: None,
            kind: FolderKind::Local,
            name: String::new(),
        }
    }

    fn remote(account_id: AccountId) -> Self {
        Self {
            id: None,
            account_id: Some(account_id),
            kind: FolderKind::Remote,
            name: String::new(),
        }
    }

    fn from_folder(folder: &Folder) -> Self {
        Self {
            id: Some(folder.id),
            account_id: folder.account_id,
            kind: folder.kind,
            name: folder.name.clone(),
        }
    }
}

#[derive(Clone)]
struct ContactManagementData {
    contacts: Vec<Contact>,
    relationships: HashMap<ContactId, ContactRelationship>,
    meta_contacts: Vec<MetaContact>,
    suggestions: Vec<MailingListSuggestion>,
}

#[derive(Clone)]
struct ContactSaveOutput {
    contact: Contact,
    relationship: ContactRelationship,
    origin: ContactEditorOrigin,
}

#[derive(Clone, Copy)]
enum ContactEditorOrigin {
    Contacts,
    Reader,
    BlueSender(MessageId),
}

impl ContactEditorOrigin {
    fn return_screen(self) -> Screen {
        match self {
            Self::Contacts => Screen::Contacts,
            Self::Reader | Self::BlueSender(_) => Screen::Mail,
        }
    }
}

#[derive(Clone)]
struct ContactEditor {
    comparisons: Option<Result<lizard_mail_backend::SimilarAddresses, String>>,
    id: Option<ContactId>,
    origin: ContactEditorOrigin,
    sender_address: Option<String>,
    display_name: String,
    addresses: String,
    relationship: ContactRelationship,
}

impl ContactEditor {
    fn new() -> Self {
        Self {
            id: None,
            origin: ContactEditorOrigin::Contacts,
            comparisons: None,
            sender_address: None,
            display_name: String::new(),
            addresses: String::new(),
            relationship: ContactRelationship::personal(ContactId::new()),
        }
    }

    fn from_contact(contact: &Contact, relationship: ContactRelationship) -> Self {
        Self {
            id: Some(contact.id),
            origin: ContactEditorOrigin::Contacts,
            sender_address: None,
            display_name: contact.display_name.clone(),
            comparisons: None,
            addresses: contact
                .addresses
                .iter()
                .map(|address| address.address.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            relationship,
        }
    }
}

#[derive(Clone)]
struct ContactKeyView {
    contact_id: ContactId,
    certificates: Vec<OpenPgpCertificate>,
    import_path: String,
}

#[derive(Clone)]
struct ContactTransferEditor {
    path: String,
    exporting: bool,
}

#[derive(Clone)]
struct MetaContactEditor {
    id: Option<MetaContactId>,
    name: String,
    kind: MetaContactKind,
    list_id: String,
    warm_route: WarmRoute,
    show_in_main: bool,
    remote_folder_id: Option<FolderId>,
    member_contact_ids: Vec<ContactId>,
}

impl MetaContactEditor {
    fn new(kind: MetaContactKind) -> Self {
        Self {
            id: None,
            name: String::new(),
            kind,
            list_id: String::new(),
            warm_route: WarmRoute::Fyi,
            show_in_main: false,
            remote_folder_id: None,
            member_contact_ids: Vec::new(),
        }
    }

    fn from_meta_contact(value: &MetaContact) -> Self {
        Self {
            id: Some(value.id),
            name: value.name.clone(),
            kind: value.kind,
            list_id: value.list_id.clone().unwrap_or_default(),
            warm_route: value.warm_route,
            show_in_main: value.show_in_main,
            remote_folder_id: value.remote_folder_id,
            member_contact_ids: value.member_contact_ids.clone(),
        }
    }
}

#[derive(Clone)]
struct ReaderMutationResult {
    message_id: MessageId,
    status: String,
    accounts_to_sync: Vec<AccountId>,
}

#[derive(Clone)]
struct TrashConfirmation {
    ids: Vec<MessageId>,
    local_only: usize,
    bulk: bool,
}

#[derive(Clone)]
struct PagedMessages {
    items: Vec<MessageSummary>,
    next_cursor: Option<String>,
    index_complete: bool,
    content_complete: bool,
}

#[derive(Clone)]
struct WorkflowPage {
    page: Page<MessageSummary>,
    count: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BulkAction {
    MarkRead,
    MarkUnread,
    Done,
    Dismiss,
    ReportSpam,
    Trash,
}

#[derive(Clone)]
enum SpamRescueTarget {
    Messages(Vec<MessageId>),
    Domain(String),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum AppearanceMode {
    #[default]
    Standard,
    HighContrast,
    Monochrome,
}

impl AppearanceMode {
    const fn label(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::HighContrast => "High contrast",
            Self::Monochrome => "Monochrome",
        }
    }

    const fn next(self) -> Self {
        match self {
            Self::Standard => Self::HighContrast,
            Self::HighContrast => Self::Monochrome,
            Self::Monochrome => Self::Standard,
        }
    }

    fn theme(self) -> Theme {
        match self {
            Self::Standard => Theme::Dark,
            Self::HighContrast => Theme::Dark,
            Self::Monochrome => Theme::Oxocarbon,
        }
    }

    const fn preference_value(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::HighContrast => "high_contrast",
            Self::Monochrome => "monochrome",
        }
    }

    fn from_preference(value: &str) -> Self {
        match value {
            "high_contrast" => Self::HighContrast,
            "monochrome" => Self::Monochrome,
            _ => Self::Standard,
        }
    }
}

#[derive(Clone)]
struct SavedSearchEditor {
    id: Option<SavedSearchId>,
    name: String,
    query: String,
}

#[derive(Clone)]
struct FilterEditor {
    id: Option<FilterRuleId>,
    name: String,
    priority: String,
    enabled: bool,
    conditions: String,
    actions: String,
    explanation: Option<String>,
    preview: Option<FilterRulePreview>,
    replay: Option<FilterRuleReplay>,
    latest_application: Option<FilterRuleApplication>,
}

struct HeuristicEditor {
    id: Option<HeuristicId>,
    name: String,
    enabled: bool,
    source: text_editor::Content,
    preview: Option<HeuristicPreview>,
}

#[derive(Clone)]
struct TaskEditor {
    task_id: MailTaskId,
    message_id: MessageId,
    description: String,
}

struct ReaderTaskEditor {
    input_id: text_input::Id,
    message_id: MessageId,
    description: String,
    saving: bool,
}

#[derive(Clone)]
struct CalendarAccountEditor {
    id: Option<CalendarAccountId>,
    name: String,
    base_url: String,
    username: String,
    authentication: AccountAuthentication,
    original_credential_ref: Option<String>,
    secret: Zeroizing<String>,
}

impl CalendarAccountEditor {
    fn new() -> Self {
        Self {
            id: None,
            name: "Google Calendar".into(),
            base_url: "https://apidata.googleusercontent.com/caldav/v2/".into(),
            username: String::new(),
            authentication: AccountAuthentication::Password,
            original_credential_ref: None,
            secret: Zeroizing::new(String::new()),
        }
    }

    fn from_account(account: &CalendarAccount) -> Self {
        Self {
            id: Some(account.id),
            name: account.name.clone(),
            base_url: account.base_url.clone(),
            username: account.username.clone(),
            authentication: AccountAuthentication::Password,
            original_credential_ref: Some(account.credential_ref.clone()),
            secret: Zeroizing::new(String::new()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CalendarAccountField {
    Name,
    BaseUrl,
    Username,
    Secret,
}

#[derive(Clone)]
struct CalendarEventEditor {
    id: Option<CalendarEventId>,
    calendar_id: CalendarId,
    uid: Option<String>,
    summary: String,
    description: String,
    location: String,
    starts_at: String,
    ends_at: String,
    attendees: String,
    status: String,
    source_message_id: Option<MessageId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CalendarEventField {
    Summary,
    Description,
    Location,
    StartsAt,
    EndsAt,
    Attendees,
    Status,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OpenPgpEditorMode {
    GenerateSoftware,
    ImportSoftware,
    RegisterGnuPg,
    RegisterYubiKey,
}

impl OpenPgpEditorMode {
    const fn label(self) -> &'static str {
        match self {
            Self::GenerateSoftware => "Generate software key",
            Self::ImportSoftware => "Import secret key",
            Self::RegisterGnuPg => "Use GnuPG key",
            Self::RegisterYubiKey => "Use YubiKey",
        }
    }

    const fn next(self) -> Self {
        match self {
            Self::GenerateSoftware => Self::ImportSoftware,
            Self::ImportSoftware => Self::RegisterGnuPg,
            Self::RegisterGnuPg => Self::RegisterYubiKey,
            Self::RegisterYubiKey => Self::GenerateSoftware,
        }
    }

    const fn submit_label(self) -> &'static str {
        match self {
            Self::GenerateSoftware => "Generate key",
            Self::ImportSoftware => "Import key",
            Self::RegisterGnuPg => "Register GnuPG key",
            Self::RegisterYubiKey => "Register YubiKey",
        }
    }
}

#[derive(Clone)]
struct OpenPgpEditor {
    mode: OpenPgpEditorMode,
    signing_profile: OpenPgpSigningProfile,
    account_id: Option<AccountId>,
    user_id: String,
    key_path: String,
    fingerprint: String,
    card_serial: String,
    gnu_pg_home: String,
    passphrase: Zeroizing<String>,
}

impl OpenPgpEditor {
    fn primary_value_mut(&mut self, mode: OpenPgpEditorMode) -> &mut String {
        match mode {
            OpenPgpEditorMode::GenerateSoftware => &mut self.user_id,
            OpenPgpEditorMode::ImportSoftware => &mut self.key_path,
            OpenPgpEditorMode::RegisterGnuPg | OpenPgpEditorMode::RegisterYubiKey => {
                &mut self.fingerprint
            }
        }
    }
}

const OPENPGP_GENERATION_INPUT_ID: &str = "openpgp-generation-input";

#[derive(Clone)]
struct StorageAccountSettings {
    account_id: AccountId,
    quota: String,
    offline: OfflineDownloadPolicy,
    retention: BodyRetentionPolicy,
    retain_starred: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StorageTransferKind {
    ExportMail,
    ImportMail,
    BackupProfile,
    RestoreProfile,
}

impl StorageTransferKind {
    const fn label(self) -> &'static str {
        match self {
            Self::ExportMail => "Export mail",
            Self::ImportMail => "Import mail",
            Self::BackupProfile => "Back up profile",
            Self::RestoreProfile => "Restore backup into a new profile",
        }
    }

    const fn next(self) -> Self {
        match self {
            Self::ExportMail => Self::ImportMail,
            Self::ImportMail => Self::BackupProfile,
            Self::BackupProfile => Self::RestoreProfile,
            Self::RestoreProfile => Self::ExportMail,
        }
    }
}

#[derive(Clone)]
struct StorageTransferEditor {
    kind: StorageTransferKind,
    format: MailExportFormat,
    source: String,
    destination: String,
}

#[derive(Clone)]
struct StorageData {
    usage: StorageUsage,
    accounts: Vec<StorageAccountSettings>,
}

#[derive(Clone)]
struct OpenPgpData {
    search: OpenPgpSearchStatus,
    providers: HashMap<AccountId, Vec<OpenPgpSecretKeyProvider>>,
}

#[derive(Clone)]
struct OrganizationData {
    searches: Vec<SavedSearch>,
    tags: Vec<UserTag>,
    filters: Vec<FilterRule>,
    heuristics: Vec<Heuristic>,
}

#[derive(Clone)]
struct Bootstrap {
    backend: Backend,
    backend_build: lizard_mail_backend::http_api::BuildIdentity,
    accounts: Vec<Account>,
    smtp_accounts: HashMap<AccountId, SmtpAccount>,
    jmap_submission_accounts: HashSet<AccountId>,
    account_states: HashMap<AccountId, ImapAccountSyncState>,
    folders: Vec<Folder>,
    contacts: Vec<Contact>,
    tasks: Vec<MailTask>,
    drafts: Vec<Draft>,
    submissions: Vec<Submission>,
    queues: HashMap<Queue, WorkflowPage>,
    appearance: AppearanceMode,
    compact_rows: bool,
    desktop_notifications: bool,
    allow_executable_attachments: bool,
    external_editor: String,
    smtp_worker: Arc<BackgroundWorker>,
    event_worker: Arc<BackgroundWorker>,
    live_events: Arc<StdMutex<VecDeque<BackendEvent>>>,
    initial_review_account: Option<AccountId>,
}

struct App {
    session: u64,
    profile: PathBuf,
    connection: Option<connection::Editor>,
    identity_management: Option<identities::Management>,
    backend: Option<Backend>,
    backend_build: Option<lizard_mail_backend::http_api::BuildIdentity>,
    screen: Screen,
    accounts: Vec<Account>,
    smtp_accounts: HashMap<AccountId, SmtpAccount>,
    jmap_submission_accounts: HashSet<AccountId>,
    account_states: HashMap<AccountId, ImapAccountSyncState>,
    account_sync_errors: HashMap<AccountId, String>,
    initial_contacts: Option<initial_setup::Review>,
    carddav: carddav::State,
    syncing_accounts: HashSet<AccountId>,
    sync_queue: VecDeque<AccountId>,
    last_auto_sync: Instant,
    account_editor: Option<AccountEditor>,
    account_saving: bool,
    account_oauth_cancel: Option<CancellationToken>,
    account_delete_pending: Option<AccountId>,
    account_delete_text: String,
    account_delete_impact: Option<AccountRemovalImpact>,
    smtp_worker: Option<Arc<BackgroundWorker>>,
    event_worker: Option<Arc<BackgroundWorker>>,
    live_events: Option<Arc<StdMutex<VecDeque<BackendEvent>>>>,
    notifications: notifications::Notifications,
    queue: Queue,
    mode: ViewMode,
    scope: ListScope,
    folders: Vec<Folder>,
    contacts: Vec<Contact>,
    tasks: Vec<MailTask>,
    drafts: Vec<Draft>,
    submissions: Vec<Submission>,
    composer: Option<Composer>,
    compose_account_candidates: Vec<AccountId>,
    compose_return_screen: Screen,
    queue_cache: HashMap<Queue, WorkflowPage>,
    workflow_revision: u64,
    search_request: u64,
    filtered_refresh_revision: Option<u64>,
    completing_threads: HashSet<ThreadId>,
    messages: Vec<MessageSummary>,
    next_cursor: Option<String>,
    loading_more: bool,
    search_index_complete: bool,
    search_content_complete: bool,
    selected_messages: HashMap<MessageId, InboxClass>,
    trash_confirmation: Option<TrashConfirmation>,
    bulk_selection_request: u64,
    bulk_selection_task: Option<iced::task::Handle>,
    rescuing_spam: bool,
    list_selected: usize,
    message_cursor: Option<usize>,
    people: SenderTable,
    sender_addresses: SenderTable,
    people_list_request: u64,
    address_list_request: u64,
    loading_addresses: bool,
    tabs: Vec<ReaderTab>,
    active_tab: Option<MessageId>,
    reader_controls_collapsed: bool,
    reader_task_editor: Option<ReaderTaskEditor>,
    loaded: HashMap<MessageId, LoadedMail>,
    rendered: HashMap<MessageId, RenderedMail>,
    toolbar_request: u64,
    remote_request: u64,
    restricted_overrides: HashSet<MessageId>,
    raw_message: Option<RawMessageView>,
    export_in_progress: bool,
    move_picker: Option<message_move::Picker>,
    move_request: u64,
    tag_message_id: Option<MessageId>,
    tags: Vec<UserTag>,
    message_tags: HashSet<TagId>,
    tag_name: String,
    security_message_id: Option<MessageId>,
    pending_link: Option<(MessageId, String)>,
    pending_attachment_export: Option<(MessageId, String, UninspectableArchiveWarning)>,
    waiting_editor: Option<waiting::Editor>,
    checking_waits: bool,
    folder_states: HashMap<FolderId, ImapMailboxSyncState>,
    folder_shortcuts: HashMap<u8, FolderId>,
    folder_editor: Option<FolderEditor>,
    folder_delete_pending: Option<FolderId>,
    folder_delete_text: String,
    folder_delete_impact: Option<FolderDeletionImpact>,
    folder_delete_disposition: Option<FolderDeleteDisposition>,
    contact_relationships: HashMap<ContactId, ContactRelationship>,
    contact_editor: Option<ContactEditor>,
    contact_history: Vec<ContactAddressHistoryEntry>,
    contact_history_id: Option<ContactId>,
    contact_keys: Option<ContactKeyView>,
    contact_merge_source: Option<ContactId>,
    contact_transfer: Option<ContactTransferEditor>,
    contact_group_id: Option<ContactId>,
    contact_delete_pending: Option<ContactId>,
    contact_delete_text: String,
    meta_contacts: Vec<MetaContact>,
    meta_editor: Option<MetaContactEditor>,
    meta_members_id: Option<MetaContactId>,
    mailing_list_suggestions: Vec<MailingListSuggestion>,
    saved_searches: Vec<SavedSearch>,
    filter_rules: Vec<FilterRule>,
    heuristics: Vec<Heuristic>,
    saved_search_editor: Option<SavedSearchEditor>,
    filter_editor: Option<FilterEditor>,
    heuristic_editor: Option<HeuristicEditor>,
    tag_editor: Option<(Option<TagId>, Option<AccountId>, String)>,
    task_editor: Option<TaskEditor>,
    calendar_accounts: Vec<CalendarAccount>,
    calendars: Vec<CalendarCollection>,
    calendar_events: Vec<CalendarEvent>,
    calendar_event_cursor: Option<String>,
    active_calendar_id: Option<CalendarId>,
    calendar_account_editor: Option<CalendarAccountEditor>,
    calendar_event_editor: Option<CalendarEventEditor>,
    calendar_delete_pending: Option<CalendarAccountId>,
    calendar_event_delete_pending: Option<CalendarEventId>,
    caldav_config: CalDavEngineConfig,
    caldav_in_process_test_adapter: bool,
    openpgp_search: OpenPgpSearchStatus,
    openpgp_providers: HashMap<AccountId, Vec<OpenPgpSecretKeyProvider>>,
    openpgp_editor: OpenPgpEditor,
    key_export: Option<KeyExport>,
    openpgp_pending_mode: Option<OpenPgpEditorMode>,
    openpgp_generation_input: Zeroizing<String>,
    draft_security: Option<OpenPgpDraftSecurity>,
    storage_usage: Option<StorageUsage>,
    storage_accounts: Vec<StorageAccountSettings>,
    integrity_audit: Option<IntegrityAuditReport>,
    storage_transfer: StorageTransferEditor,
    appearance: AppearanceMode,
    compact_rows: bool,
    allow_executable_attachments: bool,
    external_editor: String,
    search_input_id: text_input::Id,
    search_input: String,
    loading_list: bool,
    loading_reader: bool,
    reader_work: Option<ReaderWork>,
    reader_request: u64,
    checking_reader_fonts: bool,
    reader_font_warning: Option<reader_fonts::Warning>,
    reader_viewport: ReaderViewport,
    loading_people: bool,
    status: String,
}

impl App {
    fn new(profile: PathBuf) -> (Self, Task<UiMessage>) {
        let app = Self {
            session: 0,
            profile: profile.clone(),
            connection: None,
            identity_management: None,
            backend: None,
            backend_build: None,
            screen: Screen::Mail,
            accounts: Vec::new(),
            smtp_accounts: HashMap::new(),
            jmap_submission_accounts: HashSet::new(),
            account_states: HashMap::new(),
            account_sync_errors: HashMap::new(),
            initial_contacts: None,
            carddav: carddav::State::default(),
            syncing_accounts: HashSet::new(),
            sync_queue: VecDeque::new(),
            last_auto_sync: Instant::now(),
            account_editor: None,
            account_saving: false,
            account_oauth_cancel: None,
            account_delete_pending: None,
            account_delete_text: String::new(),
            account_delete_impact: None,
            smtp_worker: None,
            event_worker: None,
            live_events: None,
            notifications: notifications::Notifications::default(),
            queue: Queue::Action,
            mode: ViewMode::Inbox,
            scope: ListScope::Queue,
            folders: Vec::new(),
            contacts: Vec::new(),
            tasks: Vec::new(),
            drafts: Vec::new(),
            submissions: Vec::new(),
            composer: None,
            compose_account_candidates: Vec::new(),
            compose_return_screen: Screen::Mail,
            queue_cache: HashMap::new(),
            workflow_revision: 0,
            search_request: 0,
            filtered_refresh_revision: None,
            completing_threads: HashSet::new(),
            messages: Vec::new(),
            next_cursor: None,
            loading_more: false,
            search_index_complete: true,
            search_content_complete: true,
            selected_messages: HashMap::new(),
            trash_confirmation: None,
            bulk_selection_request: 0,
            bulk_selection_task: None,
            rescuing_spam: false,
            list_selected: 0,
            message_cursor: None,
            people: SenderTable::default(),
            sender_addresses: SenderTable::default(),
            people_list_request: 0,
            address_list_request: 0,
            loading_addresses: false,
            tabs: Vec::new(),
            active_tab: None,
            reader_controls_collapsed: false,
            reader_task_editor: None,
            loaded: HashMap::new(),
            rendered: HashMap::new(),
            toolbar_request: 0,
            remote_request: 0,
            restricted_overrides: HashSet::new(),
            raw_message: None,
            export_in_progress: false,
            move_picker: None,
            move_request: 0,
            tag_message_id: None,
            tags: Vec::new(),
            message_tags: HashSet::new(),
            tag_name: String::new(),
            security_message_id: None,
            pending_link: None,
            pending_attachment_export: None,
            waiting_editor: None,
            checking_waits: false,
            folder_states: HashMap::new(),
            folder_shortcuts: HashMap::new(),
            folder_editor: None,
            folder_delete_pending: None,
            folder_delete_text: String::new(),
            folder_delete_impact: None,
            folder_delete_disposition: None,
            contact_relationships: HashMap::new(),
            contact_editor: None,
            contact_history: Vec::new(),
            contact_history_id: None,
            contact_keys: None,
            contact_merge_source: None,
            contact_transfer: None,
            contact_group_id: None,
            contact_delete_pending: None,
            contact_delete_text: String::new(),
            meta_contacts: Vec::new(),
            meta_editor: None,
            meta_members_id: None,
            mailing_list_suggestions: Vec::new(),
            saved_searches: Vec::new(),
            filter_rules: Vec::new(),
            heuristics: Vec::new(),
            saved_search_editor: None,
            filter_editor: None,
            heuristic_editor: None,
            tag_editor: None,
            task_editor: None,
            calendar_accounts: Vec::new(),
            calendars: Vec::new(),
            calendar_events: Vec::new(),
            calendar_event_cursor: None,
            active_calendar_id: None,
            calendar_account_editor: None,
            calendar_event_editor: None,
            calendar_delete_pending: None,
            calendar_event_delete_pending: None,
            caldav_config: CalDavEngineConfig::default(),
            caldav_in_process_test_adapter: false,
            openpgp_search: OpenPgpSearchStatus::default(),
            openpgp_providers: HashMap::new(),
            openpgp_editor: OpenPgpEditor {
                mode: OpenPgpEditorMode::GenerateSoftware,
                signing_profile: OpenPgpSigningProfile::default(),
                account_id: None,
                user_id: String::new(),
                key_path: String::new(),
                fingerprint: String::new(),
                card_serial: String::new(),
                gnu_pg_home: String::new(),
                passphrase: Zeroizing::new(String::new()),
            },
            key_export: None,
            openpgp_pending_mode: None,
            openpgp_generation_input: Zeroizing::new(String::new()),
            draft_security: None,
            storage_usage: None,
            storage_accounts: Vec::new(),
            integrity_audit: None,
            storage_transfer: StorageTransferEditor {
                kind: StorageTransferKind::ExportMail,
                format: MailExportFormat::Mbox,
                source: String::new(),
                destination: default_export_destination("lizard-mail-export.mbox")
                    .to_string_lossy()
                    .into_owned(),
            },
            appearance: AppearanceMode::Standard,
            compact_rows: false,
            allow_executable_attachments: false,
            external_editor: env::var("EDITOR").unwrap_or_default(),
            search_input_id: text_input::Id::unique(),
            search_input: String::new(),
            loading_list: true,
            loading_reader: false,
            reader_work: None,
            reader_request: 0,
            checking_reader_fonts: true,
            reader_font_warning: None,
            reader_viewport: ReaderViewport {
                width: DEFAULT_RENDER_WIDTH,
                scale: 1.0,
            },
            loading_people: false,
            status: format!("Opening {}", profile.display()),
        };
        let task = Task::batch([
            Task::perform(bootstrap(profile), UiMessage::Bootstrapped),
            check_reader_fonts(),
        ]);
        (app, task)
    }

    fn active_message(&self) -> Option<&Message> {
        self.active_tab.and_then(|id| self.loaded_message(id))
    }

    fn loaded_message(&self, id: MessageId) -> Option<&Message> {
        self.loaded.get(&id).map(|mail| &mail.message)
    }

    fn trace_reader_state(&self, event: &str) {
        trace_reader(format_args!(
            "{event} queue={:?} rows={} keyboard_row={:?} active_tab={:?} message_loaded={} loading={}",
            self.queue,
            self.messages.len(),
            self.message_cursor_id(),
            self.active_tab,
            self.active_message().is_some(),
            self.loading_reader,
        ));
    }

    fn queue_count(&self, queue: Queue) -> u64 {
        self.queue_cache
            .get(&queue)
            .map_or(0, |loaded| loaded.count)
    }

    fn contact(&self, id: ContactId) -> Option<&Contact> {
        self.contacts.iter().find(|contact| contact.id == id)
    }

    fn contact_for_address(&self, address: &str) -> Option<&Contact> {
        let identity = lizard_mail_backend::mailbox_identity(address)?;
        self.contacts.iter().find(|contact| {
            contact.addresses.iter().any(|candidate| {
                lizard_mail_backend::mailbox_identity(&candidate.address).as_deref()
                    == Some(identity.as_str())
            })
        })
    }

    fn warm_sender_contact(&self, message: &Message) -> Option<&Contact> {
        if message.summary.inbox_class != InboxClass::Warm {
            return None;
        }
        self.contact_for_address(message.summary.from_address.as_deref()?)
    }

    fn active_reader_tab(&self) -> Option<&ReaderTab> {
        let id = self.active_tab?;
        self.tabs.iter().find(|tab| tab.id == id)
    }

    fn set_active_reader(&mut self, id: Option<MessageId>) {
        if self.active_tab != id {
            self.active_tab = id;
            self.reader_controls_collapsed = false;
            self.reader_task_editor = None;
        }
    }

    fn message_cursor_id(&self) -> Option<MessageId> {
        self.message_cursor
            .and_then(|index| self.messages.get(index))
            .map(|message| message.id)
    }

    fn remember_message_position(&mut self, id: MessageId) {
        if let Some(index) = self.messages.iter().position(|message| message.id == id) {
            self.message_cursor = Some(index);
        }
    }

    fn close_reader_tab(&mut self, id: MessageId) -> Option<usize> {
        self.cancel_reader_work(id);
        self.loaded.remove(&id);
        self.rendered.remove(&id);
        self.restricted_overrides.remove(&id);
        let position = self.tabs.iter().position(|tab| tab.id == id)?;
        self.tabs.remove(position);
        Some(position)
    }

    fn cancel_reader_work(&mut self, id: MessageId) {
        if self.reader_work.as_ref().is_some_and(|work| work.id == id) {
            self.reader_work = None;
            self.loading_reader = false;
        }
    }

    fn finish_reader_work(&mut self, id: MessageId, request: u64) -> bool {
        if self
            .reader_work
            .as_ref()
            .is_some_and(|work| work.id == id && work.request == request)
        {
            self.cancel_reader_work(id);
            true
        } else {
            false
        }
    }

    fn reset_to_queue(&mut self) {
        self.search_request += 1;
        self.address_list_request += 1;
        self.loading_addresses = false;
        self.filtered_refresh_revision = None;
        self.loading_list = false;
        self.scope = ListScope::Queue;
        if let Some(loaded) = self.queue_cache.get(&self.queue) {
            self.messages.clone_from(&loaded.page.items);
            self.next_cursor.clone_from(&loaded.page.next_cursor);
        } else {
            self.messages.clear();
            self.next_cursor = None;
        }
        self.loading_more = false;
        self.search_index_complete = true;
        self.search_content_complete = true;
        self.clear_bulk_selection();
        self.list_selected = 0;
        self.message_cursor = None;
    }

    fn clear_bulk_selection(&mut self) {
        self.bulk_selection_request += 1;
        if let Some(task) = self.bulk_selection_task.take() {
            task.abort();
        }
        self.selected_messages.clear();
    }

    fn refresh_visible_bulk_selection(&mut self, items: &[MessageSummary]) {
        let visible: HashMap<_, _> = items
            .iter()
            .map(|mail| (mail.id, mail.inbox_class))
            .collect();
        for mail in &self.messages {
            if let std::collections::hash_map::Entry::Occupied(mut selected) =
                self.selected_messages.entry(mail.id)
            {
                if let Some(&class) = visible.get(&mail.id) {
                    selected.insert(class);
                } else {
                    selected.remove();
                }
            }
        }
    }

    fn has_spam_selection(&self) -> bool {
        self.selected_messages
            .values()
            .any(|class| *class == InboxClass::Spam)
    }
}

#[derive(Clone)]
enum UiMessage {
    Tick,
    Bootstrapped(Result<Bootstrap, String>),
    Connection(connection::Event),
    Identities(identities::Event),
    OpenAccounts,
    AccountNew,
    AccountEdit(AccountId),
    AccountEditorLoaded(Result<AccountEditor, String>),
    AccountCancel,
    AccountFieldChanged(AccountField, String),
    AccountFocusCounted {
        reverse: bool,
        count: iced::advanced::widget::operation::focusable::Count,
    },
    AccountTextAction(AccountField, account_text_menu::Action, (usize, usize)),
    AccountTextPasted(AccountField, (usize, usize), Option<String>),
    AccountToggleTransport,
    AccountToggleImapSecurity,
    AccountToggleSmtpSecurity,
    AccountToggleAuthentication,
    AccountSelectOAuth(OAuthProvider),
    AccountSave,
    AccountSaved(Result<AccountSaveOutput, String>),
    AccountSync(AccountId),
    SyncAllAccounts,
    AccountSynced(AccountId, Result<initial_setup::SyncOutput, String>),
    InitialContacts(initial_setup::Message),
    AccountStatesLoaded(Result<HashMap<AccountId, ImapAccountSyncState>, String>),
    FoldersReloaded(Result<Vec<Folder>, String>),
    AccountDelete(AccountId),
    AccountDeleteImpactLoaded(AccountId, Result<AccountRemovalImpact, String>),
    AccountDeleteTextChanged(String),
    AccountConfirmDelete,
    AccountForceDelete,
    AccountCancelDelete,
    AccountDeleted(AccountId, Result<(), String>),
    ReturnToMail,
    Keyboard(keyboard::Event),
    SelectQueue(Queue),
    SelectMode(ViewMode),
    QueueLoaded(u64, Queue, usize, Result<WorkflowPage, String>),
    PeopleLoaded(u64, Queue, Result<Vec<ContactMessageGroup>, String>),
    AddressesLoaded(u64, Queue, Result<Vec<AddressMessageGroup>, String>),
    SortSenders(sender_table::Column),
    OpenPerson(ContactId),
    OpenSenderAddress(String),
    AddressMessagesLoaded(u64, Queue, String, usize, Result<PagedMessages, String>),
    PersonMessagesLoaded(
        ContactId,
        String,
        Vec<String>,
        Result<PagedMessages, String>,
    ),
    OpenFolder(FolderId),
    FolderLoaded(u64, FolderId, String, Result<PagedMessages, String>),
    SearchChanged(String),
    SearchSubmit,
    SearchLoaded(u64, u64, Queue, String, Result<PagedMessages, String>),
    FilteredListRefreshed(u64, u64, Queue, ListScope, Result<PagedMessages, String>),
    LoadMore,
    MoreLoaded(
        u64,
        Queue,
        ListScope,
        String,
        bool,
        Result<PagedMessages, String>,
    ),
    ToggleBulk(MessageId),
    BulkSelectVisible,
    BulkSelectAll,
    BulkSelectionLoaded(u64, Result<HashMap<MessageId, InboxClass>, String>),
    BulkClear,
    BulkRescue,
    BulkApply(BulkAction),
    BulkFinished(BulkAction, Result<String, String>),
    TrashPrepared(Result<TrashConfirmation, String>),
    TrashConfirm,
    TrashCancel,
    OpenMessage(MessageSummary),
    SelectTab(MessageId),
    CloseTab(MessageId),
    CloseAllTabs,
    ShowReaderControls(MessageId, bool),
    MessageLoaded(
        MessageId,
        u64,
        Result<(Box<Message>, bool, RemoteImagePreference), String>,
    ),
    ReaderToolbarLoaded(MessageId, u64, Result<reader_toolbar::Metadata, String>),
    ReviewBlueMessage(MessageId, BlueDecision),
    BlueMessageReviewed(ReaderPosition, ThreadId, BlueDecision, Result<(), String>),
    MessageRendered(MessageId, u64, bool, Result<RenderedPixels, String>),
    LoadRemoteImages(MessageId),
    RemoteImagesAuthorized(
        MessageId,
        u64,
        Result<reader_remote::AuthorizedImages, String>,
    ),
    RemoteImagesFetched(MessageId, u64, Arc<Vec<EncodedRemoteImage>>),
    AnswerRemoteImagePrompt(MessageId, Option<RemoteImagePromptAnswer>),
    RemoteImagePromptSaved(String, Result<ContactRelationship, String>),
    ReaderTextAction(MessageId, text_editor::Action),
    CopyReaderText(MessageId),
    CopyReaderSelection(String),
    CheckReaderFonts,
    ReaderFontsChecked(Option<reader_fonts::Warning>),
    TraceReaderWindow(iced::window::Id),
    RefreshReaderViewport(iced::window::Id),
    ReaderViewportChanged(ReaderViewport),
    ReadRestricted(MessageId),
    NavigateMessage(i8),
    OpenLink(MessageId, String),
    ConfirmOpenLink,
    ReaderLinkChecked {
        id: MessageId,
        destination: String,
        reviewed: Option<Vec<(FindingSeverity, String)>>,
        result: Result<Box<Message>, String>,
    },
    LinkOpened(Result<String, String>),
    OpenRawMessage(MessageId),
    RawMessageLoaded(MessageId, Result<RawMessageView, String>),
    BeginAttachmentExport(MessageId, String),
    ConfirmAttachmentExport,
    BeginRawExport(MessageId),
    Exported(Result<Option<String>, String>),
    Move(message_move::Event),
    TrashMessage(MessageId),
    ReportSpam(MessageId),
    RescueSpam(MessageId),
    ApplySpamRescue(SpamRescueTarget),
    SpamRescued(Result<Vec<MessageId>, String>),
    ReaderMutationFinished(Result<ReaderMutationResult, String>),
    OpenMessageTags(MessageId),
    MessageTagsLoaded(MessageId, Result<(Vec<UserTag>, HashSet<TagId>), String>),
    ToggleMessageTag(TagId),
    MessageTagChanged(MessageId, TagId, bool, Result<(), String>),
    TagNameChanged(String),
    CreateMessageTag,
    MessageTagCreated(MessageId, Result<UserTag, String>),
    OpenSecurityEvidence(MessageId),
    Waiting(waiting::Event),
    WaitsChecked(Result<usize, String>),
    PersonScopeRefreshed(
        u64,
        Queue,
        ListScope,
        usize,
        EmptyPersonScope,
        Result<PagedMessages, String>,
    ),
    UnpinThread(ThreadId),
    ThreadUnpinned(ThreadId, Result<(), String>),
    DoneFromTab(MessageId),
    SetWork(ThreadId, ThreadWorkStatus),
    WorkSet(
        ThreadId,
        ThreadWorkStatus,
        Option<ReaderPosition>,
        Result<String, String>,
    ),
    RouteThread(ThreadId, WarmRoute),
    RouteSet(Result<String, String>),
    StartCompose,
    ChooseComposeAccount(AccountId),
    Reply(MessageId, ReplyAudience),
    Forward(MessageId),
    ComposerOpened(ComposeMode, Result<Draft, String>),
    ComposeIdentitiesLoaded(DraftId, u32, Result<Vec<AccountIdentity>, String>),
    ComposeIdentityChanged(AccountIdentityId),
    ComposeToChanged(String),
    ComposeCcChanged(String),
    ComposeBccChanged(String),
    ComposeSubjectChanged(String),
    ComposeBodyAction(text_editor::Action),
    ComposeAttachmentPathChanged(String),
    ComposeAddAttachment,
    ComposeAttachmentPicked(DraftId, Option<PathBuf>),
    ComposeAttachmentAdded(Result<Draft, String>),
    ComposeRemoveAttachment(lizard_mail_backend::DraftAttachmentId),
    ComposeAttachmentRemoved(Result<Draft, String>),
    ComposeSave(DraftSaveIntent),
    ComposeSaved(DraftSaveIntent, Result<Draft, String>),
    ComposeBack,
    ComposeSend,
    ComposeEnqueued(Result<Submission, String>),
    DraftSecurityLoaded(DraftId, u32, Result<OpenPgpDraftSecurity, String>),
    SetDraftSecurity(OpenPgpDraftMode),
    OpenExternalEditor,
    ExternalEditorFinished(Result<String, String>),
    OpenOutgoing(OutgoingView),
    OpenSent,
    OutgoingLoaded(Screen, Result<OutgoingData, String>),
    ResumeDraft(DraftId),
    DeleteDraft(DraftId, u32),
    DraftDeleted(DraftId, Result<(), String>),
    RetrySubmission(SubmissionId),
    CancelSubmission(SubmissionId),
    SubmissionChanged(Result<Submission, String>),
    OpenFolders,
    FolderManagementLoaded(Result<FolderManagementData, String>),
    FolderNewLocal,
    FolderNewRemote(AccountId),
    FolderEdit(FolderId),
    FolderNameChanged(String),
    FolderEditCancel,
    FolderSave,
    FolderChanged(Result<String, String>),
    FolderDelete(FolderId),
    FolderDeletionImpactLoaded(FolderId, Result<FolderDeletionImpact, String>),
    FolderDeleteTextChanged(String),
    FolderDeleteDispositionChanged(FolderDeleteDisposition),
    FolderDeleteCancel,
    FolderDeleteConfirm,
    FolderToggleSubscription(FolderId),
    FolderBindShortcut(FolderId, u8),
    OpenContacts,
    CardDav(carddav::Event),
    ContactManagementLoaded(Result<ContactManagementData, String>),
    ContactManagementRefreshed(Screen, Result<ContactManagementData, String>),
    ContactNew,
    AddSenderContact(MessageId),
    ContactSimilaritiesReady(MessageId, ContactId, String, Result<lizard_mail_backend::SimilarAddresses, String>),
    EditReaderContact(MessageId),
    ReaderContactLoaded(MessageId, Result<(Contact, ContactRelationship), String>),
    ContactEdit(ContactId),
    ContactNameChanged(String),
    ContactAddressesChanged(String),
    ContactCycleKind,
    ContactToggleRoute,
    ContactToggleNotifications,
    ContactCycleRemoteContent,
    ContactEditCancel,
    ContactSave,
    ContactSaved(Result<ContactSaveOutput, String>),
    ContactDelete(ContactId),
    ContactDeleteTextChanged(String),
    ContactDeleteCancel,
    ContactDeleteConfirm,
    ContactDeleted(ContactId, Result<(), String>),
    ContactHistory(ContactId),
    ContactHistoryLoaded(ContactId, Result<Vec<ContactAddressHistoryEntry>, String>),
    ContactKeys(ContactId),
    ContactKeysLoaded(Result<ContactKeyView, String>),
    ContactKeyImportPathChanged(String),
    ContactKeyImport,
    ContactKeyImported(Result<String, String>),
    ContactKeySetState(String, OpenPgpBindingState),
    ContactKeyStateChanged(Result<String, String>),
    ExportPublicKey(String),
    PickFile(file_picker::Target),
    FilePicked(file_picker::Target, Option<PathBuf>),
    ContactMerge(ContactId),
    ContactMergeInto(ContactId),
    ContactMerged(Result<Contact, String>),
    ContactTransfer,
    ContactTransferToggle,
    ContactTransferPathChanged(String),
    ContactTransferConfirm,
    ContactTransferFinished(Result<String, String>),
    ContactGroups(ContactId),
    ContactGroupToggle(MetaContactId),
    ContactGroupChanged(Result<String, String>),
    OpenMetaContacts,
    MetaContactNew(MetaContactKind),
    MetaContactEdit(MetaContactId),
    MetaContactNameChanged(String),
    MetaContactListIdChanged(String),
    MetaContactToggleRoute,
    MetaContactToggleShowInMain,
    MetaContactSetFolder(Option<FolderId>),
    MetaContactEditCancel,
    MetaContactSave,
    MetaContactSaved(Result<MetaContact, String>),
    MetaContactDelete(MetaContactId),
    MetaContactDeleted(MetaContactId, Result<(), String>),
    MetaContactMembers(MetaContactId),
    MetaContactToggleMember(ContactId),
    MetaContactMemberChanged(Result<String, String>),
    OpenMailingListSuggestions,
    AcceptMailingListSuggestion(String),
    DismissMailingListSuggestion(String),
    MailingListSuggestionDismissed(String, Result<String, String>),
    OpenReaderTask(MessageId),
    ReaderTaskChanged(String),
    CancelReaderTask,
    SaveTask(MessageId),
    TaskSaved(Option<text_input::Id>, Result<MailTask, String>),
    TasksReloaded(Result<Vec<MailTask>, String>),
    CompleteTask(lizard_mail_backend::MailTaskId),
    TaskCompleted(Result<MailTask, String>),
    EditTask(MailTaskId),
    TaskEditChanged(String),
    TaskEditSave,
    TaskEditCancel,
    DeleteTask(MailTaskId),
    TaskDeleted(MailTaskId, Result<(), String>),
    OpenOrganization,
    OrganizationLoaded(Result<OrganizationData, String>),
    SavedSearchNew,
    SavedSearchEdit(SavedSearchId),
    SavedSearchNameChanged(String),
    SavedSearchQueryChanged(String),
    SavedSearchSave,
    SavedSearchSaved(Result<SavedSearch, String>),
    SavedSearchDelete(SavedSearchId),
    SavedSearchDeleted(SavedSearchId, Result<(), String>),
    RunSavedSearch(SavedSearchId),
    SavedSearchRun(
        u64,
        u64,
        Queue,
        SavedSearchId,
        Result<(SavedSearch, PagedMessages), String>,
    ),
    TagNew(AccountId),
    TagEdit(TagId),
    TagEditorChanged(String),
    TagEditorSave,
    TagSaved(Result<UserTag, String>),
    TagDelete(TagId),
    TagDeleted(TagId, Result<(), String>),
    FilterNew,
    FilterFromSearch,
    FilterEdit(FilterRuleId),
    FilterUndoLoaded(FilterRuleId, Result<Option<FilterRuleApplication>, String>),
    FilterNameChanged(String),
    FilterPriorityChanged(String),
    FilterConditionsChanged(String),
    FilterActionsChanged(String),
    FilterToggleEnabled,
    FilterPreview,
    FilterPreviewed(String, Result<FilterRulePreview, String>),
    FilterSave,
    FilterSaved(Result<FilterRule, String>),
    FilterReplay(FilterRuleId),
    FilterReplayed(FilterRuleId, Result<FilterRuleReplay, String>),
    FilterUndo(FilterRuleId, u32, MessageId),
    FilterUndone(FilterRuleId, Result<String, String>),
    FilterDelete(FilterRuleId),
    FilterDeleted(FilterRuleId, Result<(), String>),
    HeuristicNew,
    HeuristicEdit(HeuristicId),
    HeuristicNameChanged(String),
    HeuristicSourceAction(text_editor::Action),
    HeuristicToggleEnabled,
    HeuristicPreview,
    HeuristicPreviewed(Result<HeuristicPreview, String>),
    HeuristicSave,
    HeuristicSaved(Result<Heuristic, String>),
    HeuristicReevaluate,
    HeuristicReevaluated(Result<String, String>),
    HeuristicDelete(HeuristicId),
    HeuristicDeleted(HeuristicId, Result<(), String>),
    OpenCalendars,
    CalendarsLoaded(Result<(Vec<CalendarAccount>, Vec<CalendarCollection>), String>),
    CalendarAccountNew,
    CalendarAccountEdit(CalendarAccountId),
    CalendarAccountFieldChanged(CalendarAccountField, String),
    CalendarAccountToggleAuthentication,
    CalendarAccountSave,
    CalendarAccountSaved(Result<CalendarAccount, String>),
    CalendarAccountDelete(CalendarAccountId),
    CalendarAccountDeleteCancel,
    CalendarAccountDeleteConfirm,
    CalendarAccountDeleted(CalendarAccountId, Result<(), String>),
    CalendarDiscover(CalendarAccountId),
    CalendarDiscovered(Result<String, String>),
    OpenCalendar(CalendarId),
    CalendarEventsLoaded(
        CalendarId,
        Result<(Vec<CalendarEvent>, Option<String>), String>,
    ),
    CalendarEventsLoadMore,
    CalendarEventsMoreLoaded(Result<(Vec<CalendarEvent>, Option<String>), String>),
    CalendarSync(CalendarId),
    CalendarSynced(Result<String, String>),
    CalendarEventNew(CalendarId),
    CalendarEventFromMessage(MessageId),
    CalendarEventDrafted(Result<CalendarEventDraft, String>),
    CalendarEventEdit(CalendarEventId),
    CalendarEventFieldChanged(CalendarEventField, String),
    CalendarEventSave,
    CalendarEventSaved(Result<CalendarEvent, String>),
    CalendarEventDelete(CalendarEventId),
    CalendarEventDeleteCancel,
    CalendarEventDeleteConfirm,
    CalendarEventDeleted(CalendarEventId, Result<(), String>),
    OpenOpenPgp,
    OpenPgpLoaded(Result<OpenPgpData, String>),
    OpenPgpToggleSearch,
    OpenPgpSearchChanged(Result<OpenPgpSearchStatus, String>),
    OpenPgpCycleMode,
    OpenPgpSelectSigningProfile(OpenPgpSigningProfile),
    OpenPgpSelectAccount(AccountId),
    OpenPgpValueChanged(OpenPgpEditorMode, String),
    OpenPgpCardSerialChanged(String),
    OpenPgpHomeChanged(String),
    OpenPgpPassphraseChanged(String),
    OpenPgpRegister,
    OpenPgpGenerationInputChanged(String),
    OpenPgpRegistered(Result<String, String>),
    OpenPgpSetDefault(AccountId, String),
    OpenPgpRemoveProvider(AccountId, String),
    OpenSecretKeyExport(AccountId, String),
    KeyExportPassphraseChanged(String),
    KeyExportConfirmationChanged(String),
    CancelSecretKeyExport,
    ConfirmSecretKeyExport,
    OpenPgpProviderChanged(Result<String, String>),
    OpenStorage,
    StorageLoaded(Result<StorageData, String>),
    StorageQuotaChanged(AccountId, String),
    StorageCycleOffline(AccountId),
    StorageCycleRetention(AccountId),
    StorageToggleRetainStarred(AccountId),
    StorageSaveAccount(AccountId),
    StorageAccountSaved(Result<String, String>),
    StorageRunRetention(AccountId),
    StorageRetentionFinished(Result<String, String>),
    StorageAudit(bool),
    StorageAudited(Result<IntegrityAuditReport, String>),
    StorageTransferCycleKind,
    StorageTransferCycleFormat,
    StorageTransferSourceChanged(String),
    StorageTransferDestinationChanged(String),
    StorageTransferRun,
    StorageTransferFinished(Result<String, String>),
    OpenPreferences,
    AppearanceCycle,
    ToggleCompactRows,
    ToggleDesktopNotifications,
    ToggleExecutableAttachments,
    ExternalEditorChanged(String),
    SavePreferences,
    PreferencesSaved(Result<(), String>),
    OpenHelp,
    BackendEvents(Vec<BackendEvent>),
    DesktopNotificationReady(usize),
    DesktopNotificationFinished,
}

impl fmt::Debug for UiMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("UiMessage")
            .field(&std::mem::discriminant(self))
            .finish()
    }
}

fn update(app: &mut App, message: UiMessage) -> Task<UiMessage> {
    if let Some(reason) = app.permission_denial(&message) {
        app.status = reason.into();
        return Task::none();
    }
    let task = apply_update(app, message);
    if app.connection.is_some() {
        app.screen = Screen::Connection;
    }
    if app.screen != Screen::OpenPgpSettings {
        app.key_export = None;
    }
    if app.screen != Screen::CardDav {
        app.carddav.leave();
    }
    task
}

fn apply_update(app: &mut App, message: UiMessage) -> Task<UiMessage> {
    match message {
        UiMessage::Tick => {
            let mut tasks = vec![initial_setup::refresh(app)];
            // Iced does not expose a scale-factor change event. A monitor
            // change can update the scale without resizing the window.
            if app.screen == Screen::Mail && app.active_tab.is_some() {
                tasks.push(iced::window::get_latest().and_then(read_reader_viewport));
            }
            if let Some(backend) = app
                .backend
                .clone()
                .filter(|backend| !app.checking_waits && !backend.is_remote())
            {
                app.checking_waits = true;
                tasks.push(Task::perform(
                    async move {
                        backend
                            .threads()
                            .finish_due_waits()
                            .await
                            .map_err(|error| error.to_string())
                    },
                    UiMessage::WaitsChecked,
                ));
            }
            if let Some(queue) = &app.live_events {
                let events = queue
                    .lock()
                    .map(|mut queue| queue.drain(..).collect::<Vec<_>>())
                    .unwrap_or_default();
                if !events.is_empty() {
                    tasks.push(Task::done(UiMessage::BackendEvents(events)));
                }
            }
            if app.last_auto_sync.elapsed() >= Duration::from_secs(5 * 60)
                && app
                    .backend
                    .as_ref()
                    .is_some_and(|backend| !backend.is_remote())
            {
                app.last_auto_sync = Instant::now();
                let ids = app
                    .accounts
                    .iter()
                    .map(|account| account.id)
                    .collect::<Vec<_>>();
                for id in ids {
                    queue_account_sync(app, id);
                }
                tasks.push(start_next_account_sync(app));
            }
            if !app.syncing_accounts.is_empty() {
                if let Some(backend) = app.backend.clone() {
                    let accounts = app.accounts.clone();
                    tasks.push(Task::perform(
                        load_account_states(backend, accounts),
                        UiMessage::AccountStatesLoaded,
                    ));
                }
            }
            if let (Screen::Outgoing(_), Some(backend)) = (app.screen, app.backend.clone()) {
                let screen = app.screen;
                tasks.push(Task::perform(load_outgoing(backend), move |result| {
                    UiMessage::OutgoingLoaded(screen, result)
                }));
            }
            if app.composer.as_ref().is_some_and(|composer| {
                composer.dirty
                    && !composer.busy
                    && composer.last_edit.elapsed() >= Duration::from_secs(2)
            }) {
                tasks.push(begin_save_compose(app, DraftSaveIntent::Stay));
            }
            Task::batch(tasks)
        }
        UiMessage::Bootstrapped(result) => {
            app.loading_list = false;
            let mut begin_sync = false;
            let mut review = Task::none();
            match result {
                Ok(data) => {
                    app.accounts = data.accounts;
                    app.smtp_accounts = data.smtp_accounts;
                    app.jmap_submission_accounts = data.jmap_submission_accounts;
                    app.account_states = data.account_states;
                    app.folders = data.folders;
                    app.contacts = data.contacts;
                    app.tasks = data.tasks;
                    app.drafts = data.drafts;
                    app.submissions = data.submissions;
                    app.queue_cache = data.queues;
                    app.appearance = data.appearance;
                    app.compact_rows = data.compact_rows;
                    app.notifications.enabled = data.desktop_notifications;
                    app.allow_executable_attachments = data.allow_executable_attachments;
                    app.external_editor = data.external_editor;
                    app.smtp_worker = Some(data.smtp_worker);
                    app.event_worker = Some(data.event_worker);
                    app.live_events = Some(data.live_events);
                    app.backend_build = Some(data.backend_build);
                    app.backend = Some(data.backend);
                    app.reset_to_queue();
                    app.trace_reader_state("startup");
                    app.status =
                        if app.accounts.is_empty() && app.action(UiMessage::AccountNew).is_some() {
                            app.account_editor = Some(AccountEditor::new());
                            app.screen = Screen::AccountEdit;
                            "Connect your first mail account".into()
                        } else {
                            let ids = app
                                .accounts
                                .iter()
                                .map(|account| account.id)
                                .collect::<Vec<_>>();
                            if app
                                .backend
                                .as_ref()
                                .is_some_and(|backend| !backend.is_remote())
                            {
                                for id in ids {
                                    queue_account_sync(app, id);
                                }
                            }
                            begin_sync = true;
                            format!("Ready · {} messages need action", app.messages.len())
                        };
                    if app.backend.as_ref().is_some_and(Backend::is_remote)
                        && app.backend_build.as_ref().is_some_and(|build| {
                            build.version != env!("CARGO_PKG_VERSION")
                                || build.commit != env!("LIZARD_GIT_COMMIT")
                        })
                    {
                        app.status.push_str(
                            " · Remote backend differs from this client; see Help for versions",
                        );
                    }
                    if let Some(account) = data.initial_review_account.filter(|_| {
                        app.action(UiMessage::InitialContacts(initial_setup::Message::Open))
                            .is_some()
                    }) {
                        review = initial_setup::begin(app, account);
                    }
                }
                Err(error) => {
                    app.status = "Could not open profile".into();
                    return connection::open(app, Some(error));
                }
            }
            let directory = carddav::refresh(app, false);
            if begin_sync {
                Task::batch([review, start_next_account_sync(app), directory])
            } else {
                directory
            }
        }
        UiMessage::Connection(event) => connection::update(app, event),
        UiMessage::Identities(event) => identities::update(app, event),
        UiMessage::OpenAccounts => {
            app.screen = Screen::Accounts;
            app.account_delete_pending = None;
            Task::none()
        }
        UiMessage::AccountNew => {
            if app.account_saving {
                return Task::none();
            }
            app.account_editor = Some(AccountEditor::new());
            app.screen = Screen::AccountEdit;
            Task::none()
        }
        UiMessage::AccountEdit(id) => {
            if app.account_saving {
                return Task::none();
            }
            if app.syncing_accounts.contains(&id) || app.sync_queue.contains(&id) {
                app.status =
                    "Wait for synchronization to finish before editing this account".into();
                return Task::none();
            }
            let Some(account) = app
                .accounts
                .iter()
                .find(|account| account.id == id)
                .cloned()
            else {
                return Task::none();
            };
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            let smtp = app.smtp_accounts.get(&id).cloned();
            app.status = "Opening account settings…".into();
            Task::perform(
                load_account_editor(backend, account, smtp),
                UiMessage::AccountEditorLoaded,
            )
        }
        UiMessage::AccountEditorLoaded(result) => {
            match result {
                Ok(editor) => {
                    app.account_editor = Some(editor);
                    app.screen = Screen::AccountEdit;
                }
                Err(error) => app.status = format!("Could not open account settings: {error}"),
            }
            Task::none()
        }
        UiMessage::AccountCancel => {
            if app.account_saving {
                if let Some(cancel) = &app.account_oauth_cancel {
                    cancel.cancel();
                    app.status = "Cancelling browser sign-in…".into();
                }
                return Task::none();
            }
            app.account_editor = None;
            app.screen = if app.accounts.is_empty() {
                Screen::AccountEdit
            } else {
                Screen::Accounts
            };
            if app.accounts.is_empty() {
                app.account_editor = Some(AccountEditor::new());
                app.status = "A mail account is required to synchronize mail".into();
            }
            Task::none()
        }
        UiMessage::AccountFieldChanged(field, value) => {
            if let Some(editor) = app.account_editor.as_mut() {
                set_account_field(editor, field, value);
            }
            Task::none()
        }
        UiMessage::AccountFocusCounted { reverse, count } => {
            account_focus::focus_and_reveal(count, reverse)
        }
        UiMessage::AccountTextAction(field, action, selection) => {
            let Some(value) = app
                .account_editor
                .as_ref()
                .map(|editor| account_field_value(editor, field).to_owned())
            else {
                return Task::none();
            };
            let graphemes = value.graphemes(true).collect::<Vec<_>>();
            let start = selection.0.min(graphemes.len());
            let end = selection.1.min(graphemes.len());
            match action {
                account_text_menu::Action::Copy => {
                    iced::clipboard::write(graphemes[start..end].concat())
                }
                account_text_menu::Action::Cut => {
                    let copied = graphemes[start..end].concat();
                    let changed = format!(
                        "{}{}",
                        graphemes[..start].concat(),
                        graphemes[end..].concat()
                    );
                    if let Some(editor) = app.account_editor.as_mut() {
                        set_account_field(editor, field, changed);
                    }
                    Task::batch([
                        iced::clipboard::write(copied),
                        text_input::move_cursor_to(account_field_input_id(field), start),
                    ])
                }
                account_text_menu::Action::Paste => iced::clipboard::read()
                    .map(move |value| UiMessage::AccountTextPasted(field, (start, end), value)),
                account_text_menu::Action::SelectAll => {
                    text_input::select_all(account_field_input_id(field))
                }
            }
        }
        UiMessage::AccountTextPasted(field, selection, pasted) => {
            let Some(value) = app
                .account_editor
                .as_ref()
                .map(|editor| account_field_value(editor, field).to_owned())
            else {
                return Task::none();
            };
            let graphemes = value.graphemes(true).collect::<Vec<_>>();
            let start = selection.0.min(graphemes.len());
            let end = selection.1.min(graphemes.len());
            let pasted = pasted
                .unwrap_or_default()
                .chars()
                .filter(|character| !character.is_control())
                .collect::<String>();
            let cursor = start + pasted.graphemes(true).count();
            let changed = format!(
                "{}{}{}",
                graphemes[..start].concat(),
                pasted,
                graphemes[end..].concat()
            );
            if let Some(editor) = app.account_editor.as_mut() {
                set_account_field(editor, field, changed);
            }
            text_input::move_cursor_to(account_field_input_id(field), cursor)
        }
        UiMessage::AccountToggleImapSecurity => {
            if let Some(editor) = app.account_editor.as_mut() {
                editor.imap_security = match editor.imap_security {
                    ImapSecurity::ImplicitTls => ImapSecurity::StartTls,
                    ImapSecurity::StartTls => ImapSecurity::ImplicitTls,
                };
                editor.imap_port = match editor.imap_security {
                    ImapSecurity::ImplicitTls => "993".into(),
                    ImapSecurity::StartTls => "143".into(),
                };
            }
            Task::none()
        }
        UiMessage::AccountToggleTransport => {
            if let Some(editor) = app.account_editor.as_mut().filter(|_| !app.account_saving) {
                editor.kind = if editor.kind == AccountKind::Jmap {
                    AccountKind::Imap
                } else {
                    AccountKind::Jmap
                };
                editor.oauth_provider = None;
                editor.oauth_client_id.clear();
                editor.secret.clear();
            }
            Task::none()
        }
        UiMessage::AccountToggleSmtpSecurity => {
            if let Some(editor) = app.account_editor.as_mut() {
                editor.smtp_security = match editor.smtp_security {
                    SmtpSecurity::ImplicitTls => SmtpSecurity::StartTls,
                    SmtpSecurity::StartTls => SmtpSecurity::ImplicitTls,
                };
                editor.smtp_port = match editor.smtp_security {
                    SmtpSecurity::ImplicitTls => "465".into(),
                    SmtpSecurity::StartTls => "587".into(),
                };
            }
            Task::none()
        }
        UiMessage::AccountToggleAuthentication => {
            if let Some(editor) = app.account_editor.as_mut() {
                editor.authentication = if editor.oauth_provider.take().is_some()
                    || editor.authentication == AccountAuthentication::OAuthAccessToken
                {
                    AccountAuthentication::Password
                } else {
                    AccountAuthentication::OAuthAccessToken
                };
                editor.secret.clear();
            }
            Task::none()
        }
        UiMessage::AccountSelectOAuth(provider) => {
            if let Some(editor) = app.account_editor.as_mut() {
                if editor.oauth_provider == Some(provider) {
                    return Task::none();
                }
                let imap = provider.imap_settings(editor.username.trim().to_owned());
                let smtp = provider.smtp_settings(imap.username.clone());
                editor.imap_host = imap.host;
                editor.imap_port = imap.port.to_string();
                editor.imap_security = imap.security;
                editor.smtp_host = smtp.host;
                editor.smtp_port = smtp.port.to_string();
                editor.smtp_security = smtp.security;
                editor.oauth_provider = Some(provider);
                editor.oauth_client_id.clear();
                editor.oauth_reconnect = false;
                editor.secret.clear();
            }
            Task::none()
        }
        UiMessage::AccountSave => {
            if app.account_saving {
                return Task::none();
            }
            let (Some(backend), Some(editor)) = (app.backend.clone(), app.account_editor.clone())
            else {
                return Task::none();
            };
            if editor.account_id.is_some_and(|id| {
                app.syncing_accounts.contains(&id) || app.sync_queue.contains(&id)
            }) {
                app.status = "Wait for synchronization to finish before saving this account".into();
                return Task::none();
            }
            app.account_saving = true;
            let cancel = CancellationToken::new();
            app.status = if editor.switching_connection() {
                "Checking the new mail connection…".into()
            } else if editor.oauth_provider.is_some() {
                app.account_oauth_cancel = Some(cancel.clone());
                "Complete sign-in in your browser…".into()
            } else {
                "Saving account credentials securely…".into()
            };
            Task::perform(
                save_account(backend, editor, cancel),
                UiMessage::AccountSaved,
            )
        }
        UiMessage::AccountSaved(result) => {
            app.account_saving = false;
            app.account_oauth_cancel = None;
            match result {
                Ok(output) => {
                    let id = output.account.id;
                    app.account_sync_errors.remove(&id);
                    if output.account.kind != AccountKind::Jmap {
                        app.jmap_submission_accounts.remove(&id);
                    }
                    app.accounts.retain(|account| account.id != id);
                    app.accounts.push(output.account);
                    app.accounts
                        .sort_by(|left, right| left.name.cmp(&right.name));
                    if let Some(smtp) = output.smtp {
                        app.smtp_accounts.insert(id, smtp);
                    } else {
                        app.smtp_accounts.remove(&id);
                    }
                    app.account_editor = None;
                    app.screen = Screen::Accounts;
                    app.status = output.warning.map_or_else(
                        || "Account saved · starting synchronization".into(),
                        |warning| format!("Account saved with a warning: {warning}"),
                    );
                    queue_account_sync(app, id);
                    start_next_account_sync(app)
                }
                Err(error) => {
                    app.status = format!("Could not save account: {error}");
                    Task::none()
                }
            }
        }
        UiMessage::AccountSync(id) => {
            if app.syncing_accounts.contains(&id) || app.sync_queue.contains(&id) {
                app.status = "That account is already synchronizing".into();
                return Task::none();
            }
            queue_account_sync(app, id);
            if app.syncing_accounts.is_empty() {
                app.status = "Starting mail synchronization…".into();
            } else {
                app.status = "Synchronization queued behind the active account".into();
            }
            start_next_account_sync(app)
        }
        UiMessage::SyncAllAccounts => {
            let queued = queue_all_account_syncs(app);
            app.status = if app.accounts.is_empty() {
                "No mail accounts to synchronize".into()
            } else if queued == 0 {
                "Mail synchronization is already in progress".into()
            } else if app.syncing_accounts.is_empty() {
                format!(
                    "Starting synchronization for {} mail account{}…",
                    queued,
                    if queued == 1 { "" } else { "s" }
                )
            } else {
                format!(
                    "Queued synchronization for {} mail account{}",
                    queued,
                    if queued == 1 { "" } else { "s" }
                )
            };
            start_next_account_sync(app)
        }
        UiMessage::AccountSynced(id, result) => {
            app.syncing_accounts.remove(&id);
            let mut refresh_filtered = false;
            let mut reload = true;
            let mut review = Task::none();
            match result {
                Ok(initial_setup::SyncOutput::Regular(report)) => {
                    refresh_filtered = report.mutations.applied > 0;
                    app.account_sync_errors.remove(&id);
                    app.status = format!(
                        "Synchronization complete · {} folders · {} full messages downloaded",
                        report.folders.len(),
                        report.offline_downloaded_messages
                    )
                }
                Ok(initial_setup::SyncOutput::Jmap(report)) => {
                    if report.can_submit {
                        app.jmap_submission_accounts.insert(id);
                    } else {
                        app.jmap_submission_accounts.remove(&id);
                    }
                    refresh_filtered = report.applied_mutations + report.messages + report.removed > 0;
                    app.account_sync_errors.remove(&id);
                    app.status = format!(
                        "JMAP synchronized · {} message changes · {} bodies verified · {} pending retry",
                        report.messages + report.removed, report.downloaded, report.download_failures
                    );
                    if !report.incremental && app.accounts.len() == 1 && app.contacts.is_empty() {
                        review = initial_setup::begin(app, id);
                    }
                }
                Ok(initial_setup::SyncOutput::Import {
                    step,
                    report,
                    continuing,
                    offer_contacts,
                }) => {
                    use lizard_mail_backend::InitialImportStep;
                    app.account_sync_errors.remove(&id);
                    reload = !matches!(step, InitialImportStep::RecentHeaders { .. });
                    refresh_filtered = reload;
                    app.status = match step {
                        InitialImportStep::RecentHeaders { .. } => format!(
                            "{} recent headers downloaded · Downloading bodies",
                            report.headers
                        ),
                        InitialImportStep::RecentBodies => format!(
                            "Recent mail ready · {} full messages · {} pending retry",
                            report.bodies, report.body_failures
                        ),
                        InitialImportStep::History { .. } => format!(
                            "Older mail imported · {} full messages · {} pending retry",
                            report.bodies, report.body_failures
                        ),
                    };
                    if continuing {
                        queue_account_sync(app, id);
                    }
                    if offer_contacts {
                        review = initial_setup::begin(app, id);
                    }
                }
                Err(error) => {
                    app.status = format!("Synchronization failed: {error}");
                    app.account_sync_errors.insert(id, error);
                }
            }
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            let mut tasks = vec![
                Task::perform(
                    load_account_states(backend.clone(), app.accounts.clone()),
                    UiMessage::AccountStatesLoaded,
                ),
                Task::perform(load_folders(backend.clone()), UiMessage::FoldersReloaded),
                start_next_account_sync(app),
                review,
            ];
            if refresh_filtered {
                tasks.push(refresh_active_filtered_list(app));
            }
            if reload {
                tasks.extend(reload_workflow_pages(app, &backend));
            }
            Task::batch(tasks)
        }
        UiMessage::InitialContacts(message) => initial_setup::update(app, message),
        UiMessage::AccountStatesLoaded(result) => {
            match result {
                Ok(states) => app.account_states = states,
                Err(error) => {
                    app.status = format!("Could not read synchronization progress: {error}")
                }
            }
            Task::none()
        }
        UiMessage::FoldersReloaded(result) => {
            match result {
                Ok(folders) => app.folders = folders,
                Err(error) => app.status = format!("Could not refresh folders: {error}"),
            }
            Task::none()
        }
        UiMessage::AccountDelete(id) => {
            if app.syncing_accounts.contains(&id) || app.sync_queue.contains(&id) {
                app.status =
                    "Wait for synchronization to finish before removing this account".into();
                return Task::none();
            }
            app.account_delete_pending = Some(id);
            app.account_delete_text.clear();
            app.account_delete_impact = None;
            app.status = "Checking this account for unsent mail…".into();
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(load_account_removal_impact(backend, id), move |result| {
                UiMessage::AccountDeleteImpactLoaded(id, result)
            })
        }
        UiMessage::AccountDeleteImpactLoaded(id, result) => {
            if app.account_delete_pending != Some(id) {
                return Task::none();
            }
            match result {
                Ok(impact) => {
                    app.account_delete_impact = Some(impact);
                    app.status = if impact.has_unsent_mail() {
                        "This account has unsent mail; removal requires an explicit discard".into()
                    } else {
                        "Review the account-removal summary".into()
                    };
                }
                Err(error) => {
                    app.account_delete_pending = None;
                    app.account_delete_impact = None;
                    app.status = format!("Could not inspect account: {error}");
                }
            }
            Task::none()
        }
        UiMessage::AccountDeleteTextChanged(value) => {
            app.account_delete_text = value;
            Task::none()
        }
        UiMessage::AccountCancelDelete => {
            app.account_delete_pending = None;
            app.account_delete_text.clear();
            app.account_delete_impact = None;
            Task::none()
        }
        action @ (UiMessage::AccountConfirmDelete | UiMessage::AccountForceDelete) => {
            let force = matches!(action, UiMessage::AccountForceDelete);
            let (Some(backend), Some(id)) = (app.backend.clone(), app.account_delete_pending)
            else {
                return Task::none();
            };
            let Some(impact) = app.account_delete_impact else {
                app.status = "Wait for the unsent-mail check to finish".into();
                return Task::none();
            };
            if impact.has_unsent_mail() && !force {
                app.status = "Refusing to remove an account with unsent mail without the explicit discard action".into();
                return Task::none();
            }
            if app.syncing_accounts.contains(&id) || app.sync_queue.contains(&id) {
                app.status =
                    "Wait for synchronization to finish before removing this account".into();
                return Task::none();
            }
            let expected = app
                .accounts
                .iter()
                .find(|account| account.id == id)
                .map(|account| account.name.as_str());
            if expected != Some(app.account_delete_text.trim()) {
                app.status = "Type the account name exactly before removing it".into();
                return Task::none();
            }
            app.status = "Removing account and its stored credentials…".into();
            Task::perform(delete_account(backend, id, force), move |result| {
                UiMessage::AccountDeleted(id, result)
            })
        }
        UiMessage::AccountDeleted(id, result) => {
            match result {
                Ok(()) => {
                    app.accounts.retain(|account| account.id != id);
                    app.smtp_accounts.remove(&id);
                    app.jmap_submission_accounts.remove(&id);
                    app.account_states.remove(&id);
                    app.account_sync_errors.remove(&id);
                    app.sync_queue.retain(|candidate| *candidate != id);
                    app.account_delete_pending = None;
                    app.account_delete_text.clear();
                    app.account_delete_impact = None;
                    app.status = "Account and managed credentials removed".into();
                    if app.accounts.is_empty() {
                        app.account_editor = Some(AccountEditor::new());
                        app.screen = Screen::AccountEdit;
                    }
                }
                Err(error) => app.status = format!("Could not remove account: {error}"),
            }
            Task::none()
        }
        UiMessage::ReturnToMail => {
            app.pending_link = None;
            app.pending_attachment_export = None;
            app.move_picker = None;
            app.trash_confirmation = None;
            app.screen = Screen::Mail;
            if let Some(id) = app.active_tab {
                load_active_reader(app, id)
            } else {
                Task::none()
            }
        }
        UiMessage::Keyboard(event) => handle_keyboard(app, event),
        UiMessage::SelectQueue(queue) => {
            app.screen = Screen::Mail;
            app.queue = queue;
            app.mode = ViewMode::Inbox;
            app.reset_to_queue();
            app.trace_reader_state("queue-selected");
            app.status = queue.subtitle().into();
            Task::none()
        }
        UiMessage::SelectMode(mode) => {
            if !mode.available_in(app.queue) {
                return Task::none();
            }
            app.mode = mode;
            app.list_selected = 0;
            match mode {
                ViewMode::Inbox => {
                    app.reset_to_queue();
                    Task::none()
                }
                ViewMode::People => {
                    app.reset_to_queue();
                    app.loading_people = true;
                    refresh_people(app)
                }
                ViewMode::Addresses => {
                    app.reset_to_queue();
                    app.loading_addresses = true;
                    refresh_addresses(app)
                }
                ViewMode::Tasks => Task::none(),
            }
        }
        UiMessage::QueueLoaded(revision, queue, depth, result) => {
            if revision != app.workflow_revision {
                return Task::none();
            }
            app.loading_list = false;
            match result {
                Ok(loaded) => {
                    for summary in &loaded.page.items {
                        if let Some(mail) = app.loaded.get_mut(&summary.id) {
                            mail.message.summary.inbox_pinned_at = summary.inbox_pinned_at;
                        }
                    }
                    let visible = app.queue == queue && matches!(app.scope, ListScope::Queue);
                    // If Load more has caught up to or passed this refresh, keep its rows and cursor.
                    if let Some(cached) = app.queue_cache.get_mut(&queue).filter(|cached| {
                        cached.page.items.len() > depth || (visible && app.loading_more)
                    }) {
                        cached.count = loaded.count;
                    } else {
                        if visible {
                            let selected = app.message_cursor_id();
                            app.refresh_visible_bulk_selection(&loaded.page.items);
                            app.messages.clone_from(&loaded.page.items);
                            app.next_cursor.clone_from(&loaded.page.next_cursor);
                            preserve_message_cursor(app, selected);
                        }
                        app.queue_cache.insert(queue, loaded);
                    }
                    app.status = "Mail list refreshed".into();
                    if app.queue == queue {
                        if matches!(queue, Queue::Cold | Queue::Spam) {
                            return refresh_addresses(app);
                        }
                        if app.mode == ViewMode::People {
                            return refresh_people(app);
                        }
                    }
                }
                Err(error) => app.status = format!("Could not refresh mail: {error}"),
            }
            Task::none()
        }
        UiMessage::PeopleLoaded(request, queue, result) => {
            if app.queue != queue
                || app.mode != ViewMode::People
                || app.people_list_request != request
            {
                return Task::none();
            }
            app.loading_people = false;
            match result {
                Ok(people) => {
                    let names: HashMap<_, _> = app
                        .contacts
                        .iter()
                        .map(|contact| (contact.id, contact.display_name.as_str()))
                        .collect();
                    let rows = people
                        .into_iter()
                        .map(|person| SenderRow {
                            sender: Sender::Contact(person.contact_id),
                            name: names
                                .get(&person.contact_id)
                                .map_or(person.latest_from_address.as_str(), |name| name)
                                .to_owned(),
                            unread: person.unread_count,
                            total: person.message_count,
                            last_message: person.latest_received_at,
                        })
                        .collect();
                    app.list_selected = app.people.replace(rows, app.list_selected);
                    app.status = format!("{} known senders", app.people.rows.len());
                }
                Err(error) => app.status = format!("Could not load people: {error}"),
            }
            Task::none()
        }
        UiMessage::AddressesLoaded(request, queue, result) => {
            if app.queue != queue
                || app.mode != ViewMode::Addresses
                || app.address_list_request != request
            {
                return Task::none();
            }
            app.loading_addresses = false;
            match result {
                Ok(groups) => {
                    let rows = groups
                        .into_iter()
                        .map(|group| SenderRow {
                            name: group.from_address.clone(),
                            sender: Sender::Address(group.from_address),
                            unread: group.unread_count,
                            total: group.message_count,
                            last_message: group.latest_received_at,
                        })
                        .collect();
                    app.list_selected = app.sender_addresses.replace(rows, app.list_selected);
                    app.status = format!("{} sender addresses", app.sender_addresses.rows.len());
                }
                Err(error) => app.status = format!("Could not load sender addresses: {error}"),
            }
            Task::none()
        }
        UiMessage::SortSenders(column) => {
            let table = match app.mode {
                ViewMode::People => &mut app.people,
                ViewMode::Addresses => &mut app.sender_addresses,
                _ => return Task::none(),
            };
            app.list_selected = table.select_column(column, app.list_selected);
            Task::none()
        }
        UiMessage::OpenSenderAddress(address) => {
            if !ViewMode::Addresses.available_in(app.queue) || app.mode != ViewMode::Addresses {
                return Task::none();
            }
            app.reset_to_queue();
            app.mode = ViewMode::Inbox;
            app.scope = ListScope::Address(address);
            if let Some(id) = app.active_tab {
                app.set_active_reader(None);
                app.cancel_reader_work(id);
            }
            app.messages.clear();
            app.next_cursor = None;
            app.loading_addresses = true;
            refresh_addresses(app)
        }
        UiMessage::AddressMessagesLoaded(request, queue, address, depth, result) => {
            if app.queue != queue
                || app.address_list_request != request
                || !matches!(&app.scope, ListScope::Address(active) if active == &address)
            {
                return Task::none();
            }
            app.loading_addresses = false;
            match result {
                Ok(page) => {
                    if page.items.is_empty()
                        && (queue == Queue::Spam || app.contact_for_address(&address).is_some())
                    {
                        return Task::done(UiMessage::SelectMode(ViewMode::Addresses));
                    }
                    if app.loading_more || app.messages.len() > depth {
                        return Task::none();
                    }
                    let selected = app.message_cursor_id();
                    app.refresh_visible_bulk_selection(&page.items);
                    app.messages = page.items;
                    app.next_cursor = page.next_cursor;
                    app.loading_more = false;
                    preserve_message_cursor(app, selected);
                    app.status = format!("Mail from {address}");
                }
                Err(error) => app.status = format!("Could not load mail from {address}: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenPerson(id) => {
            let Some(contact) = app.contact(id).cloned() else {
                return Task::none();
            };
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            let addresses = contact
                .addresses
                .iter()
                .map(|address| address.address.clone())
                .collect::<Vec<_>>();
            let name = contact.display_name;
            app.loading_list = true;
            Task::perform(
                load_sender_messages(
                    backend,
                    app.queue,
                    addresses.clone(),
                    None,
                    MESSAGE_PAGE_SIZE,
                ),
                move |result| {
                    UiMessage::PersonMessagesLoaded(id, name.clone(), addresses.clone(), result)
                },
            )
        }
        UiMessage::PersonMessagesLoaded(_id, name, addresses, result) => {
            app.loading_list = false;
            match result {
                Ok(page) => {
                    app.mode = ViewMode::Inbox;
                    app.scope = ListScope::Person(name.clone(), addresses);
                    app.messages = page.items;
                    app.next_cursor = page.next_cursor;
                    app.loading_more = false;
                    app.clear_bulk_selection();
                    app.message_cursor = None;
                    app.status = format!("Mail from {name}");
                }
                Err(error) => app.status = format!("Could not load contact mail: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenFolder(id) => {
            app.screen = Screen::Mail;
            let Some(folder) = app.folders.iter().find(|folder| folder.id == id).cloned() else {
                return Task::none();
            };
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.search_request += 1;
            let request = app.search_request;
            app.filtered_refresh_revision = None;
            app.loading_list = true;
            Task::perform(
                load_folder_page(backend, id, None, MESSAGE_PAGE_SIZE),
                move |result| UiMessage::FolderLoaded(request, id, folder.name.clone(), result),
            )
        }
        UiMessage::FolderLoaded(request, id, name, result) => {
            if request != app.search_request {
                return Task::none();
            }
            app.filtered_refresh_revision = None;
            app.loading_list = false;
            match result {
                Ok(page) => {
                    app.mode = ViewMode::Inbox;
                    app.scope = ListScope::Folder(id, name.clone());
                    app.messages = page.items;
                    app.next_cursor = page.next_cursor;
                    app.loading_more = false;
                    app.clear_bulk_selection();
                    app.message_cursor = None;
                    app.status = format!("Folder · {name}");
                }
                Err(error) => app.status = format!("Could not load folder: {error}"),
            }
            Task::none()
        }
        UiMessage::SearchChanged(value) => {
            app.search_input = value;
            Task::none()
        }
        UiMessage::SearchSubmit => {
            let query = app.search_input.trim().to_owned();
            if query.is_empty() {
                app.reset_to_queue();
                app.status = "Search cleared".into();
                return Task::none();
            }
            begin_search(app, query)
        }
        UiMessage::SearchLoaded(request, revision, queue, query, result) => {
            if request != app.search_request || queue != app.queue {
                return Task::none();
            }
            if revision != app.workflow_revision {
                return begin_search(app, query);
            }
            app.filtered_refresh_revision = None;
            app.loading_list = false;
            match result {
                Ok(page) => {
                    app.mode = ViewMode::Inbox;
                    app.scope = ListScope::Search(query.clone());
                    app.messages = page.items;
                    app.next_cursor = page.next_cursor;
                    app.loading_more = false;
                    app.search_index_complete = page.index_complete;
                    app.search_content_complete = page.content_complete;
                    app.clear_bulk_selection();
                    app.message_cursor = None;
                    app.status = format!("{} results for {query}", app.messages.len());
                }
                Err(error) => app.status = format!("Search failed: {error}"),
            }
            Task::none()
        }
        UiMessage::FilteredListRefreshed(request, revision, queue, scope, result) => {
            if app.filtered_refresh_revision != Some(revision) {
                return Task::none();
            }
            app.filtered_refresh_revision = None;
            if request != app.search_request || queue != app.queue || app.scope != scope {
                return Task::none();
            }
            if scope == ListScope::Sent {
                app.loading_list = false;
            }
            match result {
                Ok(page) => {
                    let selected = app.message_cursor_id();
                    app.refresh_visible_bulk_selection(&page.items);
                    app.messages = page.items;
                    app.next_cursor = page.next_cursor;
                    app.search_index_complete = page.index_complete;
                    app.search_content_complete = page.content_complete;
                    preserve_message_cursor(app, selected);
                    if scope == ListScope::Sent {
                        app.status = "Sent mail".into();
                    }
                }
                Err(error) => app.status = format!("Message list refresh failed. {error}"),
            }
            Task::none()
        }
        UiMessage::LoadMore => request_more_messages(app, false),
        UiMessage::MoreLoaded(revision, queue, scope, cursor, open_next, result) => {
            if revision != app.workflow_revision
                || app.queue != queue
                || app.scope != scope
                || app.next_cursor.as_ref() != Some(&cursor)
                || !app.loading_more
            {
                return Task::none();
            }
            app.loading_more = false;
            match result {
                Ok(page) => {
                    let first_new = app.messages.len();
                    let existing = app
                        .messages
                        .iter()
                        .map(|message| message.id)
                        .collect::<HashSet<_>>();
                    app.messages.extend(
                        page.items
                            .into_iter()
                            .filter(|message| !existing.contains(&message.id)),
                    );
                    app.next_cursor = page.next_cursor;
                    app.search_index_complete &= page.index_complete;
                    app.search_content_complete &= page.content_complete;
                    if matches!(app.scope, ListScope::Queue) {
                        if let Some(loaded) = app.queue_cache.get_mut(&app.queue) {
                            loaded.page.items.clone_from(&app.messages);
                            loaded.page.next_cursor.clone_from(&app.next_cursor);
                        }
                    }
                    app.status = format!("Loaded {} messages", app.messages.len());
                    if open_next
                        && app.screen == Screen::Mail
                        && app.mode == ViewMode::Inbox
                        && app.active_tab.is_none()
                    {
                        if let Some(next) = app
                            .messages
                            .get(first_new)
                            .or_else(|| app.messages.last())
                            .cloned()
                        {
                            return update(app, UiMessage::OpenMessage(next));
                        }
                        if let Some(tab) = app.tabs.last() {
                            return update(app, UiMessage::SelectTab(tab.id));
                        }
                    }
                }
                Err(error) => app.status = format!("Could not load more mail: {error}"),
            }
            Task::none()
        }
        UiMessage::ToggleBulk(id) => {
            if app.bulk_selection_task.is_none() && app.selected_messages.remove(&id).is_none() {
                if let Some(mail) = app.messages.iter().find(|mail| mail.id == id) {
                    app.selected_messages.insert(id, mail.inbox_class);
                }
            }
            Task::none()
        }
        UiMessage::BulkSelectVisible => {
            app.clear_bulk_selection();
            app.selected_messages = app
                .messages
                .iter()
                .map(|mail| (mail.id, mail.inbox_class))
                .collect();
            Task::none()
        }
        UiMessage::BulkSelectAll => {
            if app.bulk_selection_task.is_some() || app.mode != ViewMode::Inbox || app.loading_list
            {
                return Task::none();
            }
            let Some(cursor) = app.next_cursor.clone() else {
                return update(app, UiMessage::BulkSelectVisible);
            };
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.clear_bulk_selection();
            let request = app.bulk_selection_request;
            let selected = app
                .messages
                .iter()
                .map(|mail| (mail.id, mail.inbox_class))
                .collect();
            let (task, handle) = Task::perform(
                collect_message_selection(backend, app.queue, app.scope.clone(), cursor, selected),
                move |result| UiMessage::BulkSelectionLoaded(request, result),
            )
            .abortable();
            app.bulk_selection_task = Some(handle);
            task
        }
        UiMessage::BulkSelectionLoaded(request, result) => {
            if request != app.bulk_selection_request {
                return Task::none();
            }
            app.bulk_selection_task = None;
            match result {
                Ok(selected) => app.selected_messages = selected,
                Err(error) => app.status = format!("Could not select all messages. {error}"),
            }
            Task::none()
        }
        UiMessage::BulkClear => {
            app.clear_bulk_selection();
            Task::none()
        }
        UiMessage::BulkRescue if app.bulk_selection_task.is_none() && app.has_spam_selection() => {
            let ids = app.selected_messages.keys().copied().collect();
            update(
                app,
                UiMessage::ApplySpamRescue(SpamRescueTarget::Messages(ids)),
            )
        }
        UiMessage::BulkRescue => Task::none(),
        UiMessage::BulkApply(action) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            let ids = app.selected_messages.keys().copied().collect::<Vec<_>>();
            if ids.is_empty() {
                app.status = "Select at least one message first".into();
                return Task::none();
            }
            if action == BulkAction::Trash {
                app.status = "Checking whether any selected messages are local-only…".into();
                return Task::perform(prepare_trash(backend, ids, true), UiMessage::TrashPrepared);
            }
            app.status = format!("Applying bulk action to {} messages…", ids.len());
            Task::perform(apply_bulk_action(backend, ids, action), move |result| {
                UiMessage::BulkFinished(action, result)
            })
        }
        UiMessage::BulkFinished(action, result) => {
            app.clear_bulk_selection();
            let search = if matches!(action, BulkAction::ReportSpam) {
                refresh_active_search(app)
            } else {
                Task::none()
            };
            Task::batch([search, finish_mutation(app, result)])
        }
        UiMessage::OpenMessage(summary) => open_reader_message(app, summary, None),
        UiMessage::SelectTab(id) => {
            if !app.tabs.iter().any(|tab| tab.id == id) {
                return Task::none();
            }
            app.set_active_reader(Some(id));
            app.remember_message_position(id);
            app.trace_reader_state("tab-selected");
            reveal_and_load_reader(app, id)
        }
        UiMessage::CloseTab(id) => {
            let was_active = app.active_tab == Some(id);
            let position = app.close_reader_tab(id);
            if was_active {
                app.remember_message_position(id);
                let active = position
                    .and_then(|index| {
                        app.tabs
                            .get(index.saturating_sub(1))
                            .or_else(|| app.tabs.last())
                    })
                    .map(|tab| tab.id);
                app.set_active_reader(active);
                if let Some(active) = app.active_tab {
                    app.remember_message_position(active);
                }
            }
            app.trace_reader_state("tab-closed");
            if was_active {
                if let Some(id) = app.active_tab {
                    return reveal_and_load_reader(app, id);
                }
                app.loading_reader = false;
                return reveal_message_cursor(app);
            }
            Task::none()
        }
        UiMessage::CloseAllTabs => {
            if let Some(id) = app.active_tab {
                app.remember_message_position(id);
            }
            app.reader_work = None;
            app.loading_reader = false;
            app.tabs.clear();
            app.set_active_reader(None);
            app.loaded.clear();
            app.rendered.clear();
            app.restricted_overrides.clear();
            app.status = "Closed all reader tabs".into();
            app.trace_reader_state("tabs-closed");
            reveal_message_cursor(app)
        }
        UiMessage::ShowReaderControls(id, show) => {
            if app.active_tab == Some(id) && (show || app.reader_task_editor.is_none()) {
                app.reader_controls_collapsed = !show;
            }
            Task::none()
        }
        UiMessage::MessageLoaded(id, request, result) => {
            if !app.finish_reader_work(id, request) {
                return Task::none();
            }
            let Some(tab) = app.tabs.iter_mut().find(|tab| tab.id == id) else {
                return Task::none();
            };
            trace_reader(format_args!(
                "message-load message={id} success={} active={}",
                result.is_ok(),
                app.active_tab == Some(id),
            ));
            match result {
                Ok((message, actionable_once, preference)) => {
                    tab.thread_id = message.summary.thread_id;
                    tab.inbox_class = message.summary.inbox_class;
                    app.status = "Opened verified local copy".into();
                    app.loaded.insert(
                        id,
                        LoadedMail {
                            links: reader_links::details(&message),
                            message: *message,
                            actionable_once,
                            fallback_text: OnceCell::new(),
                            remote: reader_remote::RemoteImages::new(preference),
                            toolbar: reader_toolbar::Metadata::default(),
                            toolbar_request: 0,
                        },
                    );
                    if app.active_tab == Some(id) {
                        Task::batch([
                            maybe_render_active(app, id),
                            refresh_reader_toolbar(app, id),
                        ])
                    } else {
                        Task::none()
                    }
                }
                Err(error) => {
                    app.status = format!("Could not open message: {error}");
                    Task::none()
                }
            }
        }
        UiMessage::ReaderToolbarLoaded(id, request, result) => {
            if let Some(mail) = app
                .loaded
                .get_mut(&id)
                .filter(|mail| mail.toolbar_request == request)
            {
                match result {
                    Ok(toolbar) => mail.toolbar = toolbar,
                    Err(error) if app.active_tab == Some(id) => {
                        app.status = format!("Could not refresh message controls. {error}");
                    }
                    Err(_) => {}
                }
            }
            Task::none()
        }
        UiMessage::ReviewBlueMessage(id, decision) => {
            let (Some(backend), Some(mail)) = (app.backend.clone(), app.loaded.get(&id)) else {
                return Task::none();
            };
            if app.active_tab != Some(id) || !mail.needs_sender_review() {
                return Task::none();
            }
            if matches!(decision, BlueDecision::TrustOnce)
                && message_is_blocked(&mail.message)
                && !app.restricted_overrides.contains(&id)
            {
                return Task::none();
            }
            let thread = mail.message.summary.thread_id;
            if matches!(decision, BlueDecision::Dismiss) {
                if !app.completing_threads.insert(thread) {
                    return Task::none();
                }
                app.cancel_reader_work(id);
            }
            let position = ReaderPosition::capture(app, id, thread);
            Task::perform(
                apply_blue_decision(backend, thread, decision),
                move |result| {
                    UiMessage::BlueMessageReviewed(position.clone(), thread, decision, result)
                },
            )
        }
        UiMessage::BlueMessageReviewed(position, thread, decision, result) => {
            if matches!(decision, BlueDecision::Dismiss) {
                app.completing_threads.remove(&thread);
            }
            let id = position.id;
            let mut render = Task::none();
            if result.is_ok() {
                match decision {
                    BlueDecision::TrustOnce => {
                        for mail in app
                            .loaded
                            .values_mut()
                            .filter(|mail| mail.message.summary.thread_id == thread)
                        {
                            mail.actionable_once = true;
                        }
                        if app.screen == Screen::Mail && app.active_tab == Some(id) {
                            app.queue = Queue::Action;
                            app.mode = ViewMode::Inbox;
                            app.reset_to_queue();
                            render = maybe_render_active(app, id);
                        }
                    }
                    BlueDecision::Dismiss => {
                        return finish_completed_conversation(
                            app,
                            thread,
                            Some(position),
                            "Moved this conversation to Done. Open it there and choose Restore to Blue.".into(),
                        );
                    }
                    BlueDecision::Restore => {
                        if app.screen == Screen::Mail && app.active_tab == Some(id) {
                            app.queue = Queue::Cold;
                            app.mode = ViewMode::Inbox;
                            app.reset_to_queue();
                        }
                    }
                }
            } else if matches!(decision, BlueDecision::Dismiss)
                && app.screen == Screen::Mail
                && app.active_tab == Some(id)
            {
                render = load_active_reader(app, id);
            }
            let refresh = finish_mutation(
                app,
                result.map(|()| match decision {
                    BlueDecision::TrustOnce => "Moved this conversation to Action once".into(),
                    BlueDecision::Dismiss => {
                        "Moved this conversation to Done. Open it there and choose Restore to Blue."
                            .into()
                    }
                    BlueDecision::Restore => "Restored this conversation to Blue".into(),
                }),
            );
            Task::batch([refresh, render])
        }
        UiMessage::MessageRendered(id, request, with_remote_images, result) => {
            if !app.finish_reader_work(id, request) {
                return Task::none();
            }
            let Some(mail) = app.loaded.get_mut(&id) else {
                return Task::none();
            };
            let expects_images = !mail.remote.render_images().is_empty();
            if mail.uses_plaintext_reader() || expects_images != with_remote_images {
                return Task::none();
            }
            match result {
                Ok(frame) => {
                    trace_reader(format_args!(
                        "render-complete message={id} size={}x{} reader_width={} raster_scale={} text_bytes={} fragments={} selection_complete={}",
                        frame.width,
                        frame.height,
                        frame.viewport.width,
                        frame.raster_scale,
                        frame.selection_text.len(),
                        frame.selection_fragments.len(),
                        frame.selection_complete,
                    ));
                    if frame.viewport != app.reader_viewport {
                        app.status =
                            "Reader resized; refreshing the HTML at native resolution…".into();
                        return if app.active_tab == Some(id) {
                            maybe_render_active(app, id)
                        } else {
                            Task::none()
                        };
                    }
                    if mail.remote.sources.is_empty() {
                        mail.remote.sources = frame.remote_image_sources;
                    }
                    if with_remote_images {
                        if let reader_remote::ImagePhase::Ready { shown, .. } =
                            &mut mail.remote.phase
                        {
                            *shown = frame.remote_images_decoded;
                        }
                        if frame.remote_images_decoded == 0 {
                            mail.remote.phase = reader_remote::ImagePhase::Failed;
                        }
                    }
                    let handle = iced::widget::image::Handle::from_rgba(
                        frame.width,
                        frame.height,
                        frame.rgba,
                    );
                    let selection_complete = frame.selection_complete;
                    let links = app.loaded.get(&id).map_or_else(Vec::new, |mail| {
                        reader_links::map_geometry(&mail.links, frame.links)
                    });
                    app.rendered.insert(
                        id,
                        RenderedMail {
                            handle,
                            viewport: frame.viewport,
                            display_size: Size::new(
                                frame.width as f32 / frame.raster_scale,
                                frame.height as f32 / frame.raster_scale,
                            ),
                            selection_text: Arc::new(frame.selection_text),
                            selection_fragments: Arc::new(frame.selection_fragments),
                            links: Arc::new(links),
                            with_remote_images,
                        },
                    );
                    app.status = if selection_complete {
                        "Rendered at the reader viewport width · drag to select text".into()
                    } else {
                        "Rendered · text selection is partial because this message exceeded its metadata budget".into()
                    };
                    return reader_remote::start(app, id, false);
                }
                Err(error) => {
                    trace_reader(format_args!(
                        "render-failed message={id} active={} reason={error}",
                        app.active_tab == Some(id),
                    ));
                    app.status = format!("HTML render failed; showing text: {error}");
                }
            }
            Task::none()
        }
        UiMessage::LoadRemoteImages(id) => reader_remote::start(app, id, true),
        UiMessage::RemoteImagesAuthorized(id, request, result) => {
            reader_remote::authorized(app, id, request, result)
        }
        UiMessage::RemoteImagesFetched(id, request, images) => {
            reader_remote::received(app, id, request, images)
        }
        UiMessage::AnswerRemoteImagePrompt(id, answer) => reader_remote::answer(app, id, answer),
        UiMessage::RemoteImagePromptSaved(sender, result) => {
            match result {
                Ok(relationship) => {
                    for mail in app.loaded.values_mut().filter(|mail| {
                        mail.message
                            .summary
                            .from_address
                            .as_deref()
                            .and_then(lizard_mail_backend::mailbox_identity)
                            .zip(lizard_mail_backend::mailbox_identity(&sender))
                            .is_some_and(|(address, sender)| address == sender)
                    }) {
                        mail.remote.preference.policy = relationship.remote_content;
                        mail.remote.prompt = None;
                    }
                    app.status = if relationship.remote_content == RemoteContentPolicy::Allow {
                        "Remote images will load automatically for this contact".into()
                    } else {
                        "Remote image prompt preference saved".into()
                    };
                    app.contact_relationships
                        .insert(relationship.contact_id, relationship);
                }
                Err(error) => {
                    app.status = format!("Could not update remote image preference: {error}")
                }
            }
            Task::none()
        }
        UiMessage::ReaderTextAction(id, action) => {
            if app.active_tab == Some(id) && !action.is_edit() {
                if let Some(content) = app
                    .loaded
                    .get_mut(&id)
                    .and_then(|mail| mail.fallback_text.get_mut())
                {
                    if matches!(action, text_editor::Action::Click(_)) {
                        trace_reader(format_args!("fallback-press message={id}"));
                    }
                    content.perform(action);
                }
            }
            Task::none()
        }
        UiMessage::CopyReaderText(id) => {
            if app.active_tab != Some(id) {
                return Task::none();
            }
            let selected = app
                .loaded
                .get(&id)
                .and_then(|mail| mail.fallback_text.get())
                .and_then(text_editor::Content::selection);
            trace_reader(format_args!(
                "fallback-copy message={id} clipboard_write_bytes={}",
                selected.as_ref().map_or(0, String::len),
            ));
            selected.map_or_else(Task::none, iced::clipboard::write)
        }
        UiMessage::CopyReaderSelection(selected) => {
            trace_reader(format_args!(
                "reader-menu-copy clipboard_write_bytes={}",
                selected.len()
            ));
            iced::clipboard::write(selected)
        }
        UiMessage::CheckReaderFonts => {
            app.checking_reader_fonts = true;
            check_reader_fonts()
        }
        UiMessage::ReaderFontsChecked(warning) => {
            app.checking_reader_fonts = false;
            let fonts_restored = app.reader_font_warning.is_some() && warning.is_none();
            app.reader_font_warning = warning;
            if fonts_restored {
                app.status = "Required reader fonts found".into();
                if let Some(id) = app.active_tab {
                    return maybe_render_active(app, id);
                }
            }
            Task::none()
        }
        UiMessage::TraceReaderWindow(id) => iced::window::run_with_handle(id, |handle| {
            use iced::window::raw_window_handle::RawWindowHandle;

            let backend = match handle.as_raw() {
                RawWindowHandle::Wayland(_) => "wayland",
                RawWindowHandle::Xlib(_) | RawWindowHandle::Xcb(_) => "x11",
                RawWindowHandle::AppKit(_) => "appkit",
                RawWindowHandle::Win32(_) => "win32",
                _ => "other",
            };
            trace_reader(format_args!("window-opened backend={backend}"));
        })
        .discard(),
        UiMessage::RefreshReaderViewport(id) => read_reader_viewport(id),
        UiMessage::ReaderViewportChanged(viewport) => {
            if app.reader_viewport == viewport {
                return Task::none();
            }
            app.reader_viewport = viewport;
            app.rendered
                .retain(|_, rendered| rendered.viewport == viewport);
            let Some(id) = app.active_tab else {
                return Task::none();
            };
            maybe_render_active(app, id)
        }
        UiMessage::ReadRestricted(id) => {
            app.restricted_overrides.insert(id);
            maybe_render_active(app, id)
        }
        UiMessage::NavigateMessage(delta) => {
            let Some(active) = app.active_tab else {
                return Task::none();
            };
            let Some(index) = app.messages.iter().position(|message| message.id == active) else {
                app.status = "This tab is not part of the current message list".into();
                return Task::none();
            };
            let target = if delta < 0 {
                index.checked_sub(delta.unsigned_abs() as usize)
            } else {
                index
                    .checked_add(delta as usize)
                    .filter(|target| *target < app.messages.len())
            };
            let Some(summary) = target.and_then(|target| app.messages.get(target)).cloned() else {
                app.status = if delta < 0 {
                    "Already at the first message in this view".into()
                } else {
                    "Already at the last message in this view".into()
                };
                return Task::none();
            };
            let position = app.close_reader_tab(active);
            open_reader_message(app, summary, position)
        }
        UiMessage::OpenLink(id, destination) if app.screen == Screen::Mail => {
            follow_reader_link(app, id, destination, false)
        }
        UiMessage::OpenLink(..) => Task::none(),
        UiMessage::ConfirmOpenLink => {
            if app.screen != Screen::LinkReview {
                return Task::none();
            }
            app.screen = Screen::Mail;
            if let Some((id, destination)) = app.pending_link.take() {
                follow_reader_link(app, id, destination, true)
            } else {
                Task::none()
            }
        }
        UiMessage::ReaderLinkChecked {
            id,
            destination,
            reviewed,
            result,
        } => finish_reader_link_check(app, id, destination, reviewed, result),
        UiMessage::LinkOpened(result) => {
            app.status = match result {
                Ok(destination) => format!(
                    "Opened {} in the default browser",
                    shorten(&destination, 100)
                ),
                Err(error) => format!("Could not open the default browser: {error}"),
            };
            Task::none()
        }
        UiMessage::OpenRawMessage(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.status = "Loading the exact RFC 5322 message…".into();
            Task::perform(load_raw_message(backend, id), move |result| {
                UiMessage::RawMessageLoaded(id, result)
            })
        }
        UiMessage::RawMessageLoaded(id, result) => {
            if app.screen != Screen::SecurityEvidence || app.security_message_id != Some(id) {
                return Task::none();
            }
            match result {
                Ok(view) => {
                    app.raw_message = Some(view);
                    app.screen = Screen::RawMessage;
                    app.status = "Showing exact message bytes as bounded plain text".into();
                }
                Err(error) => app.status = format!("Could not load raw message: {error}"),
            }
            Task::none()
        }
        UiMessage::BeginAttachmentExport(message_id, attachment_id) => {
            let Some(mail) = app.loaded.get(&message_id) else {
                return Task::none();
            };
            let Some(attachment) = mail
                .message
                .attachments
                .iter()
                .find(|item| item.id == attachment_id)
            else {
                return Task::none();
            };
            match attachment_export_decision(
                &mail.message,
                attachment,
                mail.actionable_once,
                app.allow_executable_attachments,
            ) {
                AttachmentExportDecision::Block(block) => {
                    app.status = block.message().into();
                    return Task::none();
                }
                AttachmentExportDecision::Confirm(warning) => {
                    app.pending_attachment_export = Some((message_id, attachment_id, warning));
                    app.screen = Screen::AttachmentReview;
                    return Task::none();
                }
                AttachmentExportDecision::Allow => {}
            }
            let name = safe_attachment_name(attachment);
            begin_file_export(
                app,
                ExportTarget::Attachment {
                    message_id,
                    attachment_id,
                },
                &name,
            )
        }
        UiMessage::ConfirmAttachmentExport => {
            if app.screen != Screen::AttachmentReview {
                return Task::none();
            }
            let Some((message_id, attachment_id, _)) = app.pending_attachment_export.take() else {
                return Task::none();
            };
            let Some(attachment) = app.loaded.get(&message_id).and_then(|mail| {
                mail.message
                    .attachments
                    .iter()
                    .find(|attachment| attachment.id == attachment_id)
            }) else {
                app.screen = Screen::Mail;
                app.status = "This attachment is no longer available".into();
                return Task::none();
            };
            let name = safe_attachment_name(attachment);
            app.screen = Screen::Mail;
            begin_file_export(
                app,
                ExportTarget::Attachment {
                    message_id,
                    attachment_id,
                },
                &name,
            )
        }
        UiMessage::BeginRawExport(id) => {
            begin_file_export(app, ExportTarget::RawMessage(id), &format!("{id}.eml"))
        }
        UiMessage::Exported(result) => {
            app.export_in_progress = false;
            app.status = match result {
                Ok(Some(status)) => status,
                Ok(None) => "No export destination selected".into(),
                Err(error) => format!("Export failed: {error}"),
            };
            Task::none()
        }
        UiMessage::Move(event) => message_move::update_move(app, event),
        UiMessage::TrashMessage(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            if app
                .loaded
                .get(&id)
                .is_some_and(|mail| mail.message.instances.is_empty())
            {
                app.trash_confirmation = Some(TrashConfirmation {
                    ids: vec![id],
                    local_only: 1,
                    bulk: false,
                });
                app.screen = Screen::TrashConfirm;
                return Task::none();
            }
            app.status = "Checking the message before moving it to Trash…".into();
            Task::perform(
                prepare_trash(backend, vec![id], false),
                UiMessage::TrashPrepared,
            )
        }
        UiMessage::TrashPrepared(result) => {
            let confirmation = match result {
                Ok(confirmation) => confirmation,
                Err(error) => {
                    app.status = format!("Could not inspect message ownership: {error}");
                    return Task::none();
                }
            };
            if confirmation.local_only > 0 {
                app.trash_confirmation = Some(confirmation);
                app.screen = Screen::TrashConfirm;
                return Task::none();
            }
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            if confirmation.bulk {
                let ids = confirmation.ids;
                app.status = format!("Applying Trash to {} messages…", ids.len());
                Task::perform(
                    apply_bulk_action(backend, ids, BulkAction::Trash),
                    |result| UiMessage::BulkFinished(BulkAction::Trash, result),
                )
            } else {
                let Some(id) = confirmation.ids.first().copied() else {
                    return Task::none();
                };
                app.status = "Moving server copies to Trash…".into();
                Task::perform(
                    trash_message(backend, id),
                    UiMessage::ReaderMutationFinished,
                )
            }
        }
        UiMessage::TrashConfirm => {
            let (Some(backend), Some(confirmation)) =
                (app.backend.clone(), app.trash_confirmation.take())
            else {
                return Task::none();
            };
            app.screen = Screen::Mail;
            if confirmation.bulk {
                let ids = confirmation.ids;
                Task::perform(
                    apply_bulk_action(backend, ids, BulkAction::Trash),
                    |result| UiMessage::BulkFinished(BulkAction::Trash, result),
                )
            } else {
                let Some(id) = confirmation.ids.first().copied() else {
                    return Task::none();
                };
                Task::perform(
                    trash_message(backend, id),
                    UiMessage::ReaderMutationFinished,
                )
            }
        }
        UiMessage::TrashCancel => {
            app.trash_confirmation = None;
            app.screen = Screen::Mail;
            app.status = "Trash cancelled".into();
            Task::none()
        }
        UiMessage::ReportSpam(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                classify_message(backend, id, UserClassification::Spam),
                UiMessage::ReaderMutationFinished,
            )
        }
        UiMessage::RescueSpam(id) => {
            let Some(mail) = app.loaded.get(&id) else {
                return Task::none();
            };
            if mail.message.summary.inbox_class != InboxClass::Spam || app.rescuing_spam {
                return Task::none();
            }
            update(
                app,
                UiMessage::ApplySpamRescue(SpamRescueTarget::Messages(vec![id])),
            )
        }
        UiMessage::ApplySpamRescue(target) => {
            if app.rescuing_spam {
                return Task::none();
            }
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.rescuing_spam = true;
            app.status = "Rescuing messages from Spam…".into();
            Task::perform(
                async move {
                    let messages = backend.messages();
                    match target {
                        SpamRescueTarget::Messages(ids) => messages.rescue_spam(&ids).await,
                        SpamRescueTarget::Domain(domain) => {
                            messages.rescue_spam_from_domain(&domain).await
                        }
                    }
                    .map_err(|error| error.to_string())
                },
                UiMessage::SpamRescued,
            )
        }
        UiMessage::SpamRescued(result) => {
            app.rescuing_spam = false;
            let ids = match result {
                Ok(ids) if ids.is_empty() => {
                    app.status = "No matching messages remain in Spam".into();
                    return Task::none();
                }
                Ok(ids) => ids,
                Err(error) => {
                    app.status = format!("Could not rescue messages. {error}");
                    return Task::none();
                }
            };
            app.status = if ids.len() == 1 {
                "Rescued one message from Spam".into()
            } else {
                format!("Rescued {} messages from Spam", ids.len())
            };
            app.workflow_revision += 1;
            app.address_list_request += 1;
            app.loading_more = false;
            let reader = remove_messages_from_view(app, &ids.into_iter().collect());
            let refresh = refresh_active_filtered_list(app);
            let mut tasks = vec![reader, refresh];
            tasks.extend(reload_all_queues(app));
            Task::batch(tasks)
        }
        UiMessage::ReaderMutationFinished(result) => match result {
            Ok(result) => {
                app.status = result.status;
                for account in result.accounts_to_sync {
                    queue_account_sync(app, account);
                }
                app.screen = Screen::Mail;
                let reader = remove_message_from_view(app, result.message_id);
                let search = refresh_active_search(app);
                let mut tasks = vec![reader, search, start_next_account_sync(app)];
                tasks.extend(reload_all_queues(app));
                Task::batch(tasks)
            }
            Err(error) => {
                app.status = format!("Could not change message: {error}");
                Task::none()
            }
        },
        UiMessage::OpenMessageTags(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.tag_message_id = Some(id);
            Task::perform(load_message_tags(backend, id), move |result| {
                UiMessage::MessageTagsLoaded(id, result)
            })
        }
        UiMessage::MessageTagsLoaded(id, result) => {
            if app.screen != Screen::Mail
                || app.active_tab != Some(id)
                || app.tag_message_id != Some(id)
            {
                return Task::none();
            }
            match result {
                Ok((tags, selected)) => {
                    app.tags = tags;
                    app.message_tags = selected;
                    app.tag_name.clear();
                    app.screen = Screen::MessageTags;
                }
                Err(error) => app.status = format!("Could not load tags: {error}"),
            }
            Task::none()
        }
        UiMessage::ToggleMessageTag(tag_id) => {
            let (Some(backend), Some(message_id)) = (app.backend.clone(), app.tag_message_id)
            else {
                return Task::none();
            };
            let present = !app.message_tags.contains(&tag_id);
            Task::perform(
                set_message_tag(backend, message_id, tag_id, present),
                move |result| UiMessage::MessageTagChanged(message_id, tag_id, present, result),
            )
        }
        UiMessage::MessageTagChanged(message_id, tag_id, present, result) => {
            match result {
                Ok(()) => {
                    if app.screen == Screen::MessageTags && app.tag_message_id == Some(message_id) {
                        if present {
                            app.message_tags.insert(tag_id);
                        } else {
                            app.message_tags.remove(&tag_id);
                        }
                    }
                    app.status = if present {
                        "Tag applied"
                    } else {
                        "Tag removed"
                    }
                    .into();
                    return refresh_reader_toolbar(app, message_id);
                }
                Err(error) => app.status = format!("Could not change tag: {error}"),
            }
            Task::none()
        }
        UiMessage::TagNameChanged(value) => {
            app.tag_name = value;
            Task::none()
        }
        UiMessage::CreateMessageTag => {
            let (Some(backend), Some(message_id)) = (app.backend.clone(), app.tag_message_id)
            else {
                return Task::none();
            };
            let name = app.tag_name.trim().to_owned();
            if name.is_empty() {
                app.status = "Enter a tag name first".into();
                return Task::none();
            }
            Task::perform(
                create_message_tag(backend, message_id, name),
                move |result| UiMessage::MessageTagCreated(message_id, result),
            )
        }
        UiMessage::MessageTagCreated(message_id, result) => {
            match result {
                Ok(tag) => {
                    if app.screen == Screen::MessageTags && app.tag_message_id == Some(message_id) {
                        app.message_tags.insert(tag.id);
                        app.tags.push(tag);
                        app.tags.sort_by(|left, right| left.name.cmp(&right.name));
                        app.tag_name.clear();
                    }
                    app.status = "Tag created and applied".into();
                    return refresh_reader_toolbar(app, message_id);
                }
                Err(error) => app.status = format!("Could not create tag: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenSecurityEvidence(id) => {
            app.security_message_id = Some(id);
            app.screen = Screen::SecurityEvidence;
            Task::none()
        }
        UiMessage::Waiting(event) => waiting::update(app, event),
        UiMessage::WaitsChecked(result) => {
            app.checking_waits = false;
            match result {
                Ok(count) if count > 0 => Task::batch(reload_all_queues(app)),
                Ok(_) => Task::none(),
                Err(error) => {
                    app.status = format!("Could not check waiting conversations: {error}");
                    Task::none()
                }
            }
        }
        UiMessage::PersonScopeRefreshed(revision, queue, scope, depth, empty_scope, result) => {
            if revision == app.workflow_revision && app.queue == queue && app.scope == scope {
                match result {
                    Ok(page) => {
                        if page.items.is_empty()
                            && matches!(empty_scope, EmptyPersonScope::ReturnToPeople)
                            && app.mode == ViewMode::Inbox
                            && ViewMode::People.available_in(queue)
                        {
                            return update(app, UiMessage::SelectMode(ViewMode::People));
                        }
                        if app.loading_more || app.messages.len() > depth {
                            return Task::none();
                        }
                        let selected = app.message_cursor_id();
                        app.messages = page.items;
                        app.next_cursor = page.next_cursor;
                        app.loading_more = false;
                        preserve_message_cursor(app, selected);
                    }
                    Err(error) => app.status = format!("Could not refresh contact mail: {error}"),
                }
            }
            Task::none()
        }
        UiMessage::UnpinThread(thread) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                async move {
                    backend
                        .threads()
                        .unpin(thread)
                        .await
                        .map_err(|error| error.to_string())
                },
                move |result| UiMessage::ThreadUnpinned(thread, result),
            )
        }
        UiMessage::ThreadUnpinned(thread, result) => {
            if result.is_ok() {
                for mail in app
                    .loaded
                    .values_mut()
                    .filter(|mail| mail.message.summary.thread_id == thread)
                {
                    mail.message.summary.inbox_pinned_at = None;
                }
            }
            finish_mutation(app, result.map(|()| "Unpinned conversation".into()))
        }
        UiMessage::DoneFromTab(id) => {
            let Some(tab) = app.active_reader_tab().filter(|tab| tab.id == id) else {
                return Task::none();
            };
            let thread = tab.thread_id;
            let mail = app.loaded.get(&id);
            if mail.map_or(
                tab.inbox_class == InboxClass::Cold,
                LoadedMail::needs_sender_review,
            ) {
                if app.queue == Queue::Done {
                    return Task::none();
                }
                if mail.is_some() {
                    return update(app, UiMessage::ReviewBlueMessage(id, BlueDecision::Dismiss));
                }
            }
            update(app, UiMessage::SetWork(thread, ThreadWorkStatus::Done))
        }
        UiMessage::SetWork(thread, status) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            let position = app
                .active_tab
                .map(|id| ReaderPosition::capture(app, id, thread));
            if status == ThreadWorkStatus::Done {
                let Some(id) = app
                    .active_reader_tab()
                    .filter(|tab| tab.thread_id == thread)
                    .map(|tab| tab.id)
                else {
                    return Task::none();
                };
                if !app.completing_threads.insert(thread) {
                    return Task::none();
                }
                app.cancel_reader_work(id);
            }
            app.status = "Saving conversation state…".into();
            Task::perform(set_work(backend, thread, status), move |result| {
                UiMessage::WorkSet(thread, status, position.clone(), result)
            })
        }
        UiMessage::WorkSet(thread, status, position, result) => {
            if status == ThreadWorkStatus::Done {
                app.completing_threads.remove(&thread);
                if let Ok(message) = result {
                    return finish_completed_conversation(app, thread, position, message);
                }
                let reader = position
                    .filter(|position| {
                        app.screen == Screen::Mail && app.active_tab == Some(position.id)
                    })
                    .map_or_else(Task::none, |position| load_active_reader(app, position.id));
                return Task::batch([reader, finish_mutation(app, result)]);
            }
            finish_mutation(app, result)
        }
        UiMessage::RouteThread(thread, route) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(route_thread(backend, thread, route), UiMessage::RouteSet)
        }
        UiMessage::RouteSet(result) => {
            finish_mutation_with_contact_refresh(app, result, EmptyPersonScope::ReturnToPeople)
        }

        UiMessage::StartCompose => {
            let candidates = app
                .accounts
                .iter()
                .filter(|account| matches!(account.kind, AccountKind::Imap | AccountKind::Jmap))
                .map(|account| account.id)
                .collect::<Vec<_>>();
            if candidates.is_empty() {
                app.status = "Connect a mail account before composing".into();
                if app.action(UiMessage::AccountNew).is_some() {
                    app.account_editor = Some(AccountEditor::new());
                    app.screen = Screen::AccountEdit;
                }
                return Task::none();
            }
            app.compose_return_screen = app.screen;
            if candidates.len() == 1 {
                return create_new_composer(app, candidates[0]);
            }
            app.compose_account_candidates = candidates;
            app.screen = Screen::ComposeAccount;
            Task::none()
        }
        UiMessage::ChooseComposeAccount(id) => create_new_composer(app, id),
        UiMessage::Reply(id, audience) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            if app.loaded_message(id).is_some_and(|message| {
                message_is_blocked(message) && !app.restricted_overrides.contains(&id)
            }) {
                app.status = "Read the restricted copy before choosing reply recipients".into();
                return Task::none();
            }
            let account = app
                .loaded_message(id)
                .and_then(|message| message.instances.first())
                .map(|instance| instance.account_id);
            let Some(account) = account else {
                app.status = "This local message has no account to reply through".into();
                return Task::none();
            };
            app.compose_return_screen = Screen::Mail;
            let mode = if audience == ReplyAudience::All {
                ComposeMode::ReplyAll
            } else {
                ComposeMode::Reply
            };
            Task::perform(open_reply(backend, account, id, audience), move |result| {
                UiMessage::ComposerOpened(mode, result)
            })
        }
        UiMessage::Forward(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            if app.loaded_message(id).is_some_and(|message| {
                message_is_blocked(message) && !app.restricted_overrides.contains(&id)
            }) {
                app.status = "Read the restricted copy before forwarding".into();
                return Task::none();
            }
            let Some(account) = app
                .loaded_message(id)
                .and_then(|message| message.instances.first())
                .map(|instance| instance.account_id)
            else {
                app.status = "This local message has no account to forward through".into();
                return Task::none();
            };
            app.compose_return_screen = Screen::Mail;
            Task::perform(open_forward(backend, account, id), |result| {
                UiMessage::ComposerOpened(ComposeMode::Forward, result)
            })
        }
        UiMessage::ComposerOpened(mode, result) => {
            match result {
                Ok(draft) => {
                    app.drafts.retain(|candidate| candidate.id != draft.id);
                    app.drafts.push(draft.clone());
                    return open_composer(app, draft, mode);
                }
                Err(error) => app.status = format!("Could not open composer: {error}"),
            }
            Task::none()
        }
        UiMessage::ComposeIdentitiesLoaded(id, revision, result) => {
            let Some(composer) = app
                .composer
                .as_mut()
                .filter(|composer| composer.draft.id == id && composer.draft.revision == revision)
            else {
                return Task::none();
            };
            match result {
                Ok(identities) => composer.identities = identities,
                Err(error) => app.status = format!("Could not load sending identities: {error}"),
            }
            Task::none()
        }
        UiMessage::ComposeIdentityChanged(id) => {
            let Some(composer) = app.composer.as_mut().filter(|composer| {
                app.screen == Screen::Compose
                    && !composer.busy
                    && composer.identities.iter().any(|identity| identity.id == id)
            }) else {
                return Task::none();
            };
            if composer.identity_id != Some(id) {
                composer.identity_id = Some(id);
                composer.dirty = true;
                composer.last_edit = Instant::now();
                app.draft_security = None;
            }
            Task::none()
        }
        UiMessage::ComposeToChanged(value) => {
            app.carddav.recipient = Some(0);
            update_composer_text(app, |composer| composer.to = value)
        }
        UiMessage::ComposeCcChanged(value) => {
            app.carddav.recipient = Some(1);
            update_composer_text(app, |composer| composer.cc = value)
        }
        UiMessage::ComposeBccChanged(value) => {
            app.carddav.recipient = Some(2);
            update_composer_text(app, |composer| composer.bcc = value)
        }
        UiMessage::ComposeSubjectChanged(value) => {
            app.carddav.recipient = None;
            update_composer_text(app, |composer| composer.subject = value)
        }
        UiMessage::ComposeBodyAction(action) => {
            app.carddav.recipient = None;
            if let Some(composer) = app.composer.as_mut() {
                composer.body.perform(action);
                composer.dirty = true;
                composer.last_edit = Instant::now();
            }
            Task::none()
        }
        UiMessage::ComposeAttachmentPathChanged(value) => {
            if let Some(composer) = app.composer.as_mut() {
                composer.attachment_path = value;
            }
            Task::none()
        }
        UiMessage::ComposeAddAttachment => {
            let Some(composer) = app.composer.as_mut().filter(|composer| !composer.busy) else {
                return Task::none();
            };
            let id = composer.draft.id;
            let path = composer.attachment_path.trim();
            if !path.is_empty() {
                let path = PathBuf::from(path);
                return begin_add_attachment(app, path);
            }
            composer.busy = true;
            Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Attach file")
                        .pick_file()
                        .await
                        .map(|file| file.path().to_owned())
                },
                move |path| UiMessage::ComposeAttachmentPicked(id, path),
            )
        }
        UiMessage::ComposeAttachmentPicked(id, path) => {
            let Some(composer) = app
                .composer
                .as_mut()
                .filter(|composer| composer.draft.id == id)
            else {
                return Task::none();
            };
            composer.busy = false;
            if app.screen == Screen::Compose {
                path.map_or_else(Task::none, |path| begin_add_attachment(app, path))
            } else {
                Task::none()
            }
        }
        UiMessage::ComposeAttachmentAdded(result) => {
            if let Some(composer) = app.composer.as_mut() {
                composer.busy = false;
                match result {
                    Ok(draft) => {
                        composer.draft = draft.clone();
                        composer.attachment_path.clear();
                        app.drafts.retain(|candidate| candidate.id != draft.id);
                        app.drafts.push(draft);
                        app.status = "Attachment added".into();
                    }
                    Err(error) => app.status = format!("Could not add attachment: {error}"),
                }
            }
            Task::none()
        }
        UiMessage::ComposeRemoveAttachment(attachment_id) => {
            let (Some(backend), Some(composer)) = (app.backend.clone(), app.composer.as_mut())
            else {
                return Task::none();
            };
            if composer.busy {
                return Task::none();
            }
            composer.busy = true;
            let id = composer.draft.id;
            let revision = composer.draft.revision;
            Task::perform(
                async move {
                    backend
                        .drafts()
                        .remove_attachment(id, revision, attachment_id)
                        .await
                        .map_err(|error| error.to_string())
                },
                UiMessage::ComposeAttachmentRemoved,
            )
        }
        UiMessage::ComposeAttachmentRemoved(result) => {
            if let Some(composer) = app.composer.as_mut() {
                composer.busy = false;
                match result {
                    Ok(draft) => {
                        composer.draft = draft.clone();
                        app.drafts.retain(|candidate| candidate.id != draft.id);
                        app.drafts.push(draft);
                        app.status = "Attachment removed".into();
                    }
                    Err(error) => app.status = format!("Could not remove attachment: {error}"),
                }
            }
            Task::none()
        }
        UiMessage::ComposeSave(intent) => begin_save_compose(app, intent),
        UiMessage::ComposeSaved(intent, result) => {
            let Some(composer) = app.composer.as_mut() else {
                return Task::none();
            };
            composer.busy = false;
            match result {
                Ok(draft) => {
                    composer.draft = draft.clone();
                    composer.identity_id = draft.content.identity_id;
                    composer.dirty = false;
                    app.drafts.retain(|candidate| candidate.id != draft.id);
                    app.drafts.push(draft);
                    match intent {
                        DraftSaveIntent::Stay => app.status = "Draft autosaved".into(),
                        DraftSaveIntent::Review => {
                            if composer.draft.content.to_addresses.is_empty()
                                && composer.draft.content.cc_addresses.is_empty()
                                && composer.draft.content.bcc_addresses.is_empty()
                            {
                                app.status = "Add at least one recipient before reviewing".into();
                            } else {
                                app.screen = Screen::ComposeReview;
                                composer.identities.clear();
                                app.status =
                                    "Review recipients and attachments before sending".into();
                            }
                        }
                        DraftSaveIntent::Close => {
                            app.composer = None;
                            app.screen = app.compose_return_screen;
                            app.status = "Draft saved".into();
                        }
                    }
                    app.draft_security = None;
                    refresh_composer_data(app, intent == DraftSaveIntent::Review)
                }
                Err(error) => {
                    app.status = format!("Could not save draft: {error}");
                    refresh_composer_data(app, true)
                }
            }
        }
        UiMessage::ComposeBack => {
            if app.screen == Screen::ComposeReview {
                app.screen = Screen::Compose;
                return Task::none();
            }
            if app.composer.as_ref().is_some_and(|composer| composer.dirty) {
                begin_save_compose(app, DraftSaveIntent::Close)
            } else {
                app.composer = None;
                app.screen = app.compose_return_screen;
                Task::none()
            }
        }
        UiMessage::ComposeSend => {
            let (Some(backend), Some(composer)) = (app.backend.clone(), app.composer.as_mut())
            else {
                return Task::none();
            };
            if composer.busy || app.screen != Screen::ComposeReview {
                return Task::none();
            }
            let id = composer.draft.id;
            let revision = composer.draft.revision;
            let security = app
                .draft_security
                .as_ref()
                .filter(|security| security.draft_id == id);
            let (Some(identity), Some(security)) = (composer.identity(), security) else {
                app.status = "Wait for the From identity and draft security before sending".into();
                return Task::none();
            };
            let review = DraftSendReview {
                identity_id: identity.id,
                identity_revision: identity.revision,
                signing_key_override: matches!(
                    security.sender_key_state,
                    OpenPgpSigningKeyState::Revoked | OpenPgpSigningKeyState::Expired
                )
                .then(|| security.sender_fingerprint.clone())
                .flatten(),
            };
            composer.busy = true;
            app.status = "Building a durable MIME snapshot…".into();
            Task::perform(
                enqueue_draft(backend, id, revision, review),
                UiMessage::ComposeEnqueued,
            )
        }
        UiMessage::ComposeEnqueued(result) => {
            if let Some(composer) = app.composer.as_mut() {
                composer.busy = false;
            }
            match result {
                Ok(submission) => {
                    app.drafts.retain(|draft| draft.id != submission.draft_id);
                    app.submissions
                        .retain(|candidate| candidate.id != submission.id);
                    app.submissions.insert(0, submission);
                    app.composer = None;
                    app.screen = app.compose_return_screen;
                    app.status = "Message queued for encrypted submission".into();
                }
                Err(error) => app.status = format!("Could not queue message: {error}"),
            }
            Task::none()
        }
        UiMessage::DraftSecurityLoaded(id, revision, result) => {
            if !app.composer.as_ref().is_some_and(|composer| {
                composer.draft.id == id
                    && composer.draft.revision == revision
                    && composer.identity_id == composer.draft.content.identity_id
            }) {
                return Task::none();
            }
            match result {
                Ok(security) => {
                    app.draft_security = Some(security);
                }
                Err(error) => {
                    app.status = format!("Could not evaluate OpenPGP draft policy: {error}")
                }
            }
            Task::none()
        }
        UiMessage::SetDraftSecurity(mode) => {
            let (Some(backend), Some(composer)) = (app.backend.clone(), app.composer.as_ref())
            else {
                return Task::none();
            };
            let id = composer.draft.id;
            let revision = composer.draft.revision;
            Task::perform(set_draft_security(backend, id, mode), move |result| {
                UiMessage::DraftSecurityLoaded(id, revision, result)
            })
        }
        UiMessage::OpenExternalEditor => {
            let (Some(composer), false) =
                (app.composer.as_ref(), app.external_editor.trim().is_empty())
            else {
                app.status = "Configure an external editor in Settings first".into();
                return Task::none();
            };
            let editor = app.external_editor.clone();
            let profile = app.profile.clone();
            let body = composer.body.text();
            app.status = "Waiting for the external editor to close…".into();
            Task::perform(
                edit_externally(profile, editor, body),
                UiMessage::ExternalEditorFinished,
            )
        }
        UiMessage::ExternalEditorFinished(result) => {
            match result {
                Ok(body) => {
                    if let Some(composer) = app.composer.as_mut() {
                        composer.body = text_editor::Content::with_text(&body);
                        composer.dirty = true;
                        composer.last_edit = Instant::now();
                    }
                    app.status = "Imported the edited draft body".into();
                }
                Err(error) => app.status = format!("External editor failed: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenOutgoing(view) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.screen = Screen::Outgoing(view);
            Task::perform(load_outgoing(backend), move |result| {
                UiMessage::OutgoingLoaded(Screen::Outgoing(view), result)
            })
        }
        UiMessage::OpenSent => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.screen = Screen::Mail;
            app.mode = ViewMode::Inbox;
            app.scope = ListScope::Sent;
            app.search_request += 1;
            app.filtered_refresh_revision = None;
            app.messages.clear();
            app.next_cursor = None;
            app.loading_more = false;
            app.message_cursor = None;
            app.clear_bulk_selection();
            app.loading_list = true;
            app.status = "Loading sent mail…".into();
            Task::batch([
                refresh_active_filtered_list(app),
                Task::perform(load_outgoing(backend), |result| {
                    UiMessage::OutgoingLoaded(Screen::Mail, result)
                }),
            ])
        }
        UiMessage::OutgoingLoaded(screen, result) => {
            if app.screen != screen || (screen == Screen::Mail && app.scope != ListScope::Sent) {
                return Task::none();
            }
            match result {
                Ok(data) => {
                    app.drafts = data.drafts;
                    app.submissions = data.submissions;
                }
                Err(error) if screen != Screen::Mail => {
                    app.status = format!("Could not load outgoing mail: {error}")
                }
                Err(_) => {}
            }
            Task::none()
        }
        UiMessage::ResumeDraft(id) => {
            let Some(draft) = app.drafts.iter().find(|draft| draft.id == id).cloned() else {
                return Task::none();
            };
            app.compose_return_screen = app.screen;
            open_composer(app, draft, ComposeMode::Resumed)
        }
        UiMessage::DeleteDraft(id, revision) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                async move {
                    backend
                        .drafts()
                        .delete(id, revision)
                        .await
                        .map_err(|error| error.to_string())
                },
                move |result| UiMessage::DraftDeleted(id, result),
            )
        }
        UiMessage::DraftDeleted(id, result) => {
            match result {
                Ok(()) => {
                    app.drafts.retain(|draft| draft.id != id);
                    app.status = "Draft deleted".into();
                }
                Err(error) => app.status = format!("Could not delete draft: {error}"),
            }
            Task::none()
        }
        UiMessage::RetrySubmission(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                async move {
                    backend
                        .outbox()
                        .retry(id)
                        .await
                        .map_err(|error| error.to_string())
                },
                UiMessage::SubmissionChanged,
            )
        }
        UiMessage::CancelSubmission(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                async move {
                    backend
                        .outbox()
                        .cancel(id)
                        .await
                        .map_err(|error| error.to_string())
                },
                UiMessage::SubmissionChanged,
            )
        }
        UiMessage::SubmissionChanged(result) => {
            match result {
                Ok(submission) => {
                    app.submissions
                        .retain(|candidate| candidate.id != submission.id);
                    app.submissions.insert(0, submission);
                    app.status = "Outbox updated".into();
                }
                Err(error) => app.status = format!("Could not update submission: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenFolders => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.status = "Loading folders and server subscriptions…".into();
            Task::perform(
                load_folder_management(backend, app.accounts.clone()),
                UiMessage::FolderManagementLoaded,
            )
        }
        UiMessage::FolderManagementLoaded(result) => {
            match result {
                Ok(data) => {
                    app.folders = data.folders;
                    app.folder_states = data.states;
                    app.folder_shortcuts = data.shortcuts;
                    app.folder_editor = None;
                    app.folder_delete_pending = None;
                    app.folder_delete_text.clear();
                    app.folder_delete_impact = None;
                    app.folder_delete_disposition = None;
                    app.screen = Screen::Folders;
                    app.status =
                        "Folders reflect the server; workflow queues remain local projections"
                            .into();
                }
                Err(error) => app.status = format!("Could not load folder management: {error}"),
            }
            Task::none()
        }
        UiMessage::FolderNewLocal => {
            app.folder_editor = Some(FolderEditor::local());
            app.screen = Screen::FolderEdit;
            Task::none()
        }
        UiMessage::FolderNewRemote(account_id) => {
            if account_sync_pending(app, account_id) {
                app.status = "Wait for that account's synchronization to finish first".into();
                return Task::none();
            }
            app.folder_editor = Some(FolderEditor::remote(account_id));
            app.screen = Screen::FolderEdit;
            Task::none()
        }
        UiMessage::FolderEdit(id) => {
            let Some(folder) = app.folders.iter().find(|folder| folder.id == id) else {
                return Task::none();
            };
            if folder
                .account_id
                .is_some_and(|id| account_sync_pending(app, id))
            {
                app.status = "Wait for that account's synchronization to finish first".into();
                return Task::none();
            }
            app.folder_editor = Some(FolderEditor::from_folder(folder));
            app.screen = Screen::FolderEdit;
            Task::none()
        }
        UiMessage::FolderNameChanged(value) => {
            if let Some(editor) = app.folder_editor.as_mut() {
                editor.name = value;
            }
            Task::none()
        }
        UiMessage::FolderEditCancel => {
            app.folder_editor = None;
            app.screen = Screen::Folders;
            Task::none()
        }
        UiMessage::FolderSave => {
            let (Some(backend), Some(editor)) = (app.backend.clone(), app.folder_editor.clone())
            else {
                return Task::none();
            };
            if editor.name.trim().is_empty() {
                app.status = "A folder needs a name".into();
                return Task::none();
            }
            if editor
                .account_id
                .is_some_and(|id| account_sync_pending(app, id))
            {
                app.status = "Wait for that account's synchronization to finish first".into();
                return Task::none();
            }
            app.status = "Saving folder…".into();
            Task::perform(save_folder(backend, editor), UiMessage::FolderChanged)
        }
        UiMessage::FolderChanged(result) => {
            match result {
                Ok(status) => app.status = status,
                Err(error) => {
                    app.status = format!("Could not change folder: {error}");
                    return Task::none();
                }
            }
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                load_folder_management(backend, app.accounts.clone()),
                UiMessage::FolderManagementLoaded,
            )
        }
        UiMessage::FolderDelete(id) => {
            let Some(folder) = app.folders.iter().find(|folder| folder.id == id) else {
                return Task::none();
            };
            if folder
                .account_id
                .is_some_and(|id| account_sync_pending(app, id))
            {
                app.status = "Wait for that account's synchronization to finish first".into();
                return Task::none();
            }
            app.folder_delete_pending = Some(id);
            app.folder_delete_text.clear();
            app.folder_delete_impact = None;
            app.folder_delete_disposition = None;
            app.status = "Counting messages owned by this folder…".into();
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(load_folder_deletion_impact(backend, id), move |result| {
                UiMessage::FolderDeletionImpactLoaded(id, result)
            })
        }
        UiMessage::FolderDeletionImpactLoaded(id, result) => {
            if app.folder_delete_pending != Some(id) {
                return Task::none();
            }
            match result {
                Ok(impact) => {
                    app.folder_delete_impact = Some(impact);
                    let folder = app.folders.iter().find(|folder| folder.id == id);
                    let jmap = folder.is_some_and(|folder| in_jmap_account(app, folder));
                    if jmap {
                        if impact.messages == 0 {
                            app.folder_delete_disposition = Some(FolderDeleteDisposition::KeepInInbox);
                            app.status = "Type the mailbox name to confirm deletion".into();
                        } else {
                            app.folder_delete_pending = None;
                            app.status = "Move the messages out of this mailbox before deleting it".into();
                        }
                        return Task::none();
                    }
                    let can_keep_in_inbox = folder.is_some_and(|folder| {
                        folder.kind == FolderKind::Local
                            || !folder
                                .remote_name
                                .as_deref()
                                .is_some_and(|name| name.eq_ignore_ascii_case("INBOX"))
                    });
                    app.folder_delete_disposition = Some(if can_keep_in_inbox {
                        FolderDeleteDisposition::KeepInInbox
                    } else if let Some(target) = folder.and_then(|source| {
                        app.folders.iter().find(|target| {
                            target.id != source.id
                                && target.kind == source.kind
                                && (source.kind == FolderKind::Local
                                    || target.account_id == source.account_id)
                        })
                    }) {
                        FolderDeleteDisposition::MoveToFolder(target.id)
                    } else {
                        FolderDeleteDisposition::DeleteUnowned
                    });
                    app.status =
                        "Choose what should happen to mail owned only by this folder".into();
                }
                Err(error) => {
                    app.folder_delete_pending = None;
                    app.status = format!("Could not inspect folder: {error}");
                }
            }
            Task::none()
        }
        UiMessage::FolderDeleteTextChanged(value) => {
            app.folder_delete_text = value;
            Task::none()
        }
        UiMessage::FolderDeleteDispositionChanged(disposition) => {
            app.folder_delete_disposition = Some(disposition);
            Task::none()
        }
        UiMessage::FolderDeleteCancel => {
            app.folder_delete_pending = None;
            app.folder_delete_text.clear();
            app.folder_delete_impact = None;
            app.folder_delete_disposition = None;
            Task::none()
        }
        UiMessage::FolderDeleteConfirm => {
            let (Some(backend), Some(id)) = (app.backend.clone(), app.folder_delete_pending) else {
                return Task::none();
            };
            let Some(folder) = app.folders.iter().find(|folder| folder.id == id) else {
                return Task::none();
            };
            if app.folder_delete_impact.is_none() {
                app.status = "Wait for the folder message count to finish".into();
                return Task::none();
            }
            let Some(disposition) = app.folder_delete_disposition else {
                app.status = "Choose what to do with messages owned by this folder".into();
                return Task::none();
            };
            if app.folder_delete_text.trim() != folder.name {
                app.status = "Type the folder name exactly before deleting it".into();
                return Task::none();
            }
            if folder
                .account_id
                .is_some_and(|id| account_sync_pending(app, id))
            {
                app.status = "Wait for that account's synchronization to finish first".into();
                return Task::none();
            }
            Task::perform(
                delete_folder(backend, folder.clone(), disposition),
                UiMessage::FolderChanged,
            )
        }
        UiMessage::FolderToggleSubscription(id) => {
            let (Some(backend), Some(folder)) = (
                app.backend.clone(),
                app.folders.iter().find(|folder| folder.id == id).cloned(),
            ) else {
                return Task::none();
            };
            let Some(account_id) = folder.account_id else {
                app.status = "Local folders do not have server subscriptions".into();
                return Task::none();
            };
            if account_sync_pending(app, account_id) {
                app.status = "Wait for that account's synchronization to finish first".into();
                return Task::none();
            }
            let subscribed = !app
                .folder_states
                .get(&id)
                .and_then(|state| state.subscribed)
                .unwrap_or(false);
            Task::perform(
                set_folder_subscription(backend, account_id, id, subscribed),
                UiMessage::FolderChanged,
            )
        }
        UiMessage::FolderBindShortcut(id, digit) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                bind_folder_shortcut(backend, id, digit),
                UiMessage::FolderChanged,
            )
        }
        UiMessage::CardDav(event) => carddav::update(app, event),
        UiMessage::OpenContacts => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.status = "Loading contacts, groups, and mailing-list suggestions…".into();
            Task::perform(
                load_contact_management(backend),
                UiMessage::ContactManagementLoaded,
            )
        }
        UiMessage::ContactManagementLoaded(result) => {
            match result {
                Ok(data) => {
                    apply_contact_management(app, data);
                    app.screen = Screen::Contacts;
                    app.contact_delete_pending = None;
                    app.contact_delete_text.clear();
                    app.status =
                        "Contacts own trusted display names and future-mail workflow".into();
                }
                Err(error) => app.status = format!("Could not load contacts: {error}"),
            }
            Task::none()
        }
        UiMessage::ContactManagementRefreshed(screen, result) => {
            match result {
                Ok(data) => {
                    apply_contact_management(app, data);
                    app.screen = screen;
                }
                Err(error) => app.status = format!("Could not refresh contacts: {error}"),
            }
            Task::none()
        }
        UiMessage::ContactNew => {
            app.contact_editor = Some(ContactEditor::new());
            app.screen = Screen::ContactEdit;
            Task::none()
        }
        UiMessage::ContactSimilaritiesReady(id, request, address, result) => {
            if app.screen == Screen::ContactEdit {
                if let Some(editor) = app.contact_editor.as_mut().filter(|e|
                    matches!(e.origin, ContactEditorOrigin::BlueSender(message) if message == id)
                        && e.relationship.contact_id == request
                        && e.sender_address.as_deref() == Some(address.as_str())) {
                    editor.comparisons = Some(result);
                }
            }
            Task::none()
        }
        UiMessage::AddSenderContact(id) => {
            let Some(mail) = app.loaded.get(&id) else {
                return Task::none();
            };
            if app.active_tab != Some(id)
                || !mail.needs_sender_review()
                || (message_is_blocked(&mail.message) && !app.restricted_overrides.contains(&id))
            {
                return Task::none();
            }
            let Some(address) = mail.message.summary.from_address.as_ref() else {
                app.status = "This message has no unambiguous From address".into();
                return Task::none();
            };
            if app.contact_for_address(address).is_some() {
                app.status = "This address is already in Contacts".into();
                return Task::none();
            }
            let mut editor = ContactEditor::new();
            editor.origin = ContactEditorOrigin::BlueSender(id);
            editor.sender_address = Some(address.clone());
            editor.addresses = address.clone();
            editor.display_name = mail
                .message
                .summary
                .from_name
                .as_deref()
                .map(safe_single_line)
                .unwrap_or_default();
            editor.relationship =
                ContactRelationship::fyi(editor.relationship.contact_id, RelationshipKind::Person);
            let compare_address = address.clone();
            app.contact_editor = Some(editor);
            app.screen = Screen::ContactEdit;
            address_review::load(app, id, compare_address)
        }
        UiMessage::EditReaderContact(id) => {
            if app.screen != Screen::Mail || app.active_tab != Some(id) {
                return Task::none();
            }
            let Some(contact_id) = app
                .loaded_message(id)
                .and_then(|message| app.warm_sender_contact(message))
                .map(|contact| contact.id)
            else {
                return Task::none();
            };
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                async move {
                    let contacts = backend.contacts();
                    tokio::try_join!(contacts.get(contact_id), contacts.relationship(contact_id))
                        .map_err(|error| error.to_string())
                },
                move |result| UiMessage::ReaderContactLoaded(id, result),
            )
        }
        UiMessage::ReaderContactLoaded(id, result) => {
            if app.screen != Screen::Mail || app.active_tab != Some(id) {
                return Task::none();
            }
            match result {
                Ok((contact, relationship)) => {
                    let mut editor = ContactEditor::from_contact(&contact, relationship);
                    editor.origin = ContactEditorOrigin::Reader;
                    app.contact_editor = Some(editor);
                    app.screen = Screen::ContactEdit;
                }
                Err(error) => app.status = format!("Could not load contact: {error}"),
            }
            Task::none()
        }
        UiMessage::ContactEdit(id) => {
            let Some(contact) = app.contacts.iter().find(|contact| contact.id == id) else {
                return Task::none();
            };
            let relationship = app
                .contact_relationships
                .get(&id)
                .cloned()
                .unwrap_or_else(|| ContactRelationship::personal(id));
            app.contact_editor = Some(ContactEditor::from_contact(contact, relationship));
            app.screen = Screen::ContactEdit;
            Task::none()
        }
        UiMessage::ContactNameChanged(value) => {
            if let Some(editor) = app.contact_editor.as_mut() {
                editor.display_name = value;
            }
            Task::none()
        }
        UiMessage::ContactAddressesChanged(value) => {
            if let Some(editor) = app.contact_editor.as_mut() {
                editor.addresses = value;
            }
            Task::none()
        }
        UiMessage::ContactCycleKind => {
            if let Some(editor) = app.contact_editor.as_mut() {
                editor.relationship.kind = next_relationship_kind(editor.relationship.kind);
            }
            Task::none()
        }
        UiMessage::ContactToggleRoute => {
            if let Some(editor) = app.contact_editor.as_mut() {
                let action = editor.relationship.warm_route != WarmRoute::Action;
                editor.relationship.warm_route = if action {
                    WarmRoute::Action
                } else {
                    WarmRoute::Fyi
                };
                editor.relationship.may_create_obligations = action;
            }
            Task::none()
        }
        UiMessage::ContactToggleNotifications => {
            if let Some(editor) = app.contact_editor.as_mut() {
                editor.relationship.notify = !editor.relationship.notify;
            }
            Task::none()
        }
        UiMessage::ContactCycleRemoteContent => {
            if let Some(editor) = app.contact_editor.as_mut() {
                editor.relationship.remote_content = match editor.relationship.remote_content {
                    RemoteContentPolicy::Ask => RemoteContentPolicy::Allow,
                    RemoteContentPolicy::Allow => RemoteContentPolicy::Block,
                    RemoteContentPolicy::Block => RemoteContentPolicy::Ask,
                };
            }
            Task::none()
        }
        UiMessage::ContactEditCancel => {
            app.screen = app
                .contact_editor
                .take()
                .map_or(Screen::Contacts, |editor| editor.origin.return_screen());
            Task::none()
        }
        UiMessage::ContactSave => {
            let (Some(backend), Some(editor)) = (app.backend.clone(), app.contact_editor.clone())
            else {
                return Task::none();
            };
            app.status = "Saving contact identity and workflow…".into();
            Task::perform(save_contact(backend, editor), UiMessage::ContactSaved)
        }
        UiMessage::ContactSaved(result) => {
            match result {
                Ok(output) => {
                    app.contacts.retain(|value| value.id != output.contact.id);
                    app.contacts.push(output.contact.clone());
                    app.contacts
                        .sort_by(|left, right| left.display_name.cmp(&right.display_name));
                    app.contact_relationships
                        .insert(output.contact.id, output.relationship);
                    let policy = app.contact_relationships[&output.contact.id].remote_content;
                    for mail in app.loaded.values_mut() {
                        let from = mail.message.summary.from_address.as_deref();
                        if output.contact.addresses.iter().any(|address| {
                            from.and_then(lizard_mail_backend::mailbox_identity)
                                .zip(lizard_mail_backend::mailbox_identity(&address.address))
                                .is_some_and(|(from, address)| from == address)
                        }) {
                            mail.remote.preference.policy = policy;
                            if policy != RemoteContentPolicy::Ask {
                                mail.remote.prompt = None;
                            }
                        }
                    }
                    app.contact_editor = None;
                    app.screen = output.origin.return_screen();
                    app.status = "Contact and future-mail workflow saved".into();
                    let mut reader = Task::none();
                    if let ContactEditorOrigin::BlueSender(id) = output.origin {
                        let saved_sender = app
                            .loaded_message(id)
                            .and_then(|message| message.summary.from_address.as_deref())
                            .is_some_and(|address| {
                                output.contact.addresses.iter().any(|candidate| {
                                    lizard_mail_backend::mailbox_identity(&candidate.address)
                                        == lizard_mail_backend::mailbox_identity(address)
                                })
                            });
                        if saved_sender {
                            reader = remove_message_from_view(app, id);
                        }
                    }
                    return reader.chain(Task::batch(reload_queues(
                        app,
                        EmptyPersonScope::ReturnToPeople,
                    )));
                }
                Err(error) => app.status = format!("Could not save contact: {error}"),
            }
            Task::none()
        }
        UiMessage::ContactDelete(id) => {
            app.contact_delete_pending = Some(id);
            app.contact_delete_text.clear();
            Task::none()
        }
        UiMessage::ContactDeleteTextChanged(value) => {
            app.contact_delete_text = value;
            Task::none()
        }
        UiMessage::ContactDeleteCancel => {
            app.contact_delete_pending = None;
            app.contact_delete_text.clear();
            Task::none()
        }
        UiMessage::ContactDeleteConfirm => {
            let (Some(backend), Some(id)) = (app.backend.clone(), app.contact_delete_pending)
            else {
                return Task::none();
            };
            let expected = app
                .contacts
                .iter()
                .find(|contact| contact.id == id)
                .map(|contact| contact.display_name.as_str());
            if expected != Some(app.contact_delete_text.trim()) {
                app.status = "Type the contact name exactly before removing it".into();
                return Task::none();
            }
            Task::perform(delete_contact(backend, id), move |result| {
                UiMessage::ContactDeleted(id, result)
            })
        }
        UiMessage::ContactDeleted(id, result) => {
            match result {
                Ok(()) => {
                    app.contacts.retain(|contact| contact.id != id);
                    app.contact_relationships.remove(&id);
                    app.contact_delete_pending = None;
                    app.contact_delete_text.clear();
                    app.status =
                        "Contact removed; messages and security evidence were retained".into();
                }
                Err(error) => app.status = format!("Could not remove contact: {error}"),
            }
            Task::none()
        }
        UiMessage::ContactHistory(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(load_contact_history(backend, id), move |result| {
                UiMessage::ContactHistoryLoaded(id, result)
            })
        }
        UiMessage::ContactHistoryLoaded(id, result) => {
            match result {
                Ok(history) => {
                    app.contact_history_id = Some(id);
                    app.contact_history = history;
                    app.screen = Screen::ContactHistory;
                }
                Err(error) => app.status = format!("Could not load contact history: {error}"),
            }
            Task::none()
        }
        UiMessage::ContactKeys(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(load_contact_keys(backend, id), UiMessage::ContactKeysLoaded)
        }
        UiMessage::ContactKeysLoaded(result) => {
            match result {
                Ok(view) => {
                    app.contact_keys = Some(view);
                    app.screen = Screen::ContactKeys;
                }
                Err(error) => app.status = format!("Could not load contact keys: {error}"),
            }
            Task::none()
        }
        UiMessage::ContactKeyImportPathChanged(value) => {
            if let Some(view) = app.contact_keys.as_mut() {
                view.import_path = value;
            }
            Task::none()
        }
        UiMessage::ContactKeyImport => {
            let (Some(backend), Some(view)) = (app.backend.clone(), app.contact_keys.clone())
            else {
                return Task::none();
            };
            Task::perform(
                import_contact_key(backend, view),
                UiMessage::ContactKeyImported,
            )
        }
        UiMessage::ContactKeyImported(result) => {
            match result {
                Ok(status) => app.status = status,
                Err(error) => {
                    app.status = format!("Could not import key: {error}");
                    return Task::none();
                }
            }
            let (Some(backend), Some(id)) = (
                app.backend.clone(),
                app.contact_keys.as_ref().map(|view| view.contact_id),
            ) else {
                return Task::none();
            };
            Task::perform(load_contact_keys(backend, id), UiMessage::ContactKeysLoaded)
        }
        UiMessage::ContactKeySetState(fingerprint, state) => {
            let (Some(backend), Some(contact_id)) = (
                app.backend.clone(),
                app.contact_keys.as_ref().map(|view| view.contact_id),
            ) else {
                return Task::none();
            };
            Task::perform(
                set_contact_key_state(backend, contact_id, fingerprint, state),
                UiMessage::ContactKeyStateChanged,
            )
        }
        UiMessage::ContactKeyStateChanged(result) => {
            match result {
                Ok(status) => app.status = status,
                Err(error) => {
                    app.status = format!("Could not change key state: {error}");
                    return Task::none();
                }
            }
            let (Some(backend), Some(id)) = (
                app.backend.clone(),
                app.contact_keys.as_ref().map(|view| view.contact_id),
            ) else {
                return Task::none();
            };
            Task::perform(load_contact_keys(backend, id), UiMessage::ContactKeysLoaded)
        }
        UiMessage::ExportPublicKey(fingerprint) => {
            let name = format!("{fingerprint}.asc");
            begin_file_export(app, ExportTarget::PublicCertificate(fingerprint), &name)
        }
        UiMessage::ContactMerge(id) => {
            app.contact_merge_source = Some(id);
            app.screen = Screen::ContactMerge;
            Task::none()
        }
        UiMessage::ContactMergeInto(target) => {
            let (Some(backend), Some(source)) = (app.backend.clone(), app.contact_merge_source)
            else {
                return Task::none();
            };
            if source == target {
                app.status = "Choose a different merge destination".into();
                return Task::none();
            }
            Task::perform(
                merge_contacts(backend, target, source),
                UiMessage::ContactMerged,
            )
        }
        UiMessage::ContactMerged(result) => match result {
            Ok(contact) => {
                let Some(backend) = app.backend.clone() else {
                    return Task::none();
                };
                app.contact_merge_source = None;
                app.status = format!("Contacts merged into {}", contact.display_name);
                Task::perform(
                    load_contact_management(backend),
                    UiMessage::ContactManagementLoaded,
                )
            }
            Err(error) => {
                app.status = format!("Could not merge contacts: {error}");
                Task::none()
            }
        },
        UiMessage::PickFile(target) => file_picker::open(app, target),
        UiMessage::FilePicked(target, path) => file_picker::apply(app, target, path),
        UiMessage::ContactTransfer => {
            app.contact_transfer = Some(ContactTransferEditor {
                path: default_export_destination("lizard-contacts.vcf")
                    .to_string_lossy()
                    .into_owned(),
                exporting: true,
            });
            app.screen = Screen::ContactTransfer;
            Task::none()
        }
        UiMessage::ContactTransferToggle => {
            if let Some(editor) = app.contact_transfer.as_mut() {
                editor.exporting = !editor.exporting;
            }
            Task::none()
        }
        UiMessage::ContactTransferPathChanged(value) => {
            if let Some(editor) = app.contact_transfer.as_mut() {
                editor.path = value;
            }
            Task::none()
        }
        UiMessage::ContactTransferConfirm => {
            let (Some(backend), Some(editor)) = (app.backend.clone(), app.contact_transfer.clone())
            else {
                return Task::none();
            };
            Task::perform(
                transfer_contacts(backend, editor),
                UiMessage::ContactTransferFinished,
            )
        }
        UiMessage::ContactTransferFinished(result) => match result {
            Ok(status) => {
                app.status = status;
                app.contact_transfer = None;
                let Some(backend) = app.backend.clone() else {
                    return Task::none();
                };
                Task::perform(
                    load_contact_management(backend),
                    UiMessage::ContactManagementLoaded,
                )
            }
            Err(error) => {
                app.status = format!("Contact transfer failed: {error}");
                Task::none()
            }
        },
        UiMessage::ContactGroups(id) => {
            app.contact_group_id = Some(id);
            app.screen = Screen::ContactGroups;
            Task::none()
        }
        UiMessage::ContactGroupToggle(meta_id) => {
            let (Some(backend), Some(contact_id), Some(meta)) = (
                app.backend.clone(),
                app.contact_group_id,
                app.meta_contacts
                    .iter()
                    .find(|meta| meta.id == meta_id)
                    .cloned(),
            ) else {
                return Task::none();
            };
            Task::perform(
                toggle_meta_member(backend, meta, contact_id),
                UiMessage::ContactGroupChanged,
            )
        }
        UiMessage::ContactGroupChanged(result) => {
            match result {
                Ok(status) => app.status = status,
                Err(error) => {
                    app.status = format!("Could not update group: {error}");
                    return Task::none();
                }
            }
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(load_contact_management(backend), |result| {
                UiMessage::ContactManagementRefreshed(Screen::ContactGroups, result)
            })
        }
        UiMessage::OpenMetaContacts => {
            app.screen = Screen::MetaContacts;
            Task::none()
        }
        UiMessage::MetaContactNew(kind) => {
            app.meta_editor = Some(MetaContactEditor::new(kind));
            app.screen = Screen::MetaContactEdit;
            Task::none()
        }
        UiMessage::MetaContactEdit(id) => {
            let Some(meta) = app.meta_contacts.iter().find(|meta| meta.id == id) else {
                return Task::none();
            };
            app.meta_editor = Some(MetaContactEditor::from_meta_contact(meta));
            app.screen = Screen::MetaContactEdit;
            Task::none()
        }
        UiMessage::MetaContactNameChanged(value) => {
            if let Some(editor) = app.meta_editor.as_mut() {
                editor.name = value;
            }
            Task::none()
        }
        UiMessage::MetaContactListIdChanged(value) => {
            if let Some(editor) = app.meta_editor.as_mut() {
                editor.list_id = value;
            }
            Task::none()
        }
        UiMessage::MetaContactToggleRoute => {
            if let Some(editor) = app.meta_editor.as_mut() {
                editor.warm_route = if editor.warm_route == WarmRoute::Action {
                    WarmRoute::Fyi
                } else {
                    WarmRoute::Action
                };
            }
            Task::none()
        }
        UiMessage::MetaContactToggleShowInMain => {
            if let Some(editor) = app.meta_editor.as_mut() {
                editor.show_in_main = !editor.show_in_main;
            }
            Task::none()
        }
        UiMessage::MetaContactSetFolder(folder_id) => {
            if let Some(editor) = app.meta_editor.as_mut() {
                editor.remote_folder_id = folder_id;
            }
            Task::none()
        }
        UiMessage::MetaContactEditCancel => {
            app.meta_editor = None;
            app.screen = Screen::MetaContacts;
            Task::none()
        }
        UiMessage::MetaContactSave => {
            let (Some(backend), Some(editor)) = (app.backend.clone(), app.meta_editor.clone())
            else {
                return Task::none();
            };
            Task::perform(
                save_meta_contact(backend, editor),
                UiMessage::MetaContactSaved,
            )
        }
        UiMessage::MetaContactSaved(result) => {
            match result {
                Ok(meta) => {
                    app.meta_contacts.retain(|value| value.id != meta.id);
                    app.meta_contacts.push(meta);
                    app.meta_contacts
                        .sort_by(|left, right| left.name.cmp(&right.name));
                    app.meta_editor = None;
                    app.screen = Screen::MetaContacts;
                    app.status =
                        "Virtual contact saved; unknown mailing-list posters remain Cold".into();
                }
                Err(error) => app.status = format!("Could not save virtual contact: {error}"),
            }
            Task::none()
        }
        UiMessage::MetaContactDelete(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(delete_meta_contact(backend, id), move |result| {
                UiMessage::MetaContactDeleted(id, result)
            })
        }
        UiMessage::MetaContactDeleted(id, result) => {
            match result {
                Ok(()) => {
                    app.meta_contacts.retain(|meta| meta.id != id);
                    app.status =
                        "Virtual contact removed; ordinary contacts and messages remain".into();
                }
                Err(error) => app.status = format!("Could not remove virtual contact: {error}"),
            }
            Task::none()
        }
        UiMessage::MetaContactMembers(id) => {
            app.meta_members_id = Some(id);
            app.screen = Screen::MetaContactMembers;
            Task::none()
        }
        UiMessage::MetaContactToggleMember(contact_id) => {
            let (Some(backend), Some(meta)) = (
                app.backend.clone(),
                app.meta_members_id
                    .and_then(|id| app.meta_contacts.iter().find(|meta| meta.id == id))
                    .cloned(),
            ) else {
                return Task::none();
            };
            Task::perform(
                toggle_meta_member(backend, meta, contact_id),
                UiMessage::MetaContactMemberChanged,
            )
        }
        UiMessage::MetaContactMemberChanged(result) => {
            match result {
                Ok(status) => app.status = status,
                Err(error) => {
                    app.status = format!("Could not update membership: {error}");
                    return Task::none();
                }
            }
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(load_contact_management(backend), |result| {
                UiMessage::ContactManagementRefreshed(Screen::MetaContactMembers, result)
            })
        }
        UiMessage::OpenMailingListSuggestions => {
            app.screen = Screen::MailingListSuggestions;
            Task::none()
        }
        UiMessage::AcceptMailingListSuggestion(list_id) => {
            let Some(suggestion) = app
                .mailing_list_suggestions
                .iter()
                .find(|suggestion| suggestion.list_id == list_id)
                .cloned()
            else {
                return Task::none();
            };
            let mut editor = MetaContactEditor::new(MetaContactKind::MailingList);
            editor.name = suggestion.proposed_name;
            editor.list_id = suggestion.list_id;
            editor.member_contact_ids = suggestion.known_contact_ids;
            app.meta_editor = Some(editor);
            app.screen = Screen::MetaContactEdit;
            app.status = "Review the proposed mailing-list identity before saving it".into();
            Task::none()
        }
        UiMessage::DismissMailingListSuggestion(list_id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            let callback_id = list_id.clone();
            Task::perform(dismiss_mailing_list(backend, list_id), move |result| {
                UiMessage::MailingListSuggestionDismissed(callback_id.clone(), result)
            })
        }
        UiMessage::MailingListSuggestionDismissed(list_id, result) => {
            match result {
                Ok(status) => {
                    app.mailing_list_suggestions
                        .retain(|suggestion| suggestion.list_id != list_id);
                    app.status = status;
                }
                Err(error) => app.status = format!("Could not dismiss suggestion: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenReaderTask(id) => {
            if app.screen != Screen::Mail || app.active_tab != Some(id) {
                return Task::none();
            }
            let Some(mail) = app.loaded.get(&id) else {
                return Task::none();
            };
            if !mail.can_add_task() {
                return Task::none();
            }
            app.reader_controls_collapsed = false;
            if let Some(editor) = &app.reader_task_editor {
                return text_input::focus(editor.input_id.clone());
            }
            let mut description = mail
                .message
                .summary
                .subject
                .as_deref()
                .map(safe_single_line)
                .filter(|subject| !subject.is_empty())
                .unwrap_or_else(|| "(no subject)".into());
            if description.len() > MAX_TASK_DESCRIPTION_BYTES {
                description.truncate(
                    description.floor_char_boundary(MAX_TASK_DESCRIPTION_BYTES - '…'.len_utf8()),
                );
                description.push('…');
            }
            if let Some(task) = app.tasks.iter().find(|task| task.message_id == id) {
                description.clone_from(&task.description);
            }
            let input_id = text_input::Id::unique();
            app.reader_task_editor = Some(ReaderTaskEditor {
                input_id: input_id.clone(),
                message_id: id,
                description,
                saving: false,
            });
            text_input::focus(input_id)
        }
        UiMessage::ReaderTaskChanged(value) => {
            if let Some(editor) = app
                .reader_task_editor
                .as_mut()
                .filter(|editor| !editor.saving)
            {
                editor.description = value;
            }
            Task::none()
        }
        UiMessage::CancelReaderTask => {
            if app.screen == Screen::Mail
                && app
                    .reader_task_editor
                    .as_ref()
                    .is_some_and(|editor| !editor.saving)
            {
                app.reader_task_editor = None;
            }
            Task::none()
        }
        UiMessage::SaveTask(id) => {
            if app
                .loaded
                .get(&id)
                .is_some_and(LoadedMail::needs_sender_review)
            {
                app.status = "Use Trust Once before adding a task from Blue mail".into();
                return Task::none();
            }
            if app.screen != Screen::Mail
                || app.active_tab != Some(id)
                || !app.loaded.get(&id).is_some_and(LoadedMail::can_add_task)
            {
                return Task::none();
            }
            let (Some(backend), Some(editor)) =
                (app.backend.clone(), app.reader_task_editor.as_mut())
            else {
                return Task::none();
            };
            let description = safe_single_line(&editor.description);
            if editor.message_id != id || editor.saving || description.is_empty() {
                return Task::none();
            }
            editor.saving = true;
            let input_id = editor.input_id.clone();
            Task::perform(save_task(backend, id, description), move |result| {
                UiMessage::TaskSaved(Some(input_id.clone()), result)
            })
        }
        UiMessage::TaskSaved(reader_input, result) => {
            if let Some(editor) = app
                .reader_task_editor
                .as_mut()
                .filter(|editor| reader_input.as_ref() == Some(&editor.input_id))
            {
                if result.is_ok() {
                    app.reader_task_editor = None;
                } else {
                    editor.saving = false;
                }
            }
            match result {
                Ok(task) => {
                    let was_editing = reader_input.is_none()
                        && app
                            .task_editor
                            .as_ref()
                            .is_some_and(|editor| editor.task_id == task.id);
                    app.tasks.retain(|candidate| candidate.id != task.id);
                    app.tasks.push(task);
                    if was_editing {
                        app.task_editor = None;
                        app.screen = Screen::Mail;
                        app.status = "Task updated".into();
                    } else {
                        app.status = "Added to your mail to-do list".into();
                    }
                }
                Err(error) => app.status = format!("Could not save task: {error}"),
            }
            Task::none()
        }
        UiMessage::TasksReloaded(result) => {
            match result {
                Ok(tasks) => app.tasks = tasks,
                Err(error) => app.status = format!("Could not refresh mail tasks: {error}"),
            }
            Task::none()
        }
        UiMessage::CompleteTask(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(complete_task(backend, id), UiMessage::TaskCompleted)
        }
        UiMessage::TaskCompleted(result) => {
            match result {
                Ok(task) => {
                    app.tasks.retain(|candidate| candidate.id != task.id);
                    app.status = "Task completed".into();
                }
                Err(error) => app.status = format!("Could not complete task: {error}"),
            }
            Task::none()
        }
        UiMessage::EditTask(id) => {
            let Some(task) = app.tasks.iter().find(|task| task.id == id) else {
                return Task::none();
            };
            app.task_editor = Some(TaskEditor {
                task_id: task.id,
                message_id: task.message_id,
                description: task.description.clone(),
            });
            app.screen = Screen::TaskEdit;
            Task::none()
        }
        UiMessage::TaskEditChanged(value) => {
            if let Some(editor) = app.task_editor.as_mut() {
                editor.description = value;
            }
            Task::none()
        }
        UiMessage::TaskEditSave => {
            let (Some(backend), Some(editor)) = (app.backend.clone(), app.task_editor.clone())
            else {
                return Task::none();
            };
            let description = editor.description.trim().to_owned();
            if description.is_empty() {
                app.status = "A task needs a one-line description".into();
                return Task::none();
            }
            Task::perform(
                save_task(backend, editor.message_id, description),
                |result| UiMessage::TaskSaved(None, result),
            )
        }
        UiMessage::TaskEditCancel => {
            app.task_editor = None;
            app.screen = Screen::Mail;
            Task::none()
        }
        UiMessage::DeleteTask(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(delete_task(backend, id), move |result| {
                UiMessage::TaskDeleted(id, result)
            })
        }
        UiMessage::TaskDeleted(id, result) => {
            match result {
                Ok(()) => {
                    app.tasks.retain(|task| task.id != id);
                    app.task_editor = None;
                    app.screen = Screen::Mail;
                    app.status = "Task deleted; the message was not changed".into();
                }
                Err(error) => app.status = format!("Could not delete task: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenOrganization => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.screen = Screen::Organization;
            app.status = "Loading saved searches, tags, filters, and heuristics…".into();
            Task::perform(load_organization(backend), UiMessage::OrganizationLoaded)
        }
        UiMessage::OrganizationLoaded(result) => {
            match result {
                Ok(data) => {
                    app.saved_searches = data.searches;
                    app.tags = data.tags;
                    app.filter_rules = data.filters;
                    app.heuristics = data.heuristics;
                    app.status = "Organization tools are current".into();
                }
                Err(error) => app.status = format!("Could not load organization tools: {error}"),
            }
            Task::none()
        }
        UiMessage::SavedSearchNew => {
            app.saved_search_editor = Some(SavedSearchEditor {
                id: None,
                name: String::new(),
                query: app.search_input.clone(),
            });
            app.screen = Screen::SavedSearchEdit;
            Task::none()
        }
        UiMessage::SavedSearchEdit(id) => {
            let Some(saved) = app.saved_searches.iter().find(|saved| saved.id == id) else {
                return Task::none();
            };
            app.saved_search_editor = Some(SavedSearchEditor {
                id: Some(id),
                name: saved.name.clone(),
                query: saved.query.clone(),
            });
            app.screen = Screen::SavedSearchEdit;
            Task::none()
        }
        UiMessage::SavedSearchNameChanged(value) => {
            if let Some(editor) = app.saved_search_editor.as_mut() {
                editor.name = value;
            }
            Task::none()
        }
        UiMessage::SavedSearchQueryChanged(value) => {
            if let Some(editor) = app.saved_search_editor.as_mut() {
                editor.query = value;
            }
            Task::none()
        }
        UiMessage::SavedSearchSave => {
            let (Some(backend), Some(editor)) =
                (app.backend.clone(), app.saved_search_editor.clone())
            else {
                return Task::none();
            };
            Task::perform(
                save_saved_search(backend, editor),
                UiMessage::SavedSearchSaved,
            )
        }
        UiMessage::SavedSearchSaved(result) => {
            match result {
                Ok(saved) => {
                    app.saved_searches
                        .retain(|candidate| candidate.id != saved.id);
                    app.saved_searches.push(saved);
                    app.saved_searches
                        .sort_by(|left, right| left.name.cmp(&right.name));
                    app.saved_search_editor = None;
                    app.screen = Screen::Organization;
                    app.status = "Saved search updated".into();
                }
                Err(error) => app.status = format!("Could not save search: {error}"),
            }
            Task::none()
        }
        UiMessage::SavedSearchDelete(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(delete_saved_search(backend, id), move |result| {
                UiMessage::SavedSearchDeleted(id, result)
            })
        }
        UiMessage::SavedSearchDeleted(id, result) => {
            match result {
                Ok(()) => {
                    app.saved_searches.retain(|search| search.id != id);
                    app.status = "Saved search deleted".into();
                }
                Err(error) => app.status = format!("Could not delete saved search: {error}"),
            }
            Task::none()
        }
        UiMessage::RunSavedSearch(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.search_request += 1;
            let (request, revision, queue) = (app.search_request, app.workflow_revision, app.queue);
            Task::perform(run_saved_search(backend, queue, id), move |result| {
                UiMessage::SavedSearchRun(request, revision, queue, id, result)
            })
        }
        UiMessage::SavedSearchRun(request, revision, queue, id, result) => {
            if request != app.search_request || queue != app.queue {
                return Task::none();
            }
            if revision != app.workflow_revision {
                return update(app, UiMessage::RunSavedSearch(id));
            }
            app.screen = Screen::Mail;
            app.filtered_refresh_revision = None;
            app.loading_list = false;
            match result {
                Ok((saved, page)) => {
                    app.search_input = saved.query.clone();
                    app.mode = ViewMode::Inbox;
                    app.scope = ListScope::Search(saved.query);
                    app.messages = page.items;
                    app.next_cursor = page.next_cursor;
                    app.loading_more = false;
                    app.search_index_complete = page.index_complete;
                    app.search_content_complete = page.content_complete;
                    app.clear_bulk_selection();
                    app.message_cursor = None;
                    app.status = format!("Saved search · {}", saved.name);
                }
                Err(error) => app.status = format!("Saved search failed: {error}"),
            }
            Task::none()
        }
        UiMessage::TagNew(account_id) => {
            app.tag_editor = Some((None, Some(account_id), String::new()));
            Task::none()
        }
        UiMessage::TagEdit(id) => {
            if let Some(tag) = app.tags.iter().find(|tag| tag.id == id) {
                app.tag_editor = Some((Some(id), Some(tag.account_id), tag.name.clone()));
            }
            Task::none()
        }
        UiMessage::TagEditorChanged(value) => {
            if let Some((_, _, name)) = app.tag_editor.as_mut() {
                *name = value;
            }
            Task::none()
        }
        UiMessage::TagEditorSave => {
            let (Some(backend), Some(editor)) = (app.backend.clone(), app.tag_editor.clone())
            else {
                return Task::none();
            };
            Task::perform(save_global_tag(backend, editor), UiMessage::TagSaved)
        }
        UiMessage::TagSaved(result) => {
            match result {
                Ok(tag) => {
                    app.tags.retain(|candidate| candidate.id != tag.id);
                    app.tags.push(tag);
                    app.tag_editor = None;
                    app.status = "Tag saved".into();
                }
                Err(error) => app.status = format!("Could not save tag: {error}"),
            }
            Task::none()
        }
        UiMessage::TagDelete(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(delete_global_tag(backend, id), move |result| {
                UiMessage::TagDeleted(id, result)
            })
        }
        UiMessage::TagDeleted(id, result) => {
            match result {
                Ok(()) => {
                    app.tags.retain(|tag| tag.id != id);
                    app.status = "Tag deleted".into();
                }
                Err(error) => app.status = format!("Could not delete tag: {error}"),
            }
            Task::none()
        }
        UiMessage::FilterNew => {
            app.filter_editor = Some(FilterEditor {
                id: None,
                name: String::new(),
                priority: "100".into(),
                enabled: true,
                conditions: String::new(),
                actions: String::new(),
                explanation: None,
                preview: None,
                replay: None,
                latest_application: None,
            });
            app.screen = Screen::FilterRuleEdit;
            Task::none()
        }
        UiMessage::FilterFromSearch => {
            let ListScope::Search(query) = &app.scope else {
                app.status = "Run a search before creating a rule from it".into();
                return Task::none();
            };
            match filter_conditions_from_search(query, &app.accounts, &app.folders) {
                Ok((conditions, explanation)) => {
                    let mut name = format!("Search: {query}");
                    if name.chars().count() > 96 {
                        name = name.chars().take(95).collect::<String>() + "…";
                    }
                    app.filter_editor = Some(FilterEditor {
                        id: None,
                        name,
                        priority: "100".into(),
                        enabled: true,
                        conditions: format_filter_conditions(&conditions),
                        actions: String::new(),
                        explanation: Some(explanation),
                        preview: None,
                        replay: None,
                        latest_application: None,
                    });
                    app.screen = Screen::FilterRuleEdit;
                    app.status =
                        "Search translated exactly; choose a finite action and preview it".into();
                }
                Err(error) => {
                    app.status = format!("This search cannot become a safe rule: {error}")
                }
            }
            Task::none()
        }
        UiMessage::FilterEdit(id) => {
            let Some(rule) = app.filter_rules.iter().find(|rule| rule.id == id) else {
                return Task::none();
            };
            app.filter_editor = Some(FilterEditor {
                id: Some(id),
                name: rule.name.clone(),
                priority: rule.priority.to_string(),
                enabled: rule.enabled,
                conditions: format_filter_conditions(&rule.conditions),
                actions: format_filter_actions(&rule.actions, &app.folders),
                explanation: None,
                preview: None,
                replay: None,
                latest_application: None,
            });
            app.screen = Screen::FilterRuleEdit;
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(load_latest_filter_application(backend, id), move |result| {
                UiMessage::FilterUndoLoaded(id, result)
            })
        }
        UiMessage::FilterUndoLoaded(id, result) => {
            let Some(editor) = app
                .filter_editor
                .as_mut()
                .filter(|editor| editor.id == Some(id))
            else {
                return Task::none();
            };
            match result {
                Ok(application) => editor.latest_application = application,
                Err(error) => {
                    app.status = format!("Could not load the rule's undo history: {error}")
                }
            }
            Task::none()
        }
        UiMessage::FilterNameChanged(value) => {
            if let Some(editor) = app.filter_editor.as_mut() {
                editor.name = value;
                editor.preview = None;
            }
            Task::none()
        }
        UiMessage::FilterPriorityChanged(value) => {
            if let Some(editor) = app.filter_editor.as_mut() {
                editor.priority = value;
                editor.preview = None;
            }
            Task::none()
        }
        UiMessage::FilterConditionsChanged(value) => {
            if let Some(editor) = app.filter_editor.as_mut() {
                editor.conditions = value;
                editor.preview = None;
            }
            Task::none()
        }
        UiMessage::FilterActionsChanged(value) => {
            if let Some(editor) = app.filter_editor.as_mut() {
                editor.actions = value;
                editor.preview = None;
            }
            Task::none()
        }
        UiMessage::FilterToggleEnabled => {
            if let Some(editor) = app.filter_editor.as_mut() {
                editor.enabled = !editor.enabled;
                editor.preview = None;
            }
            Task::none()
        }
        UiMessage::FilterPreview => {
            let (Some(backend), Some(editor)) = (app.backend.clone(), app.filter_editor.as_ref())
            else {
                return Task::none();
            };
            let rule = match filter_input(editor, &app.accounts, &app.folders) {
                Ok(rule) => rule,
                Err(error) => {
                    app.status = error;
                    return Task::none();
                }
            };
            let token = filter_preview_token(&rule);
            app.status = "Evaluating the rule without changing mail…".into();
            Task::perform(preview_filter(backend, rule), move |result| {
                UiMessage::FilterPreviewed(token.clone(), result)
            })
        }
        UiMessage::FilterPreviewed(token, result) => {
            let current_token = app.filter_editor.as_ref().and_then(|editor| {
                filter_input(editor, &app.accounts, &app.folders)
                    .ok()
                    .map(|rule| filter_preview_token(&rule))
            });
            if current_token.as_deref() != Some(token.as_str()) {
                app.status =
                    "The rule changed while previewing; preview the current revision again".into();
                return Task::none();
            }
            match result {
                Ok(preview) => {
                    if let Some(editor) = app.filter_editor.as_mut() {
                        editor.preview = Some(preview);
                    }
                    app.status = "Preview complete; review it, then press Save again".into();
                }
                Err(error) => app.status = format!("Could not preview filter: {error}"),
            }
            Task::none()
        }
        UiMessage::FilterSave => {
            let (Some(backend), Some(editor)) = (app.backend.clone(), app.filter_editor.as_ref())
            else {
                return Task::none();
            };
            let id = editor.id;
            let rule = match filter_input(editor, &app.accounts, &app.folders) {
                Ok(rule) => rule,
                Err(error) => {
                    app.status = error;
                    return Task::none();
                }
            };
            if editor.preview.is_none() {
                let token = filter_preview_token(&rule);
                app.status =
                    "A current preview is required before saving; evaluating without changes…"
                        .into();
                return Task::perform(preview_filter(backend, rule), move |result| {
                    UiMessage::FilterPreviewed(token.clone(), result)
                });
            }
            Task::perform(save_filter(backend, id, rule), UiMessage::FilterSaved)
        }
        UiMessage::FilterSaved(result) => {
            match result {
                Ok(rule) => {
                    app.filter_rules.retain(|candidate| candidate.id != rule.id);
                    app.filter_rules.push(rule);
                    app.filter_rules.sort_by_key(|rule| rule.priority);
                    app.filter_editor = None;
                    app.screen = Screen::Organization;
                    app.status = "Filter saved; replay remains an explicit action".into();
                }
                Err(error) => app.status = format!("Could not save filter: {error}"),
            }
            Task::none()
        }
        UiMessage::FilterReplay(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.status = "Replaying the current rule revision over existing mail…".into();
            Task::perform(replay_filter(backend, id), move |result| {
                UiMessage::FilterReplayed(id, result)
            })
        }
        UiMessage::FilterReplayed(id, result) => {
            match result {
                Ok(replay) => {
                    if let Some(editor) = app
                        .filter_editor
                        .as_mut()
                        .filter(|editor| editor.id == Some(id))
                    {
                        editor.replay = Some(replay.clone());
                    }
                    app.status = format!(
                        "Replay applied {} new messages; {} were already current",
                        replay.newly_applied_messages, replay.already_applied_messages
                    );
                    if let Some(backend) = app.backend.clone() {
                        return Task::perform(
                            load_latest_filter_application(backend, id),
                            move |result| UiMessage::FilterUndoLoaded(id, result),
                        );
                    }
                }
                Err(error) => app.status = format!("Could not replay filter: {error}"),
            }
            Task::none()
        }
        UiMessage::FilterUndo(id, revision, message_id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                undo_filter(backend, id, revision, message_id),
                move |result| UiMessage::FilterUndone(id, result),
            )
        }
        UiMessage::FilterUndone(id, result) => {
            match result {
                Ok(status) => {
                    app.status = status;
                    if let Some(editor) = app
                        .filter_editor
                        .as_mut()
                        .filter(|editor| editor.id == Some(id))
                    {
                        editor.latest_application = None;
                    }
                    if let Some(backend) = app.backend.clone() {
                        return Task::perform(
                            load_latest_filter_application(backend, id),
                            move |result| UiMessage::FilterUndoLoaded(id, result),
                        );
                    }
                }
                Err(error) => app.status = format!("Could not undo that application: {error}"),
            }
            Task::none()
        }
        UiMessage::FilterDelete(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(delete_filter(backend, id), move |result| {
                UiMessage::FilterDeleted(id, result)
            })
        }
        UiMessage::FilterDeleted(id, result) => {
            match result {
                Ok(()) => {
                    app.filter_rules.retain(|rule| rule.id != id);
                    app.status = "Filter deleted; prior applications remain auditable".into();
                }
                Err(error) => app.status = format!("Could not delete filter: {error}"),
            }
            Task::none()
        }
        UiMessage::HeuristicNew => {
            app.heuristic_editor = Some(HeuristicEditor {
                id: None,
                name: String::new(),
                enabled: true,
                source: text_editor::Content::with_text("if subject.contains(\"example\"):\n    finding(\"example_notice\", presentation=\"message_annotation\", severity=\"information\", text=\"Explain what the user should notice\")\n"),
                preview: None,
            });
            app.screen = Screen::HeuristicEdit;
            Task::none()
        }
        UiMessage::HeuristicEdit(id) => {
            let Some(heuristic) = app.heuristics.iter().find(|heuristic| heuristic.id == id) else {
                return Task::none();
            };
            app.heuristic_editor = Some(HeuristicEditor {
                id: Some(id),
                name: heuristic.name.clone(),
                enabled: heuristic.enabled,
                source: text_editor::Content::with_text(&heuristic.source),
                preview: None,
            });
            app.screen = Screen::HeuristicEdit;
            Task::none()
        }
        UiMessage::HeuristicNameChanged(value) => {
            if let Some(editor) = app.heuristic_editor.as_mut() {
                editor.name = value;
            }
            Task::none()
        }
        UiMessage::HeuristicSourceAction(action) => {
            if let Some(editor) = app.heuristic_editor.as_mut() {
                editor.source.perform(action);
                editor.preview = None;
            }
            Task::none()
        }
        UiMessage::HeuristicToggleEnabled => {
            if let Some(editor) = app.heuristic_editor.as_mut() {
                editor.enabled = !editor.enabled;
            }
            Task::none()
        }
        UiMessage::HeuristicPreview => {
            let (Some(backend), Some(editor)) =
                (app.backend.clone(), app.heuristic_editor.as_ref())
            else {
                return Task::none();
            };
            let value = heuristic_input(editor);
            app.status = "Compiling and previewing the heuristic without storing findings…".into();
            Task::perform(
                preview_heuristic(backend, value),
                UiMessage::HeuristicPreviewed,
            )
        }
        UiMessage::HeuristicPreviewed(result) => {
            match result {
                Ok(preview) => {
                    if let Some(editor) = app.heuristic_editor.as_mut() {
                        editor.preview = Some(preview);
                    }
                    app.status = "Heuristic preview complete".into();
                }
                Err(error) => app.status = format!("Could not preview heuristic: {error}"),
            }
            Task::none()
        }
        UiMessage::HeuristicSave => {
            let (Some(backend), Some(editor)) =
                (app.backend.clone(), app.heuristic_editor.as_ref())
            else {
                return Task::none();
            };
            let id = editor.id;
            let value = heuristic_input(editor);
            Task::perform(
                save_heuristic(backend, id, value),
                UiMessage::HeuristicSaved,
            )
        }
        UiMessage::HeuristicSaved(result) => {
            match result {
                Ok(heuristic) => {
                    app.heuristics
                        .retain(|candidate| candidate.id != heuristic.id);
                    app.heuristics.push(heuristic);
                    app.heuristic_editor = None;
                    app.screen = Screen::Organization;
                    app.status =
                        "Heuristic compiled and saved; stale evidence will be versioned".into();
                }
                Err(error) => app.status = format!("Could not save heuristic: {error}"),
            }
            Task::none()
        }
        UiMessage::HeuristicReevaluate => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                reevaluate_heuristics(backend),
                UiMessage::HeuristicReevaluated,
            )
        }
        UiMessage::HeuristicReevaluated(result) => {
            match result {
                Ok(status) => app.status = status,
                Err(error) => app.status = format!("Could not re-evaluate heuristics: {error}"),
            }
            Task::none()
        }
        UiMessage::HeuristicDelete(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(delete_heuristic(backend, id), move |result| {
                UiMessage::HeuristicDeleted(id, result)
            })
        }
        UiMessage::HeuristicDeleted(id, result) => {
            match result {
                Ok(()) => {
                    app.heuristics.retain(|heuristic| heuristic.id != id);
                    app.status = "Heuristic disabled and removed".into();
                }
                Err(error) => app.status = format!("Could not delete heuristic: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenCalendars => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.screen = Screen::Calendars;
            app.status = "Loading CalDAV accounts and calendars…".into();
            Task::perform(load_calendars(backend), UiMessage::CalendarsLoaded)
        }
        UiMessage::CalendarsLoaded(result) => {
            match result {
                Ok((accounts, calendars)) => {
                    app.calendar_accounts = accounts;
                    app.calendars = calendars;
                    app.status = "Calendars are current".into();
                }
                Err(error) => app.status = format!("Could not load calendars: {error}"),
            }
            Task::none()
        }
        UiMessage::CalendarAccountNew => {
            app.calendar_account_editor = Some(CalendarAccountEditor::new());
            app.screen = Screen::CalendarAccountEdit;
            Task::none()
        }
        UiMessage::CalendarAccountEdit(id) => {
            let Some(account) = app
                .calendar_accounts
                .iter()
                .find(|account| account.id == id)
            else {
                return Task::none();
            };
            app.calendar_account_editor = Some(CalendarAccountEditor::from_account(account));
            app.screen = Screen::CalendarAccountEdit;
            Task::none()
        }
        UiMessage::CalendarAccountFieldChanged(field, value) => {
            if let Some(editor) = app.calendar_account_editor.as_mut() {
                match field {
                    CalendarAccountField::Name => editor.name = value,
                    CalendarAccountField::BaseUrl => editor.base_url = value,
                    CalendarAccountField::Username => editor.username = value,
                    CalendarAccountField::Secret => editor.secret = Zeroizing::new(value),
                }
            }
            Task::none()
        }
        UiMessage::CalendarAccountToggleAuthentication => {
            if let Some(editor) = app.calendar_account_editor.as_mut() {
                editor.authentication = match editor.authentication {
                    AccountAuthentication::Password => AccountAuthentication::OAuthAccessToken,
                    AccountAuthentication::OAuthAccessToken => AccountAuthentication::Password,
                };
                editor.secret.clear();
            }
            Task::none()
        }
        UiMessage::CalendarAccountSave => {
            let (Some(backend), Some(editor)) =
                (app.backend.clone(), app.calendar_account_editor.clone())
            else {
                return Task::none();
            };
            app.status = "Saving CalDAV credentials in the managed credential store…".into();
            Task::perform(
                save_calendar_account(backend, editor),
                UiMessage::CalendarAccountSaved,
            )
        }
        UiMessage::CalendarAccountSaved(result) => {
            match result {
                Ok(account) => {
                    app.calendar_accounts
                        .retain(|candidate| candidate.id != account.id);
                    app.calendar_accounts.push(account);
                    app.calendar_account_editor = None;
                    app.screen = Screen::Calendars;
                    app.status = "Calendar account saved; run discovery to find calendars".into();
                }
                Err(error) => app.status = format!("Could not save calendar account: {error}"),
            }
            Task::none()
        }
        UiMessage::CalendarAccountDelete(id) => {
            app.calendar_delete_pending = Some(id);
            Task::none()
        }
        UiMessage::CalendarAccountDeleteCancel => {
            app.calendar_delete_pending = None;
            Task::none()
        }
        UiMessage::CalendarAccountDeleteConfirm => {
            let (Some(backend), Some(id)) = (app.backend.clone(), app.calendar_delete_pending)
            else {
                return Task::none();
            };
            Task::perform(delete_calendar_account(backend, id), move |result| {
                UiMessage::CalendarAccountDeleted(id, result)
            })
        }
        UiMessage::CalendarAccountDeleted(id, result) => {
            match result {
                Ok(()) => {
                    app.calendar_accounts.retain(|account| account.id != id);
                    app.calendars.retain(|calendar| calendar.account_id != id);
                    app.calendar_delete_pending = None;
                    app.status = "Calendar account and managed credential removed".into();
                }
                Err(error) => app.status = format!("Could not remove calendar account: {error}"),
            }
            Task::none()
        }
        UiMessage::CalendarDiscover(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.status = "Discovering CalDAV principal and collections…".into();
            Task::perform(
                discover_calendars(
                    backend,
                    id,
                    app.caldav_config.clone(),
                    app.caldav_in_process_test_adapter,
                ),
                UiMessage::CalendarDiscovered,
            )
        }
        UiMessage::CalendarDiscovered(result) => {
            match result {
                Ok(status) => app.status = status,
                Err(error) => {
                    app.status = format!("CalDAV discovery failed: {error}");
                    return Task::none();
                }
            }
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(load_calendars(backend), UiMessage::CalendarsLoaded)
        }
        UiMessage::OpenCalendar(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.active_calendar_id = Some(id);
            app.screen = Screen::CalendarEvents;
            app.status = "Loading calendar events…".into();
            Task::perform(load_calendar_events(backend, id, None), move |result| {
                UiMessage::CalendarEventsLoaded(id, result)
            })
        }
        UiMessage::CalendarEventsLoaded(id, result) => {
            if app.active_calendar_id != Some(id) {
                return Task::none();
            }
            match result {
                Ok((events, cursor)) => {
                    app.calendar_events = events;
                    app.calendar_event_cursor = cursor;
                    app.status = format!("{} calendar events", app.calendar_events.len());
                }
                Err(error) => app.status = format!("Could not load events: {error}"),
            }
            Task::none()
        }
        UiMessage::CalendarEventsLoadMore => {
            let (Some(backend), Some(id), Some(cursor)) = (
                app.backend.clone(),
                app.active_calendar_id,
                app.calendar_event_cursor.clone(),
            ) else {
                return Task::none();
            };
            Task::perform(
                load_calendar_events(backend, id, Some(cursor)),
                UiMessage::CalendarEventsMoreLoaded,
            )
        }
        UiMessage::CalendarEventsMoreLoaded(result) => {
            match result {
                Ok((events, cursor)) => {
                    let existing = app
                        .calendar_events
                        .iter()
                        .map(|event| event.id)
                        .collect::<HashSet<_>>();
                    app.calendar_events.extend(
                        events
                            .into_iter()
                            .filter(|event| !existing.contains(&event.id)),
                    );
                    app.calendar_event_cursor = cursor;
                    app.status = format!("Loaded {} calendar events", app.calendar_events.len());
                }
                Err(error) => app.status = format!("Could not load more events: {error}"),
            }
            Task::none()
        }
        UiMessage::CalendarSync(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.status = "Synchronizing calendar…".into();
            Task::perform(
                sync_calendar(
                    backend,
                    id,
                    app.caldav_config.clone(),
                    app.caldav_in_process_test_adapter,
                ),
                UiMessage::CalendarSynced,
            )
        }
        UiMessage::CalendarSynced(result) => {
            match result {
                Ok(status) => app.status = status,
                Err(error) => {
                    app.status = format!("Calendar sync failed: {error}");
                    return Task::none();
                }
            }
            let (Some(backend), Some(id)) = (app.backend.clone(), app.active_calendar_id) else {
                return Task::none();
            };
            Task::perform(load_calendar_events(backend, id, None), move |result| {
                UiMessage::CalendarEventsLoaded(id, result)
            })
        }
        UiMessage::CalendarEventNew(calendar_id) => {
            app.calendar_event_editor = Some(blank_calendar_event(calendar_id));
            app.screen = Screen::CalendarEventEdit;
            Task::none()
        }
        UiMessage::CalendarEventFromMessage(message_id) => {
            let (Some(backend), Some(calendar_id)) = (
                app.backend.clone(),
                app.calendars
                    .iter()
                    .find(|calendar| calendar.writable && calendar.supports_events)
                    .map(|calendar| calendar.id),
            ) else {
                app.status = "Add and discover a writable calendar first".into();
                return Task::none();
            };
            app.active_calendar_id = Some(calendar_id);
            Task::perform(
                draft_calendar_event(backend, message_id),
                UiMessage::CalendarEventDrafted,
            )
        }
        UiMessage::CalendarEventDrafted(result) => {
            match result {
                Ok(draft) => {
                    let Some(calendar_id) = app.active_calendar_id else {
                        return Task::none();
                    };
                    app.calendar_event_editor =
                        Some(calendar_editor_from_draft(calendar_id, draft));
                    app.screen = Screen::CalendarEventEdit;
                    app.status = "Review the proposed event; nothing is added until Save".into();
                }
                Err(error) => app.status = format!("Could not prepare event: {error}"),
            }
            Task::none()
        }
        UiMessage::CalendarEventEdit(id) => {
            let Some(event) = app.calendar_events.iter().find(|event| event.id == id) else {
                return Task::none();
            };
            app.calendar_event_editor = Some(calendar_editor_from_event(event));
            app.screen = Screen::CalendarEventEdit;
            Task::none()
        }
        UiMessage::CalendarEventFieldChanged(field, value) => {
            if let Some(editor) = app.calendar_event_editor.as_mut() {
                match field {
                    CalendarEventField::Summary => editor.summary = value,
                    CalendarEventField::Description => editor.description = value,
                    CalendarEventField::Location => editor.location = value,
                    CalendarEventField::StartsAt => editor.starts_at = value,
                    CalendarEventField::EndsAt => editor.ends_at = value,
                    CalendarEventField::Attendees => editor.attendees = value,
                    CalendarEventField::Status => editor.status = value,
                }
            }
            Task::none()
        }
        UiMessage::CalendarEventSave => {
            let (Some(backend), Some(editor)) =
                (app.backend.clone(), app.calendar_event_editor.clone())
            else {
                return Task::none();
            };
            app.status = "Saving event to CalDAV…".into();
            Task::perform(
                save_calendar_event(
                    backend,
                    editor,
                    app.caldav_config.clone(),
                    app.caldav_in_process_test_adapter,
                ),
                UiMessage::CalendarEventSaved,
            )
        }
        UiMessage::CalendarEventSaved(result) => {
            match result {
                Ok(event) => {
                    app.active_calendar_id = Some(event.calendar_id);
                    app.calendar_events
                        .retain(|candidate| candidate.id != event.id);
                    app.calendar_events.insert(0, event);
                    app.calendar_event_editor = None;
                    app.screen = Screen::CalendarEvents;
                    app.status = "Calendar event saved".into();
                }
                Err(error) => app.status = format!("Could not save event: {error}"),
            }
            Task::none()
        }
        UiMessage::CalendarEventDelete(id) => {
            app.calendar_event_delete_pending = Some(id);
            Task::none()
        }
        UiMessage::CalendarEventDeleteCancel => {
            app.calendar_event_delete_pending = None;
            Task::none()
        }
        UiMessage::CalendarEventDeleteConfirm => {
            let (Some(backend), Some(id)) =
                (app.backend.clone(), app.calendar_event_delete_pending)
            else {
                return Task::none();
            };
            Task::perform(
                delete_calendar_event(
                    backend,
                    id,
                    app.caldav_config.clone(),
                    app.caldav_in_process_test_adapter,
                ),
                move |result| UiMessage::CalendarEventDeleted(id, result),
            )
        }
        UiMessage::CalendarEventDeleted(id, result) => {
            match result {
                Ok(()) => {
                    app.calendar_events.retain(|event| event.id != id);
                    app.calendar_event_delete_pending = None;
                    app.status = "Calendar event deleted".into();
                }
                Err(error) => app.status = format!("Could not delete event: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenOpenPgp => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.screen = Screen::OpenPgpSettings;
            if app.openpgp_editor.account_id.is_none() {
                app.openpgp_editor.account_id = app.accounts.first().map(|account| account.id);
            }
            app.status = "Loading OpenPGP search policy and secret-key providers…".into();
            Task::perform(
                load_openpgp(backend, app.accounts.clone()),
                UiMessage::OpenPgpLoaded,
            )
        }
        UiMessage::OpenPgpLoaded(result) => {
            match result {
                Ok(data) => {
                    app.openpgp_search = data.search;
                    app.openpgp_providers = data.providers;
                    app.status = "OpenPGP settings are current".into();
                }
                Err(error) => app.status = format!("Could not load OpenPGP settings: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenPgpToggleSearch => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            let enabled =
                app.openpgp_search.policy != lizard_mail_backend::OpenPgpSearchPolicy::Enabled;
            Task::perform(
                set_openpgp_search(backend, enabled),
                UiMessage::OpenPgpSearchChanged,
            )
        }
        UiMessage::OpenPgpSearchChanged(result) => {
            match result {
                Ok(status) => {
                    app.openpgp_search = status;
                    app.status = "Encrypted-mail search policy updated".into();
                }
                Err(error) => app.status = format!("Could not update encrypted search: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenPgpCycleMode => {
            app.openpgp_editor.mode = app.openpgp_editor.mode.next();
            Task::none()
        }
        UiMessage::OpenPgpSelectSigningProfile(profile) => {
            app.openpgp_editor.signing_profile = profile;
            Task::none()
        }
        UiMessage::OpenPgpSelectAccount(id) => {
            app.openpgp_editor.account_id = Some(id);
            Task::none()
        }
        UiMessage::OpenPgpValueChanged(mode, value) => {
            *app.openpgp_editor.primary_value_mut(mode) = value;
            Task::none()
        }
        UiMessage::OpenPgpCardSerialChanged(value) => {
            app.openpgp_editor.card_serial = value;
            Task::none()
        }
        UiMessage::OpenPgpHomeChanged(value) => {
            app.openpgp_editor.gnu_pg_home = value;
            Task::none()
        }
        UiMessage::OpenPgpPassphraseChanged(value) => {
            app.openpgp_editor.passphrase = Zeroizing::new(value);
            Task::none()
        }
        UiMessage::OpenPgpRegister => {
            if app.openpgp_pending_mode.is_some() {
                return Task::none();
            }
            let (Some(backend), Some(account_id)) =
                (app.backend.clone(), app.openpgp_editor.account_id)
            else {
                app.status = "Choose a mail account first".into();
                return Task::none();
            };
            let editor = app.openpgp_editor.clone();
            let generating_key = editor.mode == OpenPgpEditorMode::GenerateSoftware;
            app.openpgp_pending_mode = Some(editor.mode);
            app.status = format!("{}…", editor.mode.label());
            let register = Task::perform(
                register_openpgp_provider(backend, account_id, editor),
                UiMessage::OpenPgpRegistered,
            );
            if generating_key {
                Task::batch([
                    text_input::focus(text_input::Id::new(OPENPGP_GENERATION_INPUT_ID)),
                    register,
                ])
            } else {
                register
            }
        }
        UiMessage::OpenPgpGenerationInputChanged(mut value) => {
            if app.openpgp_pending_mode == Some(OpenPgpEditorMode::GenerateSoftware) {
                value.truncate(value.floor_char_boundary(OPENPGP_KEY_GENERATION_INPUT_LIMIT));
                app.openpgp_generation_input = Zeroizing::new(value);
            }
            Task::none()
        }
        UiMessage::OpenPgpRegistered(result) => {
            let mode = app.openpgp_pending_mode.take();
            app.openpgp_generation_input.zeroize();
            match result {
                Ok(status) => {
                    app.status = status;
                    if let Some(mode) = mode {
                        app.openpgp_editor.primary_value_mut(mode).clear();
                        match mode {
                            OpenPgpEditorMode::RegisterYubiKey => {
                                app.openpgp_editor.card_serial.clear()
                            }
                            OpenPgpEditorMode::ImportSoftware => {
                                app.openpgp_editor.passphrase.zeroize()
                            }
                            _ => {}
                        }
                    }
                }
                Err(error) => {
                    app.status = format!("Could not configure OpenPGP provider: {error}");
                    return Task::none();
                }
            }
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                load_openpgp(backend, app.accounts.clone()),
                UiMessage::OpenPgpLoaded,
            )
        }
        UiMessage::OpenPgpSetDefault(account_id, fingerprint) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                set_default_openpgp_provider(backend, account_id, fingerprint),
                UiMessage::OpenPgpProviderChanged,
            )
        }
        UiMessage::OpenPgpRemoveProvider(account_id, fingerprint) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                remove_openpgp_provider(backend, account_id, fingerprint),
                UiMessage::OpenPgpProviderChanged,
            )
        }
        UiMessage::OpenSecretKeyExport(account_id, fingerprint) => {
            let software_key = app.openpgp_providers.get(&account_id).is_some_and(|keys| {
                keys.iter().any(|key| {
                    key.fingerprint == fingerprint
                        && key.kind == lizard_mail_backend::OpenPgpSecretKeyProviderKind::Software
                })
            });
            if software_key && !app.export_in_progress {
                app.key_export = Some(KeyExport {
                    account_id,
                    fingerprint,
                    passphrase: Zeroizing::new(String::new()),
                    confirmation: Zeroizing::new(String::new()),
                });
            }
            Task::none()
        }
        UiMessage::KeyExportPassphraseChanged(value) => {
            if let Some(export) = &mut app.key_export {
                export.passphrase = Zeroizing::new(value);
            }
            Task::none()
        }
        UiMessage::KeyExportConfirmationChanged(value) => {
            if let Some(export) = &mut app.key_export {
                export.confirmation = Zeroizing::new(value);
            }
            Task::none()
        }
        UiMessage::CancelSecretKeyExport => {
            app.key_export = None;
            Task::none()
        }
        UiMessage::ConfirmSecretKeyExport => {
            if !app.key_export.as_ref().is_some_and(KeyExport::ready) || app.export_in_progress {
                return Task::none();
            }
            let export = app.key_export.take().expect("confirmed key export");
            let name = format!("{}-secret.pgp", export.fingerprint);
            begin_file_export(
                app,
                ExportTarget::SoftwareSecretKey {
                    account_id: export.account_id,
                    fingerprint: export.fingerprint,
                    passphrase: export.passphrase,
                },
                &name,
            )
        }
        UiMessage::OpenPgpProviderChanged(result) => {
            match result {
                Ok(status) => app.status = status,
                Err(error) => {
                    app.status = format!("Could not change OpenPGP provider: {error}");
                    return Task::none();
                }
            }
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                load_openpgp(backend, app.accounts.clone()),
                UiMessage::OpenPgpLoaded,
            )
        }
        UiMessage::OpenStorage => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.screen = Screen::Storage;
            app.status = "Measuring profile storage and account policies…".into();
            Task::perform(
                load_storage(backend, app.accounts.clone()),
                UiMessage::StorageLoaded,
            )
        }
        UiMessage::StorageLoaded(result) => {
            match result {
                Ok(data) => {
                    app.storage_usage = Some(data.usage);
                    app.storage_accounts = data.accounts;
                    app.status = "Storage information is current".into();
                }
                Err(error) => app.status = format!("Could not load storage information: {error}"),
            }
            Task::none()
        }
        UiMessage::StorageQuotaChanged(id, value) => {
            if let Some(settings) = app
                .storage_accounts
                .iter_mut()
                .find(|settings| settings.account_id == id)
            {
                settings.quota = value;
            }
            Task::none()
        }
        UiMessage::StorageCycleOffline(id) => {
            if let Some(settings) = app
                .storage_accounts
                .iter_mut()
                .find(|settings| settings.account_id == id)
            {
                settings.offline = match settings.offline {
                    OfflineDownloadPolicy::All => OfflineDownloadPolicy::OnDemand,
                    OfflineDownloadPolicy::OnDemand => {
                        OfflineDownloadPolicy::RecentDays { days: 30 }
                    }
                    _ => OfflineDownloadPolicy::All,
                };
            }
            Task::none()
        }
        UiMessage::StorageCycleRetention(id) => {
            if let Some(settings) = app
                .storage_accounts
                .iter_mut()
                .find(|settings| settings.account_id == id)
            {
                settings.retention = match settings.retention {
                    BodyRetentionPolicy::KeepAll => {
                        BodyRetentionPolicy::EvictRemoteAfterDays { days: 90 }
                    }
                    BodyRetentionPolicy::EvictRemoteAfterDays { .. } => {
                        BodyRetentionPolicy::KeepAll
                    }
                };
            }
            Task::none()
        }
        UiMessage::StorageToggleRetainStarred(id) => {
            if let Some(settings) = app
                .storage_accounts
                .iter_mut()
                .find(|settings| settings.account_id == id)
            {
                settings.retain_starred = !settings.retain_starred;
            }
            Task::none()
        }
        UiMessage::StorageSaveAccount(id) => {
            let (Some(backend), Some(settings)) = (
                app.backend.clone(),
                app.storage_accounts
                    .iter()
                    .find(|settings| settings.account_id == id)
                    .cloned(),
            ) else {
                return Task::none();
            };
            Task::perform(
                save_storage_account(backend, settings),
                UiMessage::StorageAccountSaved,
            )
        }
        UiMessage::StorageAccountSaved(result) => {
            match result {
                Ok(status) => app.status = status,
                Err(error) => app.status = format!("Could not save storage policy: {error}"),
            }
            Task::none()
        }
        UiMessage::StorageRunRetention(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.status = "Applying the configured retention policy to recoverable bodies…".into();
            Task::perform(
                run_retention(backend, id),
                UiMessage::StorageRetentionFinished,
            )
        }
        UiMessage::StorageRetentionFinished(result) => {
            match result {
                Ok(status) => app.status = status,
                Err(error) => app.status = format!("Retention failed: {error}"),
            }
            Task::none()
        }
        UiMessage::StorageAudit(full) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.status = if full {
                "Verifying database, references, and every blob hash…".into()
            } else {
                "Running quick storage integrity audit…".into()
            };
            Task::perform(run_storage_audit(backend, full), UiMessage::StorageAudited)
        }
        UiMessage::StorageAudited(result) => {
            match result {
                Ok(report) => {
                    app.status = if report.healthy {
                        "Storage audit passed".into()
                    } else {
                        format!("Storage audit found {} issue(s)", report.issues.len())
                    };
                    app.integrity_audit = Some(report);
                }
                Err(error) => app.status = format!("Storage audit failed: {error}"),
            }
            Task::none()
        }
        UiMessage::StorageTransferCycleKind => {
            app.storage_transfer.kind = app.storage_transfer.kind.next();
            Task::none()
        }
        UiMessage::StorageTransferCycleFormat => {
            app.storage_transfer.format = match app.storage_transfer.format.clone() {
                MailExportFormat::Mbox => MailExportFormat::Maildir,
                MailExportFormat::Maildir => MailExportFormat::EmlDirectory,
                MailExportFormat::EmlDirectory => MailExportFormat::Mbox,
            };
            Task::none()
        }
        UiMessage::StorageTransferSourceChanged(value) => {
            app.storage_transfer.source = value;
            Task::none()
        }
        UiMessage::StorageTransferDestinationChanged(value) => {
            app.storage_transfer.destination = value;
            Task::none()
        }
        UiMessage::StorageTransferRun => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            let editor = app.storage_transfer.clone();
            app.status = format!("{}…", editor.kind.label());
            Task::perform(
                run_storage_transfer(backend, editor),
                UiMessage::StorageTransferFinished,
            )
        }
        UiMessage::StorageTransferFinished(result) => {
            match result {
                Ok(status) => app.status = status,
                Err(error) => app.status = format!("Storage transfer failed: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenPreferences => {
            app.screen = Screen::Preferences;
            Task::none()
        }
        UiMessage::AppearanceCycle => {
            app.appearance = app.appearance.next();
            save_preferences_task(app)
        }
        UiMessage::ToggleCompactRows => {
            app.compact_rows = !app.compact_rows;
            save_preferences_task(app)
        }
        UiMessage::ToggleDesktopNotifications => {
            app.notifications.enabled = !app.notifications.enabled;
            save_preferences_task(app)
        }
        UiMessage::ToggleExecutableAttachments => {
            app.allow_executable_attachments = !app.allow_executable_attachments;
            save_preferences_task(app)
        }
        UiMessage::ExternalEditorChanged(value) => {
            app.external_editor = value;
            Task::none()
        }
        UiMessage::SavePreferences => save_preferences_task(app),
        UiMessage::PreferencesSaved(result) => {
            match result {
                Ok(()) => app.status = "Desktop preferences saved".into(),
                Err(error) => app.status = format!("Could not save preferences: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenHelp => {
            app.screen = Screen::Help;
            Task::none()
        }
        UiMessage::DesktopNotificationReady(count) => {
            if app.notifications.enabled {
                notifications::show(count)
            } else {
                Task::none()
            }
        }
        UiMessage::DesktopNotificationFinished => Task::none(),
        UiMessage::BackendEvents(events) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            let count = events.len();
            let kinds = events
                .iter()
                .map(|event| event.kind.as_str())
                .collect::<HashSet<_>>();
            let mut tasks = vec![app.notifications.handle(backend.clone(), &events)];
            if kinds.contains("carddav_changed") {
                tasks.push(carddav::refresh(app, true));
                tasks.push(refresh_active_reader_toolbar(app));
                tasks.extend(reload_all_queues(app));
            } else if app.screen == Screen::CardDav
                && kinds.iter().any(|k| {
                    k.starts_with("contact_") || matches!(*k, "contacts_merged" | "carddav_status")
                })
            {
                tasks.push(carddav::refresh(app, false));
            }
            let reconciled = events
                .iter()
                .filter(|event| event.kind == "message_copies_reconciled")
                .filter_map(|event| {
                    event
                        .payload
                        .get("removed_message_id")?
                        .as_str()?
                        .parse()
                        .ok()
                })
                .collect::<HashSet<MessageId>>();
            if !reconciled.is_empty() {
                tasks.push(remove_messages_from_view(app, &reconciled));
                tasks.push(refresh_active_filtered_list(app));
            } else if app.scope == ListScope::Sent
                && kinds.iter().any(|kind| {
                    kind.starts_with("message_")
                        || kind.starts_with("folder_")
                        || kind.starts_with("mailbox_")
                        || kind == &"submission_sent"
                })
            {
                tasks.push(refresh_active_filtered_list(app));
            } else if kinds.contains("local_spam_batch_reclassified") {
                tasks.push(refresh_active_search(app));
            }
            if kinds.iter().any(|kind| {
                kind.starts_with("message_")
                    || kind.starts_with("thread_")
                    || kind.starts_with("filter_rule_")
                    || matches!(
                        *kind,
                        "contact_added"
                            | "contact_updated"
                            | "contact_removed"
                            | "contact_relationship_changed"
                            | "contacts_merged"
                            | "meta_contact_added"
                            | "meta_contact_updated"
                            | "meta_contact_removed"
                            | "local_spam_batch_reclassified"
                    )
            }) {
                tasks.extend(reload_all_queues(app));
            }
            if app.screen == Screen::Mail
                && app.scope == ListScope::Sent
                && kinds.iter().any(|kind| kind.starts_with("submission_"))
            {
                tasks.push(Task::perform(load_outgoing(backend.clone()), |result| {
                    UiMessage::OutgoingLoaded(Screen::Mail, result)
                }));
            }
            if kinds.iter().any(|kind| {
                kind.starts_with("thread_")
                    || kind.starts_with("user_tag_")
                    || matches!(
                        *kind,
                        "message_user_tag_changed"
                            | "contact_relationship_changed"
                            | "meta_contact_added"
                            | "meta_contact_removed"
                            | "meta_contact_updated"
                    )
            }) {
                tasks.push(refresh_active_reader_toolbar(app));
            }
            if !reconciled.is_empty() || kinds.iter().any(|kind| kind.starts_with("mail_task_")) {
                tasks.push(Task::perform(
                    load_tasks(backend.clone()),
                    UiMessage::TasksReloaded,
                ));
            }
            if kinds
                .iter()
                .any(|kind| kind.starts_with("folder_") || kind.starts_with("mailbox_"))
            {
                tasks.push(Task::perform(
                    load_folders(backend.clone()),
                    UiMessage::FoldersReloaded,
                ));
            }
            if kinds.iter().any(|kind| {
                kind.starts_with("saved_search_")
                    || kind.starts_with("user_tag_")
                    || kind.starts_with("filter_rule_")
                    || kind.starts_with("heuristic_")
            }) && matches!(
                app.screen,
                Screen::Organization
                    | Screen::SavedSearchEdit
                    | Screen::FilterRuleEdit
                    | Screen::HeuristicEdit
            ) {
                tasks.push(Task::perform(
                    load_organization(backend.clone()),
                    UiMessage::OrganizationLoaded,
                ));
            }
            if kinds.iter().any(|kind| {
                kind.starts_with("contact_")
                    || kind == &"carddav_changed"
                    || kind == &"contacts_merged"
                    || kind.starts_with("meta_contact_")
            }) && matches!(
                app.screen,
                Screen::Contacts
                    | Screen::ContactEdit
                    | Screen::ContactHistory
                    | Screen::ContactKeys
                    | Screen::ContactMerge
                    | Screen::ContactTransfer
                    | Screen::ContactGroups
                    | Screen::MetaContacts
                    | Screen::MetaContactEdit
                    | Screen::MetaContactMembers
                    | Screen::MailingListSuggestions
            ) {
                let return_screen = app.screen;
                tasks.push(Task::perform(
                    load_contact_management(backend.clone()),
                    move |result| UiMessage::ContactManagementRefreshed(return_screen, result),
                ));
            }
            if kinds.iter().any(|kind| kind.starts_with("calendar_")) {
                tasks.push(Task::perform(
                    load_calendars(backend.clone()),
                    UiMessage::CalendarsLoaded,
                ));
                if app.screen == Screen::CalendarEvents {
                    if let Some(calendar_id) = app.active_calendar_id {
                        tasks.push(Task::perform(
                            load_calendar_events(backend.clone(), calendar_id, None),
                            move |result| UiMessage::CalendarEventsLoaded(calendar_id, result),
                        ));
                    }
                }
            }
            if kinds.iter().any(|kind| kind.starts_with("openpgp_"))
                && app.screen == Screen::OpenPgpSettings
            {
                tasks.push(Task::perform(
                    load_openpgp(backend.clone(), app.accounts.clone()),
                    UiMessage::OpenPgpLoaded,
                ));
            }
            if kinds.iter().any(|kind| {
                kind == &"account_storage_quota_updated"
                    || kind == &"account_body_policy_changed"
                    || kind.starts_with("message_body_")
            }) && app.screen == Screen::Storage
            {
                tasks.push(Task::perform(
                    load_storage(backend.clone(), app.accounts.clone()),
                    UiMessage::StorageLoaded,
                ));
            }
            app.status = format!("Applied {count} live backend change event(s)");
            Task::batch(tasks)
        }
    }
}

fn view(app: &App) -> Element<'_, UiMessage> {
    let content: Element<'_, UiMessage> = match app.screen {
        Screen::Connection => connection::view(app),
        Screen::Mail => row![message_list(app), reader(app)]
            .width(Length::Fill)
            .height(Length::Fill)
            .into(),
        Screen::TrashConfirm => trash_confirm_view(app),
        Screen::Accounts => accounts_view(app),
        Screen::Identities => identities::view(app),
        Screen::AccountEdit => account_editor_view(app),
        Screen::InitialContacts => initial_setup::view(app),
        Screen::ComposeAccount => compose_account_view(app),
        Screen::Compose => compose_view(app),
        Screen::ComposeReview => compose_review_view(app),
        Screen::Outgoing(view) => outgoing_view(app, view),
        Screen::RawMessage => raw_message_view(app),
        Screen::MessageMove => message_move::view(app),
        Screen::MessageTags => message_tags_view(app),
        Screen::SecurityEvidence => security_evidence_view(app),
        Screen::LinkReview => link_review_view(app),
        Screen::AttachmentReview => attachment_review_view(app),
        Screen::Waiting => waiting::view(app),
        Screen::Folders => folders_view(app),
        Screen::FolderEdit => folder_editor_view(app),
        Screen::Contacts => contacts_view(app),
        Screen::CardDav => carddav::view(app),
        Screen::ContactEdit => contact_editor_view(app),
        Screen::ContactHistory => contact_history_view(app),
        Screen::ContactKeys => contact_keys_view(app),
        Screen::ContactMerge => contact_merge_view(app),
        Screen::ContactTransfer => contact_transfer_view(app),
        Screen::ContactGroups => contact_groups_view(app),
        Screen::MetaContacts => meta_contacts_view(app),
        Screen::MetaContactEdit => meta_contact_editor_view(app),
        Screen::MetaContactMembers => meta_contact_members_view(app),
        Screen::MailingListSuggestions => mailing_list_suggestions_view(app),
        Screen::Organization => organization_view(app),
        Screen::SavedSearchEdit => saved_search_editor_view(app),
        Screen::FilterRuleEdit => filter_editor_view(app),
        Screen::HeuristicEdit => heuristic_editor_view(app),
        Screen::TaskEdit => task_editor_view(app),
        Screen::Calendars => calendars_view(app),
        Screen::CalendarAccountEdit => calendar_account_editor_view(app),
        Screen::CalendarEvents => calendar_events_view(app),
        Screen::CalendarEventEdit => calendar_event_editor_view(app),
        Screen::OpenPgpSettings => openpgp_settings_view(app),
        Screen::Storage => storage_view(app),
        Screen::Preferences => preferences_view(app),
        Screen::Help => help_view(app),
    };
    let main: Element<'_, UiMessage> = if app.screen == Screen::Connection {
        content
    } else {
        row![sidebar(app), content]
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    };
    let backend_label = app.backend.as_ref().and_then(|backend| {
        if backend.is_read_only() {
            Some("Read-only backend")
        } else if backend.is_remote() {
            Some(match backend.access() {
                lizard_mail_backend::http_api::Access::Admin => "Remote backend · Admin",
                _ => "Remote backend · Read/write",
            })
        } else {
            None
        }
    });
    let mut status_row = row![
        text(&app.status).size(12).color(MUTED),
        Space::with_width(Length::Fill),
    ]
    .align_y(alignment::Vertical::Center)
    .spacing(12);
    if let Some(label) = backend_label {
        status_row = status_row.push(text(label).size(11).color(FYI));
    }
    let status = container(
        status_row.push(
            text(format!("Profile · {}", compact_path(&app.profile)))
                .size(11)
                .color(Color::from_rgb(0.39, 0.43, 0.50)),
        ),
    )
    .height(Length::Fixed(26.0))
    .padding([4, 12])
    .style(panel(READER_CHROME, LINE));
    let mut content = column![];
    if let Some(warning) = &app.reader_font_warning {
        content = content.push(reader_font_alert(warning, app.checking_reader_fonts));
    }
    container(content.push(main).push(status))
        .width(Length::Fill)
        .height(Length::Fill)
        .style(panel(CANVAS, CANVAS))
        .into()
}

fn reader_font_alert(warning: &reader_fonts::Warning, checking: bool) -> Element<'_, UiMessage> {
    let install = warning.install.unwrap_or(
        "Search the web for your distribution's DejaVu Sans, Sans Mono, and Serif font packages.",
    );
    container(
        column![
            text("Required fonts are missing. Email will open as plain text.").size(14),
            text(format!(
                "Missing font files: {}",
                warning.missing.join(", ")
            ))
            .size(12),
            text(install).size(13),
            button(
                text(if checking {
                    "Checking…"
                } else {
                    "Check again"
                })
                .size(12)
            )
            .on_press_maybe((!checking).then_some(UiMessage::CheckReaderFonts)),
        ]
        .spacing(5),
    )
    .padding([9, 14])
    .width(Length::Fill)
    .style(panel(READER_CHROME, FYI))
    .into()
}

fn sidebar(app: &App) -> Element<'_, UiMessage> {
    let brand = row![
        image_widget(parr_logo_handle())
            .width(Length::Fixed(44.0))
            .height(Length::Fixed(44.0)),
        column![
            text("PARR").size(18).color(Color::WHITE),
            text("MAIL").size(10).color(MUTED)
        ]
        .spacing(0),
    ]
    .spacing(10)
    .align_y(alignment::Vertical::Center);
    let compose = button(
        row![text("+").size(22), text("New message").size(14)]
            .spacing(10)
            .align_y(alignment::Vertical::Center),
    )
    .padding([10, 14])
    .width(Length::Fill)
    .style(nav_button(true, ACTION))
    .on_press_maybe(app.action(UiMessage::StartCompose));
    let workflow_refresh = delayed_tooltip::help(
        button(sync_icon::view())
            .padding(4)
            .style(nav_button(false, MUTED))
            .on_press_maybe(app.action(UiMessage::SyncAllAccounts)),
        "Synchronize every mail account now. You can also double-click any workflow below.",
    );
    let mut queues = column![
        row![
            text("WORKFLOWS").size(10).color(MUTED),
            Space::with_width(Length::Fill),
            workflow_refresh,
        ]
        .align_y(alignment::Vertical::Center)
    ]
    .spacing(5);
    for queue in Queue::ALL {
        queues = queues.push(double_click::on_double_click(
            button(
                row![
                    text(queue.label()).size(14),
                    Space::with_width(Length::Fill),
                    count_badge(app.queue_count(queue), queue.accent())
                ]
                .align_y(alignment::Vertical::Center),
            )
            .width(Length::Fill)
            .padding([8, 10])
            .style(nav_button(
                app.queue == queue && matches!(app.scope, ListScope::Queue),
                queue.accent(),
            ))
            .on_press(UiMessage::SelectQueue(queue)),
            UiMessage::SyncAllAccounts,
        ));
    }
    let mut folders = column![row![
        text("FOLDERS").size(10).color(MUTED),
        Space::with_width(Length::Fill),
        button(text("Manage").size(10))
            .padding([3, 6])
            .style(nav_button(
                matches!(app.screen, Screen::Folders | Screen::FolderEdit),
                COLD
            ))
            .on_press(UiMessage::OpenFolders),
    ]
    .align_y(alignment::Vertical::Center)]
    .spacing(3);
    let mut visible_folders = app.folders.iter().collect::<Vec<_>>();
    visible_folders.sort_by(|left, right| {
        let left_digit = app
            .folder_shortcuts
            .iter()
            .find_map(|(digit, id)| (*id == left.id).then_some(*digit));
        let right_digit = app
            .folder_shortcuts
            .iter()
            .find_map(|(digit, id)| (*id == right.id).then_some(*digit));
        left_digit
            .is_none()
            .cmp(&right_digit.is_none())
            .then_with(|| {
                left_digit
                    .map(folder_shortcut_rank)
                    .cmp(&right_digit.map(folder_shortcut_rank))
            })
            .then_with(|| left.name.cmp(&right.name))
    });
    for folder in visible_folders.iter().take(8) {
        let selected = matches!(&app.scope, ListScope::Folder(id, _) if *id == folder.id);
        let digit = app
            .folder_shortcuts
            .iter()
            .find_map(|(digit, id)| (*id == folder.id).then_some(*digit));
        let label = digit.map_or_else(
            || shorten(&folder.name, 24),
            |digit| format!("{digit}  {}", shorten(&folder.name, 20)),
        );
        folders = folders.push(
            button(text(label).size(13))
                .width(Length::Fill)
                .padding([6, 10])
                .style(nav_button(selected, Color::from_rgb(0.36, 0.63, 0.83)))
                .on_press(UiMessage::OpenFolder(folder.id)),
        );
    }
    if visible_folders.len() > 8 {
        folders = folders.push(
            text(format!("+ {} more", visible_folders.len() - 8))
                .size(11)
                .color(MUTED),
        );
    }
    let outgoing = column![
        text("MAILBOX").size(10).color(MUTED),
        button(text(format!("Drafts  {}", app.drafts.len())).size(13))
            .width(Length::Fill)
            .padding([6, 10])
            .style(nav_button(
                matches!(app.screen, Screen::Outgoing(OutgoingView::Drafts)),
                FYI
            ))
            .on_press(UiMessage::OpenOutgoing(OutgoingView::Drafts)),
        button(
            text(format!(
                "Outbox  {}",
                pending_submission_count(&app.submissions)
            ))
            .size(13)
        )
        .width(Length::Fill)
        .padding([6, 10])
        .style(nav_button(
            matches!(app.screen, Screen::Outgoing(OutgoingView::Outbox)),
            COLD
        ))
        .on_press(UiMessage::OpenOutgoing(OutgoingView::Outbox)),
        button(text("Sent").size(13))
            .width(Length::Fill)
            .padding([6, 10])
            .style(nav_button(
                app.screen == Screen::Mail && app.scope == ListScope::Sent,
                SUCCESS
            ))
            .on_press(UiMessage::OpenSent),
    ]
    .spacing(3);
    let account_copy = if app.accounts.is_empty() {
        "Add an account"
    } else if app.accounts.len() == 1 {
        "1 account"
    } else {
        "Accounts"
    };
    let account_button = button(text(account_copy).size(13))
        .width(Length::Fill)
        .padding([8, 10])
        .style(nav_button(
            matches!(app.screen, Screen::Accounts | Screen::AccountEdit),
            SUCCESS,
        ))
        .on_press(UiMessage::OpenAccounts);
    let contacts_button = button(text(format!("Contacts  {}", app.contacts.len())).size(13))
        .width(Length::Fill)
        .padding([8, 10])
        .style(nav_button(
            matches!(
                app.screen,
                Screen::Contacts
                    | Screen::ContactEdit
                    | Screen::ContactHistory
                    | Screen::ContactKeys
                    | Screen::ContactMerge
                    | Screen::ContactTransfer
                    | Screen::ContactGroups
                    | Screen::MetaContacts
                    | Screen::MetaContactEdit
                    | Screen::MetaContactMembers
                    | Screen::MailingListSuggestions
                    | Screen::CardDav
            ),
            SUCCESS,
        ))
        .on_press(UiMessage::OpenContacts);
    let tools = column![
        button(text("Organization").size(12))
            .width(Length::Fill)
            .padding([6, 10])
            .style(nav_button(
                matches!(
                    app.screen,
                    Screen::Organization
                        | Screen::SavedSearchEdit
                        | Screen::FilterRuleEdit
                        | Screen::HeuristicEdit
                ),
                FYI
            ))
            .on_press(UiMessage::OpenOrganization),
        button(text("Calendars").size(12))
            .width(Length::Fill)
            .padding([6, 10])
            .style(nav_button(
                matches!(
                    app.screen,
                    Screen::Calendars
                        | Screen::CalendarAccountEdit
                        | Screen::CalendarEvents
                        | Screen::CalendarEventEdit
                ),
                COLD
            ))
            .on_press(UiMessage::OpenCalendars),
        row![
            button(text("OpenPGP").size(11))
                .padding([5, 7])
                .style(nav_button(
                    matches!(app.screen, Screen::OpenPgpSettings),
                    SUCCESS
                ))
                .on_press(UiMessage::OpenOpenPgp),
            button(text("Storage").size(11))
                .padding([5, 7])
                .style(nav_button(matches!(app.screen, Screen::Storage), MUTED))
                .on_press(UiMessage::OpenStorage),
        ]
        .spacing(4),
        row![
            button(text("Settings").size(11))
                .padding([5, 7])
                .style(nav_button(matches!(app.screen, Screen::Preferences), MUTED))
                .on_press(UiMessage::OpenPreferences),
            button(text("? Help").size(11))
                .padding([5, 7])
                .style(nav_button(matches!(app.screen, Screen::Help), MUTED))
                .on_press(UiMessage::OpenHelp),
        ]
        .spacing(4),
    ]
    .spacing(3);
    let navigation = column![
        queues,
        horizontal_rule(1).style(rule_style(LINE)),
        outgoing,
        folders,
        contacts_button,
        account_button,
        tools
    ]
    .spacing(16);
    let navigation =
        scrollable(container(navigation).padding(Padding::new(0.0).right(12))).height(Length::Fill);
    container(column![brand, compose, navigation].spacing(16))
        .padding(16)
        .width(Length::Fixed(MAIL_SIDEBAR_WIDTH as f32))
        .height(Length::Fill)
        .style(panel(SIDEBAR, LINE))
        .into()
}

fn management_header(title: &str, subtitle: &str) -> Element<'static, UiMessage> {
    container(
        column![
            text(title.to_owned()).size(26).color(Color::WHITE),
            text(subtitle.to_owned()).size(12).color(MUTED),
        ]
        .spacing(5),
    )
    .padding([20, 24])
    .width(Length::Fill)
    .style(panel(READER_CHROME, LINE))
    .into()
}

fn trash_confirm_view(app: &App) -> Element<'_, UiMessage> {
    let Some(confirmation) = &app.trash_confirmation else {
        return empty_state("Nothing to delete", "Return to Mail and choose a message.");
    };
    let detail = if confirmation.local_only == 1 {
        "One selected message has no server copy. Trash will permanently delete its local bytes and metadata; this cannot be undone.".to_owned()
    } else {
        format!(
            "{} selected messages have no server copy. Trash will permanently delete their local bytes and metadata; this cannot be undone.",
            confirmation.local_only
        )
    };
    container(
        column![
            text("Permanently delete local-only mail?")
                .size(26)
                .color(DANGER),
            text(detail).size(13).color(Color::WHITE),
            text("Messages with server copies will only be queued for the server Trash folder.")
                .size(12)
                .color(MUTED),
            row![
                button(text("Cancel").size(12))
                    .padding([9, 14])
                    .style(nav_button(false, MUTED))
                    .on_press(UiMessage::TrashCancel),
                button(text("Permanently delete local-only mail").size(12))
                    .padding([9, 14])
                    .style(nav_button(true, DANGER))
                    .on_press_maybe(app.action(UiMessage::TrashConfirm)),
            ]
            .spacing(8),
        ]
        .spacing(14)
        .max_width(650),
    )
    .padding(32)
    .center_x(Length::Fill)
    .center_y(Length::Fill)
    .width(Length::Fill)
    .height(Length::Fill)
    .style(panel(READER_CHROME, LINE))
    .into()
}

fn accounts_view(app: &App) -> Element<'_, UiMessage> {
    let mut cards = column![].spacing(10);
    for account in &app.accounts {
        let imap = account.imap.as_ref();
        let address = imap
            .map(|settings| settings.username.as_str())
            .or_else(|| account.jmap.as_ref().map(|settings| settings.username.as_str()))
            .unwrap_or("local account");
        let server = imap
            .map(|settings| {
                format!(
                    "{}:{} · {}",
                    settings.host,
                    settings.port,
                    imap_security_label(settings.security)
                )
            })
            .or_else(|| account.jmap.as_ref().map(|settings| format!("JMAP · {}", settings.session_url)))
            .unwrap_or_else(|| "Local storage".into());
        let state = app.account_states.get(&account.id);
        let reconnect = app
            .account_sync_errors
            .get(&account.id)
            .or_else(|| state.and_then(|state| state.last_error.as_ref()))
            .is_some_and(|error| error.contains("Reconnect account:"));
        let state_copy = account_sync_label(app, account.id);
        let sync_failed = !app.syncing_accounts.contains(&account.id)
            && !app.sync_queue.contains(&account.id)
            && (app.account_sync_errors.contains_key(&account.id)
                || state.is_some_and(|state| state.status == ImapAccountSyncStatus::Error));
        let progress = state
            .filter(|state| state.hydration_total_messages > 0)
            .map(|state| {
                format!(
                    " · verified {}/{}",
                    state.hydration_completed_messages, state.hydration_total_messages
                )
            })
            .unwrap_or_default();
        let deleting = app.account_delete_pending == Some(account.id);
        let controls: Element<'_, UiMessage> = if deleting {
            let impact = app.account_delete_impact;
            let summary = match impact {
                Some(impact) if impact.has_unsent_mail() => format!(
                    "This account contains {} unsent draft record(s) and {} non-sent Outbox submission(s). Removing it will discard them, along with local mail, folders, sync state, and managed credentials.",
                    impact.unsent_drafts, impact.unsent_submissions
                ),
                Some(_) => "No unsent drafts or submissions were found. Removing this account also removes its local mail, folders, sync state, and managed credentials.".into(),
                None => "Checking for unsent drafts and Outbox submissions…".into(),
            };
            let confirm = if impact.is_some_and(AccountRemovalImpact::has_unsent_mail) {
                button(text("Discard unsent mail and remove").size(11))
                    .padding([7, 10])
                    .style(nav_button(true, DANGER))
                    .on_press_maybe(app.action(UiMessage::AccountForceDelete))
            } else {
                button(text("Remove account").size(11))
                    .padding([7, 10])
                    .style(nav_button(true, DANGER))
                    .on_press_maybe(
                        impact
                            .map(|_| UiMessage::AccountConfirmDelete)
                            .and_then(|message| app.action(message)),
                    )
            };
            column![
                text(summary).size(11).color(DANGER),
                text(format!("Type {:?} to confirm.", account.name))
                    .size(11)
                    .color(DANGER),
                row![
                    text_input("Account label", &app.account_delete_text)
                        .on_input(UiMessage::AccountDeleteTextChanged)
                        .padding(7)
                        .size(11)
                        .style(search_style),
                    button(text("Cancel").size(11))
                        .padding([7, 10])
                        .style(nav_button(false, MUTED))
                        .on_press(UiMessage::AccountCancelDelete),
                    confirm,
                ]
                .spacing(7),
            ]
            .spacing(7)
            .into()
        } else {
            let sync_label = if app.syncing_accounts.contains(&account.id) {
                "Synchronizing…"
            } else {
                "Synchronize"
            };
            let mut sync = button(text(sync_label).size(11))
                .padding([7, 10])
                .style(nav_button(false, COLD));
            if !app.syncing_accounts.contains(&account.id) {
                sync = sync.on_press_maybe(app.action(UiMessage::AccountSync(account.id)));
            }
            row![
                text(format!("{state_copy}{progress}"))
                    .size(11)
                    .color(if sync_failed { DANGER } else { MUTED }),
                Space::with_width(Length::Fill),
                sync,
                small_button(
                    "Sending identities",
                    COLD,
                    UiMessage::Identities(identities::Event::Open(account.id))
                ),
                button(
                    text(if reconnect {
                        "Reconnect account"
                    } else {
                        "Edit"
                    })
                    .size(11)
                )
                .padding([7, 10])
                .style(nav_button(false, FYI))
                .on_press_maybe(app.action(UiMessage::AccountEdit(account.id))),
                button(text("Remove").size(11))
                    .padding([7, 10])
                    .style(nav_button(false, DANGER))
                    .on_press_maybe(app.action(UiMessage::AccountDelete(account.id))),
            ]
            .spacing(7)
            .align_y(alignment::Vertical::Center)
            .into()
        };
        cards = cards.push(
            container(
                column![
                    row![
                        column![
                            text(&account.name).size(17).color(Color::WHITE),
                            text(address)
                                .size(12)
                                .color(Color::from_rgb(0.77, 0.80, 0.85)),
                            text(server).size(11).color(MUTED),
                        ]
                        .spacing(3),
                        Space::with_width(Length::Fill),
                        text(if app.jmap_submission_accounts.contains(&account.id) {
                            "JMAP with sending"
                        } else if account.kind == AccountKind::Jmap {
                            "JMAP"
                        } else if app.smtp_accounts.contains_key(&account.id) {
                            "IMAP + SMTP"
                        } else {
                            "IMAP only"
                        })
                        .size(10)
                        .color(
                            if app.smtp_accounts.contains_key(&account.id)
                                || app.jmap_submission_accounts.contains(&account.id) {
                                SUCCESS
                            } else {
                                FYI
                            }
                        ),
                    ],
                    controls,
                ]
                .spacing(12),
            )
            .padding(16)
            .width(Length::Fill)
            .style(panel(LIST_BG, LINE)),
        );
    }
    let mut controls = row![
        button(text("← Mail").size(12))
            .padding([8, 12])
            .style(nav_button(false, MUTED))
            .on_press(UiMessage::SelectQueue(app.queue)),
        button(text("Backend connection").size(12))
            .padding([8, 12])
            .style(nav_button(false, COLD))
            .on_press(UiMessage::Connection(connection::Event::Open)),
        Space::with_width(Length::Fill),
    ]
    .spacing(8);
    if app.initial_contacts.is_some() {
        controls = controls.push(
            button(text("Review starting contacts").size(12))
                .padding([8, 12])
                .style(nav_button(false, MUTED))
                .on_press_maybe(
                    app.action(UiMessage::InitialContacts(initial_setup::Message::Open)),
                ),
        );
    }
    let controls = controls.push(
        button(text("+ Add account").size(12))
            .padding([9, 14])
            .style(nav_button(true, SUCCESS))
            .on_press_maybe(app.action(UiMessage::AccountNew)),
    );
    let content: Element<'_, UiMessage> = if app.accounts.is_empty() {
        empty_state(
            "No mail accounts",
            if app.action(UiMessage::AccountNew).is_some() {
                "Connect an IMAP account to begin synchronizing mail."
            } else {
                "A backend admin can connect a mail account."
            },
        )
    } else {
        scrollable(container(cards).padding(Padding { top: 0.0, right: 24.0, bottom: 24.0, left: 24.0 }))
            .height(Length::Fill)
            .into()
    };
    column![
        management_header("Accounts", "Credentials are stored in the OS keychain when available; synchronization runs in an isolated worker."),
        container(controls).padding([12, 24]).width(Length::Fill),
        content,
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn account_editor_view(app: &App) -> Element<'_, UiMessage> {
    const SECURITY_HELP: &str = "TLS encrypts from the start. STARTTLS turns on encryption before sign-in. Use the option your provider lists. Switching also selects its usual port.";

    let Some(editor) = app.account_editor.as_ref() else {
        return empty_state(
            "No account editor",
            "Return to Accounts and choose an account.",
        );
    };
    if app.account_oauth_cancel.is_some() {
        return column![
            management_header(
                "Browser sign-in",
                "Complete sign-in in your default browser."
            ),
            container(keyboard_button::focusable(
                "cancel-sign-in",
                button(text("Cancel sign-in").size(12))
                    .padding([10, 14])
                    .style(nav_button(false, MUTED))
                    .on_press(UiMessage::AccountCancel),
                Some(UiMessage::AccountCancel),
            ))
            .padding(24),
        ]
        .into();
    }
    let title = if editor.oauth_reconnect && editor.oauth_provider.is_some() {
        "Reconnect account"
    } else if editor.account_id.is_some() {
        "Edit account"
    } else {
        "Connect mail account"
    };
    let switching = editor.switching_connection();
    let secret_placeholder = if editor.account_id.is_some() && !switching {
        "Leave blank to keep the stored credential"
    } else {
        match editor.authentication {
            AccountAuthentication::Password => "Password or provider app password",
            AccountAuthentication::OAuthAccessToken => "OAuth access token",
        }
    };
    let browser_choices = row![
        delayed_tooltip::help(
            account_button(
                "google-sign-in",
                "Google sign-in".into(),
                app.action(UiMessage::AccountSelectOAuth(OAuthProvider::Google)),
                if editor.oauth_provider == Some(OAuthProvider::Google) {
                    SUCCESS
                } else {
                    MUTED
                },
            ),
            "Fill in Gmail’s server settings for browser sign-in. You’ll need a Google desktop OAuth registration.",
        ),
        delayed_tooltip::help(
            account_button(
                "microsoft-sign-in",
                "Microsoft sign-in".into(),
                app.action(UiMessage::AccountSelectOAuth(OAuthProvider::Microsoft)),
                if editor.oauth_provider == Some(OAuthProvider::Microsoft) {
                    SUCCESS
                } else {
                    MUTED
                },
            ),
            "Fill in Microsoft’s mail server settings for browser sign-in. You’ll need a Microsoft desktop OAuth registration.",
        )
    ]
    .spacing(10);
    let credential_fields: Element<'_, UiMessage> = if let Some(provider) = editor.oauth_provider {
        let mut fields = column![form_field(
            "Desktop OAuth client ID",
            "Enter the client ID from the desktop app registration you use with this provider.",
            "Client ID from your provider's desktop app registration",
            &editor.oauth_client_id,
            AccountField::OAuthClientId,
            false,
        )]
        .spacing(10);
        if provider == OAuthProvider::Google {
            fields = fields.push(form_field(
                "Google desktop client secret",
                "Use the client secret from the same Google desktop app registration. Leave this blank if your registration works without one.",
                "Enter it if your registration requires one",
                editor.secret.as_str(),
                AccountField::Secret,
                true,
            ));
        }
        fields.into()
    } else {
        form_field(
            "Credential",
            match editor.authentication {
                AccountAuthentication::Password => {
                    "Enter the password your provider requires for mail. Some providers issue a separate app password."
                }
                AccountAuthentication::OAuthAccessToken => {
                    "Paste an access token you already obtained for mail. It expires. Browser sign-in can refresh tokens for supported providers."
                }
            },
            secret_placeholder,
            editor.secret.as_str(),
            AccountField::Secret,
            true,
        )
    };
    let mut names = row![form_field(
        "Account label",
        "Choose a label such as Personal or Work. Parr Mail uses it to identify this mailbox in Accounts and in the account picker.",
        "Personal",
        &editor.name,
        AccountField::Name,
        false,
    )]
    .spacing(10);
    if editor.account_id.is_none() {
        names = names.push(form_field(
            "Name on outgoing mail (optional)",
            "Recipients see this name next to your email address. Leave it blank to show just the address. For a username-only login, set both in Sending identities under Accounts after setup.",
            "Your name",
            &editor.sender_name,
            AccountField::SenderName,
            false,
        ));
    }
    let mut form = column![names].spacing(11);
    let editing_jmap = editor.account_id.is_some() && editor.kind == AccountKind::Jmap && !switching;
    if !editing_jmap {
        form = form.push(form_field(
            "Email / username",
            "Enter the sign-in name your provider gave you. It’s usually your full email address.",
            "you@example.com",
            &editor.username,
            AccountField::Username,
            false,
        ));
    }
    form = form.push(account_button(
        "toggle-transport",
        if editor.kind == AccountKind::Jmap { "Use IMAP instead" } else { "Use JMAP instead" }.into(),
        app.action(UiMessage::AccountToggleTransport).filter(|_| !app.account_saving),
        COLD,
    ));
    if switching {
        form = form.push(text(
            "Saving checks the new connection, keeps cached mail in local archive folders, and cancels pending mailbox changes on the previous connection.",
        ).size(12).color(MUTED));
    }
    if editor.kind == AccountKind::Jmap {
        form = if editing_jmap {
            form.push(text(format!("JMAP · {} · {}", editor.username, editor.jmap_url)).size(12).color(MUTED))
        } else {
            form.push(form_field(
                "JMAP session URL",
                "Use the HTTPS session URL from your provider. Most servers use /.well-known/jmap.",
                "https://mail.example.com/.well-known/jmap",
                &editor.jmap_url,
                AccountField::JmapUrl,
                false,
            ))
        };
        form = form
            .push(account_button(
                "toggle-authentication",
                format!("Authentication · {}", editor.authentication.label()),
                UiMessage::AccountToggleAuthentication,
                FYI,
            ))
            .push(credential_fields)
            .push(form_field(
                "Trusted delivery authentication services (optional)",
                "Leave this blank unless your mail provider lists trusted service IDs for delivery-time authentication. Separate multiple IDs with commas.",
                "mx.example.com",
                &editor.trusted_authserv_ids,
                AccountField::TrustedAuthservIds,
                false,
            ));
    } else {
        form = form.push(column![
        if switching { row![] } else { browser_choices },
        row![
            form_field(
                "IMAP server",
                "Enter the incoming mail hostname listed by your provider.",
                "imap.example.com",
                &editor.imap_host,
                AccountField::ImapHost,
                false
            ),
            form_field(
                "Port",
                "Use your provider’s incoming mail port. The usual IMAP ports are 993 with TLS and 143 with STARTTLS.",
                "993",
                &editor.imap_port,
                AccountField::ImapPort,
                false
            ),
        ]
        .spacing(10),
        row![
            delayed_tooltip::help(
                account_button(
                    "imap-security",
                    format!(
                        "IMAP security · {}",
                        imap_security_label(editor.imap_security)
                    ),
                    UiMessage::AccountToggleImapSecurity,
                    COLD,
                ),
                SECURITY_HELP,
            ),
            delayed_tooltip::help(
                account_button(
                    "authentication",
                    if editor.oauth_provider.is_some() {
                        "Use password instead".into()
                    } else {
                        format!("Authentication · {}", editor.authentication.label())
                    },
                    UiMessage::AccountToggleAuthentication,
                    FYI,
                ),
                if editor.oauth_provider.is_some() {
                    "Switch from browser sign-in to a password or app password."
                } else {
                    "Switch between a password and an OAuth access token you already have."
                },
            ),
        ]
        .spacing(10),
        credential_fields,
        form_field(
            "Trusted delivery authentication services (optional)",
            "Leave this blank unless your mail provider lists trusted service IDs for delivery-time authentication. Separate multiple IDs with commas.",
            "mx.example.com",
            &editor.trusted_authserv_ids,
            AccountField::TrustedAuthservIds,
            false,
        ),
        horizontal_rule(1).style(rule_style(LINE)),
        text("Outgoing SMTP").size(16).color(Color::WHITE),
        text("Leave the server blank to save drafts without enabling sending.")
            .size(11)
            .color(MUTED),
        row![
            form_field(
                "SMTP server",
                "Enter the outgoing mail hostname listed by your provider. SMTP uses the sign-in above.",
                "smtp.example.com",
                &editor.smtp_host,
                AccountField::SmtpHost,
                false
            ),
            form_field(
                "Port",
                "Use your provider’s outgoing mail port. The usual SMTP ports are 465 with TLS and 587 with STARTTLS.",
                "465",
                &editor.smtp_port,
                AccountField::SmtpPort,
                false
            ),
        ]
        .spacing(10),
        delayed_tooltip::help(
            account_button(
                "smtp-security",
                format!(
                    "SMTP security · {}",
                    smtp_security_label(editor.smtp_security)
                ),
                UiMessage::AccountToggleSmtpSecurity,
                SUCCESS,
            ),
            SECURITY_HELP,
        ),
        ]
        .spacing(11));
    }
    let save_message = (!app.account_saving)
        .then(|| app.action(UiMessage::AccountSave))
        .flatten();
    let save = button(
        text(if app.account_saving {
            if editor.oauth_provider.is_some() {
                "Waiting for browser…"
            } else {
                "Saving…"
            }
        } else if editor.oauth_provider.is_some() {
            "Sign in and synchronize"
        } else {
            "Save and synchronize"
        })
        .size(12),
    )
    .padding([10, 16])
    .style(nav_button(true, SUCCESS))
    .on_press_maybe(save_message.clone());
    let cancel_message = (!app.account_saving).then_some(UiMessage::AccountCancel);
    let backend_message = (!app.account_saving)
        .then_some(UiMessage::Connection(connection::Event::Open));
    let controls = row![
        keyboard_button::focusable(
            "cancel",
            button(text("Cancel").size(12))
                .padding([10, 14])
                .style(nav_button(false, MUTED))
                .on_press_maybe(cancel_message.clone()),
            cancel_message,
        ),
        keyboard_button::focusable(
            "connect-backend",
            button(text("Connect to a backend…").size(12))
                .padding([10, 14])
                .style(nav_button(false, COLD))
                .on_press_maybe(backend_message.clone()),
            backend_message,
        ),
        Space::with_width(Length::Fill),
        keyboard_button::focusable("save", save, save_message),
    ];
    column![
        management_header(
            title,
            "Use the incoming and outgoing settings from your mail provider."
        ),
        scrollable(
            container(column![form, controls].spacing(18))
                .padding(24)
                .max_width(850)
                .width(Length::Fill)
        )
        .id(account_focus::scroll_id())
        .height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn form_field<'a>(
    label: &'a str,
    explanation: &'static str,
    placeholder: &'a str,
    value: &'a str,
    field: AccountField,
    secure: bool,
) -> Element<'a, UiMessage> {
    let input = text_input(placeholder, value)
        .font(if field == AccountField::Username { address_review::FONT } else { Font::DEFAULT })
        .id(account_field_input_id(field))
        .on_input(move |value| UiMessage::AccountFieldChanged(field, value))
        .secure(secure)
        .padding(9)
        .size(13)
        .style(search_style);
    column![
        delayed_tooltip::help(
            row![
                text(label).size(11).color(MUTED),
                text("?").size(11).color(COLD),
            ]
            .spacing(5)
            .align_y(alignment::Vertical::Center),
            explanation,
        ),
        account_text_menu::wrap(field, secure, value, input),
    ]
    .spacing(4)
    .width(Length::Fill)
    .into()
}

fn setting_button(
    label: String,
    message: impl Into<Option<UiMessage>>,
    accent: Color,
) -> Element<'static, UiMessage> {
    button(text(label).size(11))
        .padding([9, 12])
        .style(nav_button(false, accent))
        .on_press_maybe(message.into())
        .into()
}

fn account_button(
    id: impl Into<String>,
    label: String,
    message: impl Into<Option<UiMessage>>,
    accent: Color,
) -> Element<'static, UiMessage> {
    let message = message.into();
    keyboard_button::focusable(
        id,
        button(text(label).size(11))
            .padding([9, 12])
            .style(nav_button(false, accent))
            .on_press_maybe(message.clone()),
        message,
    )
}

fn compose_account_view(app: &App) -> Element<'_, UiMessage> {
    let mut choices = column![].spacing(8);
    for id in &app.compose_account_candidates {
        if let Some(account) = app.accounts.iter().find(|account| account.id == *id) {
            let address = account
                .imap
                .as_ref()
                .map(|imap| imap.username.as_str())
                .unwrap_or("");
            choices = choices.push(
                button(row![
                    column![
                        text(&account.name).size(15),
                        text(address).font(address_review::FONT).size(11).color(MUTED)
                    ]
                    .spacing(2),
                    Space::with_width(Length::Fill),
                    text("Compose →").size(11),
                ])
                .padding(14)
                .width(Length::Fill)
                .style(nav_button(false, ACTION))
                .on_press_maybe(app.action(UiMessage::ChooseComposeAccount(*id))),
            );
        }
    }
    column![
        management_header(
            "Choose sending account",
            "The draft will use this account's sending identity."
        ),
        container(choices)
            .padding(24)
            .max_width(720)
            .width(Length::Fill),
        container(
            button(text("Cancel"))
                .padding([8, 12])
                .style(nav_button(false, MUTED))
                .on_press(UiMessage::ComposeBack)
        )
        .padding([0, 24]),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn compose_view(app: &App) -> Element<'_, UiMessage> {
    let Some(composer) = app.composer.as_ref() else {
        return empty_state(
            "No draft open",
            "Choose New message or resume a saved draft.",
        );
    };
    let fields = column![
        compose_from_field(composer),
        text_input("To — comma separated addresses", &composer.to)
            .font(address_review::FONT)
            .on_input(UiMessage::ComposeToChanged)
            .padding(9)
            .size(13)
            .style(search_style),
        text_input("Cc", &composer.cc)
            .font(address_review::FONT)
            .on_input(UiMessage::ComposeCcChanged)
            .padding(9)
            .size(13)
            .style(search_style),
        text_input("Bcc", &composer.bcc)
            .font(address_review::FONT)
            .on_input(UiMessage::ComposeBccChanged)
            .padding(9)
            .size(13)
            .style(search_style),
        carddav::suggestions(app, composer),
        text_input("Subject", &composer.subject)
            .on_input(UiMessage::ComposeSubjectChanged)
            .padding(10)
            .size(15)
            .style(search_style),
        row![
            text(format!(
                "OpenPGP · {}",
                app.draft_security
                    .as_ref()
                    .map(|security| format!("{:?}", security.effective))
                    .unwrap_or_else(|| "checking…".into())
            ))
            .size(11)
            .color(SUCCESS),
            Space::with_width(Length::Fill),
            button(text("Automatic").size(10))
                .padding([4, 6])
                .style(nav_button(false, MUTED))
                .on_press_maybe(
                    app.action(UiMessage::SetDraftSecurity(OpenPgpDraftMode::Automatic))
                ),
            button(text("Sign").size(10))
                .padding([4, 6])
                .style(nav_button(false, FYI))
                .on_press_maybe(
                    app.action(UiMessage::SetDraftSecurity(OpenPgpDraftMode::SignOnly))
                ),
            button(text("Encrypt + sign").size(10))
                .padding([4, 6])
                .style(nav_button(false, SUCCESS))
                .on_press_maybe(app.action(UiMessage::SetDraftSecurity(
                    OpenPgpDraftMode::EncryptAndSign
                ))),
            button(text("Plaintext").size(10))
                .padding([4, 6])
                .style(nav_button(false, DANGER))
                .on_press_maybe(
                    app.action(UiMessage::SetDraftSecurity(OpenPgpDraftMode::Plaintext))
                ),
            button(text("External editor").size(10))
                .padding([4, 6])
                .style(nav_button(false, COLD))
                .on_press(UiMessage::OpenExternalEditor),
        ]
        .spacing(5)
        .align_y(alignment::Vertical::Center),
        text_editor(&composer.body)
            .placeholder("Write your message…")
            .on_action(UiMessage::ComposeBodyAction)
            .height(Length::Fill)
            .padding(12),
    ]
    .spacing(8)
    .height(Length::Fill);
    let mut attachments = column![text("Attachments").size(12).color(MUTED)].spacing(5);
    for attachment in &composer.draft.attachments {
        attachments = attachments.push(
            row![
                text(format!(
                    "{} · {}",
                    attachment.name,
                    human_bytes(attachment.size_bytes)
                ))
                .size(11)
                .color(Color::WHITE),
                Space::with_width(Length::Fill),
                button(text("Remove").size(10))
                    .padding([5, 8])
                    .style(nav_button(false, DANGER))
                    .on_press_maybe(app.action(UiMessage::ComposeRemoveAttachment(attachment.id))),
            ]
            .align_y(alignment::Vertical::Center),
        );
    }
    attachments = attachments.push(
        row![
            text_input("Optional file path", &composer.attachment_path)
                .on_input(UiMessage::ComposeAttachmentPathChanged)
                .padding(8)
                .size(11)
                .style(search_style),
            button(
                text(if composer.attachment_path.trim().is_empty() {
                    "Attach file…"
                } else {
                    "Attach file"
                })
                .size(11)
            )
            .padding([8, 10])
            .style(nav_button(false, FYI))
            .on_press_maybe(
                (!composer.busy)
                    .then_some(UiMessage::ComposeAddAttachment)
                    .and_then(|message| app.action(message))
            ),
        ]
        .spacing(7),
    );
    let mut save = button(
        text(if composer.busy {
            "Working…"
        } else {
            "Save draft"
        })
        .size(11),
    )
    .padding([8, 11])
    .style(nav_button(false, FYI));
    let mut review = button(text("Review send →").size(11))
        .padding([8, 12])
        .style(nav_button(true, ACTION));
    if !composer.busy {
        save = save.on_press_maybe(app.action(UiMessage::ComposeSave(DraftSaveIntent::Stay)));
        review = review.on_press_maybe(app.action(UiMessage::ComposeSave(DraftSaveIntent::Review)));
    }
    column![
        management_header(
            composer.mode.title(),
            "Drafts autosave after you pause. Attachments are streamed into bounded local storage."
        ),
        container(
            row![
                button(text("← Save and close").size(11))
                    .padding([8, 11])
                    .style(nav_button(false, MUTED))
                    .on_press(UiMessage::ComposeBack),
                Space::with_width(Length::Fill),
                save,
                review,
            ]
            .spacing(8)
        )
        .padding([10, 20])
        .width(Length::Fill),
        container(fields)
            .padding([0, 20])
            .height(Length::Fill)
            .width(Length::Fill),
        container(attachments)
            .padding(Padding {
                top: 10.0,
                right: 20.0,
                bottom: 18.0,
                left: 20.0
            })
            .width(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

#[derive(Clone, PartialEq)]
struct FromChoice {
    id: AccountIdentityId,
    label: String,
}

impl fmt::Display for FromChoice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.label)
    }
}

fn compose_from_field(composer: &Composer) -> Element<'_, UiMessage> {
    let current = composer.identity().map(identities::label);
    if composer.busy
        || composer.identities.is_empty()
        || (composer.identities.len() == 1 && current.is_some())
    {
        return text(current.map_or_else(
            || "Loading From identity…".into(),
            |value| format!("From · {value}"),
        ))
        .size(12)
        .color(MUTED)
        .into();
    }
    let options = composer
        .identities
        .iter()
        .map(|identity| FromChoice {
            id: identity.id,
            label: identities::label(identity),
        })
        .collect::<Vec<_>>();
    let selected = composer.identity().and_then(|identity| {
        options
            .iter()
            .find(|choice| choice.id == identity.id)
            .cloned()
    });
    row![
        text("From").size(12).color(MUTED),
        iced::widget::pick_list(options, selected, |choice| {
            UiMessage::ComposeIdentityChanged(choice.id)
        })
        .placeholder("Choose a From identity")
        .text_size(13),
    ]
    .spacing(8)
    .align_y(alignment::Vertical::Center)
    .into()
}

fn compose_review_view(app: &App) -> Element<'_, UiMessage> {
    let Some(composer) = app.composer.as_ref() else {
        return empty_state("No draft open", "Return to the composer.");
    };
    let recipients = [
        (!composer.draft.content.to_addresses.is_empty())
            .then(|| format!("To · {}", composer.draft.content.to_addresses.join(", "))),
        (!composer.draft.content.cc_addresses.is_empty())
            .then(|| format!("Cc · {}", composer.draft.content.cc_addresses.join(", "))),
        (!composer.draft.content.bcc_addresses.is_empty())
            .then(|| format!("Bcc · {}", composer.draft.content.bcc_addresses.join(", "))),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join("\n");
    let attachment_copy = if composer.draft.attachments.is_empty() {
        "No attachments".into()
    } else {
        composer
            .draft
            .attachments
            .iter()
            .map(|attachment| {
                format!(
                    "{} ({})",
                    attachment.name,
                    human_bytes(attachment.size_bytes)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let account_id = composer.draft.content.account_id;
    let submission_ready = app.smtp_accounts.contains_key(&account_id)
        || app.jmap_submission_accounts.contains(&account_id);
    let ineligible_signing_key = app
        .draft_security
        .as_ref()
        .filter(|security| security.draft_id == composer.draft.id)
        .filter(|security| {
            matches!(
                security.sender_key_state,
                OpenPgpSigningKeyState::Revoked | OpenPgpSigningKeyState::Expired
            )
        });
    let mut send = button(
        text(if composer.busy {
            "Queueing…"
        } else if ineligible_signing_key.is_some() {
            "Sign anyway and send"
        } else {
            "Send message"
        })
        .size(13),
    )
    .padding([11, 18])
    .style(nav_button(true, SUCCESS));
    if !composer.busy && submission_ready && composer.identity().is_some() && app.draft_security.is_some()
    {
        send = send.on_press_maybe(app.action(UiMessage::ComposeSend));
    }
    let warning = if let Some(security) = ineligible_signing_key {
        security.sender_key_detail.as_deref().unwrap_or(
            "The selected OpenPGP signing key is revoked or expired. Sending confirms that you want to sign with it anyway.",
        )
    } else if submission_ready {
        "The outbox stores a copy of the message and retries temporary failures."
    } else {
        "Sending is unavailable for this account. Check your outgoing settings under Accounts."
    };
    column![
        management_header("Review before sending", "Verify recipients—especially Bcc—and attachment names before the message leaves your computer."),
        scrollable(
            container(
                column![
                    subject_text(&composer.draft.content.subject).size(22).color(Color::WHITE),
                    text(composer.identity().map_or_else(
                        || "Loading From identity…".into(),
                        |identity| format!("From · {}", identities::label(identity)),
                    )).size(13).color(Color::WHITE),
                    text(recipients).font(address_review::FONT).size(13).color(Color::from_rgb(0.80, 0.83, 0.88)),
                    horizontal_rule(1).style(rule_style(LINE)),
                    text("Attachments").size(11).color(MUTED),
                    text(attachment_copy).size(12).color(Color::WHITE),
                    horizontal_rule(1).style(rule_style(LINE)),
                    text("Plain-text preview").size(11).color(MUTED),
                    text(shorten(&composer.draft.content.body_text, 4_000)).size(13).color(Color::WHITE),
                ]
                .spacing(12)
            )
            .padding(24)
            .max_width(900)
            .width(Length::Fill)
        )
        .height(Length::Fill),
        container(
            row![
                button(text("← Edit").size(12)).padding([10, 14]).style(nav_button(false, MUTED)).on_press(UiMessage::ComposeBack),
                text(warning).size(10).color(if submission_ready && ineligible_signing_key.is_none() { MUTED } else { DANGER }),
                Space::with_width(Length::Fill),
                send,
            ]
            .spacing(12)
            .align_y(alignment::Vertical::Center)
        )
        .padding([12, 20])
        .width(Length::Fill)
        .style(panel(READER_CHROME, LINE)),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn outgoing_view(app: &App, view: OutgoingView) -> Element<'_, UiMessage> {
    let tabs = row![
        outgoing_tab(OutgoingView::Drafts, view, app.drafts.len()),
        outgoing_tab(
            OutgoingView::Outbox,
            view,
            pending_submission_count(&app.submissions)
        ),
        small_button("Sent", SUCCESS, UiMessage::OpenSent),
        Space::with_width(Length::Fill),
        button(text("← Mail").size(11))
            .padding([7, 10])
            .style(nav_button(false, MUTED))
            .on_press(UiMessage::SelectQueue(app.queue)),
    ]
    .spacing(6);
    let mut rows = column![].spacing(8);
    let mut has_rows = false;
    match view {
        OutgoingView::Drafts => {
            for draft in app
                .drafts
                .iter()
                .filter(|draft| draft.status == DraftStatus::Editing)
            {
                has_rows = true;
                rows = rows.push(draft_row(app, draft));
            }
        }
        OutgoingView::Outbox => {
            for submission in app
                .submissions
                .iter()
                .filter(|submission| submission.status != SubmissionStatus::Sent)
            {
                has_rows = true;
                let can_reconnect = app
                    .action(UiMessage::AccountEdit(submission.account_id))
                    .is_some();
                rows = rows.push(submission_row(app, submission, can_reconnect));
            }
        }
    }
    let empty = match view {
        OutgoingView::Drafts => "No saved drafts.",
        OutgoingView::Outbox => "The outbox is clear.",
    };
    if !has_rows {
        rows = rows.push(empty_state(view.label(), empty));
    }
    column![
        management_header(view.label(), "Durable local sending state survives restarts and records ambiguous or failed delivery explicitly."),
        container(tabs).padding([10, 20]).width(Length::Fill),
        scrollable(container(rows).padding(Padding { top: 0.0, right: 20.0, bottom: 20.0, left: 20.0 })).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn attachments_by_size(message: &Message) -> Vec<&Attachment> {
    let mut attachments = message.attachments.iter().collect::<Vec<_>>();
    attachments.sort_by_key(|attachment| std::cmp::Reverse(attachment.decoded_size));
    attachments
}

fn reader_attachments(app: &App, mail: &LoadedMail) -> Element<'static, UiMessage> {
    let message = &mail.message;
    if message.attachments.is_empty() {
        return Space::with_height(Length::Shrink).into();
    }
    let mut rows = column![text("Attachments").size(15).color(INK)].spacing(8);
    if mail.message.summary.inbox_class == InboxClass::Spam {
        rows = rows.push(
            container(text("Rescue this message, then trust the conversation once or add the sender to Contacts before exporting attachments.").size(12).color(INK))
                .padding([6, 10])
                .width(Length::Fill)
                .style(panel(PAPER, LINE)),
        );
    } else if mail.needs_sender_review() {
        rows = rows.push(
            container(text(BLUE_ATTACHMENT_EXPORT_HELP).size(12).color(INK))
                .padding([6, 10])
                .width(Length::Fill)
                .style(panel(PAPER, LINE)),
        );
    }
    for attachment in attachments_by_size(message) {
        let name = safe_attachment_name(attachment);
        let media = attachment
            .detected_media_type
            .as_deref()
            .or(attachment.declared_media_type.as_deref())
            .unwrap_or("unknown type");
        let decision = attachment_export_decision(
            message,
            attachment,
            mail.actionable_once,
            app.allow_executable_attachments,
        );
        let denial = match &decision {
            AttachmentExportDecision::Block(block) => Some(block.message()),
            _ => None,
        };
        let explanation = if matches!(decision, AttachmentExportDecision::Confirm(_)) {
            "Review the archive warning before choosing where to save it."
        } else {
            denial.unwrap_or("Choose where to save a copy of this attachment.")
        };
        let export = reader_action(
            "Export…",
            explanation,
            if denial.is_some() { DANGER } else { COLD },
            (denial.is_none() && !app.export_in_progress).then(|| {
                UiMessage::BeginAttachmentExport(message.summary.id, attachment.id.clone())
            }),
        );
        let warning = message.findings.iter().find(|finding| {
            finding.dismissed_at.is_none()
                && finding.target_kind == FindingTargetKind::Attachment
                && finding.target_id.as_deref() == Some(attachment.id.as_str())
        });
        let mut detail = column![
            text(reader_links::display_destination(&name))
                .size(14)
                .wrapping(text::Wrapping::Glyph)
                .color(INK),
            text(format!(
                "{media} · {} · decoded {:?}{}",
                human_bytes(attachment.decoded_size),
                attachment.decode_state,
                if attachment.inline { " · inline" } else { "" }
            ))
            .size(11)
            .color(Color::from_rgb(0.38, 0.40, 0.43)),
        ]
        .spacing(3);
        if let Some(finding) = warning {
            detail = detail.push(finding_banner(
                finding.severity,
                finding_summary(finding),
                reader_security::finding_explanation(finding),
            ));
        }
        rows = rows.push(
            container(
                row![detail.width(Length::Fill), export]
                    .spacing(10)
                    .align_y(alignment::Vertical::Center),
            )
            .padding([8, 10])
            .width(Length::Fill)
            .style(panel(PAPER, LINE)),
        );
    }
    container(rows)
        .padding(16)
        .width(Length::Fill)
        .style(panel(PAPER, LINE))
        .into()
}

fn raw_message_view(app: &App) -> Element<'_, UiMessage> {
    let Some(raw) = app.raw_message.as_ref() else {
        return empty_state(
            "Raw message unavailable",
            "Return to the reader and try again.",
        );
    };
    column![
        management_header(
            "Raw message",
            if raw.truncated {
                "The on-screen forensic view is truncated at 2 MiB; export preserves every byte."
            } else {
                "Exact locally stored RFC 5322 bytes, displayed as inert plain text."
            }
        ),
        container(row![
            reader_back_button("Security", UiMessage::OpenSecurityEvidence(raw.message_id)),
            Space::with_width(Length::Fill),
            button(text("Export .eml…").size(12))
                .padding([8, 12])
                .style(nav_button(true, COLD))
                .on_press_maybe(
                    (!app.export_in_progress).then_some(UiMessage::BeginRawExport(raw.message_id))
                ),
        ])
        .padding([10, 24])
        .width(Length::Fill),
        scrollable(
            container(
                text(&raw.text)
                    .size(11)
                    .color(Color::from_rgb(0.84, 0.86, 0.88))
            )
            .padding(20)
            .width(Length::Fill)
            .style(panel(READER_CHROME, LINE))
        )
        .height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn message_tags_view(app: &App) -> Element<'_, UiMessage> {
    let mut rows = column![].spacing(6);
    for tag in &app.tags {
        let applied = app.message_tags.contains(&tag.id);
        rows = rows.push(
            button(
                row![
                    text(if applied { "✓" } else { "○" }).color(if applied {
                        SUCCESS
                    } else {
                        MUTED
                    }),
                    text(&tag.name).size(13),
                    Space::with_width(Length::Fill),
                    text(if applied { "Applied" } else { "Apply" }).size(10),
                ]
                .spacing(8),
            )
            .padding(10)
            .width(Length::Fill)
            .style(nav_button(applied, FYI))
            .on_press_maybe(app.action(UiMessage::ToggleMessageTag(tag.id))),
        );
    }
    column![
        management_header(
            "Message tags",
            "Tags synchronize as private IMAP keywords when the provider supports permanent custom keywords."
        ),
        container(
            row![
                reader_back_button("Message", UiMessage::ReturnToMail),
                text_input("New tag name", &app.tag_name)
                    .on_input(UiMessage::TagNameChanged)
                    .on_submit_maybe(app.action(UiMessage::CreateMessageTag))
                    .padding(8)
                    .style(search_style),
                button(text("Create and apply").size(11))
                    .padding([8, 10])
                    .style(nav_button(true, SUCCESS))
                    .on_press_maybe(app.action(UiMessage::CreateMessageTag)),
            ]
            .spacing(8)
        )
        .padding([10, 24])
        .width(Length::Fill),
        scrollable(container(rows).padding([0, 24])).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn security_evidence_view(app: &App) -> Element<'_, UiMessage> {
    let Some(message) = app
        .security_message_id
        .and_then(|id| app.loaded_message(id))
    else {
        return empty_state(
            "Security evidence unavailable",
            "Return to the reader and try again.",
        );
    };
    column![
        management_header(
            "Security evidence",
            "Cryptographic facts, provider observations, spam evidence, and heuristic findings are kept distinct."
        ),
        container(row![
            reader_back_button("Message", UiMessage::ReturnToMail),
            Space::with_width(Length::Fill),
            button(text("View raw message").size(12))
                .padding([8, 12])
                .style(nav_button(false, COLD))
                .on_press(UiMessage::OpenRawMessage(message.summary.id)),
        ])
        .padding([10, 24])
        .width(Length::Fill),
        scrollable(
            container(text(security_evidence_text(message)).size(12).color(Color::WHITE))
                .padding(22)
                .width(Length::Fill)
                .style(panel(READER_CHROME, LINE))
        )
        .height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn reader_back_button(label: &'static str, message: UiMessage) -> Element<'static, UiMessage> {
    button(
        text(format!("‹  {label}"))
            .font(reader_toolbar::SEMIBOLD)
            .size(13)
            .line_height(iced::Pixels(20.0)),
    )
    .padding([8, 12])
    .style(nav_button(false, MUTED))
    .on_press(message)
    .into()
}

fn folders_view(app: &App) -> Element<'_, UiMessage> {
    let mut create = row![
        button(text("← Mail").size(12))
            .padding([8, 11])
            .style(nav_button(false, MUTED))
            .on_press(UiMessage::ReturnToMail),
        button(text("+ Local folder").size(12))
            .padding([8, 11])
            .style(nav_button(true, SUCCESS))
            .on_press_maybe(app.action(UiMessage::FolderNewLocal)),
    ]
    .spacing(7);
    for account in app
        .accounts
        .iter()
        .filter(|account| matches!(account.kind, AccountKind::Imap | AccountKind::Jmap))
    {
        create = create.push(
            button(text(format!("+ {} mailbox", shorten(&account.name, 18))).size(11))
                .padding([8, 10])
                .style(nav_button(false, COLD))
                .on_press_maybe(app.action(UiMessage::FolderNewRemote(account.id))),
        );
    }
    let mut rows = column![].spacing(8);
    for folder in &app.folders {
        let account_name = folder
            .account_id
            .and_then(|id| app.accounts.iter().find(|account| account.id == id))
            .map(|account| account.name.as_str())
            .unwrap_or("This profile");
        let state = app.folder_states.get(&folder.id);
        let subscription = state.and_then(|state| state.subscribed);
        let state_copy = match folder.kind {
            FolderKind::Local => "Local organization only".to_owned(),
            FolderKind::Remote => format!(
                "{} · {} messages · {}",
                account_name,
                state.and_then(|value| value.exists_count).unwrap_or(0),
                match subscription {
                    Some(true) => "subscribed",
                    Some(false) => "not subscribed",
                    None => "subscription unknown",
                }
            ),
        };
        let mut controls = row![
            button(text("Open").size(10))
                .padding([6, 8])
                .style(nav_button(false, COLD))
                .on_press(UiMessage::OpenFolder(folder.id)),
            button(text("Rename").size(10))
                .padding([6, 8])
                .style(nav_button(false, MUTED))
                .on_press_maybe(app.action(UiMessage::FolderEdit(folder.id))),
        ]
        .spacing(5);
        if folder.kind == FolderKind::Remote {
            controls = controls.push(
                button(
                    text(if subscription == Some(true) {
                        "Unsubscribe"
                    } else {
                        "Subscribe"
                    })
                    .size(10),
                )
                .padding([6, 8])
                .style(nav_button(false, FYI))
                .on_press_maybe(app.action(UiMessage::FolderToggleSubscription(folder.id))),
            );
        }
        controls = controls.push(
            button(text("Delete").size(10))
                .padding([6, 8])
                .style(nav_button(false, DANGER))
                .on_press_maybe(app.action(UiMessage::FolderDelete(folder.id))),
        );
        let shortcuts = [5_u8, 6, 7, 8, 9, 0].into_iter().fold(
            row![text("Shortcut").size(10).color(MUTED)].spacing(4),
            |row, digit| {
                let selected = app.folder_shortcuts.get(&digit) == Some(&folder.id);
                row.push(
                    button(text(digit.to_string()).size(10))
                        .padding([4, 7])
                        .style(nav_button(selected, ACTION))
                        .on_press_maybe(
                            app.action(UiMessage::FolderBindShortcut(folder.id, digit)),
                        ),
                )
            },
        );
        let mut card = column![
            row![
                column![
                    text(&folder.name).size(15).color(Color::WHITE),
                    text(state_copy).size(10).color(MUTED),
                ]
                .spacing(3),
                Space::with_width(Length::Fill),
                controls,
            ]
            .align_y(alignment::Vertical::Center),
            shortcuts,
        ]
        .spacing(8);
        if app.folder_delete_pending == Some(folder.id) {
            let jmap = in_jmap_account(app, folder);
            let mut choices = column![].spacing(5);
            let can_keep_in_inbox = folder.kind == FolderKind::Local
                || !folder
                    .remote_name
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case("INBOX"));
            if can_keep_in_inbox {
                let disposition = FolderDeleteDisposition::KeepInInbox;
                choices = choices.push(
                    button(text("Keep otherwise-unowned messages in Inbox").size(10))
                        .padding([7, 9])
                        .style(nav_button(
                            app.folder_delete_disposition == Some(disposition),
                            SUCCESS,
                        ))
                        .on_press(UiMessage::FolderDeleteDispositionChanged(disposition)),
                );
            }
            for destination in app.folders.iter().filter(|destination| {
                destination.id != folder.id
                    && destination.kind == folder.kind
                    && (folder.kind == FolderKind::Local
                        || destination.account_id == folder.account_id)
            }) {
                let disposition = FolderDeleteDisposition::MoveToFolder(destination.id);
                choices = choices.push(
                    button(
                        text(format!(
                            "Move otherwise-unowned messages to {}",
                            destination.name
                        ))
                        .size(10),
                    )
                    .padding([7, 9])
                    .style(nav_button(
                        app.folder_delete_disposition == Some(disposition),
                        COLD,
                    ))
                    .on_press(UiMessage::FolderDeleteDispositionChanged(disposition)),
                );
            }
            let destructive = FolderDeleteDisposition::DeleteUnowned;
            choices = choices.push(
                button(text("Delete messages owned only by this folder").size(10))
                    .padding([7, 9])
                    .style(nav_button(
                        app.folder_delete_disposition == Some(destructive),
                        DANGER,
                    ))
                    .on_press(UiMessage::FolderDeleteDispositionChanged(destructive)),
            );
            let impact = app.folder_delete_impact.map_or_else(
                || "Counting messages…".to_owned(),
                |impact| {
                    if jmap {
                        return "This mailbox is empty".into();
                    }
                    format!(
                        "This folder contains {} message(s); {} exist nowhere else and need an explicit destination or deletion choice.",
                        impact.messages, impact.uniquely_owned_messages
                    )
                },
            );
            card = card.push(
                container(
                    column![
                        text(format!(
                            "{}. Type {} exactly. Deleting a server mailbox also removes the mailbox remotely.",
                            impact, folder.name
                        ))
                        .size(11)
                        .color(DANGER),
                        if jmap { column![] } else { choices },
                        row![
                            text_input("Folder name", &app.folder_delete_text)
                                .on_input(UiMessage::FolderDeleteTextChanged)
                                .on_submit_maybe(app.action(UiMessage::FolderDeleteConfirm))
                                .padding(8)
                                .style(search_style),
                            button(text("Cancel").size(10))
                                .padding([7, 9])
                                .style(nav_button(false, MUTED))
                                .on_press(UiMessage::FolderDeleteCancel),
                            button(text("Delete folder").size(10))
                                .padding([7, 9])
                                .style(nav_button(true, DANGER))
                                .on_press_maybe(app.action(UiMessage::FolderDeleteConfirm)),
                        ]
                        .spacing(6),
                    ]
                    .spacing(7),
                )
                .padding(10)
                .style(panel(
                    Color::from_rgba(DANGER.r, DANGER.g, DANGER.b, 0.08),
                    DANGER,
                )),
            );
        }
        rows = rows.push(
            container(card)
                .padding(13)
                .width(Length::Fill)
                .style(panel(LIST_BG, LINE)),
        );
    }
    if app.folders.is_empty() {
        rows = rows.push(empty_state(
            "No folders yet",
            "Create a local folder or synchronize an IMAP account.",
        ));
    }
    column![
        management_header(
            "Folders",
            "Server mailboxes, subscriptions, and six direct shortcuts. Action, FYI, Cold, and Spam remain trustworthy workflow projections—not server folders."
        ),
        container(create).padding([10, 22]).width(Length::Fill),
        scrollable(container(rows).padding(Padding { top: 0.0, right: 22.0, bottom: 20.0, left: 22.0 })).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn folder_editor_view(app: &App) -> Element<'_, UiMessage> {
    let Some(editor) = app.folder_editor.as_ref() else {
        return empty_state("No folder selected", "Return to folder management.");
    };
    let operation = if editor.id.is_some() {
        "Rename"
    } else {
        "Create"
    };
    let location = match editor.kind {
        FolderKind::Local => "Local folder · this profile",
        FolderKind::Remote => "Remote mailbox · changes the IMAP server",
    };
    column![
        management_header(&format!("{operation} folder"), location),
        container(
            column![
                text("Folder name").size(11).color(MUTED),
                text_input("Folder name", &editor.name)
                    .on_input(UiMessage::FolderNameChanged)
                    .on_submit_maybe(app.action(UiMessage::FolderSave))
                    .padding(10)
                    .style(search_style),
                row![
                    button(text("Cancel").size(12))
                        .padding([9, 12])
                        .style(nav_button(false, MUTED))
                        .on_press(UiMessage::FolderEditCancel),
                    Space::with_width(Length::Fill),
                    button(text(operation).size(12))
                        .padding([9, 12])
                        .style(nav_button(true, SUCCESS))
                        .on_press_maybe(app.action(UiMessage::FolderSave)),
                ],
            ]
            .spacing(12),
        )
        .padding(24)
        .max_width(760)
        .width(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn contacts_view(app: &App) -> Element<'_, UiMessage> {
    let toolbar = row![
        button(text("← Mail").size(11))
            .padding([8, 10])
            .style(nav_button(false, MUTED))
            .on_press(UiMessage::ReturnToMail),
        button(text("+ Contact").size(11))
            .padding([8, 10])
            .style(nav_button(true, SUCCESS))
            .on_press_maybe(app.action(UiMessage::ContactNew)),
        button(text("Groups & lists").size(11))
            .padding([8, 10])
            .style(nav_button(false, ACTION))
            .on_press(UiMessage::OpenMetaContacts),
        button(
            text(format!(
                "Mailing-list suggestions  {}",
                app.mailing_list_suggestions.len()
            ))
            .size(11)
        )
        .padding([8, 10])
        .style(nav_button(false, FYI))
        .on_press(UiMessage::OpenMailingListSuggestions),
        button(text("CardDAV").size(11))
            .padding([8, 10])
            .style(nav_button(false, COLD))
            .on_press(UiMessage::CardDav(carddav::Event::Open)),
        button(text("Import / export").size(11))
            .padding([8, 10])
            .style(nav_button(false, COLD))
            .on_press(UiMessage::ContactTransfer),
    ]
    .spacing(6);
    let mut rows = column![].spacing(8);
    for contact in &app.contacts {
        let relationship = app
            .contact_relationships
            .get(&contact.id)
            .cloned()
            .unwrap_or_else(|| ContactRelationship::personal(contact.id));
        let route = match relationship.warm_route {
            WarmRoute::Action => "Action",
            WarmRoute::Fyi => "FYI",
        };
        let mut card = column![row![
            column![
                text(&contact.display_name).size(15).color(Color::WHITE),
                text(
                    contact
                        .addresses
                        .iter()
                        .map(|address| address.address.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
                .font(address_review::FONT)
                .size(10)
                .color(MUTED),
                text(format!(
                    "{:?} · {route} · notifications {} · remote images {} · provenance {:?}",
                    relationship.kind,
                    if relationship.notify { "on" } else { "off" },
                    reader_remote::policy_label(relationship.remote_content),
                    contact.provenance.kind,
                ))
                .size(10)
                .color(if relationship.warm_route == WarmRoute::Action {
                    ACTION
                } else {
                    FYI
                }),
            ]
            .spacing(3),
            Space::with_width(Length::Fill),
            row![
                button(text("Edit").size(10))
                    .padding([6, 8])
                    .style(nav_button(false, ACTION))
                    .on_press_maybe(app.action(UiMessage::ContactEdit(contact.id))),
                button(text("History").size(10))
                    .padding([6, 8])
                    .style(nav_button(false, MUTED))
                    .on_press(UiMessage::ContactHistory(contact.id)),
                button(text("Keys").size(10))
                    .padding([6, 8])
                    .style(nav_button(false, COLD))
                    .on_press(UiMessage::ContactKeys(contact.id)),
                button(text("Groups").size(10))
                    .padding([6, 8])
                    .style(nav_button(false, FYI))
                    .on_press(UiMessage::ContactGroups(contact.id)),
                button(text("Merge").size(10))
                    .padding([6, 8])
                    .style(nav_button(false, MUTED))
                    .on_press_maybe(app.action(UiMessage::ContactMerge(contact.id))),
                button(text("Remove").size(10))
                    .padding([6, 8])
                    .style(nav_button(false, DANGER))
                    .on_press_maybe(app.action(UiMessage::ContactDelete(contact.id))),
            ]
            .spacing(4),
        ]
        .align_y(alignment::Vertical::Center),];
        if app.contact_delete_pending == Some(contact.id) {
            card = card.push(
                container(
                    column![
                        text(format!(
                            "Type {} exactly. Messages and security evidence will be retained.",
                            contact.display_name
                        ))
                        .size(11)
                        .color(DANGER),
                        row![
                            text_input("Contact name", &app.contact_delete_text)
                                .on_input(UiMessage::ContactDeleteTextChanged)
                                .on_submit_maybe(app.action(UiMessage::ContactDeleteConfirm))
                                .padding(8)
                                .style(search_style),
                            button(text("Cancel").size(10))
                                .padding([7, 9])
                                .style(nav_button(false, MUTED))
                                .on_press(UiMessage::ContactDeleteCancel),
                            button(text("Remove contact").size(10))
                                .padding([7, 9])
                                .style(nav_button(true, DANGER))
                                .on_press_maybe(app.action(UiMessage::ContactDeleteConfirm)),
                        ]
                        .spacing(6),
                    ]
                    .spacing(7),
                )
                .padding(10)
                .style(panel(
                    Color::from_rgba(DANGER.r, DANGER.g, DANGER.b, 0.08),
                    DANGER,
                )),
            );
        }
        rows = rows.push(
            container(card)
                .padding(13)
                .width(Length::Fill)
                .style(panel(LIST_BG, LINE)),
        );
    }
    if app.contacts.is_empty() {
        rows = rows.push(empty_state(
            "No contacts",
            "Create a contact to give an address a trusted display identity and Warm workflow.",
        ));
    }
    column![
        management_header(
            "Contacts",
            "The address book—not message-supplied names—owns established identities and determines who enters Warm mail."
        ),
        container(toolbar).padding([10, 22]).width(Length::Fill),
        scrollable(container(rows).padding(Padding { top: 0.0, right: 22.0, bottom: 20.0, left: 22.0 })).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn contact_editor_view(app: &App) -> Element<'_, UiMessage> {
    let Some(editor) = app.contact_editor.as_ref() else {
        return empty_state("No contact selected", "Return to contacts.");
    };
    let adding_sender = editor.sender_address.is_some();
    let header: Element<'_, UiMessage> = if let Some(address) = editor.sender_address.as_deref() {
        container(
            column![
                text("Add sender to Contacts").size(20).color(Color::WHITE),
                column![
                    text("From address").size(12).color(MUTED),
                    text(reader_links::display_destination(address))
                        .size(26)
                        .font(address_review::SEMIBOLD)
                        .wrapping(text::Wrapping::Glyph)
                        .color(Color::WHITE),
                ]
                .spacing(4),
                column![
                    text("1. Make sure you trust this address before adding it to Contacts.")
                        .size(14)
                        .color(Color::WHITE),
                    text("2. Review the sender’s claimed name and correct it if needed.")
                        .size(14)
                        .color(Color::WHITE),
                ]
                .spacing(5),
            ]
            .spacing(12),
        )
        .padding([20, 24])
        .width(Length::Fill)
        .style(panel(READER_CHROME, LINE))
        .into()
    } else {
        management_header(
            if editor.id.is_some() { "Edit contact" } else { "New contact" },
            "A contact's display name is application-owned identity. Addresses may be comma-separated.",
        )
    };
    column![
        header,
        scrollable(
            container(
                column![
                    address_review::view(editor),
                    delayed_tooltip::help(
                        text(if adding_sender { "Display name to save" } else { "Trusted display name" })
                            .size(11)
                            .color(MUTED),
                        "Choose the name Parr Mail should show for these addresses.",
                    ),
                    text_input(
                        if adding_sender { "Enter a display name" } else { "Abigail Marie" },
                        &editor.display_name,
                    )
                        .on_input(UiMessage::ContactNameChanged)
                        .padding(10)
                        .style(search_style),
                    delayed_tooltip::help(
                        text("Email addresses").size(11).color(MUTED),
                        "Enter the exact From addresses you recognize for this contact. Separate multiple addresses with commas.",
                    ),
                    text_input("abigail@example.com, other@example.net", &editor.addresses)
                        .font(address_review::FONT)
                        .on_input(UiMessage::ContactAddressesChanged)
                        .padding(10)
                        .style(search_style),
                    row![
                        delayed_tooltip::help(
                            button(text(format!("Kind · {:?}", editor.relationship.kind)).size(11))
                                .padding([8, 10])
                                .style(nav_button(false, MUTED))
                                .on_press(UiMessage::ContactCycleKind),
                            "Choose a category for this contact, such as Person, Merchant, or Newsletter. Default queue controls where their mail goes.",
                        ),
                        delayed_tooltip::help(
                            button(
                                text(format!("Default queue · {:?}", editor.relationship.warm_route))
                                    .size(11)
                            )
                            .padding([8, 10])
                            .style(nav_button(
                                editor.relationship.warm_route == WarmRoute::Action,
                                ACTION
                            ))
                            .on_press(UiMessage::ContactToggleRoute),
                            "Action puts future mail in your work queue, where it can create obligations. FYI keeps future mail available for reference.",
                        ),
                        delayed_tooltip::help(
                            button(
                                text(format!(
                                    "Notifications · {}",
                                    if editor.relationship.notify { "on" } else { "off" }
                                ))
                                .size(11)
                            )
                            .padding([8, 10])
                            .style(nav_button(editor.relationship.notify, FYI))
                            .on_press(UiMessage::ContactToggleNotifications),
                            "Show a desktop alert for new inbox mail from this contact when desktop notifications are on.",
                        ),
                        delayed_tooltip::help(
                            button(
                                text(format!(
                                    "Remote images · {}",
                                    reader_remote::policy_label(editor.relationship.remote_content)
                                ))
                                .size(11)
                            )
                            .padding([8, 10])
                            .style(nav_button(false, COLD))
                            .on_press(UiMessage::ContactCycleRemoteContent),
                            "Ask shows a button to load images. Always loads images automatically from this contact. Block keeps them blocked. Loading images contacts servers chosen by the sender and can tell them you opened the message.",
                        ),
                    ]
                    .spacing(7),
                    text(if editor.relationship.warm_route == WarmRoute::Action {
                        "This contact may add obligations to Action."
                    } else {
                        "This contact is known, but defaults to FYI and does not impose obligations."
                    })
                    .size(11)
                    .color(MUTED),
                    row![
                        button(text("Cancel").size(12))
                            .padding([9, 12])
                            .style(nav_button(false, MUTED))
                            .on_press(UiMessage::ContactEditCancel),
                        Space::with_width(Length::Fill),
                        button(text("Save contact").size(12))
                            .padding([9, 12])
                            .style(nav_button(true, SUCCESS))
                            .on_press_maybe(app.action(UiMessage::ContactSave)),
                    ],
                ]
                .spacing(12),
            )
            .padding(24)
            .max_width(980)
            .width(Length::Fill)
        )
        .height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn contact_history_view(app: &App) -> Element<'_, UiMessage> {
    let name = app
        .contact_history_id
        .and_then(|id| app.contact(id))
        .map(|contact| contact.display_name.as_str())
        .unwrap_or("Contact");
    let mut rows = column![].spacing(7);
    for entry in &app.contact_history {
        rows = rows.push(
            container(
                column![
                    text(format!("{:?} · {}", entry.kind, entry.address))
                        .size(13)
                        .color(Color::WHITE),
                    text(format!(
                        "accepted name {} · {}",
                        entry.accepted_name.as_deref().unwrap_or("(none)"),
                        format_full_time(entry.occurred_at)
                    ))
                    .size(10)
                    .color(MUTED),
                ]
                .spacing(3),
            )
            .padding(12)
            .width(Length::Fill)
            .style(panel(LIST_BG, LINE)),
        );
    }
    if app.contact_history.is_empty() {
        rows = rows.push(empty_state(
            "No identity changes recorded",
            "Address additions, removals, accepted-name changes, and merges appear here.",
        ));
    }
    column![
        management_header(
            &format!("{name} · identity history"),
            "This audit trail helps make unexpected address or identity changes legible."
        ),
        container(
            button(text("← Contacts").size(11))
                .padding([8, 10])
                .style(nav_button(false, MUTED))
                .on_press(UiMessage::OpenContacts)
        )
        .padding([10, 22]),
        scrollable(container(rows).padding(Padding {
            top: 0.0,
            right: 22.0,
            bottom: 20.0,
            left: 22.0
        }))
        .height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn contact_keys_view(app: &App) -> Element<'_, UiMessage> {
    let Some(view) = app.contact_keys.as_ref() else {
        return empty_state("No contact keys loaded", "Return to contacts.");
    };
    let name = app
        .contact(view.contact_id)
        .map(|contact| contact.display_name.as_str())
        .unwrap_or("Contact");
    let mut rows = column![].spacing(8);
    for certificate in &view.certificates {
        let states = certificate
            .bindings
            .iter()
            .map(|binding| format!("{}={:?}", binding.address, binding.state))
            .collect::<Vec<_>>()
            .join(", ");
        rows = rows.push(
            container(
                column![
                    text(&certificate.fingerprint).size(13).color(Color::WHITE),
                    text(format!(
                        "source {:?} · signing {} · encryption {} · revoked {} · expires {}",
                        certificate.source,
                        certificate.signing_capable,
                        certificate.encryption_capable,
                        certificate.revoked,
                        certificate
                            .expires_at
                            .map(format_full_time)
                            .unwrap_or_else(|| "never".into())
                    ))
                    .size(10)
                    .color(MUTED),
                    text(if states.is_empty() {
                        "No address bindings".into()
                    } else {
                        states
                    })
                    .size(10)
                    .color(MUTED),
                    row![
                        button(text("Accept").size(10))
                            .padding([6, 8])
                            .style(nav_button(false, SUCCESS))
                            .on_press_maybe(app.action(UiMessage::ContactKeySetState(
                                certificate.fingerprint.clone(),
                                OpenPgpBindingState::Accepted,
                            ))),
                        button(text("Retire").size(10))
                            .padding([6, 8])
                            .style(nav_button(false, FYI))
                            .on_press_maybe(app.action(UiMessage::ContactKeySetState(
                                certificate.fingerprint.clone(),
                                OpenPgpBindingState::Retired,
                            ))),
                        button(text("Reject").size(10))
                            .padding([6, 8])
                            .style(nav_button(false, DANGER))
                            .on_press_maybe(app.action(UiMessage::ContactKeySetState(
                                certificate.fingerprint.clone(),
                                OpenPgpBindingState::Rejected,
                            ))),
                        button(text("Export public key").size(10))
                            .padding([6, 8])
                            .style(nav_button(false, COLD))
                            .on_press(UiMessage::ExportPublicKey(certificate.fingerprint.clone())),
                    ]
                    .spacing(5),
                ]
                .spacing(6),
            )
            .padding(13)
            .width(Length::Fill)
            .style(panel(LIST_BG, LINE)),
        );
    }
    if view.certificates.is_empty() {
        rows = rows.push(empty_state(
            "No public keys",
            "Importing a key here creates candidate bindings; explicitly accept it before encryption trusts it.",
        ));
    }
    column![
        management_header(
            &format!("{name} · OpenPGP keys"),
            "Multiple accepted keys per address are supported. A new key never silently replaces an accepted one."
        ),
        container(
            column![
                button(text("← Contacts").size(11))
                    .padding([8, 10])
                    .style(nav_button(false, MUTED))
                    .on_press(UiMessage::OpenContacts),
                row![
                    text_input("/path/to/public-key.asc", &view.import_path)
                        .on_input(UiMessage::ContactKeyImportPathChanged)
                        .on_submit_maybe(app.action(UiMessage::ContactKeyImport))
                        .padding(8)
                        .style(search_style),
                    file_picker::browse(app, file_picker::Target::ContactKey(view.contact_id)),
                    button(text("Import candidate key").size(11))
                        .padding([8, 10])
                        .style(nav_button(true, COLD))
                        .on_press_maybe(app.action(UiMessage::ContactKeyImport)),
                ]
                .spacing(7),
            ]
            .spacing(8)
        )
        .padding([10, 22])
        .width(Length::Fill),
        scrollable(container(rows).padding(Padding { top: 0.0, right: 22.0, bottom: 20.0, left: 22.0 })).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn contact_merge_view(app: &App) -> Element<'_, UiMessage> {
    let Some(source) = app.contact_merge_source.and_then(|id| app.contact(id)) else {
        return empty_state("No merge source", "Return to contacts.");
    };
    let mut rows = column![].spacing(7);
    for target in app
        .contacts
        .iter()
        .filter(|contact| contact.id != source.id)
    {
        rows = rows.push(
            button(
                row![
                    column![
                        text(&target.display_name).size(14),
                        text(
                            target
                                .addresses
                                .iter()
                                .map(|address| address.address.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                        .size(10)
                        .color(MUTED),
                    ],
                    Space::with_width(Length::Fill),
                    text("Merge into this contact →").size(10),
                ]
                .align_y(alignment::Vertical::Center),
            )
            .padding(12)
            .width(Length::Fill)
            .style(nav_button(false, ACTION))
            .on_press_maybe(app.action(UiMessage::ContactMergeInto(target.id))),
        );
    }
    column![
        management_header(
            &format!("Merge {}", source.display_name),
            "The destination keeps its trusted name and workflow; addresses, history, keys, and compatible group membership are preserved."
        ),
        container(
            button(text("← Contacts").size(11))
                .padding([8, 10])
                .style(nav_button(false, MUTED))
                .on_press(UiMessage::OpenContacts)
        )
        .padding([10, 22]),
        scrollable(container(rows).padding(Padding { top: 0.0, right: 22.0, bottom: 20.0, left: 22.0 })).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn contact_transfer_view(app: &App) -> Element<'_, UiMessage> {
    let Some(editor) = app.contact_transfer.as_ref() else {
        return empty_state("No contact transfer active", "Return to contacts.");
    };
    let operation = if editor.exporting { "Export" } else { "Import" };
    column![
        management_header(
            "Contact import / export",
            "Portable vCard 4.0 data preserves addresses and accepted names without exporting credentials or trust decisions."
        ),
        container(
            column![
                button(text(format!("Mode · {operation}")).size(11))
                    .padding([8, 10])
                    .style(nav_button(true, COLD))
                    .on_press(UiMessage::ContactTransferToggle),
                row![
                    text_input("/path/to/contacts.vcf", &editor.path)
                        .on_input(UiMessage::ContactTransferPathChanged)
                        .on_submit_maybe(app.action(UiMessage::ContactTransferConfirm))
                        .padding(10)
                        .style(search_style),
                    file_picker::browse(app, file_picker::Target::Contacts {
                        exporting: editor.exporting,
                    }),
                ].spacing(8),
                row![
                    button(text("← Contacts").size(11))
                        .padding([8, 10])
                        .style(nav_button(false, MUTED))
                        .on_press(UiMessage::OpenContacts),
                    Space::with_width(Length::Fill),
                    button(text(operation).size(12))
                        .padding([9, 12])
                        .style(nav_button(true, SUCCESS))
                        .on_press_maybe(app.action(UiMessage::ContactTransferConfirm)),
                ],
            ]
            .spacing(12),
        )
        .padding(24)
        .max_width(850)
        .width(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn contact_groups_view(app: &App) -> Element<'_, UiMessage> {
    let Some(contact_id) = app.contact_group_id else {
        return empty_state("No contact selected", "Return to contacts.");
    };
    let name = app
        .contact(contact_id)
        .map(|contact| contact.display_name.as_str())
        .unwrap_or("Contact");
    let mut rows = column![].spacing(7);
    for meta in &app.meta_contacts {
        let member = meta.member_contact_ids.contains(&contact_id);
        rows = rows.push(
            button(
                row![
                    text(if member { "✓" } else { "○" }).color(if member {
                        SUCCESS
                    } else {
                        MUTED
                    }),
                    column![
                        text(&meta.name).size(13),
                        text(format!("{:?}", meta.kind)).size(10).color(MUTED),
                    ],
                    Space::with_width(Length::Fill),
                    text(if member { "Member" } else { "Add" }).size(10),
                ]
                .spacing(8)
                .align_y(alignment::Vertical::Center),
            )
            .padding(11)
            .width(Length::Fill)
            .style(nav_button(member, FYI))
            .on_press_maybe(app.action(UiMessage::ContactGroupToggle(meta.id))),
        );
    }
    column![
        management_header(
            &format!("{name} · groups and lists"),
            "Contact groups may overlap. Server-folder projection conflicts are rejected rather than silently moving mail incorrectly."
        ),
        container(
            button(text("← Contacts").size(11))
                .padding([8, 10])
                .style(nav_button(false, MUTED))
                .on_press(UiMessage::OpenContacts)
        )
        .padding([10, 22]),
        scrollable(container(rows).padding(Padding { top: 0.0, right: 22.0, bottom: 20.0, left: 22.0 })).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn meta_contacts_view(app: &App) -> Element<'_, UiMessage> {
    let toolbar = row![
        button(text("← Contacts").size(11))
            .padding([8, 10])
            .style(nav_button(false, MUTED))
            .on_press(UiMessage::OpenContacts),
        button(text("+ Contact group").size(11))
            .padding([8, 10])
            .style(nav_button(true, ACTION))
            .on_press_maybe(app.action(UiMessage::MetaContactNew(MetaContactKind::ContactGroup))),
        button(text("+ Mailing list").size(11))
            .padding([8, 10])
            .style(nav_button(true, FYI))
            .on_press_maybe(app.action(UiMessage::MetaContactNew(MetaContactKind::MailingList))),
        button(
            text(format!(
                "Suggestions  {}",
                app.mailing_list_suggestions.len()
            ))
            .size(11)
        )
        .padding([8, 10])
        .style(nav_button(false, COLD))
        .on_press(UiMessage::OpenMailingListSuggestions),
    ]
    .spacing(6);
    let mut rows = column![].spacing(8);
    for meta in &app.meta_contacts {
        let list_id = meta
            .list_id
            .as_deref()
            .map(|value| format!(" · List-Id {value}"))
            .unwrap_or_default();
        rows = rows.push(
            container(
                row![
                    column![
                        text(&meta.name).size(15).color(Color::WHITE),
                        text(format!(
                            "{:?}{list_id} · {:?} · {} members · {} main inbox",
                            meta.kind,
                            meta.warm_route,
                            meta.member_contact_ids.len(),
                            if meta.show_in_main {
                                "shown in"
                            } else {
                                "hidden from"
                            }
                        ))
                        .size(10)
                        .color(MUTED),
                    ]
                    .spacing(3),
                    Space::with_width(Length::Fill),
                    button(text("Edit").size(10))
                        .padding([6, 8])
                        .style(nav_button(false, ACTION))
                        .on_press_maybe(app.action(UiMessage::MetaContactEdit(meta.id))),
                    button(text("Members").size(10))
                        .padding([6, 8])
                        .style(nav_button(false, FYI))
                        .on_press(UiMessage::MetaContactMembers(meta.id)),
                    button(text("Remove").size(10))
                        .padding([6, 8])
                        .style(nav_button(false, DANGER))
                        .on_press_maybe(app.action(UiMessage::MetaContactDelete(meta.id))),
                ]
                .spacing(5)
                .align_y(alignment::Vertical::Center),
            )
            .padding(13)
            .width(Length::Fill)
            .style(panel(LIST_BG, LINE)),
        );
    }
    if app.meta_contacts.is_empty() {
        rows = rows.push(empty_state(
            "No groups or mailing lists",
            "Groups aggregate contacts; mailing-list identities aggregate a trusted List-Id without trusting unknown posters.",
        ));
    }
    column![
        management_header(
            "Contact groups and mailing lists",
            "Virtual contacts create natural sender-centric organization without forcing every relationship into a physical folder."
        ),
        container(toolbar).padding([10, 22]),
        scrollable(container(rows).padding(Padding { top: 0.0, right: 22.0, bottom: 20.0, left: 22.0 })).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn meta_contact_editor_view(app: &App) -> Element<'_, UiMessage> {
    let Some(editor) = app.meta_editor.as_ref() else {
        return empty_state("No virtual contact selected", "Return to groups and lists.");
    };
    let kind = match editor.kind {
        MetaContactKind::ContactGroup => "Contact group",
        MetaContactKind::MailingList => "Mailing list",
    };
    let mut fields = column![
        text("Name").size(11).color(MUTED),
        text_input(kind, &editor.name)
            .on_input(UiMessage::MetaContactNameChanged)
            .padding(10)
            .style(search_style),
    ]
    .spacing(8);
    if editor.kind == MetaContactKind::MailingList {
        fields = fields.push(text("List-Id").size(11).color(MUTED)).push(
            text_input("list.example.org", &editor.list_id)
                .on_input(UiMessage::MetaContactListIdChanged)
                .padding(10)
                .style(search_style),
        );
    }
    fields = fields
        .push(
            row![
                button(text(format!("Default queue · {:?}", editor.warm_route)).size(11))
                    .padding([8, 10])
                    .style(nav_button(editor.warm_route == WarmRoute::Action, ACTION))
                    .on_press(UiMessage::MetaContactToggleRoute),
                button(
                    text(if editor.show_in_main {
                        "Shown in main inbox"
                    } else {
                        "Only in People view"
                    })
                    .size(11)
                )
                .padding([8, 10])
                .style(nav_button(editor.show_in_main, FYI))
                .on_press(UiMessage::MetaContactToggleShowInMain),
            ]
            .spacing(7),
        )
        .push(
            text("Optional server-folder projection")
                .size(11)
                .color(MUTED),
        );
    let mut folder_choices = row![button(text("None").size(10))
        .padding([6, 8])
        .style(nav_button(editor.remote_folder_id.is_none(), MUTED))
        .on_press(UiMessage::MetaContactSetFolder(None)),]
    .spacing(4);
    for folder in app
        .folders
        .iter()
        .filter(|folder| folder.kind == FolderKind::Remote)
    {
        folder_choices = folder_choices.push(
            button(text(shorten(&folder.name, 18)).size(10))
                .padding([6, 8])
                .style(nav_button(editor.remote_folder_id == Some(folder.id), COLD))
                .on_press(UiMessage::MetaContactSetFolder(Some(folder.id))),
        );
    }
    fields = fields
        .push(folder_choices)
        .push(
            text(format!(
                "{} known contact member(s)",
                editor.member_contact_ids.len()
            ))
            .size(10)
            .color(MUTED),
        )
        .push(row![
            button(text("Cancel").size(12))
                .padding([9, 12])
                .style(nav_button(false, MUTED))
                .on_press(UiMessage::MetaContactEditCancel),
            Space::with_width(Length::Fill),
            button(text("Save").size(12))
                .padding([9, 12])
                .style(nav_button(true, SUCCESS))
                .on_press_maybe(app.action(UiMessage::MetaContactSave)),
        ]);
    column![
        management_header(
            &format!("Edit {kind}"),
            "Unknown mailing-list posters remain Cold even when the list itself has a navigational identity."
        ),
        scrollable(
            container(fields)
                .padding(24)
                .max_width(980)
                .width(Length::Fill)
        )
        .height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn meta_contact_members_view(app: &App) -> Element<'_, UiMessage> {
    let Some(meta) = app
        .meta_members_id
        .and_then(|id| app.meta_contacts.iter().find(|meta| meta.id == id))
    else {
        return empty_state("No group selected", "Return to groups and lists.");
    };
    let mut rows = column![].spacing(6);
    for contact in &app.contacts {
        let member = meta.member_contact_ids.contains(&contact.id);
        rows = rows.push(
            button(
                row![
                    text(if member { "✓" } else { "○" }).color(if member {
                        SUCCESS
                    } else {
                        MUTED
                    }),
                    text(&contact.display_name).size(13),
                    Space::with_width(Length::Fill),
                    text(if member { "Member" } else { "Add" }).size(10),
                ]
                .spacing(8),
            )
            .padding(10)
            .width(Length::Fill)
            .style(nav_button(member, FYI))
            .on_press_maybe(app.action(UiMessage::MetaContactToggleMember(contact.id))),
        );
    }
    column![
        management_header(
            &format!("{} · members", meta.name),
            "Membership may overlap across groups; physical server-folder projection remains exclusive."
        ),
        container(
            button(text("← Groups and lists").size(11))
                .padding([8, 10])
                .style(nav_button(false, MUTED))
                .on_press(UiMessage::OpenMetaContacts)
        )
        .padding([10, 22]),
        scrollable(container(rows).padding(Padding { top: 0.0, right: 22.0, bottom: 20.0, left: 22.0 })).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn mailing_list_suggestions_view(app: &App) -> Element<'_, UiMessage> {
    let mut rows = column![].spacing(8);
    for suggestion in &app.mailing_list_suggestions {
        rows = rows.push(
            container(
                row![
                    column![
                        text(&suggestion.proposed_name).size(15).color(Color::WHITE),
                        text(format!(
                            "List-Id {} · {} known sender addresses · {} messages · newest {}",
                            suggestion.list_id,
                            suggestion.known_sender_addresses,
                            suggestion.message_count,
                            format_full_time(suggestion.latest_received_at),
                        ))
                        .size(10)
                        .color(MUTED),
                    ]
                    .spacing(3),
                    Space::with_width(Length::Fill),
                    button(text("Review and accept").size(10))
                        .padding([6, 8])
                        .style(nav_button(true, SUCCESS))
                        .on_press_maybe(app.action(UiMessage::AcceptMailingListSuggestion(
                            suggestion.list_id.clone()
                        ))),
                    button(text("Never suggest").size(10))
                        .padding([6, 8])
                        .style(nav_button(false, MUTED))
                        .on_press_maybe(app.action(UiMessage::DismissMailingListSuggestion(
                            suggestion.list_id.clone()
                        ))),
                ]
                .spacing(6)
                .align_y(alignment::Vertical::Center),
            )
            .padding(13)
            .width(Length::Fill)
            .style(panel(LIST_BG, LINE)),
        );
    }
    if app.mailing_list_suggestions.is_empty() {
        rows = rows.push(empty_state(
            "No mailing-list suggestions",
            "A suggestion appears only after at least three distinct known sender addresses use the same List-Id.",
        ));
    }
    column![
        management_header(
            "Mailing-list suggestions",
            "Suggestions require strong local address-book evidence; an unknown sender cannot manufacture one alone."
        ),
        container(
            button(text("← Groups and lists").size(11))
                .padding([8, 10])
                .style(nav_button(false, MUTED))
                .on_press(UiMessage::OpenMetaContacts)
        )
        .padding([10, 22]),
        scrollable(container(rows).padding(Padding { top: 0.0, right: 22.0, bottom: 20.0, left: 22.0 })).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn outgoing_tab(
    view: OutgoingView,
    active: OutgoingView,
    count: usize,
) -> Element<'static, UiMessage> {
    button(text(format!("{}  {count}", view.label())).size(12))
        .padding([8, 12])
        .style(nav_button(view == active, ACTION))
        .on_press(UiMessage::OpenOutgoing(view))
        .into()
}

fn draft_row<'a>(app: &App, draft: &'a Draft) -> Element<'a, UiMessage> {
    container(
        row![
            column![
                subject_text(if draft.content.subject.trim().is_empty() {
                    "(no subject)"
                } else {
                    &draft.content.subject
                })
                .size(15)
                .color(Color::WHITE),
                text(format!(
                    "To: {} · updated {}",
                    draft.content.to_addresses.join(", "),
                    format_full_time(draft.updated_at)
                ))
                .size(11)
                .color(MUTED),
            ]
            .spacing(3),
            Space::with_width(Length::Fill),
            button(text("Resume").size(11))
                .padding([7, 10])
                .style(nav_button(false, ACTION))
                .on_press_maybe(app.action(UiMessage::ResumeDraft(draft.id))),
            button(text("Delete").size(11))
                .padding([7, 10])
                .style(nav_button(false, DANGER))
                .on_press_maybe(app.action(UiMessage::DeleteDraft(draft.id, draft.revision))),
        ]
        .spacing(7)
        .align_y(alignment::Vertical::Center),
    )
    .padding(14)
    .width(Length::Fill)
    .style(panel(LIST_BG, LINE))
    .into()
}

fn submission_row(
    app: &App,
    submission: &Submission,
    can_reconnect: bool,
) -> Element<'static, UiMessage> {
    let reconnect = submission.awaits_oauth_reconnect();
    let status = if reconnect {
        "Waiting for sign-in".into()
    } else {
        format!("{:?}", submission.status).replace('_', " ")
    };
    let detail = submission
        .last_error
        .as_deref()
        .or(submission.smtp_response.as_deref())
        .unwrap_or("Awaiting delivery");
    let mut controls = row![].spacing(6);
    if reconnect && can_reconnect {
        controls = controls.push(small_button(
            "Reconnect account",
            FYI,
            app.action(UiMessage::AccountEdit(submission.account_id)),
        ));
    }
    if matches!(
        submission.status,
        SubmissionStatus::Failed | SubmissionStatus::Cancelled
    ) {
        controls = controls.push(
            button(text("Retry").size(11))
                .padding([7, 10])
                .style(nav_button(false, SUCCESS))
                .on_press_maybe(app.action(UiMessage::RetrySubmission(submission.id))),
        );
    }
    if matches!(
        submission.status,
        SubmissionStatus::Pending | SubmissionStatus::RetryScheduled | SubmissionStatus::Failed
    ) {
        controls = controls.push(
            button(text("Cancel").size(11))
                .padding([7, 10])
                .style(nav_button(false, DANGER))
                .on_press_maybe(app.action(UiMessage::CancelSubmission(submission.id))),
        );
    }
    container(
        row![
            column![
                text(format!("{} · {}", status, submission.rfc_message_id))
                    .size(14)
                    .color(Color::WHITE),
                text(shorten(detail, 160)).size(11).color(MUTED),
                text(format!(
                    "attempts {} · {}",
                    submission.attempts,
                    format_full_time(submission.updated_at)
                ))
                .size(10)
                .color(MUTED),
            ]
            .spacing(3),
            Space::with_width(Length::Fill),
            controls,
        ]
        .align_y(alignment::Vertical::Center),
    )
    .padding(14)
    .width(Length::Fill)
    .style(panel(LIST_BG, LINE))
    .into()
}

fn organization_view(app: &App) -> Element<'_, UiMessage> {
    let mut searches = column![section_title("Saved searches")].spacing(7);
    for saved in &app.saved_searches {
        searches = searches.push(
            container(
                row![
                    column![
                        text(&saved.name).size(14).color(Color::WHITE),
                        text(&saved.query).size(11).color(MUTED)
                    ]
                    .spacing(3),
                    Space::with_width(Length::Fill),
                    small_button("Run", SUCCESS, UiMessage::RunSavedSearch(saved.id)),
                    small_button(
                        "Edit",
                        COLD,
                        app.action(UiMessage::SavedSearchEdit(saved.id))
                    ),
                    small_button(
                        "Delete",
                        DANGER,
                        app.action(UiMessage::SavedSearchDelete(saved.id))
                    ),
                ]
                .spacing(5)
                .align_y(alignment::Vertical::Center),
            )
            .padding(10)
            .width(Length::Fill)
            .style(panel(LIST_BG, LINE)),
        );
    }
    if app.saved_searches.is_empty() {
        searches = searches.push(text("No saved searches yet.").size(11).color(MUTED));
    }
    searches = searches.push(small_button(
        "+ Save a search",
        FYI,
        app.action(UiMessage::SavedSearchNew),
    ));

    let mut tags = column![section_title("Portable IMAP tags")].spacing(7);
    if let Some((_, account_id, name)) = &app.tag_editor {
        tags = tags.push(
            container(
                row![
                    text_input("Tag name", name)
                        .on_input(UiMessage::TagEditorChanged)
                        .on_submit_maybe(app.action(UiMessage::TagEditorSave))
                        .padding(8)
                        .style(search_style),
                    small_button("Save", SUCCESS, app.action(UiMessage::TagEditorSave)),
                    text(
                        account_id
                            .and_then(|id| app.accounts.iter().find(|account| account.id == id))
                            .map(|account| account.name.as_str())
                            .unwrap_or("account")
                    )
                    .size(10)
                    .color(MUTED),
                ]
                .spacing(6)
                .align_y(alignment::Vertical::Center),
            )
            .padding(9)
            .style(panel(LIST_BG, FYI)),
        );
    }
    for tag in &app.tags {
        let account = app
            .accounts
            .iter()
            .find(|account| account.id == tag.account_id)
            .map(|account| account.name.as_str())
            .unwrap_or("removed account");
        tags = tags.push(
            row![
                text(format!("{} · {}", tag.name, account))
                    .size(12)
                    .color(Color::WHITE),
                Space::with_width(Length::Fill),
                small_button("Rename", COLD, app.action(UiMessage::TagEdit(tag.id))),
                small_button("Delete", DANGER, app.action(UiMessage::TagDelete(tag.id))),
            ]
            .spacing(5),
        );
    }
    let mut add_tags = row![text("Create for:").size(10).color(MUTED)].spacing(4);
    for account in &app.accounts {
        add_tags = add_tags.push(small_button(
            &account.name,
            MUTED,
            app.action(UiMessage::TagNew(account.id)),
        ));
    }
    tags = tags.push(add_tags);

    let mut filters = column![section_title("Filter rules")].spacing(7);
    for rule in &app.filter_rules {
        filters = filters.push(
            container(
                row![
                    column![
                        text(&rule.name).size(14).color(Color::WHITE),
                        text(format!(
                            "priority {} · revision {} · {} checks · {} actions · {}",
                            rule.priority,
                            rule.revision,
                            rule.conditions.len(),
                            rule.actions.len(),
                            if rule.enabled { "enabled" } else { "disabled" }
                        ))
                        .size(10)
                        .color(MUTED),
                    ]
                    .spacing(3),
                    Space::with_width(Length::Fill),
                    small_button("Edit / preview", COLD, UiMessage::FilterEdit(rule.id)),
                    small_button("Replay", FYI, app.action(UiMessage::FilterReplay(rule.id))),
                    small_button(
                        "Delete",
                        DANGER,
                        app.action(UiMessage::FilterDelete(rule.id))
                    ),
                ]
                .spacing(5)
                .align_y(alignment::Vertical::Center),
            )
            .padding(10)
            .width(Length::Fill)
            .style(panel(LIST_BG, LINE)),
        );
    }
    filters = filters.push(small_button(
        "+ New finite filter",
        FYI,
        app.action(UiMessage::FilterNew),
    ));

    let mut heuristics = column![section_title("Security and workflow heuristics")].spacing(7);
    for heuristic in &app.heuristics {
        heuristics = heuristics.push(
            container(
                row![
                    column![
                        text(&heuristic.name).size(14).color(Color::WHITE),
                        text(format!(
                            "v{} · {:?} · max {} steps · {}",
                            heuristic.version,
                            heuristic.source_kind,
                            heuristic.maximum_steps,
                            if heuristic.enabled {
                                "enabled"
                            } else {
                                "disabled"
                            }
                        ))
                        .size(10)
                        .color(MUTED),
                    ]
                    .spacing(3),
                    Space::with_width(Length::Fill),
                    small_button(
                        "Edit / preview",
                        COLD,
                        UiMessage::HeuristicEdit(heuristic.id)
                    ),
                    small_button(
                        "Delete",
                        DANGER,
                        app.action(UiMessage::HeuristicDelete(heuristic.id))
                    ),
                ]
                .spacing(5)
                .align_y(alignment::Vertical::Center),
            )
            .padding(10)
            .width(Length::Fill)
            .style(panel(LIST_BG, LINE)),
        );
    }
    heuristics = heuristics.push(
        row![
            small_button("+ New heuristic", FYI, app.action(UiMessage::HeuristicNew)),
            small_button(
                "Re-evaluate stale evidence",
                COLD,
                app.action(UiMessage::HeuristicReevaluate)
            ),
        ]
        .spacing(6),
    );

    column![
        management_header("Organization", "Saved searches are views. Filters can only organize/delete mail. Heuristics emit typed findings and cannot mutate unrelated state."),
        container(row![small_button("← Mail", MUTED, UiMessage::ReturnToMail), Space::with_width(Length::Fill), small_button("Refresh", COLD, UiMessage::OpenOrganization)].spacing(6)).padding([10, 22]).width(Length::Fill),
        scrollable(container(column![searches, horizontal_rule(1).style(rule_style(LINE)), tags, horizontal_rule(1).style(rule_style(LINE)), filters, horizontal_rule(1).style(rule_style(LINE)), heuristics].spacing(18)).padding(Padding { top: 0.0, right: 22.0, bottom: 24.0, left: 22.0 })).height(Length::Fill),
    ].width(Length::Fill).height(Length::Fill).into()
}

fn saved_search_editor_view(app: &App) -> Element<'_, UiMessage> {
    let Some(editor) = app.saved_search_editor.as_ref() else {
        return empty_state("No saved search", "Return to Organization.");
    };
    column![
        management_header(
            if editor.id.is_some() {
                "Edit saved search"
            } else {
                "New saved search"
            },
            "The query uses the same Gmail-shaped language as ordinary search."
        ),
        container(
            column![
                text_input("Name", &editor.name)
                    .on_input(UiMessage::SavedSearchNameChanged)
                    .padding(9)
                    .style(search_style),
                text_input("from:person@example.com subject:invoice", &editor.query)
                    .on_input(UiMessage::SavedSearchQueryChanged)
                    .on_submit_maybe(app.action(UiMessage::SavedSearchSave))
                    .padding(9)
                    .style(search_style),
                row![
                    small_button("Cancel", MUTED, UiMessage::OpenOrganization),
                    small_button("Save", SUCCESS, app.action(UiMessage::SavedSearchSave))
                ]
                .spacing(7),
            ]
            .spacing(12)
        )
        .padding(24)
        .width(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn filter_editor_view(app: &App) -> Element<'_, UiMessage> {
    let Some(editor) = app.filter_editor.as_ref() else {
        return empty_state("No filter selected", "Return to Organization.");
    };
    let mut preview = column![].spacing(6);
    if let Some(value) = &editor.preview {
        preview = preview.push(text(format!("Preview · {} match · {} would change · {} awaiting bodies · {} awaiting user-present decryption", value.matching_messages, value.affected_messages, value.pending_content_messages, value.pending_decryption_messages)).size(12).color(FYI));
        for sample in value.samples.iter().take(20) {
            let line = row![
                text(format!(
                    "{} · {:?} · {}",
                    sample.message_id,
                    sample.status,
                    if sample.would_change {
                        "would change"
                    } else {
                        "no placement change"
                    }
                ))
                .size(10)
                .color(MUTED),
                Space::with_width(Length::Fill)
            ]
            .spacing(5);
            preview = preview.push(line);
            for step in &sample.trace {
                preview = preview.push(
                    text(format!(
                        "  check {} · {:?} · {:?} · {}",
                        step.index + 1,
                        step.condition,
                        step.status,
                        step.detail
                    ))
                    .size(10)
                    .color(
                        if step.status == AutomationEvaluationStatus::Failed {
                            DANGER
                        } else {
                            MUTED
                        },
                    ),
                );
            }
        }
    }
    if let Some(replay) = &editor.replay {
        preview = preview.push(text(format!("Last replay · {} new · {} already current · {} pending bodies · {} pending decryption", replay.newly_applied_messages, replay.already_applied_messages, replay.pending_content_messages, replay.pending_decryption_messages)).size(11).color(SUCCESS));
    }
    if let Some(application) = &editor.latest_application {
        preview = preview.push(
            container(
                row![
                    column![
                        text("Latest active application")
                            .size(11)
                            .color(Color::WHITE),
                        text(format!(
                            "message {} · revision {} · {} · {} action(s)",
                            application.message_id,
                            application.rule_revision,
                            format_full_time(application.applied_at),
                            application.actions.len()
                        ))
                        .size(10)
                        .color(MUTED),
                    ]
                    .spacing(3),
                    Space::with_width(Length::Fill),
                    small_button(
                        "Undo this application",
                        DANGER,
                        app.action(UiMessage::FilterUndo(
                            application.rule_id,
                            application.rule_revision,
                            application.message_id,
                        )),
                    ),
                ]
                .align_y(alignment::Vertical::Center),
            )
            .padding(9)
            .style(panel(LIST_BG, DANGER)),
        );
    } else if editor.id.is_some() {
        preview = preview.push(
            text("This rule has no applied placement change available to undo.")
                .size(10)
                .color(MUTED),
        );
    }
    column![
        management_header("Filter rule", "Checks are an implicit AND and have no side effects. Actions are restricted to message organization, Trash, or deletion."),
        scrollable(container(column![
            text_input("Rule name", &editor.name).on_input(UiMessage::FilterNameChanged).padding(9).style(search_style),
            row![text_input("Priority", &editor.priority).on_input(UiMessage::FilterPriorityChanged).padding(9).style(search_style), setting_button((if editor.enabled { "Enabled" } else { "Disabled" }).to_owned(), UiMessage::FilterToggleEnabled, if editor.enabled { SUCCESS } else { MUTED })].spacing(8),
            text("Checks — e.g. from=receipts@example.com; subject~invoice; attachment=true; min=10kb").size(11).color(MUTED),
            text_input("semicolon-separated checks", &editor.conditions).on_input(UiMessage::FilterConditionsChanged).padding(9).style(search_style),
            text("Actions — move=Receipts; add=Archive; move-remote=INBOX->Receipts; trash=INBOX; stop").size(11).color(MUTED),
            text_input("semicolon-separated actions", &editor.actions).on_input(UiMessage::FilterActionsChanged).padding(9).style(search_style),
            if let Some(explanation) = &editor.explanation { text(explanation).size(11).color(FYI) } else { text("").size(1) },
            row![small_button("Cancel", MUTED, UiMessage::OpenOrganization), small_button("Preview only", COLD, UiMessage::FilterPreview), small_button("Save", SUCCESS, app.action(UiMessage::FilterSave)), if let Some(id) = editor.id { small_button("Replay existing mail", FYI, app.action(UiMessage::FilterReplay(id))) } else { small_button("Replay after saving", MUTED, UiMessage::FilterPreview) }].spacing(7),
            preview,
        ].spacing(11)).padding(24)).height(Length::Fill),
    ].width(Length::Fill).height(Length::Fill).into()
}

fn heuristic_editor_view(app: &App) -> Element<'_, UiMessage> {
    let Some(editor) = app.heuristic_editor.as_ref() else {
        return empty_state("No heuristic selected", "Return to Organization.");
    };
    let mut preview = column![].spacing(5);
    if let Some(value) = &editor.preview {
        preview = preview.push(text(format!("Preview · {} evaluated · {} affected · {} findings · {} pending bodies · {} pending decryption · {} failed", value.evaluated_messages, value.affected_messages, value.finding_count, value.pending_content_messages, value.pending_decryption_messages, value.failed_messages)).size(11).color(FYI));
        for sample in value.samples.iter().take(20) {
            preview = preview.push(
                text(format!(
                    "{} · {:?} · {} finding(s){}",
                    sample.message_id,
                    sample.status,
                    sample.findings.len(),
                    sample
                        .detail
                        .as_ref()
                        .map(|detail| format!(" · {detail}"))
                        .unwrap_or_default()
                ))
                .size(10)
                .color(MUTED),
            );
            for finding in &sample.findings {
                preview = preview.push(
                    text(format!(
                        "  finding {} · {:?} · {:?} · {:?}{}",
                        finding.code,
                        finding.severity,
                        finding.presentation,
                        finding.target_kind,
                        finding
                            .target_id
                            .as_ref()
                            .map(|target| format!(" · target {target}"))
                            .unwrap_or_default()
                    ))
                    .size(10)
                    .color(match finding.severity {
                        FindingSeverity::Danger => DANGER,
                        FindingSeverity::Warning => FYI,
                        FindingSeverity::Information => MUTED,
                    }),
                );
            }
            for step in &sample.trace {
                preview = preview.push(
                    text(format!(
                        "  step {} · {}{} · {}",
                        step.sequence,
                        step.kind,
                        step.outcome
                            .map(|outcome| format!(" = {outcome}"))
                            .unwrap_or_default(),
                        step.detail
                    ))
                    .size(10)
                    .color(MUTED),
                );
            }
        }
    } else {
        preview = preview.push(
            text("Preview before saving to inspect exact findings and bounded explanation traces.")
                .size(11)
                .color(MUTED),
        );
    }
    column![
        management_header("Heuristic", "Python-shaped Parr Mail Rules are compiled into a bounded, non-Turing-complete program. They emit typed findings; they do not run Python."),
        container(column![
            text_input("Heuristic name", &editor.name).on_input(UiMessage::HeuristicNameChanged).padding(9).style(search_style),
            setting_button(if editor.enabled { "Enabled".to_owned() } else { "Disabled".to_owned() }, UiMessage::HeuristicToggleEnabled, if editor.enabled { SUCCESS } else { MUTED }),
            text_editor(&editor.source).on_action(UiMessage::HeuristicSourceAction).height(Length::Fill).padding(12),
            preview,
            row![small_button("Cancel", MUTED, UiMessage::OpenOrganization), small_button("Compile + preview", COLD, UiMessage::HeuristicPreview), small_button("Save", SUCCESS, app.action(UiMessage::HeuristicSave))].spacing(7),
        ].spacing(10)).padding(20).height(Length::Fill).width(Length::Fill),
    ].width(Length::Fill).height(Length::Fill).into()
}

fn task_editor_view(app: &App) -> Element<'_, UiMessage> {
    let Some(editor) = app.task_editor.as_ref() else {
        return empty_state("No task selected", "Return to the To-do view.");
    };
    column![
        management_header("Edit mail task", "The reminder stays anchored to this exact message and does not change sender trust or workflow routing."),
        container(column![
            text_input("What needs doing?", &editor.description).on_input(UiMessage::TaskEditChanged).on_submit_maybe(app.action(UiMessage::TaskEditSave)).padding(10).style(search_style),
            row![small_button("Cancel", MUTED, UiMessage::TaskEditCancel), small_button("Save", SUCCESS, app.action(UiMessage::TaskEditSave)), small_button("Delete task", DANGER, app.action(UiMessage::DeleteTask(editor.task_id)))].spacing(7),
        ].spacing(12)).padding(24).width(Length::Fill),
    ].width(Length::Fill).height(Length::Fill).into()
}

fn calendars_view(app: &App) -> Element<'_, UiMessage> {
    let mut content = column![].spacing(10);
    for account in &app.calendar_accounts {
        let deleting = app.calendar_delete_pending == Some(account.id);
        let mut controls = row![
            small_button(
                "Discover",
                COLD,
                app.action(UiMessage::CalendarDiscover(account.id))
            ),
            small_button(
                "Edit",
                FYI,
                app.action(UiMessage::CalendarAccountEdit(account.id))
            ),
        ]
        .spacing(5);
        if deleting {
            controls = controls
                .push(small_button(
                    "Confirm removal",
                    DANGER,
                    app.action(UiMessage::CalendarAccountDeleteConfirm),
                ))
                .push(small_button(
                    "Cancel",
                    MUTED,
                    UiMessage::CalendarAccountDeleteCancel,
                ));
        } else {
            controls = controls.push(small_button(
                "Remove",
                DANGER,
                app.action(UiMessage::CalendarAccountDelete(account.id)),
            ));
        }
        let calendars = app
            .calendars
            .iter()
            .filter(|calendar| calendar.account_id == account.id)
            .fold(column![].spacing(5), |rows, calendar| {
                rows.push(
                    button(
                        row![
                            text(&calendar.display_name).size(13),
                            Space::with_width(Length::Fill),
                            text(if calendar.writable {
                                "Read/write"
                            } else {
                                "Read only"
                            })
                            .size(10)
                            .color(MUTED),
                        ]
                        .align_y(alignment::Vertical::Center),
                    )
                    .padding(9)
                    .width(Length::Fill)
                    .style(nav_button(false, COLD))
                    .on_press(UiMessage::OpenCalendar(calendar.id)),
                )
            });
        content = content.push(
            container(
                column![
                    row![
                        column![
                            text(&account.name).size(16).color(Color::WHITE),
                            text(format!("{} · {}", account.username, account.base_url))
                                .size(10)
                                .color(MUTED),
                        ]
                        .spacing(3),
                        Space::with_width(Length::Fill),
                        controls,
                    ]
                    .align_y(alignment::Vertical::Center),
                    calendars,
                ]
                .spacing(9),
            )
            .padding(14)
            .width(Length::Fill)
            .style(panel(LIST_BG, LINE)),
        );
    }
    if app.calendar_accounts.is_empty() {
        content = content.push(empty_state(
            "No calendars connected",
            "Add a CalDAV account for Google Calendar or another standards-compatible server.",
        ));
    }
    column![
        management_header(
            "Calendars",
            "Message-derived events remain proposals until you explicitly save them."
        ),
        container(row![
            small_button("← Mail", MUTED, UiMessage::ReturnToMail),
            Space::with_width(Length::Fill),
            small_button(
                "+ CalDAV account",
                SUCCESS,
                app.action(UiMessage::CalendarAccountNew)
            ),
        ])
        .padding([10, 22])
        .width(Length::Fill),
        scrollable(container(content).padding([0, 22])).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn calendar_account_editor_view(app: &App) -> Element<'_, UiMessage> {
    let Some(editor) = app.calendar_account_editor.as_ref() else {
        return empty_state("No calendar account", "Return to Calendars.");
    };
    let field = |label: &'static str,
                 placeholder: &'static str,
                 value: &str,
                 kind: CalendarAccountField,
                 secure: bool| {
        column![
            text(label).size(11).color(MUTED),
            text_input(placeholder, value)
                .on_input(move |value| UiMessage::CalendarAccountFieldChanged(kind, value))
                .secure(secure)
                .padding(9)
                .style(search_style),
        ]
        .spacing(4)
    };
    column![
        management_header(
            if editor.id.is_some() {
                "Edit CalDAV account"
            } else {
                "Connect CalDAV account"
            },
            "Credentials use the managed credential store; only HTTPS endpoints are accepted."
        ),
        container(
            column![
                field(
                    "Name",
                    "Google Calendar",
                    &editor.name,
                    CalendarAccountField::Name,
                    false
                ),
                field(
                    "CalDAV URL",
                    "https://…",
                    &editor.base_url,
                    CalendarAccountField::BaseUrl,
                    false
                ),
                field(
                    "Username",
                    "you@example.com",
                    &editor.username,
                    CalendarAccountField::Username,
                    false
                ),
                setting_button(
                    format!("Authentication · {}", editor.authentication.label()),
                    UiMessage::CalendarAccountToggleAuthentication,
                    COLD
                ),
                field(
                    "Credential",
                    if editor.id.is_some() {
                        "Leave blank to keep the stored credential"
                    } else {
                        "Password, app password, or token"
                    },
                    &editor.secret,
                    CalendarAccountField::Secret,
                    true
                ),
                row![
                    small_button("Cancel", MUTED, UiMessage::OpenCalendars),
                    small_button("Save", SUCCESS, app.action(UiMessage::CalendarAccountSave)),
                ]
                .spacing(7),
            ]
            .spacing(11)
        )
        .padding(24)
        .max_width(900)
        .width(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn calendar_events_view(app: &App) -> Element<'_, UiMessage> {
    let Some(calendar_id) = app.active_calendar_id else {
        return empty_state("No calendar selected", "Return to Calendars.");
    };
    let calendar = app
        .calendars
        .iter()
        .find(|calendar| calendar.id == calendar_id);
    let name = calendar
        .map(|calendar| calendar.display_name.as_str())
        .unwrap_or("Calendar");
    let writable = calendar.is_some_and(|calendar| calendar.writable);
    let mut rows = column![].spacing(7);
    for event in &app.calendar_events {
        let deleting = app.calendar_event_delete_pending == Some(event.id);
        let mut controls = row![small_button(
            "Edit",
            COLD,
            app.action(UiMessage::CalendarEventEdit(event.id)),
        )]
        .spacing(5);
        if deleting {
            controls = controls
                .push(small_button(
                    "Confirm delete",
                    DANGER,
                    app.action(UiMessage::CalendarEventDeleteConfirm),
                ))
                .push(small_button(
                    "Cancel",
                    MUTED,
                    UiMessage::CalendarEventDeleteCancel,
                ));
        } else {
            controls = controls.push(small_button(
                "Delete",
                DANGER,
                app.action(UiMessage::CalendarEventDelete(event.id)),
            ));
        }
        rows = rows.push(
            container(
                row![
                    column![
                        text(event.summary.as_deref().unwrap_or("(untitled event)"))
                            .size(14)
                            .color(Color::WHITE),
                        text(format!(
                            "{} → {} · {}",
                            event
                                .starts_at
                                .as_ref()
                                .map(format_calendar_moment)
                                .unwrap_or_else(|| "unscheduled".into()),
                            event
                                .ends_at
                                .as_ref()
                                .map(format_calendar_moment)
                                .unwrap_or_else(|| "open ended".into()),
                            event.location.as_deref().unwrap_or("no location")
                        ))
                        .size(10)
                        .color(MUTED),
                    ]
                    .spacing(3),
                    Space::with_width(Length::Fill),
                    controls,
                ]
                .align_y(alignment::Vertical::Center),
            )
            .padding(11)
            .width(Length::Fill)
            .style(panel(LIST_BG, LINE)),
        );
    }
    if app.calendar_event_cursor.is_some() {
        rows = rows.push(small_button(
            "Load more events",
            COLD,
            UiMessage::CalendarEventsLoadMore,
        ));
    }
    column![
        management_header(
            name,
            "ETags make concurrent remote edits fail visibly instead of overwriting another client."
        ),
        container(row![
            small_button("← Calendars", MUTED, UiMessage::OpenCalendars),
            small_button("Sync", COLD, app.action(UiMessage::CalendarSync(calendar_id))),
            Space::with_width(Length::Fill),
            if writable {
                small_button(
                    "+ Event",
                    SUCCESS,
                    app.action(UiMessage::CalendarEventNew(calendar_id))
                )
            } else {
                small_button("Read only", MUTED, UiMessage::OpenCalendars)
            },
        ])
        .padding([10, 22])
        .width(Length::Fill),
        scrollable(container(rows).padding([0, 22])).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn calendar_event_editor_view(app: &App) -> Element<'_, UiMessage> {
    let Some(editor) = app.calendar_event_editor.as_ref() else {
        return empty_state("No event selected", "Return to Calendars.");
    };
    let field =
        |label: &'static str, placeholder: &'static str, value: &str, kind: CalendarEventField| {
            column![
                text(label).size(11).color(MUTED),
                text_input(placeholder, value)
                    .on_input(move |value| UiMessage::CalendarEventFieldChanged(kind, value))
                    .padding(9)
                    .style(search_style),
            ]
            .spacing(4)
        };
    column![
        management_header(
            if editor.id.is_some() {
                "Edit event"
            } else {
                "New event"
            },
            "Use YYYY-MM-DD, YYYY-MM-DD HH:MM (floating), or RFC 3339; Parr Mail never guesses a timezone."
        ),
        scrollable(
            container(
                column![
                    field(
                        "Summary",
                        "Meeting",
                        &editor.summary,
                        CalendarEventField::Summary
                    ),
                    field(
                        "Description",
                        "Notes",
                        &editor.description,
                        CalendarEventField::Description
                    ),
                    field(
                        "Location",
                        "Room or call URL",
                        &editor.location,
                        CalendarEventField::Location
                    ),
                    row![
                        field(
                            "Starts",
                            "2030-01-31 09:00",
                            &editor.starts_at,
                            CalendarEventField::StartsAt
                        ),
                        field(
                            "Ends",
                            "2030-01-31 10:00",
                            &editor.ends_at,
                            CalendarEventField::EndsAt
                        ),
                    ]
                    .spacing(8),
                    field(
                        "Attendees",
                        "one@example.com, two@example.com",
                        &editor.attendees,
                        CalendarEventField::Attendees
                    ),
                    field(
                        "Status",
                        "CONFIRMED",
                        &editor.status,
                        CalendarEventField::Status
                    ),
                    row![
                        small_button(
                            "Cancel",
                            MUTED,
                            UiMessage::OpenCalendar(editor.calendar_id)
                        ),
                        small_button("Save event", SUCCESS, app.action(UiMessage::CalendarEventSave)),
                    ]
                    .spacing(7),
                ]
                .spacing(11)
            )
            .padding(24)
        )
        .height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn openpgp_settings_view(app: &App) -> Element<'_, UiMessage> {
    if let Some(export) = &app.key_export {
        return column![
            management_header(
                "Export private key",
                "Choose a passphrase for the portable key file."
            ),
            container(
                column![
                    text(&export.fingerprint).size(13).color(MUTED),
                    text_input("Export passphrase", &export.passphrase)
                        .secure(true)
                        .on_input(UiMessage::KeyExportPassphraseChanged)
                        .padding(9)
                        .style(search_style),
                    text_input("Repeat passphrase", &export.confirmation)
                        .secure(true)
                        .on_input(UiMessage::KeyExportConfirmationChanged)
                        .padding(9)
                        .style(search_style),
                    row![
                        small_button("Cancel", MUTED, UiMessage::CancelSecretKeyExport),
                        button(text("Choose where to save…").size(11))
                            .padding([7, 10])
                            .style(nav_button(false, SUCCESS))
                            .on_press_maybe(
                                export
                                    .ready()
                                    .then_some(UiMessage::ConfirmSecretKeyExport)
                                    .and_then(|message| app.action(message))
                            ),
                    ]
                    .spacing(8),
                ]
                .spacing(10)
            )
            .padding(24)
            .max_width(640),
        ]
        .width(Length::Fill)
        .into();
    }
    if app.openpgp_pending_mode == Some(OpenPgpEditorMode::GenerateSoftware) {
        return column![
            management_header("Generating OpenPGP key…", OPENPGP_KEY_GENERATION_HINT),
            container(
                text_input("Type randomly", &app.openpgp_generation_input)
                    .id(text_input::Id::new(OPENPGP_GENERATION_INPUT_ID))
                    .on_input(UiMessage::OpenPgpGenerationInputChanged)
                    .padding(9)
                    .style(search_style),
            )
            .padding([12, 24]),
        ]
        .width(Length::Fill)
        .height(Length::Fill)
        .into();
    }
    let editor = &app.openpgp_editor;
    let remote = app.backend.as_ref().is_some_and(Backend::is_remote);
    let mut providers = column![].spacing(7);
    for account in &app.accounts {
        providers = providers.push(section_title(&account.name));
        for provider in app.openpgp_providers.get(&account.id).into_iter().flatten() {
            let fingerprint = provider.fingerprint.clone();
            let detail = provider.card_serial.as_deref().map_or_else(
                || {
                    if provider.is_default {
                        "default".into()
                    } else {
                        "available".into()
                    }
                },
                |serial| {
                    format!(
                        "card {serial} · {}",
                        if provider.is_default {
                            "default"
                        } else {
                            "available"
                        }
                    )
                },
            );
            providers = providers.push(
                container(
                    row![
                        column![
                            text(format!("{:?} · {}", provider.kind, provider.fingerprint))
                                .size(12)
                                .color(Color::WHITE),
                            text(detail).size(10).color(if provider.is_default {
                                SUCCESS
                            } else {
                                MUTED
                            }),
                        ]
                        .spacing(3),
                        Space::with_width(Length::Fill),
                        small_button(
                            "Export public key",
                            COLD,
                            UiMessage::ExportPublicKey(fingerprint.clone())
                        ),
                        if provider.kind
                            == lizard_mail_backend::OpenPgpSecretKeyProviderKind::Software
                            && !remote
                        {
                            small_button(
                                "Export private key…",
                                FYI,
                                app.action(UiMessage::OpenSecretKeyExport(
                                    account.id,
                                    fingerprint.clone(),
                                )),
                            )
                        } else {
                            Space::with_width(0).into()
                        },
                        if provider.is_default {
                            small_button("Default", SUCCESS, UiMessage::OpenOpenPgp)
                        } else {
                            small_button(
                                "Make default",
                                COLD,
                                app.action(UiMessage::OpenPgpSetDefault(
                                    account.id,
                                    fingerprint.clone(),
                                )),
                            )
                        },
                        small_button(
                            "Remove",
                            DANGER,
                            app.action(UiMessage::OpenPgpRemoveProvider(account.id, fingerprint))
                        ),
                    ]
                    .align_y(alignment::Vertical::Center),
                )
                .padding(10)
                .style(panel(LIST_BG, LINE)),
            );
        }
    }
    let mut mode_controls = column![setting_button(
        format!("Mode · {}", editor.mode.label()),
        UiMessage::OpenPgpCycleMode,
        FYI,
    )]
    .spacing(8);
    if editor.mode == OpenPgpEditorMode::GenerateSoftware {
        let mut profiles = row![].spacing(4);
        for profile in OpenPgpSigningProfile::ALL {
            let help = match profile {
                OpenPgpSigningProfile::SlhDsaShake256s => {
                    "The default. A stateless, hash-based post-quantum signature using SHAKE-256. The 256s variant favors smaller signatures within the SLH-DSA family."
                }
                OpenPgpSigningProfile::MlDsa87Ed448 => {
                    "Hybrid signing. Combines lattice-based post-quantum ML-DSA-87 with classical Ed448. Both parts must verify. It produces smaller signatures and typically signs faster than SLH-DSA-SHAKE-256s."
                }
            };
            profiles = profiles.push(delayed_tooltip::help(
                button(text(profile.label()).size(11))
                    .padding([6, 8])
                    .style(nav_button(editor.signing_profile == profile, FYI))
                    .on_press(UiMessage::OpenPgpSelectSigningProfile(profile)),
                help,
            ));
        }
        mode_controls = mode_controls
            .push(text("Signing profile").size(11).color(MUTED))
            .push(profiles.wrap())
            .push(
                text("Encryption · ML-KEM-1024 + X448")
                    .size(10)
                    .color(MUTED),
            );
    }
    let mut account_buttons = row![].spacing(4);
    for account in &app.accounts {
        account_buttons = account_buttons.push(
            button(text(&account.name).size(10))
                .padding([6, 8])
                .style(nav_button(editor.account_id == Some(account.id), COLD))
                .on_press(UiMessage::OpenPgpSelectAccount(account.id)),
        );
    }
    let mut bottom = column![].spacing(11);
    if remote {
        bottom = bottom.push(
            text("Manage private-key providers and encrypted search on the backend host.")
                .size(12)
                .color(MUTED),
        );
    } else {
        bottom = bottom
            .push(section_title("Add provider"))
            .push(account_buttons)
            .push(mode_controls)
            .push(openpgp_provider_fields(app, editor));
    }
    let mut actions = row![reader_back_button("Mail", UiMessage::ReturnToMail)]
        .spacing(7)
        .align_y(alignment::Vertical::Center);
    if !remote {
        let pending = app.openpgp_pending_mode.is_some();
        actions = actions.push(
            button(
                text(if pending {
                    "Configuring provider…"
                } else {
                    editor.mode.submit_label()
                })
                .font(reader_toolbar::SEMIBOLD)
                .size(13)
                .line_height(iced::Pixels(20.0)),
            )
            .padding([8, 12])
            .style(nav_button(!pending, SUCCESS))
            .on_press_maybe(
                (!pending)
                    .then(|| app.action(UiMessage::OpenPgpRegister))
                    .flatten(),
            ),
        );
    }
    column![
        management_header(
            "OpenPGP and YubiKey",
            "Software keys use the managed vault. External providers remain references; Parr Mail never copies hardware-backed private keys or caches the PIN."
        ),
        scrollable(
            container(
                column![
                    section_title("Encrypted-mail search"),
                    text(format!(
                        "Policy: {:?} · {} encrypted messages · {} indexed",
                        app.openpgp_search.policy,
                        app.openpgp_search.encrypted_messages,
                        app.openpgp_search.indexed_messages
                    ))
                    .size(11)
                    .color(MUTED),
                    text("Enabling this stores decrypted searchable derivatives on disk. Rendering and filtering never use the search index as a plaintext source of truth.")
                        .size(11)
                        .color(FYI),
                    small_button(
                        if app.openpgp_search.policy
                            == lizard_mail_backend::OpenPgpSearchPolicy::Enabled
                        {
                            "Disable encrypted search"
                        } else {
                            "Enable encrypted search"
                        },
                        COLD,
                        app.action(UiMessage::OpenPgpToggleSearch)
                    ),
                    horizontal_rule(1).style(rule_style(LINE)),
                    section_title("Secret-key providers"),
                    providers,
                    horizontal_rule(1).style(rule_style(LINE)),
                    bottom.push(actions),
                ]
                .spacing(11)
            )
            .padding(24)
        )
        .height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn openpgp_provider_fields<'a>(app: &App, editor: &'a OpenPgpEditor) -> Element<'a, UiMessage> {
    use OpenPgpEditorMode::*;

    let mode = editor.mode;
    let (id, label, value, hint) = match mode {
        GenerateSoftware => (
            "openpgp-user-id",
            "User ID",
            &editor.user_id,
            "Enter a user ID like Alice <alice@example.com>.",
        ),
        ImportSoftware => (
            "openpgp-key-path",
            "Secret-key file path",
            &editor.key_path,
            "Parr Mail stores the imported key and any supplied passphrase in its managed vault.",
        ),
        RegisterGnuPg => (
            "openpgp-fingerprint",
            "Full fingerprint",
            &editor.fingerprint,
            "GnuPG performs private-key operations using the selected GnuPG home.",
        ),
        RegisterYubiKey => (
            "openpgp-fingerprint",
            "Full fingerprint",
            &editor.fingerprint,
            "GnuPG connects to your YubiKey. Use the serial of its OpenPGP card.",
        ),
    };
    let primary = text_input(label, value)
        .id(text_input::Id::new(id))
        .on_input(move |value| UiMessage::OpenPgpValueChanged(mode, value))
        .padding(9)
        .style(search_style);
    let mut fields = column![text(hint).size(10).color(MUTED),].spacing(11);
    fields = if mode == ImportSoftware {
        fields.push(
            row![
                primary,
                file_picker::browse(app, file_picker::Target::OwnKey(editor.account_id)),
            ]
            .spacing(8),
        )
    } else {
        fields.push(primary)
    };

    if mode == RegisterYubiKey {
        fields = fields.push(
            text_input("OpenPGP card serial", &editor.card_serial)
                .id(text_input::Id::new("openpgp-card-serial"))
                .on_input(UiMessage::OpenPgpCardSerialChanged)
                .padding(9)
                .style(search_style),
        );
    }
    if matches!(mode, RegisterGnuPg | RegisterYubiKey) {
        fields = fields.push(
            row![
                text_input("GnuPG home (blank for default)", &editor.gnu_pg_home)
                    .id(text_input::Id::new("openpgp-gnupg-home"))
                    .on_input(UiMessage::OpenPgpHomeChanged)
                    .padding(9)
                    .style(search_style),
                file_picker::browse(app, file_picker::Target::GnuPgHome(mode, editor.account_id))
            ]
            .spacing(8),
        );
    }
    if mode == ImportSoftware {
        fields = fields.push(
            text_input("Secret-key passphrase (if required)", &editor.passphrase)
                .id(text_input::Id::new("openpgp-passphrase"))
                .on_input(UiMessage::OpenPgpPassphraseChanged)
                .secure(true)
                .padding(9)
                .style(search_style),
        );
    }

    keyed_column([(mode, fields.into())]).into()
}

fn offline_policy_label(policy: &OfflineDownloadPolicy) -> String {
    match policy {
        OfflineDownloadPolicy::All => "All mail (trustworthy local mirror)".into(),
        OfflineDownloadPolicy::OnDemand => "On demand".into(),
        OfflineDownloadPolicy::RecentDays { days } => format!("Most recent {days} days"),
        OfflineDownloadPolicy::SelectedFolders { folder_ids } => {
            format!("{} selected folders", folder_ids.len())
        }
    }
}

fn retention_policy_label(policy: &BodyRetentionPolicy) -> String {
    match policy {
        BodyRetentionPolicy::KeepAll => "Keep downloaded bodies".into(),
        BodyRetentionPolicy::EvictRemoteAfterDays { days } => {
            format!("Evict recoverable bodies after {days} days")
        }
    }
}

fn storage_view(app: &App) -> Element<'_, UiMessage> {
    let mut content = column![].spacing(10);
    if let Some(usage) = &app.storage_usage {
        content = content.push(
            container(
                column![
                    section_title("Profile usage"),
                    text(format!(
                        "Total {} · database {} · message blobs {} · search {} · partial downloads {}",
                        human_bytes(usage.total_bytes),
                        human_bytes(usage.database_bytes),
                        human_bytes(usage.blob_bytes),
                        human_bytes(usage.search_index_bytes),
                        human_bytes(usage.partial_download_bytes)
                    ))
                    .size(11)
                    .color(MUTED),
                    text(format!(
                        "Filesystem available {} · reserved minimum {}",
                        human_bytes(usage.available_filesystem_bytes),
                        human_bytes(usage.minimum_free_bytes)
                    ))
                    .size(11)
                    .color(MUTED),
                ]
                .spacing(5),
            )
            .padding(12)
            .style(panel(LIST_BG, LINE)),
        );
    }
    for settings in &app.storage_accounts {
        let name = app
            .accounts
            .iter()
            .find(|account| account.id == settings.account_id)
            .map(|account| account.name.as_str())
            .unwrap_or("Account");
        content = content.push(
            container(
                column![
                    text(name).size(15).color(Color::WHITE),
                    text_input("Quota, e.g. 10gb; blank means unlimited", &settings.quota)
                        .on_input_maybe(
                            app.action(UiMessage::StorageQuotaChanged(
                                settings.account_id,
                                String::new()
                            ))
                            .map(|_| {
                                let id = settings.account_id;
                                move |value| UiMessage::StorageQuotaChanged(id, value)
                            })
                        )
                        .padding(8)
                        .style(search_style),
                    row![
                        setting_button(
                            format!("Offline · {}", offline_policy_label(&settings.offline)),
                            app.action(UiMessage::StorageCycleOffline(settings.account_id)),
                            COLD
                        ),
                        setting_button(
                            format!(
                                "Retention · {}",
                                retention_policy_label(&settings.retention)
                            ),
                            app.action(UiMessage::StorageCycleRetention(settings.account_id)),
                            FYI
                        ),
                        setting_button(
                            format!(
                                "Keep starred · {}",
                                if settings.retain_starred { "yes" } else { "no" }
                            ),
                            app.action(UiMessage::StorageToggleRetainStarred(settings.account_id)),
                            SUCCESS
                        ),
                    ]
                    .spacing(5),
                    row![
                        small_button(
                            "Save policy",
                            SUCCESS,
                            app.action(UiMessage::StorageSaveAccount(settings.account_id))
                        ),
                        small_button(
                            "Apply retention now",
                            DANGER,
                            app.action(UiMessage::StorageRunRetention(settings.account_id))
                        )
                    ]
                    .spacing(6),
                ]
                .spacing(8),
            )
            .padding(12)
            .style(panel(LIST_BG, LINE)),
        );
    }
    if let Some(audit) = &app.integrity_audit {
        let mut issues = column![text(format!(
            "Audit · {} · {} issues",
            if audit.healthy {
                "healthy"
            } else {
                "attention required"
            },
            audit.issues.len()
        ))
        .size(13)
        .color(if audit.healthy { SUCCESS } else { DANGER })]
        .spacing(4);
        for issue in audit.issues.iter().take(50) {
            issues = issues.push(
                text(format!("{:?} · {}", issue.kind, issue.detail))
                    .size(10)
                    .color(MUTED),
            );
        }
        content = content.push(
            container(issues)
                .padding(12)
                .style(panel(LIST_BG, if audit.healthy { SUCCESS } else { DANGER })),
        );
    }
    let transfer = &app.storage_transfer;
    content = content.push(
        container(
            column![
                section_title("Backup, import, and export"),
                row![
                    setting_button(
                        format!("Operation · {}", transfer.kind.label()),
                        UiMessage::StorageTransferCycleKind,
                        COLD
                    ),
                    setting_button(
                        format!("Format · {:?}", transfer.format),
                        UiMessage::StorageTransferCycleFormat,
                        FYI
                    ),
                ]
                .spacing(6),
                if matches!(transfer.kind, StorageTransferKind::ImportMail | StorageTransferKind::RestoreProfile) {
                    row![
                        text_input("Source path", &transfer.source)
                            .on_input(UiMessage::StorageTransferSourceChanged)
                            .padding(8)
                            .style(search_style),
                        file_picker::browse(app, file_picker::Target::StorageSource(transfer.kind, transfer.format.clone())),
                    ].spacing(8)
                } else {
                    row![]
                },
                if transfer.kind != StorageTransferKind::ImportMail {
                    row![
                        text_input("New destination path", &transfer.destination)
                            .on_input(UiMessage::StorageTransferDestinationChanged)
                            .padding(8)
                            .style(search_style),
                        file_picker::browse(app, file_picker::Target::StorageDestination(transfer.kind, transfer.format.clone())),
                    ].spacing(8)
                } else {
                    row![]
                },
                text("Exports and backups never overwrite an existing destination. Profile restores always target a new directory.")
                    .size(10)
                    .color(MUTED),
                small_button("Run operation", SUCCESS, app.action(UiMessage::StorageTransferRun)),
            ]
            .spacing(8),
        )
        .padding(12)
        .style(panel(LIST_BG, LINE)),
    );
    column![
        management_header(
            "Storage and recovery",
            "Audit integrity, choose offline retention, and move lossless mail or profile backups through no-clobber operations."
        ),
        container(row![
            small_button("← Mail", MUTED, UiMessage::ReturnToMail),
            small_button("Quick audit", COLD, app.action(UiMessage::StorageAudit(false))),
            small_button("Full blob audit", FYI, app.action(UiMessage::StorageAudit(true))),
            Space::with_width(Length::Fill),
            small_button("Refresh", COLD, UiMessage::OpenStorage),
        ])
        .padding([10, 22])
        .width(Length::Fill),
        scrollable(container(content).padding([0, 22])).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn preferences_view(app: &App) -> Element<'_, UiMessage> {
    column![
        management_header(
            "Appearance, security, and tools",
            "These are bounded, non-secret frontend preferences."
        ),
        container(
            column![
                setting_button(
                    format!("Appearance · {}", app.appearance.label()),
                    UiMessage::AppearanceCycle,
                    COLD
                ),
                setting_button(
                    format!(
                        "Message rows · {}",
                        if app.compact_rows {
                            "compact"
                        } else {
                            "comfortable"
                        }
                    ),
                    UiMessage::ToggleCompactRows,
                    FYI
                ),
                setting_button(
                    format!(
                        "Desktop notifications · {}",
                        if app.notifications.enabled { "on" } else { "off" }
                    ),
                    UiMessage::ToggleDesktopNotifications,
                    FYI
                ),
                text("New inbox mail from contacts who have notifications enabled. Alerts omit message contents.")
                    .size(10)
                    .color(MUTED),
                text("Attachment security").size(13).color(INK),
                setting_button(
                    format!(
                        "Allow executable attachments · {}",
                        if app.allow_executable_attachments {
                            "on"
                        } else {
                            "off"
                        }
                    ),
                    UiMessage::ToggleExecutableAttachments,
                    if app.allow_executable_attachments { DANGER } else { SUCCESS }
                ),
                text("Off by default. Enabling this permits direct executable attachments, but deceptive double extensions and archives containing executables remain blocked.")
                    .size(10)
                    .color(MUTED),
                text("External editor command").size(11).color(MUTED),
                text_input("$EDITOR, e.g. nvim", &app.external_editor)
                    .on_input(UiMessage::ExternalEditorChanged)
                    .padding(9)
                    .style(search_style),
                text("The command is executed directly, never through a shell. Draft text uses a temporary private profile file.")
                    .size(10)
                    .color(MUTED),
                row![
                    small_button("← Mail", MUTED, UiMessage::ReturnToMail),
                    small_button("Save preferences", SUCCESS, UiMessage::SavePreferences),
                ]
                .spacing(7),
            ]
            .spacing(11)
        )
        .padding(24)
        .max_width(900)
        .width(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn help_view(app: &App) -> Element<'_, UiMessage> {
    let client_build = build_identity(
        "Desktop client",
        env!("CARGO_PKG_VERSION"),
        env!("LIZARD_GIT_COMMIT"),
    );
    let backend_build = app.backend_build.as_ref().map_or_else(
        || "Backend: unavailable".into(),
        |build| build_identity("Backend", &build.version, &build.commit),
    );
    let remote_mismatch = app.backend.as_ref().is_some_and(Backend::is_remote)
        && app.backend_build.as_ref().is_some_and(|build| {
            build.version != env!("CARGO_PKG_VERSION")
                || build.commit != env!("LIZARD_GIT_COMMIT")
        });
    let mut builds = column![
        section_title("Build information"),
        text(client_build).size(11).color(Color::WHITE),
        text(backend_build).size(11).color(Color::WHITE),
    ]
    .spacing(5);
    if remote_mismatch {
        builds = builds.push(
            text("This remote backend differs from the desktop client. Upgrade it separately before relying on newly added protocol or security behavior.")
                .size(11)
                .color(FYI),
        );
    }
    column![
        management_header(
            "Keyboard and search help",
            "Keyboard commands are disabled while an input widget owns the key event."
        ),
        scrollable(
            container(
                column![
                    section_title("Keyboard"),
                    text("1 / 2 / 3 / 4   Action / FYI / Cold / Spam\n5 / 6 / 7 / 8 / 9 / 0   Open an assigned folder\n/               Focus search\n↑ ↓ or k j       Move the list cursor or replace the current tab while reading\nEnter           Open the selected message, person, or task\nSpace / a       Toggle one / select all visible messages\nPage Down       Load the next page\nn               New message\nr / f           Reply / forward while reading\nd               Mark the open conversation done\nEsc             Close reader or return to Mail\n?               Open this help")
                        .size(12)
                        .color(Color::WHITE),
                    section_title("Mouse"),
                    text("Double-click any workflow in the sidebar to synchronize all mail accounts now.")
                        .size(11)
                        .color(MUTED),
                    section_title("Search operators"),
                    text("Plain search terms match subjects and bodies.\nfrom:  to:  cc:  bcc:  subject:  body:  list:  account:  in:  label:\nhas:attachment  has:userlabels  is:read  is:unread  is:starred\nis:done  is:undone  is:waiting  is:muted  is:snoozed\npriority:high|normal|low  larger:10m  smaller:2k  size:1234\nafter:YYYY-MM-DD  before:YYYY-MM-DD  newer:  older:\nhas:security-warning  dkim:pass|fail|unsigned  pgp:encrypted|signed\nspam:provider|local|user  thread:trusted|mixed  tag:name\n\nUse quotes for phrases, a leading - for NOT, braces for OR, and parentheses for grouping.")
                        .size(11)
                        .color(MUTED),
                    section_title("Safety"),
                    text("Cold mail leads with the full sender address. High-risk findings remain intrusive. Restricted messages expose neither interactive links nor attacker-authored HTML as trustworthy application UI.")
                        .size(11)
                        .color(FYI),
                    builds,
                    small_button("← Mail", MUTED, UiMessage::ReturnToMail),
                ]
                .spacing(14)
            )
            .padding(24)
        )
        .height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn section_title(label: &str) -> Element<'static, UiMessage> {
    text(label.to_owned()).size(17).color(Color::WHITE).into()
}

fn small_button(
    label: &str,
    accent: Color,
    message: impl Into<Option<UiMessage>>,
) -> Element<'static, UiMessage> {
    button(text(label.to_owned()).size(10))
        .padding([5, 8])
        .style(nav_button(false, accent))
        .on_press_maybe(message.into())
        .into()
}

fn message_list(app: &App) -> Element<'_, UiMessage> {
    let scope_title = match &app.scope {
        ListScope::Queue => app.mode.label().to_owned(),
        ListScope::Folder(_, name) => name.clone(),
        ListScope::Sent => "Sent".into(),
        ListScope::Person(name, addresses) => format!(
            "{name} · {}",
            addresses.first().map(String::as_str).unwrap_or("")
        ),
        ListScope::Address(address) => address.clone(),
        ListScope::Search(query) => format!("Search · {query}"),
    };
    let modes: &[_] = match (&app.scope, app.queue) {
        (ListScope::Sent, _) => &[],
        (_, Queue::Cold) => &[ViewMode::Inbox, ViewMode::Addresses],
        (_, Queue::Spam) => &[ViewMode::Inbox, ViewMode::Addresses, ViewMode::Tasks],
        _ => &[ViewMode::Inbox, ViewMode::People, ViewMode::Tasks],
    };
    let mode_tabs = modes.iter().copied().fold(row![].spacing(4), |tabs, mode| {
        let control = button(text(mode.label()).size(12))
            .padding([5, 9])
            .style(nav_button(app.mode == mode, app.queue.accent()));
        tabs.push(if mode.available_in(app.queue) {
            control.on_press(UiMessage::SelectMode(mode))
        } else {
            control
        })
    });
    let search = text_input(
        "Search mail — from:, subject:, has:attachment…",
        &app.search_input,
    )
    .id(app.search_input_id.clone())
    .on_input(UiMessage::SearchChanged)
    .on_submit(UiMessage::SearchSubmit)
    .padding(9)
    .size(12)
    .style(search_style);
    let mut header = column![
        row![
            column![
                text(scope_title).size(20).color(Color::WHITE),
                text(if app.scope == ListScope::Sent {
                    "Messages you sent"
                } else {
                    app.queue.subtitle()
                })
                .size(11)
                .color(app.queue.accent())
            ]
            .spacing(2),
            Space::with_width(Length::Fill)
        ]
        .align_y(alignment::Vertical::Center),
        mode_tabs,
        row![
            search,
            if matches!(app.scope, ListScope::Search(_)) {
                button(text("Make filter from search").size(11))
                    .padding([8, 10])
                    .style(nav_button(false, FYI))
                    .on_press_maybe(app.action(UiMessage::FilterFromSearch))
            } else {
                button(text("Saved searches").size(11))
                    .padding([8, 10])
                    .style(nav_button(false, MUTED))
                    .on_press(UiMessage::OpenOrganization)
            }
        ]
        .spacing(6),
    ]
    .spacing(11);
    if !app.mode.is_sender_table() {
        header = header.push(bulk_toolbar(app));
    }
    let address_view =
        app.mode == ViewMode::Addresses || matches!(app.scope, ListScope::Address(_));
    let body: Element<'_, UiMessage> = if app.loading_list
        || (app.mode == ViewMode::People && app.loading_people)
        || (address_view && app.loading_addresses)
    {
        container(text("Loading…").size(14).color(MUTED))
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into()
    } else {
        match app.mode {
            ViewMode::Inbox => inbox_rows(app),
            ViewMode::People => people_rows(app),
            ViewMode::Addresses => address_rows(app),
            ViewMode::Tasks => task_rows(app),
        }
    };
    container(column![header, horizontal_rule(1).style(rule_style(LINE)), body].spacing(12))
        .padding([14, 12])
        .width(Length::Fixed(MESSAGE_LIST_WIDTH as f32))
        .height(Length::Fill)
        .style(panel(LIST_BG, LINE))
        .into()
}

fn inbox_rows(app: &App) -> Element<'_, UiMessage> {
    if app.messages.is_empty() {
        if app.scope == ListScope::Sent {
            return empty_state(
                "No sent mail",
                "Sent messages appear here after delivery or synchronization.",
            );
        }
        return empty_state(
            if matches!(app.scope, ListScope::Search(_)) {
                "Nothing matched this search"
            } else {
                "This view is clear"
            },
            "No message needs your attention here.",
        );
    }
    let mut rows = column![].spacing(5);
    for (index, message) in app.messages.iter().enumerate() {
        let row = container(message_row(app, message, index));
        rows = rows.push(
            if app.active_tab == Some(message.id)
                || (app.active_tab.is_none() && app.message_cursor == Some(index))
            {
                row.id(message_list_scroll::row_id(message.id))
            } else {
                row
            },
        );
    }
    if let Some(_cursor) = &app.next_cursor {
        rows = rows.push(
            button(
                text(if app.loading_more {
                    "Loading…"
                } else {
                    "Load 100 more"
                })
                .size(12),
            )
            .width(Length::Fill)
            .padding(9)
            .style(nav_button(false, COLD))
            .on_press_maybe((!app.loading_more).then_some(UiMessage::LoadMore)),
        );
    }
    if matches!(app.scope, ListScope::Search(_))
        && (!app.search_index_complete || !app.search_content_complete)
    {
        rows = rows.push(
            text(if !app.search_index_complete {
                "Search index updates are still being applied; new mail may be temporarily absent."
            } else {
                "Some bodies are not available offline; body-field results may be incomplete."
            })
            .size(11)
            .color(FYI),
        );
    }
    scrollable(rows)
        .id(message_list_scroll::list_id())
        .spacing(4)
        .height(Length::Fill)
        .into()
}

fn bulk_toolbar(app: &App) -> Element<'_, UiMessage> {
    if app.bulk_selection_task.is_some() {
        return row![
            text("Selecting all matching messages…")
                .size(11)
                .color(MUTED),
            small_button("Cancel", MUTED, UiMessage::BulkClear),
        ]
        .spacing(8)
        .align_y(alignment::Vertical::Center)
        .into();
    }
    let count = app.selected_messages.len();
    let can_select_all = app.queue == Queue::Spam
        || matches!(
            app.scope,
            ListScope::Search(_) | ListScope::Person(..) | ListScope::Address(_)
        );
    if count == 0 {
        let loading_sender = app.loading_addresses && matches!(app.scope, ListScope::Address(_));
        let loaded = !app.loading_list && !loading_sender && !app.messages.is_empty();
        let label = if can_select_all && app.next_cursor.is_none() {
            "Select all"
        } else {
            "Select visible"
        };
        let control = button(text(label).size(10))
            .padding([4, 7])
            .style(nav_button(false, MUTED))
            .on_press_maybe(loaded.then_some(UiMessage::BulkSelectVisible));
        let mut controls = row![control].spacing(8);
        if can_select_all && app.next_cursor.is_some() {
            controls = controls.push(
                button(text("Select all").size(10))
                    .padding([4, 7])
                    .style(nav_button(false, MUTED))
                    .on_press_maybe(loaded.then_some(UiMessage::BulkSelectAll)),
            );
        }
        return controls
            .push(
                text("Keyboard: j/k move · Enter opens · / searches · ? help")
                    .size(10)
                    .color(MUTED),
            )
            .align_y(alignment::Vertical::Center)
            .wrap()
            .into();
    }
    let blue =
        app.queue == Queue::Cold && matches!(app.scope, ListScope::Queue | ListScope::Address(_));
    let move_or_rescue = if app.has_spam_selection() {
        button(text("Rescue").size(10))
            .padding([4, 6])
            .style(nav_button(false, SUCCESS))
            .on_press_maybe(
                (!app.rescuing_spam)
                    .then_some(UiMessage::BulkRescue)
                    .and_then(|message| app.action(message)),
            )
    } else {
        button(text("Move").size(10))
            .padding([4, 6])
            .style(nav_button(false, COLD))
            .on_press_maybe(app.action(UiMessage::Move(message_move::Event::OpenBulk)))
    };
    row![
        text(format!("{count} selected"))
            .size(11)
            .color(Color::WHITE),
        button(text("Read").size(10))
            .padding([4, 6])
            .style(nav_button(false, SUCCESS))
            .on_press_maybe(app.action(UiMessage::BulkApply(BulkAction::MarkRead))),
        button(text("Unread").size(10))
            .padding([4, 6])
            .style(nav_button(false, COLD))
            .on_press_maybe(app.action(UiMessage::BulkApply(BulkAction::MarkUnread))),
        button(text(if blue { "Move to Done" } else { "Done" }).size(10))
            .padding([4, 6])
            .style(nav_button(false, SUCCESS))
            .on_press_maybe(app.action(UiMessage::BulkApply(if blue {
                BulkAction::Dismiss
            } else {
                BulkAction::Done
            }))),
        button(text("Spam").size(10))
            .padding([4, 6])
            .style(nav_button(false, SPAM))
            .on_press_maybe(app.action(UiMessage::BulkApply(BulkAction::ReportSpam))),
        move_or_rescue,
        button(text("Trash").size(10))
            .padding([4, 6])
            .style(nav_button(false, DANGER))
            .on_press_maybe(app.action(UiMessage::BulkApply(BulkAction::Trash))),
        button(text("Clear").size(10))
            .padding([4, 6])
            .style(nav_button(false, MUTED))
            .on_press(UiMessage::BulkClear),
    ]
    .spacing(4)
    .align_y(alignment::Vertical::Center)
    .wrap()
    .into()
}

fn message_row<'a>(
    app: &'a App,
    message: &'a MessageSummary,
    index: usize,
) -> Element<'a, UiMessage> {
    use iced::advanced::text::Renderer as _;

    let reading = app.active_tab == Some(message.id);
    let from_address = message.from_address.as_deref().unwrap_or("Unknown sender");
    let sender = if message.inbox_class == InboxClass::Warm {
        app.contact_for_address(from_address)
            .map(|contact| contact.display_name.as_str())
            .or(message.from_name.as_deref())
            .unwrap_or(from_address)
    } else {
        from_address
    };
    let accent = inbox_accent(message.inbox_class);
    let weight_color = if message.is_read {
        Color::from_rgb(0.70, 0.73, 0.78)
    } else {
        Color::WHITE
    };
    let dot_size: u16 = if message.is_read { 3 } else { 8 };
    let dot = container(container(Space::new(dot_size, dot_size)).style(move |_| {
        container::background(accent).border(border::rounded(f32::from(dot_size) / 2.0))
    }))
    .center_x(8)
    .center_y(16);
    let attachment = if message.has_attachment {
        "  +file"
    } else {
        ""
    };
    let subject = message.subject.as_deref().unwrap_or("(no subject)");
    let pin_badge: Element<'_, UiMessage> = if message.inbox_pinned_at.is_some() {
        text("Pinned").size(10).color(FYI).into()
    } else {
        Space::with_width(Length::Shrink).into()
    };
    let message_button = button(
        row![
            dot,
            column![
                row![
                    text(shorten(sender, 29))
                        .font(if sender == from_address { address_review::FONT } else { Font::DEFAULT })
                        .size(13)
                        .color(weight_color)
                        .width(Length::Fill),
                    pin_badge,
                    text(format_time(message.received_at)).size(10).color(MUTED)
                ]
                .spacing(6),
                subject_text(shorten_subject(subject, 47))
                    .size(13)
                    .color(weight_color),
                text(format!("{}{}", shorten(&message.preview, 58), attachment))
                    .size(11)
                    .color(MUTED),
            ]
            .spacing(3),
        ]
        .spacing(8),
    )
    .padding([9, 8])
    .width(Length::Fill)
    .style(message_button(reading, accent))
    .on_press(UiMessage::OpenMessage(message.clone()));
    let message_button: Element<'_, UiMessage> =
        if app.active_tab.is_none() && app.message_cursor == Some(index) {
            stack![
                message_button,
                Element::new(keyboard_row_outline::KeyboardRowOutline)
            ]
            .into()
        } else {
            message_button.into()
        };
    let selected = app.selected_messages.contains_key(&message.id);
    let check = if selected {
        iced::Renderer::CHECKMARK_ICON.to_string()
    } else {
        String::new()
    };
    let box_icon = container(
        text(check)
            .font(iced::Renderer::ICON_FONT)
            .size(10)
            .line_height(iced::Pixels(12.0)),
    )
    .center_x(14)
    .center_y(14)
    .style(move |_| container::Style {
        border: border::rounded(3)
            .width(1)
            .color(if selected { accent } else { MUTED }),
        ..container::Style::default()
    });
    row![
        button(box_icon)
            .padding([9, 5])
            .style(nav_button(selected, accent))
            .on_press(UiMessage::ToggleBulk(message.id)),
        message_button,
    ]
    .spacing(4)
    .into()
}

fn people_rows(app: &App) -> Element<'_, UiMessage> {
    if app.people.rows.is_empty() {
        return empty_state(
            "No known senders in this view",
            "Mail is grouped only by its exact From address.",
        );
    }
    app.people
        .view("Name", app.queue.accent(), app.list_selected)
}

fn address_rows(app: &App) -> Element<'_, UiMessage> {
    if app.sender_addresses.rows.is_empty() {
        return empty_state(
            "No sender addresses in this inbox",
            "Messages without a usable From address are available in Inbox.",
        );
    }
    app.sender_addresses
        .view("Address", app.queue.accent(), app.list_selected)
}

fn task_rows(app: &App) -> Element<'_, UiMessage> {
    if app.tasks.is_empty() {
        return empty_state(
            "Your mail to-do list is clear",
            "Open a message and add a one-line next action.",
        );
    }
    let mut rows = column![].spacing(7);
    for (index, task) in app.tasks.iter().enumerate() {
        rows = rows.push(
            container(
                column![
                    button(text(&task.description).size(13).color(Color::WHITE))
                        .padding(0)
                        .style(transparent_button)
                        .on_press(UiMessage::OpenMessage(task.message.clone())),
                    subject_text(format!(
                        "{} · {}",
                        task.message
                            .from_address
                            .as_deref()
                            .unwrap_or("unknown sender"),
                        task.message.subject.as_deref().unwrap_or("(no subject)")
                    ))
                    .size(11)
                    .color(MUTED),
                    button(text("Mark task done").size(11))
                        .padding([5, 8])
                        .style(nav_button(false, SUCCESS))
                        .on_press_maybe(app.action(UiMessage::CompleteTask(task.id))),
                    row![
                        button(text("Edit").size(10))
                            .padding([4, 7])
                            .style(nav_button(false, COLD))
                            .on_press_maybe(app.action(UiMessage::EditTask(task.id))),
                        button(text("Delete").size(10))
                            .padding([4, 7])
                            .style(nav_button(false, DANGER))
                            .on_press_maybe(app.action(UiMessage::DeleteTask(task.id))),
                    ]
                    .spacing(5),
                ]
                .spacing(7),
            )
            .padding(10)
            .width(Length::Fill)
            .style(panel(
                Color::from_rgb(0.095, 0.115, 0.15),
                if index == app.list_selected {
                    app.queue.accent()
                } else {
                    LINE
                },
            )),
        );
    }
    scrollable(rows).height(Length::Fill).into()
}

fn reader(app: &App) -> Element<'_, UiMessage> {
    let content: Element<'_, UiMessage> =
        if let Some(mail) = app.active_tab.and_then(|id| app.loaded.get(&id)) {
            reader_message(app, mail)
        } else if let Some(tab) = app.active_reader_tab() {
            let mut message = column![subject_text(&tab.subject).size(20).color(INK)].spacing(10);
            if app.queue != Queue::Done || tab.inbox_class != InboxClass::Cold {
                message = message.push(reader_action(
                    "Done",
                    "Complete this conversation and open the next message. Press d while reading.",
                    SUCCESS,
                    UiMessage::DoneFromTab(tab.id),
                ));
            }
            if app.loading_reader {
                message = message.push(text("Opening local verified copy…").size(15).color(MUTED));
            }
            container(message)
                .padding(20)
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
        } else {
            reader_empty(app)
        };
    let mut reader = column![reader_tabs::view(&app.tabs, app.active_tab)];
    if let Some(tab) = app.active_reader_tab() {
        reader = reader.push(reader_classification_edge(tab.inbox_class));
    }
    container(reader.push(content))
        .width(Length::Fill)
        .height(Length::Fill)
        .style(panel(READER_CHROME, LINE))
        .into()
}

fn reader_classification_edge(inbox_class: InboxClass) -> Element<'static, UiMessage> {
    let accent = inbox_accent(inbox_class);
    container(Space::with_height(Length::Fixed(
        READER_CLASSIFICATION_EDGE_HEIGHT,
    )))
    .width(Length::Fill)
    .style(move |_| container::background(accent))
    .into()
}

fn reader_empty(app: &App) -> Element<'_, UiMessage> {
    let accent = app.queue.accent();
    container(
        column![
            container(text("L").size(38).color(Color::WHITE))
                .width(Length::Fixed(72.0))
                .height(Length::Fixed(72.0))
                .center_x(Length::Fixed(72.0))
                .center_y(Length::Fixed(72.0))
                .style(panel(accent, accent)),
            text("Choose a message").size(24).color(Color::WHITE),
            text("It will open in a tab, so you can keep several threads at hand.")
                .size(13)
                .color(MUTED),
        ]
        .spacing(12)
        .align_x(alignment::Horizontal::Center),
    )
    .center_x(Length::Fill)
    .center_y(Length::Fill)
    .into()
}

fn reader_message<'a>(app: &'a App, mail: &'a LoadedMail) -> Element<'a, UiMessage> {
    let message = &mail.message;
    let id = message.summary.id;
    let blue = mail.needs_sender_review();
    let restricted_content = mail.uses_plaintext_reader();
    let blocked = message_is_blocked(message) && !app.restricted_overrides.contains(&id);
    let collapsed = app.reader_controls_collapsed;
    let contact = app.warm_sender_contact(message);
    let identity = identity_presentation(message, contact);
    let accent = inbox_accent(message.summary.inbox_class);
    let mut sender = row![text(identity.primary)
        .font(if contact.is_some() { reader_toolbar::SEMIBOLD } else { address_review::SEMIBOLD })
        .size(15)
        .line_height(iced::Pixels(22.0))
        .shaping(text::Shaping::Advanced)
        .color(INK)]
    .spacing(6)
    .align_y(alignment::Vertical::Center);
    if !collapsed && contact.is_some() && app.can_write() {
        sender = sender.push(reader_contact_button(id, accent));
    }
    let dkim = dkim_summary(message);
    let (dkim_color, dkim_tint) = if message.provider_dkim_pass().is_some() {
        (iced::color!(0x355571), iced::color!(0xE0EAF3))
    } else {
        match message.dkim.status {
            DkimAuthenticationStatus::Pass => (iced::color!(0x236342), iced::color!(0xE3EEE2)),
            DkimAuthenticationStatus::Failed => (iced::color!(0x942930), iced::color!(0xF5E0DD)),
            DkimAuthenticationStatus::Unsigned | DkimAuthenticationStatus::TemporaryFailure => {
                (iced::color!(0x86480B), iced::color!(0xFBE9D2))
            }
            DkimAuthenticationStatus::NotEvaluated => {
                (reader_toolbar::SECONDARY_TEXT, iced::color!(0xEAE5DE))
            }
        }
    };
    let mut header = column![
        row![
            column![
                subject_text(message.summary.subject.as_deref().unwrap_or("(no subject)"))
                    .font(reader_toolbar::SEMIBOLD)
                    .size(24)
                    .line_height(iced::Pixels(31.0))
                    .color(INK),
                sender,
                text(identity.secondary)
                    .font(if contact.is_some() { address_review::FONT } else { reader_toolbar::REGULAR })
                    .size(13)
                    .line_height(iced::Pixels(18.0))
                    .shaping(text::Shaping::Advanced)
                    .color(reader_toolbar::SECONDARY_TEXT)
            ]
            .spacing(4)
            .width(Length::Fill),
            reader_toolbar::date(mail, collapsed, app.can_write()),
        ]
        .spacing(12)
        .align_y(alignment::Vertical::Top),
        row![
            reader_security::hover(
                container(
                    text(dkim)
                        .font(reader_toolbar::SEMIBOLD)
                        .size(13)
                        .line_height(iced::Pixels(18.0))
                        .color(dkim_color),
                )
                .padding([4, 8])
                .style(move |_| container::Style {
                    background: Some(dkim_tint.into()),
                    border: border::rounded(5).width(1).color(dkim_color),
                    ..container::Style::default()
                }),
                reader_security::signature_explanation(message),
            ),
            Space::with_width(Length::Fill),
        ]
        .align_y(alignment::Vertical::Center),
    ]
    .spacing(if collapsed { 6 } else { 12 });
    if !collapsed {
        header = header
            .push(reader_toolbar::commands(mail, app.can_write()))
            .push(reader_toolbar::workflow(app, mail, blocked));
        if let Some(editor) = app
            .reader_task_editor
            .as_ref()
            .filter(|editor| editor.message_id == id && mail.can_add_task())
        {
            header = header.push(reader_toolbar::task_form(editor));
        }
        header = header.push(reader_toolbar::tags(mail));
    }
    let header = container(header)
        .padding([if collapsed { 8 } else { 16 }, 20])
        .width(Length::Fill)
        .style(|_| container::background(PAPER));
    let mut header = mouse_area(header);
    if collapsed {
        header = header.on_move(move |_| UiMessage::ShowReaderControls(id, true));
    }
    let reply_footer = || -> Element<'_, UiMessage> {
        if app.can_write() && (blue || message.summary.inbox_class == InboxClass::Spam) {
            container(reader_toolbar::reply(message.summary.id))
                .padding([12, 16])
                .width(Length::Fill)
                .style(panel(PAPER, LINE))
                .into()
        } else {
            Space::with_height(Length::Shrink).into()
        }
    };
    let body: Element<'_, UiMessage> = if blocked {
        restricted_view(message)
    } else if let Some(rendered) = app.rendered.get(&message.summary.id).filter(|rendered| {
        !restricted_content
            && (!rendered.with_remote_images
                || mail.message.provider_dkim_pass().is_none()
                    && mail.remote.preference.policy != RemoteContentPolicy::Block)
    }) {
        scrollable(
            column![
                safety_findings(message),
                stack![
                    image_widget(rendered.handle.clone()).width(rendered.display_size.width),
                    selectable_image::overlay(
                        message.summary.id,
                        rendered.display_size,
                        Arc::clone(&rendered.selection_text),
                        Arc::clone(&rendered.selection_fragments),
                        if message.summary.inbox_class == InboxClass::Cold {
                            Arc::default()
                        } else {
                            Arc::clone(&rendered.links)
                        },
                    ),
                ],
                reader_attachments(app, mail),
                if message.summary.inbox_class == InboxClass::Cold {
                    link_safety_section(mail)
                } else {
                    Space::with_height(Length::Shrink).into()
                },
                reply_footer(),
            ]
            .spacing(0),
        )
        .height(Length::Fill)
        .into()
    } else if !restricted_content && app.loading_reader {
        container(
            text("Rendering in an isolated process…")
                .size(14)
                .color(MUTED),
        )
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .into()
    } else {
        scrollable(
            column![
                safety_findings(message),
                reader_text_fallback(mail),
                reader_attachments(app, mail),
                link_safety_section(mail),
                reply_footer(),
            ]
            .spacing(0),
        )
        .height(Length::Fill)
        .into()
    };
    // Keep the body widget at the same position in the tree so its scroll
    // position and text selection survive changes in the header's height.
    let fold_on_hover = !collapsed
        && !blocked
        && (!app.loading_reader || restricted_content)
        && app.reader_task_editor.is_none();
    let mut reader = column![
        header,
        stack![body, reader_hover::trigger(id, fold_on_hover)]
    ];
    if let Some(footer) = app
        .can_write()
        .then(|| reader_remote::footer(mail))
        .flatten()
    {
        reader = reader.push(footer);
    }
    reader
        .spacing(0)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

fn reader_contact_button(id: MessageId, accent: Color) -> Element<'static, UiMessage> {
    let silhouette = |_: &Theme| container::background(INK).border(border::rounded(4));
    let icon = column![
        container(Space::new(7, 7)).style(silhouette),
        container(Space::new(14, 6)).style(silhouette),
    ]
    .spacing(1)
    .align_x(alignment::Horizontal::Center);
    delayed_tooltip::help(
        button(icon)
            .padding([4, 6])
            .style(reader_control_button(accent))
            .on_press(UiMessage::EditReaderContact(id)),
        "Edit contact details and mail preferences for this sender.",
    )
}

fn blue_sender_actions(
    app: &App,
    message: &Message,
    blocked: bool,
    done: bool,
) -> [Element<'static, UiMessage>; 3] {
    use reader_toolbar::{action, Style, PRIMARY_BLUE};
    let id = message.summary.id;
    let from_address = message.summary.from_address.as_deref();
    let new_address =
        from_address.is_some_and(|address| app.contact_for_address(address).is_none());
    let trust_help = if blocked {
        "Review the warning, then choose Read restricted copy below to enable Trust Once."
    } else {
        "Move this conversation to Action once. The sender stays out of Contacts, and link restrictions still apply."
    };
    let contact_help = if from_address.is_none() {
        "This message has no unambiguous From address to save."
    } else if !new_address {
        "This address is already in Contacts."
    } else if blocked {
        "Review the warning, then choose Read restricted copy below to enable Add Contact."
    } else {
        "Review the From address and choose how to handle future mail. New contacts from Blue start in FYI."
    };
    [
        action(
            "Trust Once",
            trust_help,
            Style::Filled(PRIMARY_BLUE),
            (!blocked).then_some(UiMessage::ReviewBlueMessage(id, BlueDecision::TrustOnce)),
        ),
        action(
            "Add Contact",
            contact_help,
            Style::Quiet,
            (!blocked && new_address).then_some(UiMessage::AddSenderContact(id)),
        ),
        if done {
            action(
                "Restore to Blue",
                "Return this conversation to Blue so you can review it again.",
                Style::Quiet,
                UiMessage::ReviewBlueMessage(id, BlueDecision::Restore),
            )
        } else {
            action(
                "Move to Done",
                "Move this whole conversation out of Blue. You can find it in Done and choose Restore to Blue. Press d while reading.",
                Style::Quiet,
                UiMessage::ReviewBlueMessage(id, BlueDecision::Dismiss),
            )
        },
    ]
}

fn reader_text_fallback(mail: &LoadedMail) -> Element<'_, UiMessage> {
    use text_editor::Binding;

    let id = mail.message.summary.id;
    let content = mail
        .fallback_text
        .get_or_init(|| text_editor::Content::with_text(&mail.message.body_text));
    let editor = text_editor(content)
        .on_action(move |action| UiMessage::ReaderTextAction(id, action))
        .key_binding(move |press| {
            let binding = Binding::from_key_press(press)?;
            match binding {
                Binding::Copy => Some(Binding::Custom(UiMessage::CopyReaderText(id))),
                Binding::Move(_) | Binding::Select(_) | Binding::SelectAll | Binding::Unfocus => {
                    Some(binding)
                }
                _ => None,
            }
        })
        .padding(24)
        .size(14)
        .style(|theme, status| text_editor::Style {
            background: Background::Color(PAPER),
            border: Border::default(),
            value: INK,
            selection: Color::from_rgb(0.69, 0.82, 0.99),
            ..text_editor::default(theme, status)
        });
    keyed_column([(
        id,
        stack![editor, reader_copy_menu::plain_text_menu(content)].into(),
    )])
    .width(Length::Fill)
    .into()
}

fn restricted_view(message: &Message) -> Element<'_, UiMessage> {
    let domain = message
        .summary
        .from_address
        .as_deref()
        .and_then(|address| address.rsplit_once('@').map(|(_, domain)| domain))
        .unwrap_or("the visible sender");
    let explanations = message
        .findings
        .iter()
        .filter(|finding| {
            finding.dismissed_at.is_none() && finding.severity >= FindingSeverity::Warning
        })
        .take(5)
        .fold(column![].spacing(7), |content, finding| {
            content.push(finding_banner(
                finding.severity,
                finding_summary(finding),
                reader_security::finding_explanation(finding),
            ))
        });
    let warnings = scrollable(
        column![
            reader_security::hover(text("Review the security warning").size(23).color(DANGER), reader_security::severity_explanation(FindingSeverity::Danger).into()),
            text(format!(
                "The message claims to be from {domain}, but its security evidence is unsafe or contradictory."
            ))
            .size(14)
            .color(INK),
            explanations,
            text("Close this message if you’re unsure about the sender. To continue reviewing it with links disabled, choose Read restricted copy below.")
                .size(12)
                .color(Color::from_rgb(0.25, 0.26, 0.28)),
        ]
        .spacing(16),
    )
    .height(Length::Fill);
    let action = container(delayed_tooltip::help(
        button(
            text("Read restricted copy")
                .size(13)
                .font(reader_control_font()),
        )
        .padding([10, 14])
        .style(reader_control_button(DANGER))
        .on_press(UiMessage::ReadRestricted(message.summary.id)),
        "Show the message with links disabled. The security findings stay visible.",
    ))
    .padding(Padding::new(12.0).top(14.0))
    .width(Length::Fill);
    container(
        column![warnings, horizontal_rule(1), action]
            .spacing(0)
            .height(Length::Fill),
    )
    .padding(28)
    .width(Length::Fill)
    .height(Length::Fill)
    .style(panel(Color::from_rgb(1.0, 0.96, 0.82), DANGER))
    .into()
}

fn safety_findings(message: &Message) -> Element<'_, UiMessage> {
    let active = message
        .findings
        .iter()
        .filter(|finding| {
            finding.dismissed_at.is_none() && finding.severity >= FindingSeverity::Warning
        })
        .collect::<Vec<_>>();
    if active.is_empty() {
        return Space::with_height(Length::Shrink).into();
    }
    let highest = active
        .iter()
        .map(|finding| finding.severity)
        .max()
        .unwrap_or(FindingSeverity::Information);
    let color = match highest {
        FindingSeverity::Information => COLD,
        FindingSeverity::Warning => FYI,
        FindingSeverity::Danger => DANGER,
    };
    let mut content = column![reader_security::hover(
        text(format!("Safety · {} finding(s)", active.len()))
            .size(12)
            .color(color),
        reader_security::severity_explanation(highest).into()
    )]
    .spacing(4);
    for finding in active
        .iter()
        .filter(|finding| finding.target_kind != FindingTargetKind::Link)
        .take(4)
    {
        content = content.push(reader_security::hover(
            text(finding_summary(finding)).size(11).color(INK),
            reader_security::finding_explanation(finding),
        ));
    }
    let mut link_categories =
        BTreeMap::<&str, (BTreeSet<&str>, Vec<&lizard_mail_backend::HeuristicFinding>)>::new();
    for finding in active
        .iter()
        .filter(|finding| finding.target_kind == FindingTargetKind::Link)
    {
        let entry = link_categories
            .entry(link_finding_category(&finding.code))
            .or_default();
        entry.1.push(finding);
        if let Some(target) = finding.target_id.as_deref() {
            entry.0.insert(target);
        }
    }
    for (category, (targets, findings)) in link_categories {
        let affected = if targets.is_empty() {
            "one or more links".into()
        } else if targets.len() == 1 {
            "1 link".into()
        } else {
            format!("{} links", targets.len())
        };
        let mut explanation = findings
            .iter()
            .take(3)
            .map(|finding| finding_summary(finding))
            .collect::<Vec<_>>()
            .join("\n\n");
        if findings.len() > 3 {
            explanation.push_str("\n\nMore findings appear with their links.");
        }
        content = content.push(reader_security::hover(
            text(format!(
                "{category} · {affected}; details appear beside each link"
            ))
            .size(11)
            .color(INK),
            explanation,
        ));
    }
    container(content)
        .padding([9, 16])
        .width(Length::Fill)
        .style(panel(Color::from_rgb(1.0, 0.94, 0.79), color))
        .into()
}

fn follow_reader_link(
    app: &mut App,
    id: MessageId,
    destination: String,
    confirmed: bool,
) -> Task<UiMessage> {
    trace_reader(format_args!(
        "link-click message={id} confirmed={confirmed}"
    ));
    if app.active_tab != Some(id) {
        return Task::none();
    }
    let Some(link) = app.loaded.get(&id).and_then(|mail| {
        mail.links
            .iter()
            .find(|link| link.destination == destination)
    }) else {
        return Task::none();
    };
    if let Some(reason) = link.disabled {
        app.status = reason.into();
        return Task::none();
    }
    if link.review_required() && !confirmed {
        app.pending_link = Some((id, destination));
        app.screen = Screen::LinkReview;
        return Task::none();
    }
    let Some(backend) = app.backend.clone() else {
        return Task::none();
    };
    let reviewed = confirmed.then(|| link.findings.clone());
    app.status = "Checking link security…".into();
    Task::perform(
        async move {
            backend
                .messages()
                .get(id)
                .await
                .map(Box::new)
                .map_err(|error| error.to_string())
        },
        move |result| UiMessage::ReaderLinkChecked {
            id,
            destination: destination.clone(),
            reviewed: reviewed.clone(),
            result,
        },
    )
}

fn finish_reader_link_check(
    app: &mut App,
    id: MessageId,
    destination: String,
    reviewed: Option<Vec<(FindingSeverity, String)>>,
    result: Result<Box<Message>, String>,
) -> Task<UiMessage> {
    if app.screen != Screen::Mail || app.active_tab != Some(id) {
        return Task::none();
    }
    let Ok(message) = result else {
        app.status = "Could not verify the current link security details".into();
        return Task::none();
    };
    let Some(mail) = app.loaded.get_mut(&id) else {
        return Task::none();
    };
    mail.links = reader_links::details(&message);
    mail.message.summary.inbox_class = message.summary.inbox_class;
    mail.message.dkim = message.dkim;
    mail.message.delivery_authentication = message.delivery_authentication;
    mail.message.findings = message.findings;
    mail.message.links = message.links;
    if let Some(rendered) = app.rendered.get_mut(&id) {
        Arc::make_mut(&mut rendered.links).retain_mut(|target| {
            if let Some(current) = mail
                .links
                .iter()
                .find(|link| link.destination == target.details.destination)
            {
                target.details = Arc::clone(current);
                true
            } else {
                false
            }
        });
    }
    let Some(link) = mail
        .links
        .iter()
        .find(|link| link.destination == destination)
    else {
        app.status = "The link is no longer available".into();
        return Task::none();
    };
    if let Some(reason) = link.disabled {
        app.status = reason.into();
        return Task::none();
    }
    if link.review_required() && reviewed.as_ref() != Some(&link.findings) {
        app.pending_link = Some((id, destination));
        app.screen = Screen::LinkReview;
        return Task::none();
    }
    app.status = "Opening link in the default browser…".into();
    Task::perform(open_default_browser(destination), UiMessage::LinkOpened)
}

fn link_details_body(link: &reader_links::Details) -> iced::widget::Column<'_, UiMessage> {
    let mut body = column![text(reader_links::display_destination(&link.destination))
        .wrapping(iced::widget::text::Wrapping::Glyph)
        .size(14)
        .color(INK),]
    .spacing(6);
    for (severity, summary) in &link.findings {
        let explanation = format!(
            "{summary}\n\n{}",
            reader_security::severity_explanation(*severity)
        );
        body = body.push(finding_banner(*severity, summary.clone(), explanation));
    }
    body
}

fn link_review_view(app: &App) -> Element<'_, UiMessage> {
    let Some(link) = app.pending_link.as_ref().and_then(|(id, destination)| {
        app.loaded
            .get(id)?
            .links
            .iter()
            .find(|link| &link.destination == destination)
    }) else {
        return empty_state("Link unavailable", "Press Esc to return to the message.");
    };
    column![
        management_header(
            "Review link",
            "Check the destination and any security findings before opening it."
        ),
        scrollable(
            container(link_details_body(link))
                .width(Length::Fill)
                .padding(16)
                .style(panel(PAPER, LINE))
        )
        .height(Length::Fill),
        container(
            row![
                small_button("Cancel", MUTED, UiMessage::ReturnToMail),
                small_button(
                    "Copy address",
                    COLD,
                    UiMessage::CopyReaderSelection(link.destination.clone())
                ),
                small_button("Open in browser", DANGER, UiMessage::ConfirmOpenLink),
            ]
            .spacing(8)
        )
        .padding(16),
    ]
    .height(Length::Fill)
    .width(Length::Fill)
    .into()
}

fn attachment_review_view(app: &App) -> Element<'_, UiMessage> {
    let Some((message_id, attachment_id, warning)) = &app.pending_attachment_export else {
        return empty_state(
            "Attachment unavailable",
            "Press Esc to return to the message.",
        );
    };
    let Some(attachment) = app.loaded.get(message_id).and_then(|mail| {
        mail.message
            .attachments
            .iter()
            .find(|attachment| &attachment.id == attachment_id)
    }) else {
        return empty_state(
            "Attachment unavailable",
            "Press Esc to return to the message.",
        );
    };
    let name = safe_attachment_name(attachment);
    let mut detail = column![
        text(warning.headline()).size(22).color(DANGER),
        text(reader_links::display_destination(&name))
            .size(16)
            .wrapping(text::Wrapping::Glyph)
            .color(INK),
        text(warning.explanation())
            .size(13)
            .wrapping(text::Wrapping::Word)
            .color(INK),
    ]
    .spacing(12);
    if let Some(reason) = &warning.reason {
        detail = detail.push(
            text(format!("Inspection detail: {reason}"))
                .size(11)
                .wrapping(text::Wrapping::Word)
                .color(MUTED),
        );
    }
    column![
        management_header(
            "Review attachment warning",
            "Parr Mail could not verify the contents of this archive before export."
        ),
        container(detail)
            .padding(24)
            .max_width(760)
            .width(Length::Fill),
        container(
            row![
                small_button("Cancel", MUTED, UiMessage::ReturnToMail),
                small_button(
                    "Export archive anyway…",
                    DANGER,
                    UiMessage::ConfirmAttachmentExport
                ),
            ]
            .spacing(8)
        )
        .padding(16),
    ]
    .height(Length::Fill)
    .width(Length::Fill)
    .into()
}

fn link_safety_section(mail: &LoadedMail) -> Element<'_, UiMessage> {
    if mail.links.is_empty() {
        return Space::with_height(Length::Shrink).into();
    }
    let message = &mail.message;
    let contexts = backend_link_contexts(message);
    let mut rows = column![text("Links and safety").size(15).color(INK)].spacing(8);
    if let Some(reason) = reader_links::message_link_block(message) {
        rows = rows.push(text(reason).size(12).color(INK));
    }
    for link in &mail.links {
        let mut details = link_details_body(link);
        if let Some(context) = message
            .links
            .iter()
            .find(|record| record.destination == link.destination)
            .and_then(|record| contexts.get(&record.id))
        {
            details = details.push(text(context.clone()).size(11).color(INK));
        }
        let mut actions = row![reader_action(
            "Copy address",
            "Copy the full link destination to the clipboard.",
            COLD,
            UiMessage::CopyReaderSelection(link.destination.clone())
        )]
        .spacing(6);
        if link.disabled.is_none() {
            let (label, explanation) = if link.review_required() {
                (
                    "Review link…",
                    "Review the destination and security findings before opening the link.",
                )
            } else {
                (
                    "Open link",
                    "Open this destination in your default browser.",
                )
            };
            actions = actions.push(reader_action(
                label,
                explanation,
                COLD,
                UiMessage::OpenLink(message.summary.id, link.destination.clone()),
            ));
        }
        rows = rows.push(
            container(details.push(actions))
                .padding(10)
                .width(Length::Fill)
                .style(panel(PAPER, LINE)),
        );
    }
    container(rows)
        .padding(16)
        .width(Length::Fill)
        .style(panel(PAPER, LINE))
        .into()
}

fn finding_banner(
    severity: FindingSeverity,
    summary: String,
    explanation: String,
) -> Element<'static, UiMessage> {
    let (label, color) = finding_level(severity);
    reader_security::hover(
        container(text(format!("{label} — {summary}")).size(11).color(INK))
            .padding([6, 8])
            .width(Length::Fill)
            .style(panel(
                Color::from_rgba(color.r, color.g, color.b, 0.15),
                color,
            )),
        explanation,
    )
}

fn finding_level(severity: FindingSeverity) -> (&'static str, Color) {
    match severity {
        FindingSeverity::Danger => ("HIGH RISK", DANGER),
        FindingSeverity::Warning => ("CAUTION", FYI),
        FindingSeverity::Information => ("NOTICE", COLD),
    }
}

fn link_finding_category(code: &str) -> &'static str {
    match code {
        "misleading_link_text"
        | "misleading_userinfo"
        | "embedded_popular_link_domain"
        | "confusable_popular_link_domain"
        | "ascii_confusable_domain"
        | "unicode_confusable_domain"
        | "invisible_or_bidi_domain" => "Misleading or disguised links",
        "dangerous_scheme" => "Blocked link types",
        "raw_ip_destination"
        | "unusual_port"
        | "nested_redirect"
        | "cross_domain_account_action" => "Unexpected link destinations",
        _ => "Suspicious links",
    }
}

fn backend_link_contexts(message: &Message) -> HashMap<String, String> {
    const WORD_RADIUS: usize = 6;
    const MAX_CHARS: usize = 240;
    let mut contexts = HashMap::new();
    let mut cursor = 0;
    for link in &message.links {
        let start = message.body_text[cursor..]
            .find(&link.destination)
            .map(|offset| cursor + offset)
            .or_else(|| message.body_text.find(&link.destination));
        let Some(start) = start else {
            continue;
        };
        let end = start.saturating_add(link.destination.len());
        cursor = end;
        if end > message.body_text.len()
            || !message.body_text.is_char_boundary(start)
            || !message.body_text.is_char_boundary(end)
        {
            continue;
        }
        let mut left = message.body_text[..start]
            .split_whitespace()
            .rev()
            .take(WORD_RADIUS + 1)
            .collect::<Vec<_>>();
        let left_truncated = left.len() > WORD_RADIUS;
        left.truncate(WORD_RADIUS);
        left.reverse();
        let mut right = message.body_text[end..]
            .split_whitespace()
            .take(WORD_RADIUS + 1)
            .collect::<Vec<_>>();
        let right_truncated = right.len() > WORD_RADIUS;
        right.truncate(WORD_RADIUS);
        if left.is_empty() && right.is_empty() {
            continue;
        }
        let mut context = String::new();
        if left_truncated {
            context.push_str("… ");
        }
        context.push_str(&left.join(" "));
        if !context.is_empty() && !right.is_empty() {
            context.push(' ');
        }
        context.push_str(&right.join(" "));
        if right_truncated {
            context.push_str(" …");
        }
        let context = safe_single_line(&context);
        let mut bounded = context.chars().take(MAX_CHARS).collect::<String>();
        if context.chars().count() > MAX_CHARS {
            bounded.push('…');
        }
        contexts.insert(link.id.clone(), bounded);
    }
    contexts
}

fn safe_single_line(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

struct IdentityPresentation {
    primary: String,
    secondary: String,
}

fn identity_presentation(message: &Message, contact: Option<&Contact>) -> IdentityPresentation {
    let address = message
        .summary
        .from_address
        .as_deref()
        .unwrap_or("missing From address");
    if let Some(contact) = contact {
        return IdentityPresentation {
            primary: contact.display_name.clone(),
            secondary: address.to_owned(),
        };
    }
    let claim = message
        .summary
        .from_name
        .as_deref()
        .filter(|name| !name.trim().is_empty())
        .map(|name| format!("This address claims to be {name}"))
        .unwrap_or_else(|| "Not in your contacts".into());
    IdentityPresentation {
        primary: address.to_owned(),
        secondary: claim,
    }
}

fn message_is_blocked(message: &Message) -> bool {
    message.dkim_blocks_opening()
        || message.findings.iter().any(|finding| {
            finding.dismissed_at.is_none()
                && finding.presentation == FindingPresentation::OpenInterstitial
                && finding.severity >= FindingSeverity::Warning
        })
}

fn dkim_summary(message: &Message) -> String {
    if message.provider_dkim_pass().is_some() {
        return "Provider reports DKIM pass".into();
    }
    if let Some(signature) = message.dkim.signatures.iter().find(|signature| {
        signature.status == DkimSignatureStatus::Pass && signature.from_domain_aligned == Some(true)
    }) {
        return format!(
            "Signed by {}",
            signature
                .signing_domain
                .as_deref()
                .unwrap_or("an unknown domain")
        );
    }
    if let Some(signature) = message.dkim.signatures.first() {
        let domain = signature
            .signing_domain
            .as_deref()
            .unwrap_or("unknown domain");
        return match signature.status {
            DkimSignatureStatus::Pass => {
                format!("{domain} signed it, but not for the visible From domain")
            }
            DkimSignatureStatus::Fail => format!("Signature claiming {domain} failed"),
            DkimSignatureStatus::Neutral | DkimSignatureStatus::PermanentError => {
                format!("Signature claiming {domain} did not verify")
            }
            DkimSignatureStatus::TemporaryError => format!("Could not verify {domain} yet"),
        };
    }
    match message.dkim.status {
        DkimAuthenticationStatus::Unsigned => "Unsigned — the sender site did not sign it".into(),
        DkimAuthenticationStatus::Pass => {
            "A signature passed without proving the visible sender".into()
        }
        DkimAuthenticationStatus::Failed => "A DKIM signature failed verification".into(),
        DkimAuthenticationStatus::TemporaryFailure => {
            "Signature verification is temporarily unavailable".into()
        }
        DkimAuthenticationStatus::NotEvaluated => "Signature has not been evaluated".into(),
    }
}

fn open_reader_message(
    app: &mut App,
    summary: MessageSummary,
    replacement: Option<usize>,
) -> Task<UiMessage> {
    let id = summary.id;
    if let Some(position) = app.tabs.iter().position(|tab| tab.id == id) {
        if replacement.is_none() {
            let tab = app.tabs.remove(position);
            app.tabs.push(tab);
        }
    } else {
        if app.tabs.len() == MAX_OPEN_TABS {
            let _ = app.close_reader_tab(app.tabs[0].id);
        }
        app.tabs.insert(
            replacement.unwrap_or(app.tabs.len()),
            ReaderTab {
                id,
                thread_id: summary.thread_id,
                inbox_class: summary.inbox_class,
                subject: summary.subject.unwrap_or_else(|| "(no subject)".into()),
            },
        );
    }
    app.set_active_reader(Some(id));
    app.remember_message_position(id);
    app.trace_reader_state("message-open");
    reveal_and_load_reader(app, id)
}

fn reveal_message_cursor(app: &App) -> Task<UiMessage> {
    if app.mode != ViewMode::Inbox {
        return Task::none();
    }
    app.message_cursor_id()
        .map_or_else(Task::none, message_list_scroll::reveal)
}

fn reveal_and_load_reader(app: &mut App, id: MessageId) -> Task<UiMessage> {
    let scroll = if app.message_cursor_id() == Some(id) {
        reveal_message_cursor(app)
    } else {
        Task::none()
    };
    Task::batch([scroll, load_active_reader(app, id)])
}

fn refresh_reader_toolbar(app: &mut App, id: MessageId) -> Task<UiMessage> {
    let (Some(backend), Some(mail)) = (app.backend.clone(), app.loaded.get_mut(&id)) else {
        return Task::none();
    };
    app.toolbar_request += 1;
    let request = app.toolbar_request;
    mail.toolbar_request = request;
    Task::perform(reader_toolbar::load(backend, id), move |result| {
        UiMessage::ReaderToolbarLoaded(id, request, result)
    })
}

fn refresh_active_reader_toolbar(app: &mut App) -> Task<UiMessage> {
    app.active_tab
        .map_or_else(Task::none, |id| refresh_reader_toolbar(app, id))
}

fn load_active_reader(app: &mut App, id: MessageId) -> Task<UiMessage> {
    if app.reader_work.as_ref().is_some_and(|work| work.id == id) {
        return Task::none();
    }
    app.reader_work = None;
    app.loading_reader = false;
    let Some(tab) = app.active_reader_tab() else {
        return Task::none();
    };
    if app.completing_threads.contains(&tab.thread_id) {
        return Task::none();
    }
    if app.loaded.contains_key(&id) {
        return Task::batch([
            maybe_render_active(app, id),
            refresh_reader_toolbar(app, id),
        ]);
    }
    let Some(backend) = app.backend.clone() else {
        return Task::none();
    };
    app.reader_request += 1;
    let request = app.reader_request;
    let (load, handle) = Task::perform(load_message(backend, id), move |result| {
        UiMessage::MessageLoaded(id, request, result)
    })
    .abortable();
    app.reader_work = Some(ReaderWork {
        id,
        request,
        operation: ReaderOperation::Load(handle),
    });
    app.loading_reader = true;
    app.status = "Opening local verified copy…".into();
    load
}

fn maybe_render_active(app: &mut App, id: MessageId) -> Task<UiMessage> {
    let Some(mail) = app.loaded.get(&id) else {
        return Task::none();
    };
    let message = &mail.message;
    if app.active_tab != Some(id) || app.completing_threads.contains(&message.summary.thread_id) {
        return Task::none();
    }
    if mail.uses_plaintext_reader() {
        app.cancel_reader_work(id);
        app.rendered.remove(&id);
        app.loading_reader = false;
        trace_reader(format_args!("reader-plain-restricted message={id}"));
        return Task::none();
    }
    if message_is_blocked(message) && !app.restricted_overrides.contains(&id) {
        trace_reader(format_args!("render-blocked message={id}"));
        app.cancel_reader_work(id);
        app.loading_reader = false;
        return Task::none();
    }
    let images = if reader_remote::eligible(mail)
        && mail.remote.preference.policy != RemoteContentPolicy::Block
    {
        mail.remote.render_images()
    } else {
        Arc::default()
    };
    let with_remote_images = !images.is_empty();
    if app.rendered.get(&id).is_some_and(|rendered| {
        rendered.viewport == app.reader_viewport
            && rendered.with_remote_images == with_remote_images
    }) {
        app.cancel_reader_work(id);
        return reader_remote::start(app, id, false);
    }
    app.rendered.remove(&id);
    let html = email_document(message);
    let has_html = message.body_html.is_some();
    let viewport = app.reader_viewport;
    app.reader_request += 1;
    let request = app.reader_request;
    let cancellation = RenderCancellation::default();
    app.reader_work = Some(ReaderWork {
        id,
        request,
        operation: ReaderOperation::Render(cancellation.clone()),
    });
    app.loading_reader = true;
    trace_reader(format_args!(
        "render-start message={id} width={} scale={} has_html={has_html}",
        viewport.width, viewport.scale,
    ));
    Task::perform(
        render_mail(html, viewport, images, cancellation),
        move |result| UiMessage::MessageRendered(id, request, with_remote_images, result),
    )
}

fn check_reader_fonts() -> Task<UiMessage> {
    Task::perform(
        async { reader_fonts::Warning::detect() },
        UiMessage::ReaderFontsChecked,
    )
}

fn preserve_message_cursor(app: &mut App, selected: Option<MessageId>) {
    app.message_cursor = if app.messages.is_empty() {
        None
    } else {
        selected
            .and_then(|id| app.messages.iter().position(|message| message.id == id))
            .or_else(|| {
                app.message_cursor
                    .map(|index| index.min(app.messages.len() - 1))
            })
    };
}

fn finish_completed_conversation(
    app: &mut App,
    thread: ThreadId,
    position: Option<ReaderPosition>,
    status: String,
) -> Task<UiMessage> {
    let removes_from_list = app.queue != Queue::Done
        && matches!(
            app.scope,
            ListScope::Queue | ListScope::Person(..) | ListScope::Address(_)
        );

    // Compute the neighbor in the current order before removing any rows.
    let (next, open_next_page) = position
        .filter(|position| {
            app.screen == Screen::Mail
                && app.mode == ViewMode::Inbox
                && app.queue == position.queue
                && app.scope == position.scope
                && app.active_tab == Some(position.id)
        })
        .and_then(|position| {
            let index = position.following_index(&app.messages, thread)?;
            let following = app.messages[index..]
                .iter()
                .find(|message| message.thread_id != thread);
            if following.is_none() && removes_from_list && app.next_cursor.is_some() {
                return Some((None, true));
            }
            let neighbor = following.or_else(|| {
                app.messages[..index]
                    .iter()
                    .rev()
                    .find(|message| message.thread_id != thread)
            });
            Some((neighbor.cloned(), false))
        })
        .unwrap_or_default();

    // Older refreshes may still contain this conversation. Invalidate them
    // before scheduling a new refresh from the committed workflow state.
    app.workflow_revision += 1;
    app.address_list_request += 1;
    app.loading_more = false;
    if removes_from_list {
        let selected = next
            .as_ref()
            .map(|message| message.id)
            .or_else(|| app.message_cursor_id());
        app.messages.retain(|message| {
            if message.thread_id == thread {
                app.selected_messages.remove(&message.id);
                false
            } else {
                true
            }
        });
        preserve_message_cursor(app, selected);
    }
    for (queue, loaded) in &mut app.queue_cache {
        if *queue != Queue::Done {
            loaded
                .page
                .items
                .retain(|message| message.thread_id != thread);
        }
    }

    let mut closed_active = false;
    app.tabs.retain(|tab| {
        if tab.thread_id == thread {
            closed_active |= app.active_tab == Some(tab.id);
            app.loaded.remove(&tab.id);
            app.rendered.remove(&tab.id);
            app.restricted_overrides.remove(&tab.id);
            false
        } else {
            true
        }
    });
    if closed_active {
        app.reader_work = None;
        app.set_active_reader(None);
        app.loading_reader = false;
    }
    app.status = status;
    let reader = if open_next_page {
        request_more_messages(app, true)
    } else if let Some(summary) = next {
        update(app, UiMessage::OpenMessage(summary))
    } else if closed_active {
        app.tabs
            .last()
            .map(|tab| tab.id)
            .map_or_else(Task::none, |id| update(app, UiMessage::SelectTab(id)))
    } else {
        reveal_message_cursor(app)
    };
    // Open from the in-memory list before competing with workflow queries.
    reader.chain(Task::batch(reload_all_queues(app)))
}

fn finish_mutation(app: &mut App, result: Result<String, String>) -> Task<UiMessage> {
    finish_mutation_with_contact_refresh(app, result, EmptyPersonScope::Stay)
}

fn finish_mutation_with_contact_refresh(
    app: &mut App,
    result: Result<String, String>,
    empty_scope: EmptyPersonScope,
) -> Task<UiMessage> {
    match result {
        Ok(status) => app.status = status,
        Err(error) => {
            app.status = format!("Could not save change: {error}");
            return Task::none();
        }
    }
    app.loading_list = true;
    let mut tasks = reload_queues(app, empty_scope);
    tasks.push(refresh_active_reader_toolbar(app));
    Task::batch(tasks)
}

fn subscription(_: &App) -> Subscription<UiMessage> {
    Subscription::batch([
        time::every(Duration::from_secs(1)).map(|_| UiMessage::Tick),
        if reader_trace_enabled() {
            iced::window::open_events().map(UiMessage::TraceReaderWindow)
        } else {
            Subscription::none()
        },
        event::listen_with(|event, status, id| match event {
            iced::Event::Window(
                iced::window::Event::Opened { .. } | iced::window::Event::Resized(_),
            ) => Some(UiMessage::RefreshReaderViewport(id)),
            iced::Event::Mouse(iced::mouse::Event::ButtonPressed(iced::mouse::Button::Left)) => {
                trace_reader(format_args!("window-press status={status:?}"));
                None
            }
            iced::Event::Mouse(iced::mouse::Event::ButtonReleased(iced::mouse::Button::Left)) => {
                trace_reader(format_args!("window-release status={status:?}"));
                None
            }
            iced::Event::Keyboard(key_event) => {
                if matches!(&key_event, keyboard::Event::KeyPressed { key, .. }
                    if key.as_ref() == keyboard::Key::Named(keyboard::key::Named::Tab))
                {
                    return Some(UiMessage::Keyboard(key_event));
                }
                if status == event::Status::Captured
                    && matches!(&key_event, keyboard::Event::KeyPressed { key, .. }
                        if key.as_ref() == keyboard::Key::Named(keyboard::key::Named::Escape))
                {
                    return Some(UiMessage::CancelReaderTask);
                }
                if let keyboard::Event::KeyPressed { key, modifiers, .. } = &key_event {
                    if (modifiers.control() || modifiers.logo())
                        && matches!(key.as_ref(), keyboard::Key::Character(c) if c.eq_ignore_ascii_case("c"))
                    {
                        trace_reader(format_args!("window-copy status={status:?}"));
                    }
                }
                (status == event::Status::Ignored).then_some(UiMessage::Keyboard(key_event))
            }
            _ => None,
        }),
    ])
}

fn read_reader_viewport(id: iced::window::Id) -> Task<UiMessage> {
    iced::window::get_size(id).then(move |size| {
        iced::window::get_scale_factor(id).map(move |scale| {
            UiMessage::ReaderViewportChanged(ReaderViewport {
                width: reader_width_for_window(size.width),
                scale: if scale.is_finite() {
                    scale.clamp(1.0, 4.0)
                } else {
                    1.0
                },
            })
        })
    })
}

fn reader_width_for_window(window_width: f32) -> u32 {
    (window_width as u32)
        .saturating_sub(MAIL_SIDEBAR_WIDTH + MESSAGE_LIST_WIDTH)
        .clamp(320, 4096)
}

fn move_mail_selection(app: &mut App, delta: i8) -> Task<UiMessage> {
    if app.active_tab.is_some() && !app.mode.is_sender_table() {
        return update(app, UiMessage::NavigateMessage(delta));
    }
    let step = |index: usize| index.saturating_add_signed(isize::from(delta));
    let row_count = match app.mode {
        ViewMode::Inbox => {
            if app.messages.is_empty() {
                return Task::none();
            }
            app.message_cursor = Some(
                app.message_cursor
                    .map_or(0, step)
                    .min(app.messages.len() - 1),
            );
            return reveal_message_cursor(app);
        }
        ViewMode::People => app.people.rows.len(),
        ViewMode::Addresses => app.sender_addresses.rows.len(),
        ViewMode::Tasks => app.tasks.len(),
    };
    app.list_selected = step(app.list_selected).min(row_count.saturating_sub(1));
    Task::none()
}

fn handle_keyboard(app: &mut App, event: keyboard::Event) -> Task<UiMessage> {
    if app.screen == Screen::OpenPgpSettings
        && app.openpgp_pending_mode == Some(OpenPgpEditorMode::GenerateSoftware)
    {
        return Task::none();
    }
    let keyboard::Event::KeyPressed {
        key,
        modified_key,
        modifiers,
        ..
    } = event
    else {
        return Task::none();
    };
    use keyboard::key::Named;
    use keyboard::Key;

    if app.screen == Screen::Connection {
        return if matches!(key.as_ref(), Key::Named(Named::Escape)) {
            connection::update(app, connection::Event::Close)
        } else {
            Task::none()
        };
    }
    if modifiers.control() || modifiers.alt() || modifiers.logo() {
        return Task::none();
    }
    if matches!(app.screen, Screen::AccountEdit | Screen::CardDav)
        && matches!(key.as_ref(), Key::Named(Named::Tab))
    {
        return account_focus::count(modifiers.shift());
    }
    if app.screen == Screen::Mail && app.reader_task_editor.is_some() {
        return if matches!(key.as_ref(), Key::Named(Named::Escape)) {
            update(app, UiMessage::CancelReaderTask)
        } else {
            Task::none()
        };
    }
    if matches!(key.as_ref(), Key::Character("?")) {
        app.screen = Screen::Help;
        return Task::none();
    }
    if matches!(key.as_ref(), Key::Named(Named::Escape)) {
        if app.screen == Screen::CardDav {
            let event = app.carddav.escape();
            return update(app, event);
        } else if app.screen == Screen::OpenPgpSettings && app.key_export.is_some() {
            return update(app, UiMessage::CancelSecretKeyExport);
        } else if app.screen == Screen::Waiting {
            return waiting::update(app, waiting::Event::Dismiss);
        } else if app.screen == Screen::RawMessage {
            if let Some(raw) = &app.raw_message {
                return Task::done(UiMessage::OpenSecurityEvidence(raw.message_id));
            }
        } else if app.screen != Screen::Mail {
            app.pending_link = None;
            app.pending_attachment_export = None;
            app.move_picker = None;
            app.screen = Screen::Mail;
        } else if let Some(id) = app.active_tab {
            return Task::done(UiMessage::CloseTab(id));
        } else if matches!(app.scope, ListScope::Address(_)) {
            return Task::done(UiMessage::SelectMode(ViewMode::Addresses));
        } else if !matches!(app.scope, ListScope::Queue) {
            app.reset_to_queue();
        }
        return Task::none();
    }
    if app.screen != Screen::Mail {
        return Task::none();
    }
    match key.as_ref() {
        Key::Character("/") => text_input::focus(app.search_input_id.clone()),
        Key::Character("1") => Task::done(UiMessage::SelectQueue(Queue::Action)),
        Key::Character("2") => Task::done(UiMessage::SelectQueue(Queue::Fyi)),
        Key::Character("3") => Task::done(UiMessage::SelectQueue(Queue::Cold)),
        Key::Character("4") => Task::done(UiMessage::SelectQueue(Queue::Spam)),
        Key::Character("5") => open_folder_shortcut(app, 5),
        Key::Character("6") => open_folder_shortcut(app, 6),
        Key::Character("7") => open_folder_shortcut(app, 7),
        Key::Character("8") => open_folder_shortcut(app, 8),
        Key::Character("9") => open_folder_shortcut(app, 9),
        Key::Character("0") => open_folder_shortcut(app, 0),
        Key::Character("n") => Task::done(UiMessage::StartCompose),
        Key::Character("r") if app.active_tab.is_some() => Task::done(UiMessage::Reply(
            app.active_tab.expect("guarded above"),
            ReplyAudience::Sender,
        )),
        Key::Character("f") if app.active_tab.is_some() => {
            Task::done(UiMessage::Forward(app.active_tab.expect("guarded above")))
        }
        Key::Character("d") if matches!(modified_key.as_ref(), Key::Character("d")) => app
            .active_tab
            .map_or_else(Task::none, |id| update(app, UiMessage::DoneFromTab(id))),
        Key::Named(Named::ArrowDown) | Key::Character("j") => move_mail_selection(app, 1),
        Key::Named(Named::ArrowUp) | Key::Character("k") => move_mail_selection(app, -1),
        Key::Named(Named::Enter) if app.active_tab.is_none() || app.mode.is_sender_table() => {
            match app.mode {
                ViewMode::Inbox => app
                    .messages
                    .get(app.message_cursor.unwrap_or(0))
                    .cloned()
                    .map(UiMessage::OpenMessage)
                    .map_or_else(Task::none, Task::done),
                ViewMode::People => app
                    .people
                    .rows
                    .get(app.list_selected)
                    .map(SenderRow::open)
                    .map_or_else(Task::none, Task::done),
                ViewMode::Addresses => app
                    .sender_addresses
                    .rows
                    .get(app.list_selected)
                    .map(SenderRow::open)
                    .map_or_else(Task::none, Task::done),
                ViewMode::Tasks => app
                    .tasks
                    .get(app.list_selected)
                    .map(|task| UiMessage::OpenMessage(task.message.clone()))
                    .map_or_else(Task::none, Task::done),
            }
        }
        Key::Character(" ") if app.active_tab.is_none() && app.mode == ViewMode::Inbox => app
            .messages
            .get(app.message_cursor.unwrap_or(0))
            .map(|message| UiMessage::ToggleBulk(message.id))
            .map_or_else(Task::none, Task::done),
        Key::Character("a") if app.active_tab.is_none() && app.mode == ViewMode::Inbox => {
            Task::done(UiMessage::BulkSelectVisible)
        }
        Key::Named(Named::PageDown) if app.next_cursor.is_some() => Task::done(UiMessage::LoadMore),
        _ => Task::none(),
    }
}

fn open_folder_shortcut(app: &mut App, digit: u8) -> Task<UiMessage> {
    let Some(folder_id) = app.folder_shortcuts.get(&digit).copied() else {
        app.status = format!("No folder is assigned to {digit}");
        return Task::none();
    };
    Task::done(UiMessage::OpenFolder(folder_id))
}

fn queue_account_sync(app: &mut App, id: AccountId) {
    if !app.syncing_accounts.contains(&id) && !app.sync_queue.contains(&id) {
        app.sync_queue.push_back(id);
    }
}

fn queue_all_account_syncs(app: &mut App) -> usize {
    let queued = app
        .accounts
        .iter()
        .map(|account| account.id)
        .filter(|id| !app.syncing_accounts.contains(id) && !app.sync_queue.contains(id))
        .collect::<Vec<_>>();
    for id in &queued {
        queue_account_sync(app, *id);
    }
    queued.len()
}

fn start_next_account_sync(app: &mut App) -> Task<UiMessage> {
    if !app.syncing_accounts.is_empty() {
        return Task::none();
    }
    let Some(id) = app.sync_queue.pop_front() else {
        return Task::none();
    };
    let Some(backend) = app.backend.clone() else {
        return Task::none();
    };
    app.syncing_accounts.insert(id);
    Task::perform(initial_setup::sync_account(backend, id), move |result| {
        UiMessage::AccountSynced(id, result)
    })
}

fn create_new_composer(app: &mut App, account_id: AccountId) -> Task<UiMessage> {
    let Some(backend) = app.backend.clone() else {
        return Task::none();
    };
    app.status = "Creating durable draft…".into();
    Task::perform(create_new_draft(backend, account_id), |result| {
        UiMessage::ComposerOpened(ComposeMode::New, result)
    })
}

fn open_composer(app: &mut App, draft: Draft, mode: ComposeMode) -> Task<UiMessage> {
    app.composer = Some(Composer::from_draft(draft, mode));
    app.draft_security = None;
    app.screen = Screen::Compose;
    app.status = format!("{} draft opened", mode.title());
    refresh_composer_data(app, true)
}

fn refresh_composer_data(app: &App, refresh_identities: bool) -> Task<UiMessage> {
    let (Some(backend), Some(composer)) = (app.backend.clone(), app.composer.as_ref()) else {
        return Task::none();
    };
    let id = composer.draft.id;
    let revision = composer.draft.revision;
    let security = Task::perform(load_draft_security(backend.clone(), id), move |result| {
        UiMessage::DraftSecurityLoaded(id, revision, result)
    });
    if refresh_identities || composer.identities.is_empty() {
        let account = composer.draft.content.account_id;
        let identities = Task::perform(
            async move {
                backend
                    .account_identities()
                    .list(account)
                    .await
                    .map_err(|error| error.to_string())
            },
            move |result| UiMessage::ComposeIdentitiesLoaded(id, revision, result),
        );
        Task::batch([security, identities])
    } else {
        security
    }
}

fn begin_add_attachment(app: &mut App, path: PathBuf) -> Task<UiMessage> {
    let (Some(backend), Some(composer)) = (app.backend.clone(), app.composer.as_mut()) else {
        return Task::none();
    };
    composer.busy = true;
    Task::perform(
        add_draft_attachment(backend, composer.draft.id, composer.draft.revision, path),
        UiMessage::ComposeAttachmentAdded,
    )
}

fn update_composer_text(app: &mut App, update: impl FnOnce(&mut Composer)) -> Task<UiMessage> {
    if let Some(composer) = app.composer.as_mut() {
        update(composer);
        composer.dirty = true;
        composer.last_edit = Instant::now();
    }
    Task::none()
}

fn begin_save_compose(app: &mut App, intent: DraftSaveIntent) -> Task<UiMessage> {
    let (Some(backend), Some(composer)) = (app.backend.clone(), app.composer.as_mut()) else {
        return Task::none();
    };
    if composer.busy {
        return Task::none();
    }
    let to = match parse_recipient_list(&composer.to) {
        Ok(value) => value,
        Err(error) => {
            app.status = error;
            return Task::none();
        }
    };
    let cc = match parse_recipient_list(&composer.cc) {
        Ok(value) => value,
        Err(error) => {
            app.status = error;
            return Task::none();
        }
    };
    let bcc = match parse_recipient_list(&composer.bcc) {
        Ok(value) => value,
        Err(error) => {
            app.status = error;
            return Task::none();
        }
    };
    let mut content = composer.draft.content.clone();
    content.identity_id = composer.identity_id;
    content.to_addresses = to;
    content.cc_addresses = cc;
    content.bcc_addresses = bcc;
    content.subject = composer.subject.clone();
    content.body_text = composer.body.text().trim_end_matches('\n').to_owned();
    content.body_html = None;
    let id = composer.draft.id;
    let revision = composer.draft.revision;
    composer.busy = true;
    Task::perform(save_draft(backend, id, revision, content), move |result| {
        UiMessage::ComposeSaved(intent, result)
    })
}

async fn save_account(
    backend: Backend,
    mut editor: AccountEditor,
    cancel: CancellationToken,
) -> Result<AccountSaveOutput, String> {
    if editor.switching_connection() {
        return save_changed_connection(backend, editor).await;
    }
    let name = editor.name.trim().to_owned();
    let sender_name = editor.account_id.is_none().then_some(editor.sender_name);
    let username = editor.username.trim().to_owned();
    if editor.kind == AccountKind::Jmap {
        let trusted_authserv_ids = parse_trusted_authserv_ids(&editor.trusted_authserv_ids)?;
        if editor.secret.is_empty()
            && editor.original_authentication.is_some_and(|previous| previous != editor.authentication)
        {
            return Err("Enter a credential to change the sign-in method".into());
        }
        let credential = (!editor.secret.is_empty()).then(|| {
            editor.authentication.credential(std::mem::take(&mut *editor.secret))
        });
        let account = if let Some(id) = editor.account_id {
            backend.jmap().update_account(id, name, credential).await
        } else {
            let credential = credential.ok_or_else(|| "Enter your JMAP credential".to_owned())?;
            backend.jmap().add_account(lizard_mail_backend::NewJmapAccount {
                name,
                settings: lizard_mail_backend::JmapSettings {
                    session_url: editor.jmap_url.trim().into(), username,
                },
                sender_name,
            }, credential).await
        }.map_err(|error| error.to_string())?;
        let mut warning = None;
        let account = match backend.accounts().set_trusted_authserv_ids(account.id, trusted_authserv_ids).await {
            Ok(account) => account,
            Err(error) => {
                record_warning(&mut warning, format!("Trusted authentication services were not saved: {error}"));
                account
            }
        };
        let smtp = backend.sending().smtp_account(account.id).await.ok();
        return Ok(AccountSaveOutput { account, smtp, warning });
    }
    let host = editor.imap_host.trim().to_owned();
    if name.is_empty() || username.is_empty() || host.is_empty() {
        return Err("Account label, email/username, and IMAP server are required".into());
    }
    let imap_port = parse_port(&editor.imap_port, "IMAP")?;
    let smtp_host = editor.smtp_host.trim().to_owned();
    let smtp_port = if smtp_host.is_empty() {
        None
    } else {
        Some(parse_port(&editor.smtp_port, "SMTP")?)
    };
    let trusted_authserv_ids = parse_trusted_authserv_ids(&editor.trusted_authserv_ids)?;
    if let Some(provider) = editor.oauth_provider {
        let config = OAuthMailConfig {
            registration: OAuthMailRegistration {
                provider,
                client_id: editor.oauth_client_id.trim().to_owned(),
                client_secret: (!editor.secret.is_empty())
                    .then(|| std::mem::take(&mut *editor.secret)),
            },
            imap: ImapSettings {
                host,
                port: imap_port,
                username: username.clone(),
                security: editor.imap_security,
            },
            smtp: smtp_port.map(|port| SmtpSettings {
                host: smtp_host,
                port,
                username,
                security: editor.smtp_security,
                auth: SmtpAuthMethod::XOAuth2,
            }),
        };
        let connected = backend
            .connect_oauth_mail(
                config,
                OAuthAccountSetup {
                    account_id: editor.account_id,
                    previous_reference: editor.credential_ref,
                    name,
                    sender_name,
                    trusted_authserv_ids,
                },
                cancel,
            )
            .await
            .map_err(|error| error.to_string())?;
        return Ok(AccountSaveOutput {
            account: connected.account,
            smtp: connected.smtp,
            warning: None,
        });
    }
    let authentication_changed = editor
        .original_authentication
        .is_some_and(|original| original != editor.authentication)
        || editor.had_managed_oauth;
    if (editor.account_id.is_none() || authentication_changed) && editor.secret.is_empty() {
        return Err(format!(
            "Enter the {}",
            editor.authentication.label().to_ascii_lowercase()
        ));
    }
    let account_value = NewAccount {
        name,
        kind: AccountKind::Imap,
        credential_ref: editor.credential_ref.clone(),
        imap: Some(ImapSettings {
            host,
            port: imap_port,
            username: username.clone(),
            security: editor.imap_security,
        }),
    };
    let account = if let Some(id) = editor.account_id {
        let mut saved = backend
            .accounts()
            .update(id, account_value)
            .await
            .map_err(|error| error.to_string())?;
        if !editor.secret.is_empty() {
            let secret = std::mem::take(&mut *editor.secret);
            saved = backend
                .accounts()
                .set_credential(id, editor.authentication.credential(secret))
                .await
                .map_err(|error| error.to_string())?;
        }
        saved
    } else {
        let secret = std::mem::take(&mut *editor.secret);
        backend
            .accounts()
            .add_with_credential_and_sender_name(
                NewAccount {
                    credential_ref: None,
                    ..account_value
                },
                editor.authentication.credential(secret),
                sender_name,
            )
            .await
            .map_err(|error| error.to_string())?
    };
    let mut warning = None;
    let account = match backend
        .accounts()
        .set_trusted_authserv_ids(account.id, trusted_authserv_ids)
        .await
    {
        Ok(account) => account,
        Err(error) => {
            record_warning(
                &mut warning,
                format!("trusted authentication services were not saved: {error}"),
            );
            account
        }
    };
    let smtp = if smtp_host.is_empty() {
        if editor.original_smtp_settings.is_some() {
            if let Err(error) = backend.sending().remove_smtp(account.id).await {
                record_warning(&mut warning, format!("SMTP removal failed: {error}"));
                let smtp = backend.sending().smtp_account(account.id).await.ok();
                return Ok(AccountSaveOutput {
                    account,
                    smtp,
                    warning,
                });
            }
        }
        None
    } else if let Some(credential_ref) = account.credential_ref.clone() {
        let smtp_port = smtp_port.ok_or_else(|| "SMTP port is required".to_owned())?;
        let settings = SmtpSettings {
            host: smtp_host,
            port: smtp_port,
            username,
            security: editor.smtp_security,
            auth: match editor.authentication {
                AccountAuthentication::Password => SmtpAuthMethod::Password,
                AccountAuthentication::OAuthAccessToken => SmtpAuthMethod::XOAuth2,
            },
        };
        match backend
            .sending()
            .configure_smtp(account.id, settings, credential_ref)
            .await
        {
            Ok(smtp) => Some(smtp),
            Err(error) => {
                record_warning(&mut warning, format!("SMTP was not configured: {error}"));
                backend.sending().smtp_account(account.id).await.ok()
            }
        }
    } else {
        record_warning(
            &mut warning,
            "the account has no credential reference for SMTP",
        );
        None
    };
    Ok(AccountSaveOutput {
        account,
        smtp,
        warning,
    })
}

async fn save_changed_connection(
    backend: Backend,
    mut editor: AccountEditor,
) -> Result<AccountSaveOutput, String> {
    use lizard_mail_backend::{JmapSettings, MailConnectionChange, MailConnectionSettings};

    let id = editor.account_id.ok_or("Open a saved account to switch protocols")?;
    let expected_kind = editor.original_kind.ok_or("The saved account protocol is unavailable")?;
    if editor.secret.is_empty() {
        return Err("Enter the credential for the new connection".into());
    }
    let username = editor.username.trim();
    let settings = if editor.kind == AccountKind::Jmap {
        MailConnectionSettings::Jmap(JmapSettings {
            session_url: editor.jmap_url.trim().into(),
            username: username.into(),
        })
    } else {
        MailConnectionSettings::Imap(ImapSettings {
            host: editor.imap_host.trim().into(),
            port: parse_port(&editor.imap_port, "IMAP")?,
            username: username.into(),
            security: editor.imap_security,
        })
    };
    let smtp_host = editor.smtp_host.trim();
    let smtp = if editor.kind == AccountKind::Imap && !smtp_host.is_empty() {
        Some(SmtpSettings {
            host: smtp_host.into(),
            port: parse_port(&editor.smtp_port, "SMTP")?,
            username: username.into(),
            security: editor.smtp_security,
            auth: match editor.authentication {
                AccountAuthentication::Password => SmtpAuthMethod::Password,
                AccountAuthentication::OAuthAccessToken => SmtpAuthMethod::XOAuth2,
            },
        })
    } else {
        None
    }.filter(|settings| {
        editor.original_smtp_settings.as_ref().is_none_or(|saved| {
            saved.host != settings.host || saved.port != settings.port || saved.security != settings.security
        })
    });
    let change = MailConnectionChange {
        expected_kind,
        name: editor.name,
        settings,
        trusted_authserv_ids: parse_trusted_authserv_ids(&editor.trusted_authserv_ids)?,
        smtp,
    };
    let secret = std::mem::take(&mut *editor.secret);
    let account = backend.accounts().change_connection(id, change, editor.authentication.credential(secret))
        .await.map_err(|error| error.to_string())?;
    let smtp = backend.sending().smtp_account(id).await.ok();
    Ok(AccountSaveOutput { account, smtp, warning: None })
}

fn record_warning(warning: &mut Option<String>, message: impl Into<String>) {
    let message = message.into();
    match warning {
        Some(existing) => {
            existing.push_str("; ");
            existing.push_str(&message);
        }
        None => *warning = Some(message),
    }
}

async fn load_account_editor(
    backend: Backend,
    account: Account,
    mut smtp: Option<SmtpAccount>,
) -> Result<AccountEditor, String> {
    let managed = backend
        .oauth_account_status(account.id)
        .await
        .map_err(|error| error.to_string())?;
    let authentication = match account.credential_ref.as_deref() {
        Some(reference) => {
            if backend
                .credential_uses_oauth(reference)
                .await
                .map_err(|error| error.to_string())?
            {
                AccountAuthentication::OAuthAccessToken
            } else {
                AccountAuthentication::Password
            }
        }
        None => AccountAuthentication::Password,
    };
    if managed.is_some() {
        smtp = match backend.sending().smtp_account(account.id).await {
            Ok(settings) => Some(settings),
            Err(error) if error.code() == lizard_mail_backend::ErrorCode::NotFound => None,
            Err(error) => return Err(error.to_string()),
        };
    }
    let mut editor = AccountEditor::from_account(&account, authentication, smtp.as_ref())
        .ok_or_else(|| "account is missing IMAP settings".to_owned())?;
    if let Some(managed) = managed {
        editor.oauth_provider = Some(managed.provider);
        editor.oauth_client_id = managed.client_id;
        editor.oauth_reconnect = managed.reconnect_required;
        editor.had_managed_oauth = true;
    }
    Ok(editor)
}

async fn load_account_states(
    backend: Backend,
    accounts: Vec<Account>,
) -> Result<HashMap<AccountId, ImapAccountSyncState>, String> {
    let mut states = HashMap::new();
    for account in &accounts {
        if let Some(state) = backend
            .remote_account_state(account)
            .await
            .map_err(|error| error.to_string())?
        {
            states.insert(account.id, state);
        }
    }
    Ok(states)
}

async fn load_account_removal_impact(
    backend: Backend,
    id: AccountId,
) -> Result<AccountRemovalImpact, String> {
    backend
        .accounts()
        .removal_impact(id)
        .await
        .map_err(|error| error.to_string())
}

async fn delete_account(backend: Backend, id: AccountId, force: bool) -> Result<(), String> {
    let result = if force {
        backend.accounts().remove_with_unsent(id).await
    } else {
        backend.accounts().remove(id).await
    };
    result.map_err(|error| error.to_string())
}

async fn create_new_draft(backend: Backend, account_id: AccountId) -> Result<Draft, String> {
    backend
        .drafts()
        .create(DraftContent {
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
        .await
        .map_err(|error| error.to_string())
}

async fn open_reply(
    backend: Backend,
    account_id: AccountId,
    message_id: MessageId,
    audience: ReplyAudience,
) -> Result<Draft, String> {
    if let Some(draft) = backend
        .drafts()
        .editing_reply(account_id, message_id)
        .await
        .map_err(|error| error.to_string())?
    {
        return Ok(draft);
    }
    backend
        .drafts()
        .create_reply(account_id, message_id, audience)
        .await
        .map_err(|error| error.to_string())
}

async fn open_forward(
    backend: Backend,
    account_id: AccountId,
    message_id: MessageId,
) -> Result<Draft, String> {
    backend
        .drafts()
        .create_forward(account_id, message_id, SendingLimits::default())
        .await
        .map_err(|error| error.to_string())
}

async fn save_draft(
    backend: Backend,
    id: DraftId,
    revision: u32,
    content: DraftContent,
) -> Result<Draft, String> {
    backend
        .drafts()
        .save(id, revision, content)
        .await
        .map_err(|error| error.to_string())
}

async fn load_draft_security(
    backend: Backend,
    id: DraftId,
) -> Result<OpenPgpDraftSecurity, String> {
    backend
        .openpgp()
        .draft_security(id)
        .await
        .map_err(|error| error.to_string())
}

async fn set_draft_security(
    backend: Backend,
    id: DraftId,
    mode: OpenPgpDraftMode,
) -> Result<OpenPgpDraftSecurity, String> {
    backend
        .openpgp()
        .set_draft_mode(id, mode)
        .await
        .map_err(|error| error.to_string())
}

async fn edit_externally(profile: PathBuf, editor: String, body: String) -> Result<String, String> {
    let mut parts = editor.split_whitespace();
    let program = parts
        .next()
        .ok_or_else(|| "external editor command is empty".to_owned())?
        .to_owned();
    let arguments = parts.map(str::to_owned).collect::<Vec<_>>();
    let directory = profile.join("tmp");
    tokio::fs::create_dir_all(&directory)
        .await
        .map_err(|error| format!("could not create editor workspace: {error}"))?;
    let path = directory.join(format!(
        "gui-compose-{}-{}.txt",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    tokio::fs::write(&path, body)
        .await
        .map_err(|error| format!("could not prepare editor file: {error}"))?;
    let command_path = path.clone();
    let status = tokio::task::spawn_blocking(move || {
        Command::new(program)
            .args(arguments)
            .arg(command_path)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
    })
    .await
    .map_err(|error| format!("editor process failed: {error}"))?
    .map_err(|error| format!("could not start editor: {error}"))?;
    if !status.success() {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(format!("editor exited with {status}"));
    }
    let edited = tokio::fs::read_to_string(&path)
        .await
        .map_err(|error| format!("could not read edited body: {error}"));
    let _ = tokio::fs::remove_file(&path).await;
    edited
}

async fn add_draft_attachment(
    backend: Backend,
    id: DraftId,
    revision: u32,
    path: PathBuf,
) -> Result<Draft, String> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| "attachment path has no file name".to_owned())?
        .to_owned();
    let mut file = tokio::fs::File::open(&path)
        .await
        .map_err(|error| format!("could not open {}: {error}", path.display()))?;
    backend
        .drafts()
        .add_attachment(
            id,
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
        .await
        .map_err(|error| error.to_string())
}

async fn enqueue_draft(
    backend: Backend,
    id: DraftId,
    revision: u32,
    review: DraftSendReview,
) -> Result<Submission, String> {
    backend
        .outbox()
        .enqueue_reviewed(id, revision, SendingLimits::default(), review)
        .await
        .map_err(|error| error.to_string())
}

async fn load_outgoing(backend: Backend) -> Result<OutgoingData, String> {
    let drafts_api = backend.drafts();
    let outbox = backend.outbox();
    let (drafts, submissions) =
        tokio::try_join!(drafts_api.list(), outbox.list()).map_err(|error| error.to_string())?;
    Ok(OutgoingData {
        drafts: drafts
            .into_iter()
            .filter(|draft| draft.status == DraftStatus::Editing)
            .collect(),
        submissions,
    })
}

async fn bootstrap(profile: PathBuf) -> Result<Bootstrap, String> {
    let backend = Backend::connect_profile(&profile)
        .await
        .map_err(|error| error.to_string())?;
    bootstrap_backend(backend).await
}

async fn bootstrap_backend(backend: Backend) -> Result<Bootstrap, String> {
    let backend_build = backend
        .build_identity()
        .await
        .map_err(|error| format!("Could not identify the backend build: {error}"))?;
    while !backend.is_remote()
        && backend
            .threads()
            .finish_due_waits()
            .await
            .map_err(|error| error.to_string())?
            > 0
    {}
    let accounts = async {
        backend
            .accounts()
            .list()
            .await
            .map_err(|error| error.to_string())
    };
    let folders = async {
        backend
            .folders()
            .list(None)
            .await
            .map_err(|error| error.to_string())
    };
    let contacts = async {
        backend
            .contacts()
            .list()
            .await
            .map_err(|error| error.to_string())
    };
    let tasks = async {
        backend
            .mail_tasks()
            .list(Some(MailTaskStatus::Open), 500)
            .await
            .map_err(|error| error.to_string())
    };
    let drafts = async {
        backend
            .drafts()
            .list()
            .await
            .map_err(|error| error.to_string())
    };
    let submissions = async {
        backend
            .outbox()
            .list()
            .await
            .map_err(|error| error.to_string())
    };
    let action = load_queue(backend.clone(), Queue::Action, MESSAGE_PAGE_SIZE);
    let fyi = load_queue(backend.clone(), Queue::Fyi, MESSAGE_PAGE_SIZE);
    let cold = load_queue(backend.clone(), Queue::Cold, MESSAGE_PAGE_SIZE);
    let spam = load_queue(backend.clone(), Queue::Spam, MESSAGE_PAGE_SIZE);
    let waiting = load_queue(backend.clone(), Queue::Waiting, MESSAGE_PAGE_SIZE);
    let done = load_queue(backend.clone(), Queue::Done, MESSAGE_PAGE_SIZE);
    let (
        accounts,
        folders,
        contacts,
        tasks,
        drafts,
        submissions,
        action,
        fyi,
        cold,
        spam,
        waiting,
        done,
    ) = tokio::try_join!(
        accounts,
        folders,
        contacts,
        tasks,
        drafts,
        submissions,
        action,
        fyi,
        cold,
        spam,
        waiting,
        done
    )
    .map_err(|error| error.to_string())?;
    let mut smtp_accounts = HashMap::new();
    let mut jmap_submission_accounts = HashSet::new();
    for account in &accounts {
        if account.kind == AccountKind::Jmap
            && backend.jmap().can_submit(account.id).await.map_err(|error| error.to_string())?
        {
            jmap_submission_accounts.insert(account.id);
        }
        if let Ok(smtp) = backend.sending().smtp_account(account.id).await {
            smtp_accounts.insert(account.id, smtp);
        }
    }
    let account_states = load_account_states(backend.clone(), accounts.clone()).await?;
    let smtp_engine = backend
        .managed_smtp_engine(SmtpEngineConfig::default())
        .await
        .map_err(|error| error.to_string())?;
    let cancellation = CancellationToken::new();
    let worker = tokio::spawn(async move {
        let _ = smtp_engine.run(cancellation).await;
    });
    let smtp_worker = Arc::new(BackgroundWorker(worker.abort_handle()));
    drop(worker);
    let appearance = backend
        .preferences()
        .get::<String>("gui.appearance")
        .await
        .map_err(|error| error.to_string())?
        .as_deref()
        .map(AppearanceMode::from_preference)
        .unwrap_or_default();
    let compact_rows = backend
        .preferences()
        .get::<bool>("gui.compact_rows")
        .await
        .map_err(|error| error.to_string())?
        .unwrap_or(false);
    let desktop_notifications = backend
        .preferences()
        .get::<bool>("gui.desktop_notifications")
        .await
        .map_err(|error| error.to_string())?
        .unwrap_or(true);
    let allow_executable_attachments = backend
        .preferences()
        .get::<bool>(ALLOW_EXECUTABLE_ATTACHMENTS_PREFERENCE)
        .await
        .map_err(|error| error.to_string())?
        .unwrap_or(false);
    let external_editor = backend
        .preferences()
        .get::<String>("gui.external_editor")
        .await
        .map_err(|error| error.to_string())?
        .unwrap_or_else(|| env::var("EDITOR").unwrap_or_default());
    let live_events = Arc::new(StdMutex::new(VecDeque::new()));
    let event_sink = Arc::clone(&live_events);
    let mut subscription = backend.events().subscribe();
    let event_task = tokio::spawn(async move {
        loop {
            match subscription.recv().await {
                Ok(event) => {
                    if let Ok(mut events) = event_sink.lock() {
                        if events.len() >= 1_024 {
                            events.pop_front();
                        }
                        events.push_back(event);
                    }
                }
                Err(lizard_mail_backend::EventRecvError::Lagged(_)) => continue,
                Err(lizard_mail_backend::EventRecvError::Closed) => break,
            }
        }
    });
    let event_worker = Arc::new(BackgroundWorker(event_task.abort_handle()));
    drop(event_task);
    let initial_review_account = initial_setup::pending_review(&backend, &accounts).await?;
    Ok(Bootstrap {
        backend,
        backend_build,
        accounts,
        smtp_accounts,
        jmap_submission_accounts,
        account_states,
        folders,
        contacts,
        tasks,
        drafts: drafts
            .into_iter()
            .filter(|draft| draft.status == DraftStatus::Editing)
            .collect(),
        submissions,
        queues: HashMap::from([
            (Queue::Action, action),
            (Queue::Fyi, fyi),
            (Queue::Cold, cold),
            (Queue::Spam, spam),
            (Queue::Waiting, waiting),
            (Queue::Done, done),
        ]),
        appearance,
        compact_rows,
        desktop_notifications,
        allow_executable_attachments,
        external_editor,
        smtp_worker,
        event_worker,
        live_events,
        initial_review_account,
    })
}

async fn load_queue(backend: Backend, queue: Queue, depth: usize) -> Result<WorkflowPage, String> {
    let (mut page, count) = backend
        .messages()
        .workflow_page_filtered(queue.workflow(), depth, queue.excludes_done())
        .await
        .map_err(|error| error.to_string())?;
    extend_loaded_pages(
        &backend,
        queue,
        &ListScope::Queue,
        depth,
        &mut page.items,
        &mut page.next_cursor,
    )
    .await?;
    Ok(WorkflowPage { page, count })
}

async fn load_people(backend: Backend, queue: Queue) -> Result<Vec<ContactMessageGroup>, String> {
    backend
        .messages()
        .contact_message_groups(ContactMessageGroupFilter {
            workflow: Some(queue.workflow()),
            exclude_done: queue.excludes_done(),
            ..ContactMessageGroupFilter::default()
        })
        .await
        .map_err(|error| error.to_string())
}

fn refresh_people(app: &mut App) -> Task<UiMessage> {
    let Some(backend) = app.backend.clone() else {
        app.loading_people = false;
        return Task::none();
    };
    app.people_list_request += 1;
    let (request, queue) = (app.people_list_request, app.queue);
    Task::perform(load_people(backend, queue), move |result| {
        UiMessage::PeopleLoaded(request, queue, result)
    })
}

fn refresh_addresses(app: &mut App) -> Task<UiMessage> {
    let Some(backend) = app.backend.clone() else {
        app.loading_addresses = false;
        return Task::none();
    };
    app.address_list_request += 1;
    let (request, queue) = (app.address_list_request, app.queue);
    if app.mode == ViewMode::Addresses {
        return Task::perform(
            async move {
                backend
                    .messages()
                    .address_message_groups(queue.workflow())
                    .await
                    .map_err(|error| error.to_string())
            },
            move |result| UiMessage::AddressesLoaded(request, queue, result),
        );
    }
    if let ListScope::Address(address) = &app.scope {
        let address = address.clone();
        let scope = app.scope.clone();
        let depth = app.messages.len().max(MESSAGE_PAGE_SIZE);
        return Task::perform(
            reload_sender_messages(backend, queue, scope, vec![address.clone()], depth),
            move |result| {
                UiMessage::AddressMessagesLoaded(request, queue, address.clone(), depth, result)
            },
        );
    }
    Task::none()
}

async fn load_sender_messages(
    backend: Backend,
    queue: Queue,
    addresses: Vec<String>,
    cursor: Option<String>,
    page_size: usize,
) -> Result<PagedMessages, String> {
    backend
        .messages()
        .list(MessageFilter {
            workflow: Some(queue.workflow()),
            sort: queue.workflow().message_sort(),
            from_addresses: addresses,
            exclude_done: queue.excludes_done(),
            page_size,
            cursor,
            ..MessageFilter::default()
        })
        .await
        .map(|page| PagedMessages {
            items: page.items,
            next_cursor: page.next_cursor,
            index_complete: true,
            content_complete: true,
        })
        .map_err(|error| error.to_string())
}

async fn load_folder_page(
    backend: Backend,
    id: FolderId,
    cursor: Option<String>,
    page_size: usize,
) -> Result<PagedMessages, String> {
    backend
        .messages()
        .list(MessageFilter {
            folder_id: Some(id),
            page_size,
            cursor,
            ..MessageFilter::default()
        })
        .await
        .map(|page| PagedMessages {
            items: page.items,
            next_cursor: page.next_cursor,
            index_complete: true,
            content_complete: true,
        })
        .map_err(|error| error.to_string())
}

async fn load_sent_page(
    backend: Backend,
    cursor: Option<String>,
    page_size: usize,
) -> Result<PagedMessages, String> {
    backend
        .messages()
        .list_sent(page_size, cursor)
        .await
        .map(|page| PagedMessages {
            items: page.items,
            next_cursor: page.next_cursor,
            index_complete: true,
            content_complete: true,
        })
        .map_err(|error| error.to_string())
}

async fn load_folders(backend: Backend) -> Result<Vec<Folder>, String> {
    backend
        .folders()
        .list(None)
        .await
        .map_err(|error| error.to_string())
}

fn begin_search(app: &mut App, query: String) -> Task<UiMessage> {
    let Some(backend) = app.backend.clone() else {
        return Task::none();
    };
    app.clear_bulk_selection();
    app.search_request += 1;
    let (request, revision, queue) = (app.search_request, app.workflow_revision, app.queue);
    app.loading_list = true;
    app.status = format!("Searching for {query}");
    Task::perform(
        load_search_page(backend, queue, query.clone(), None, MESSAGE_PAGE_SIZE),
        move |result| UiMessage::SearchLoaded(request, revision, queue, query.clone(), result),
    )
}

async fn load_search_page(
    backend: Backend,
    queue: Queue,
    query: String,
    cursor: Option<String>,
    page_size: usize,
) -> Result<PagedMessages, String> {
    let request = SearchRequest {
        query,
        page_size,
        cursor,
    };
    let search = backend.search();
    let page = if queue == Queue::Spam {
        search.search_spam(request).await
    } else {
        search.search_inbox(request).await
    }
    .map_err(|error| error.to_string())?;
    Ok(PagedMessages {
        items: page.items,
        next_cursor: page.next_cursor,
        index_complete: page.index_results_complete,
        content_complete: page.content_results_complete,
    })
}

fn refresh_active_search(app: &mut App) -> Task<UiMessage> {
    if matches!(app.scope, ListScope::Search(_)) {
        refresh_active_filtered_list(app)
    } else {
        Task::none()
    }
}

fn refresh_active_filtered_list(app: &mut App) -> Task<UiMessage> {
    let Some(backend) = app.backend.clone() else {
        return Task::none();
    };
    if !matches!(
        app.scope,
        ListScope::Search(_) | ListScope::Folder(..) | ListScope::Sent
    ) {
        return Task::none();
    }
    let scope = app.scope.clone();
    let depth = app.messages.len().max(MESSAGE_PAGE_SIZE);
    app.workflow_revision += 1;
    let (request, revision, queue) = (app.search_request, app.workflow_revision, app.queue);
    app.filtered_refresh_revision = Some(revision);
    app.loading_more = false;
    Task::perform(
        reload_filtered_list(backend, queue, scope.clone(), depth),
        move |result| {
            UiMessage::FilteredListRefreshed(request, revision, queue, scope.clone(), result)
        },
    )
}

async fn reload_filtered_list(
    backend: Backend,
    queue: Queue,
    scope: ListScope,
    depth: usize,
) -> Result<PagedMessages, String> {
    let mut page = match &scope {
        ListScope::Search(query) => {
            load_search_page(backend.clone(), queue, query.clone(), None, depth).await?
        }
        ListScope::Folder(id, _) => load_folder_page(backend.clone(), *id, None, depth).await?,
        ListScope::Sent => load_sent_page(backend.clone(), None, depth).await?,
        _ => unreachable!("only filtered lists can use this refresh"),
    };
    extend_loaded_pages(
        &backend,
        queue,
        &scope,
        depth,
        &mut page.items,
        &mut page.next_cursor,
    )
    .await?;
    Ok(page)
}

async fn load_more(
    backend: Backend,
    queue: Queue,
    scope: ListScope,
    cursor: String,
    page_size: usize,
) -> Result<PagedMessages, String> {
    match scope {
        ListScope::Queue => backend
            .messages()
            .list(MessageFilter {
                workflow: Some(queue.workflow()),
                sort: queue.workflow().message_sort(),
                exclude_done: queue.excludes_done(),
                page_size,
                cursor: Some(cursor),
                ..MessageFilter::default()
            })
            .await
            .map(|page| PagedMessages {
                items: page.items,
                next_cursor: page.next_cursor,
                index_complete: true,
                content_complete: true,
            })
            .map_err(|error| error.to_string()),
        ListScope::Folder(id, _) => load_folder_page(backend, id, Some(cursor), page_size).await,
        ListScope::Sent => load_sent_page(backend, Some(cursor), page_size).await,
        ListScope::Person(_, addresses) => {
            load_sender_messages(backend, queue, addresses, Some(cursor), page_size).await
        }
        ListScope::Address(address) => {
            load_sender_messages(backend, queue, vec![address], Some(cursor), page_size).await
        }
        ListScope::Search(query) => {
            load_search_page(backend, queue, query, Some(cursor), page_size).await
        }
    }
}

async fn collect_message_selection(
    backend: Backend,
    queue: Queue,
    scope: ListScope,
    mut cursor: String,
    mut selected: HashMap<MessageId, InboxClass>,
) -> Result<HashMap<MessageId, InboxClass>, String> {
    loop {
        let page = load_more(
            backend.clone(),
            queue,
            scope.clone(),
            cursor.clone(),
            MESSAGE_PAGE_SIZE,
        )
        .await?;
        selected.extend(
            page.items
                .into_iter()
                .map(|mail| (mail.id, mail.inbox_class)),
        );
        let Some(next) = page.next_cursor else {
            return Ok(selected);
        };
        if next == cursor {
            return Err("Message pagination did not advance".into());
        }
        cursor = next;
    }
}

fn request_more_messages(app: &mut App, open_next: bool) -> Task<UiMessage> {
    if app.loading_more
        || (matches!(app.scope, ListScope::Search(_) | ListScope::Folder(..))
            && app.filtered_refresh_revision.is_some())
        || app.mode.is_sender_table()
    {
        return Task::none();
    }
    let (Some(backend), Some(cursor)) = (app.backend.clone(), app.next_cursor.clone()) else {
        return Task::none();
    };
    app.loading_more = true;
    let revision = app.workflow_revision;
    let queue = app.queue;
    let scope = app.scope.clone();
    Task::perform(
        load_more(
            backend,
            queue,
            scope.clone(),
            cursor.clone(),
            MESSAGE_PAGE_SIZE,
        ),
        move |result| {
            UiMessage::MoreLoaded(
                revision,
                queue,
                scope.clone(),
                cursor.clone(),
                open_next,
                result,
            )
        },
    )
}

async fn extend_loaded_pages(
    backend: &Backend,
    queue: Queue,
    scope: &ListScope,
    depth: usize,
    items: &mut Vec<MessageSummary>,
    cursor: &mut Option<String>,
) -> Result<(), String> {
    if items.len() >= depth || cursor.is_none() {
        return Ok(());
    }
    let mut seen = items
        .iter()
        .map(|message| message.id)
        .collect::<HashSet<_>>();
    while items.len() < depth {
        let Some(next) = cursor.take() else {
            break;
        };
        let page = load_more(
            backend.clone(),
            queue,
            scope.clone(),
            next,
            depth - items.len(),
        )
        .await?;
        items.extend(
            page.items
                .into_iter()
                .filter(|message| seen.insert(message.id)),
        );
        *cursor = page.next_cursor;
    }
    Ok(())
}

async fn reload_sender_messages(
    backend: Backend,
    queue: Queue,
    scope: ListScope,
    addresses: Vec<String>,
    depth: usize,
) -> Result<PagedMessages, String> {
    let mut page = load_sender_messages(backend.clone(), queue, addresses, None, depth).await?;
    extend_loaded_pages(
        &backend,
        queue,
        &scope,
        depth,
        &mut page.items,
        &mut page.next_cursor,
    )
    .await?;
    Ok(page)
}

async fn load_message(
    backend: Backend,
    id: MessageId,
) -> Result<(Box<Message>, bool, RemoteImagePreference), String> {
    let (message, actionable_once, preference) = backend
        .load_reader(id)
        .await
        .map_err(|error| error.to_string())?;
    if message.summary.content_availability != lizard_mail_backend::MessageContentAvailability::Complete
        && !backend.is_read_only()
        && message.instances.iter().any(|instance| instance.uid_validity == 0)
    {
        backend.jmap().fetch_message_content(id).await.map_err(|error| error.to_string())?;
        let (message, actionable_once, preference) = backend.load_reader(id).await.map_err(|error| error.to_string())?;
        return Ok((Box::new(message), actionable_once, preference));
    }
    Ok((Box::new(message), actionable_once, preference))
}

async fn apply_blue_decision(
    backend: Backend,
    thread: ThreadId,
    decision: BlueDecision,
) -> Result<(), String> {
    let threads = backend.threads();
    match decision {
        BlueDecision::TrustOnce => threads.set_actionable_once(thread, true).await,
        BlueDecision::Dismiss => {
            threads
                .set_work_state(thread, ThreadWorkStatus::Done, None)
                .await
        }
        BlueDecision::Restore => {
            threads
                .set_work_state(thread, ThreadWorkStatus::Active, None)
                .await
        }
    }
    .map(|_| ())
    .map_err(|error| error.to_string())
}

async fn open_default_browser(destination: String) -> Result<String, String> {
    if !(destination.starts_with("https://") || destination.starts_with("http://")) {
        return Err("only HTTP and HTTPS destinations may be opened".into());
    }
    let destination_for_command = destination.clone();
    tokio::task::spawn_blocking(move || {
        #[cfg(target_os = "windows")]
        let mut command = {
            let mut value = Command::new("explorer.exe");
            value.arg(&destination_for_command);
            value
        };
        #[cfg(target_os = "macos")]
        let mut command = {
            let mut value = Command::new("open");
            value.arg(&destination_for_command);
            value
        };
        #[cfg(all(unix, not(target_os = "macos")))]
        let mut command = {
            let mut value = Command::new("xdg-open");
            value.arg(&destination_for_command);
            value
        };
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let status = command
            .status()
            .map_err(|error| format!("could not launch the platform URL opener: {error}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("the platform URL opener exited with {status}"))
        }
    })
    .await
    .map_err(|error| format!("browser-launch task failed: {error}"))??;
    Ok(destination)
}

async fn load_raw_message(backend: Backend, id: MessageId) -> Result<RawMessageView, String> {
    let raw = backend
        .messages()
        .raw(id)
        .await
        .map_err(|error| error.to_string())?;
    let truncated = raw.len() > RAW_VIEW_MAX_BYTES;
    let visible = &raw[..raw.len().min(RAW_VIEW_MAX_BYTES)];
    Ok(RawMessageView {
        message_id: id,
        text: String::from_utf8_lossy(visible).into_owned(),
        truncated,
    })
}

fn default_export_destination(file_name: &str) -> PathBuf {
    let file_name = Path::new(file_name)
        .file_name()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .unwrap_or("lizard-export");
    let mut directory = env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let downloads = directory.join("Downloads");
    if downloads.is_dir() {
        directory = downloads;
    }
    directory.join(file_name)
}

fn begin_file_export(app: &mut App, target: ExportTarget, name: &str) -> Task<UiMessage> {
    let Some(backend) = app.backend.clone().filter(|_| !app.export_in_progress) else {
        return Task::none();
    };
    let suggested = default_export_destination(name);
    let mut dialog = rfd::AsyncFileDialog::new()
        .set_title("Export file")
        .set_file_name(
            suggested
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("lizard-export"),
        );
    if let Some(directory) = suggested.parent().filter(|path| path.is_absolute()) {
        dialog = dialog.set_directory(directory);
    }
    app.export_in_progress = true;
    app.status = "Choose where to save the file…".into();
    Task::perform(
        async move {
            let Some(file) = dialog.save_file().await else {
                return Ok(None);
            };
            export_target(backend, target, file.path()).await.map(Some)
        },
        UiMessage::Exported,
    )
}

fn expanded_user_path(value: &str) -> Result<PathBuf, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("choose a destination path".into());
    }
    if value == "~" {
        return env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| "HOME is unavailable, so ~ cannot be expanded".into());
    }
    if let Some(rest) = value.strip_prefix("~/") {
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| "HOME is unavailable, so ~ cannot be expanded".to_owned())?;
        return Ok(home.join(rest));
    }
    Ok(PathBuf::from(value))
}

async fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(path)
        .await
        .map_err(|error| format!("could not create {}: {error}", path.display()))?;
    let write_result = file.write_all(bytes).await;
    let write_result = match write_result {
        Ok(()) => file.flush().await,
        Err(error) => Err(error),
    };
    if let Err(error) = write_result {
        drop(file);
        let _ = tokio::fs::remove_file(path).await;
        return Err(format!("could not write {}: {error}", path.display()));
    }
    Ok(())
}

async fn export_target(
    backend: Backend,
    target: ExportTarget,
    path: &Path,
) -> Result<String, String> {
    match target {
        ExportTarget::RawMessage(id) => {
            let raw = backend
                .messages()
                .raw(id)
                .await
                .map_err(|error| error.to_string())?;
            if raw.len() as u64 > EXPORT_MAX_BYTES {
                return Err(format!(
                    "raw message is larger than the {} export limit",
                    human_bytes(EXPORT_MAX_BYTES)
                ));
            }
            write_new_file(path, &raw).await?;
        }
        ExportTarget::Attachment {
            message_id,
            attachment_id,
        } => {
            let message = backend
                .messages()
                .get(message_id)
                .await
                .map_err(|error| error.to_string())?;
            let actionable_once = if message.summary.inbox_class == InboxClass::Cold {
                backend
                    .threads()
                    .work_state(message.summary.thread_id)
                    .await
                    .map_err(|error| error.to_string())?
                    .actionable_once
            } else {
                false
            };
            let allow_executable_attachments = backend
                .preferences()
                .get::<bool>(ALLOW_EXECUTABLE_ATTACHMENTS_PREFERENCE)
                .await
                .map_err(|error| error.to_string())?
                .unwrap_or(false);
            let attachment = message
                .attachments
                .iter()
                .find(|item| item.id == attachment_id)
                .ok_or_else(|| "This attachment is unavailable".to_owned())?;
            if let AttachmentExportDecision::Block(block) = attachment_export_decision(
                &message,
                attachment,
                actionable_once,
                allow_executable_attachments,
            ) {
                return Err(block.message().into());
            }
            backend
                .mime()
                .export_attachment(message_id, &attachment_id, path, EXPORT_MAX_BYTES)
                .await
                .map_err(|error| error.to_string())?;
        }
        ExportTarget::PublicCertificate(fingerprint) => {
            let bytes = backend
                .openpgp()
                .export_public_certificate(&fingerprint)
                .await
                .map_err(|error| error.to_string())?;
            write_new_file(path, &bytes).await?;
        }
        ExportTarget::SoftwareSecretKey {
            account_id,
            fingerprint,
            mut passphrase,
        } => {
            let bytes = backend
                .openpgp()
                .export_software_secret_key(
                    account_id,
                    &fingerprint,
                    lizard_mail_backend::SecretValue::new(std::mem::take(&mut *passphrase)),
                )
                .await
                .map_err(|error| error.to_string())?;
            write_new_file(path, &bytes).await?;
        }
    }
    Ok(format!("Exported a new file to {}", path.display()))
}

async fn trash_message(
    backend: Backend,
    message_id: MessageId,
) -> Result<ReaderMutationResult, String> {
    let message = backend
        .messages()
        .get(message_id)
        .await
        .map_err(|error| error.to_string())?;
    let mut accounts = BTreeSet::new();
    for instance in &message.instances {
        if accounts.insert(instance.account_id) {
            backend
                .imap_mutations()
                .trash(message_id, instance.folder_id)
                .await
                .map_err(|error| error.to_string())?;
        }
    }
    if accounts.is_empty() {
        backend
            .messages()
            .delete_local_only(message_id)
            .await
            .map_err(|error| error.to_string())?;
    }
    Ok(ReaderMutationResult {
        message_id,
        status: if accounts.is_empty() {
            "Deleted the local-only message".into()
        } else {
            "Queued server copies for Trash".into()
        },
        accounts_to_sync: accounts.into_iter().collect(),
    })
}

async fn prepare_trash(
    backend: Backend,
    ids: Vec<MessageId>,
    bulk: bool,
) -> Result<TrashConfirmation, String> {
    let mut local_only = 0;
    for id in &ids {
        if backend
            .messages()
            .get(*id)
            .await
            .map_err(|error| error.to_string())?
            .instances
            .is_empty()
        {
            local_only += 1;
        }
    }
    Ok(TrashConfirmation {
        ids,
        local_only,
        bulk,
    })
}

async fn classify_message(
    backend: Backend,
    message_id: MessageId,
    classification: UserClassification,
) -> Result<ReaderMutationResult, String> {
    backend
        .messages()
        .classify(message_id, Some(classification))
        .await
        .map_err(|error| error.to_string())?;
    Ok(ReaderMutationResult {
        message_id,
        status: match classification {
            UserClassification::Spam => "Reported spam and trained the local classifier".into(),
            UserClassification::NotSpam => {
                "Rescued message and trained the local classifier".into()
            }
        },
        accounts_to_sync: Vec::new(),
    })
}

async fn apply_bulk_action(
    backend: Backend,
    ids: Vec<MessageId>,
    action: BulkAction,
) -> Result<String, String> {
    let count = ids.len();
    let mut changed_threads = HashSet::new();
    for id in ids {
        let message = backend
            .messages()
            .get(id)
            .await
            .map_err(|error| error.to_string())?;
        match action {
            BulkAction::MarkRead | BulkAction::MarkUnread => {
                let read = action == BulkAction::MarkRead;
                for instance in &message.instances {
                    backend
                        .imap_mutations()
                        .set_read(id, instance.folder_id, read)
                        .await
                        .map_err(|error| error.to_string())?;
                }
            }
            BulkAction::Done | BulkAction::Dismiss => {
                if changed_threads.insert(message.summary.thread_id) {
                    backend
                        .threads()
                        .set_work_state(message.summary.thread_id, ThreadWorkStatus::Done, None)
                        .await
                        .map_err(|error| error.to_string())?;
                }
            }
            BulkAction::ReportSpam => {
                backend
                    .messages()
                    .classify(id, Some(UserClassification::Spam))
                    .await
                    .map_err(|error| error.to_string())?;
            }
            BulkAction::Trash => {
                trash_message(backend.clone(), id).await?;
            }
        }
    }
    if matches!(action, BulkAction::Dismiss) {
        let conversations = changed_threads.len();
        return Ok(if conversations == 1 {
            "Moved one conversation to Done".into()
        } else {
            format!("Moved {conversations} conversations to Done")
        });
    }
    Ok(format!("Applied {action:?} to {count} message(s)"))
}

fn remove_message_from_view(app: &mut App, id: MessageId) -> Task<UiMessage> {
    remove_messages_from_view(app, &HashSet::from([id]))
}

fn remove_messages_from_view(app: &mut App, ids: &HashSet<MessageId>) -> Task<UiMessage> {
    let selected = app.message_cursor_id();
    for &id in ids {
        app.cancel_reader_work(id);
        app.selected_messages.remove(&id);
        app.loaded.remove(&id);
        app.rendered.remove(&id);
        app.restricted_overrides.remove(&id);
    }
    app.messages.retain(|message| !ids.contains(&message.id));
    preserve_message_cursor(app, selected);
    for loaded in app.queue_cache.values_mut() {
        loaded
            .page
            .items
            .retain(|message| !ids.contains(&message.id));
    }
    app.tabs.retain(|tab| !ids.contains(&tab.id));
    if app.active_tab.is_some_and(|id| ids.contains(&id)) {
        app.set_active_reader(app.tabs.last().map(|tab| tab.id));
        if let Some(active) = app.active_tab {
            app.remember_message_position(active);
            return reveal_and_load_reader(app, active);
        }
        return reveal_message_cursor(app);
    }
    Task::none()
}

fn reload_workflow_pages<'a>(
    app: &'a App,
    backend: &'a Backend,
) -> impl Iterator<Item = Task<UiMessage>> + 'a {
    let revision = app.workflow_revision;
    Queue::ALL.into_iter().map(move |queue| {
        let depth = app
            .queue_cache
            .get(&queue)
            .map_or(MESSAGE_PAGE_SIZE, |cache| {
                cache.page.items.len().max(MESSAGE_PAGE_SIZE)
            });
        Task::perform(load_queue(backend.clone(), queue, depth), move |result| {
            UiMessage::QueueLoaded(revision, queue, depth, result)
        })
    })
}

fn reload_all_queues(app: &App) -> Vec<Task<UiMessage>> {
    reload_queues(app, EmptyPersonScope::Stay)
}

fn reload_queues(app: &App, empty_scope: EmptyPersonScope) -> Vec<Task<UiMessage>> {
    let Some(backend) = app.backend.clone() else {
        return Vec::new();
    };
    let revision = app.workflow_revision;
    let mut tasks = reload_workflow_pages(app, &backend).collect::<Vec<_>>();
    if let ListScope::Person(_, addresses) = &app.scope {
        let queue = app.queue;
        let scope = app.scope.clone();
        let depth = app.messages.len().max(MESSAGE_PAGE_SIZE);
        tasks.push(Task::perform(
            reload_sender_messages(backend, queue, scope.clone(), addresses.clone(), depth),
            move |result| {
                UiMessage::PersonScopeRefreshed(
                    revision,
                    queue,
                    scope.clone(),
                    depth,
                    empty_scope,
                    result,
                )
            },
        ));
    }
    tasks
}

async fn load_message_tags(
    backend: Backend,
    message_id: MessageId,
) -> Result<(Vec<UserTag>, HashSet<TagId>), String> {
    let message = backend
        .messages()
        .get(message_id)
        .await
        .map_err(|error| error.to_string())?;
    let accounts = message
        .instances
        .iter()
        .map(|instance| instance.account_id)
        .collect::<HashSet<_>>();
    let tags = backend
        .tags()
        .list(None)
        .await
        .map_err(|error| error.to_string())?
        .into_iter()
        .filter(|tag| accounts.contains(&tag.account_id))
        .collect::<Vec<_>>();
    let selected = backend
        .tags()
        .for_message(message_id)
        .await
        .map_err(|error| error.to_string())?
        .into_iter()
        .map(|tag| tag.id)
        .collect();
    Ok((tags, selected))
}

async fn set_message_tag(
    backend: Backend,
    message_id: MessageId,
    tag_id: TagId,
    present: bool,
) -> Result<(), String> {
    backend
        .tags()
        .set_for_message(message_id, tag_id, present)
        .await
        .map_err(|error| error.to_string())
}

async fn create_message_tag(
    backend: Backend,
    message_id: MessageId,
    name: String,
) -> Result<UserTag, String> {
    let message = backend
        .messages()
        .get(message_id)
        .await
        .map_err(|error| error.to_string())?;
    let account_id = message
        .instances
        .iter()
        .map(|instance| instance.account_id)
        .min()
        .ok_or_else(|| "local-only messages cannot synchronize an account-scoped tag".to_owned())?;
    let tag = backend
        .tags()
        .add(NewUserTag { account_id, name })
        .await
        .map_err(|error| error.to_string())?;
    backend
        .tags()
        .set_for_message(message_id, tag.id, true)
        .await
        .map_err(|error| error.to_string())?;
    Ok(tag)
}

fn account_sync_pending(app: &App, account_id: AccountId) -> bool {
    app.syncing_accounts.contains(&account_id)
        || app.sync_queue.contains(&account_id)
        || app.account_states.get(&account_id).is_some_and(|state| {
            matches!(
                state.status,
                ImapAccountSyncStatus::Connecting
                    | ImapAccountSyncStatus::Authenticating
                    | ImapAccountSyncStatus::Discovering
                    | ImapAccountSyncStatus::Synchronizing
                    | ImapAccountSyncStatus::Hydrating
            )
        })
}

fn in_jmap_account(app: &App, folder: &Folder) -> bool {
    folder.kind == FolderKind::Remote && app.accounts.iter().any(|account| {
        Some(account.id) == folder.account_id && account.jmap.is_some()
    })
}

async fn load_folder_management(
    backend: Backend,
    accounts: Vec<Account>,
) -> Result<FolderManagementData, String> {
    let folders = backend
        .folders()
        .list(None)
        .await
        .map_err(|error| error.to_string())?;
    let shortcuts = backend
        .folders()
        .shortcuts()
        .await
        .map_err(|error| error.to_string())?
        .into_iter()
        .map(|shortcut| (shortcut.digit, shortcut.folder_id))
        .collect();
    let mut states = HashMap::new();
    for account in &accounts {
        for state in backend
            .remote_mailbox_states(account)
            .await
            .map_err(|error| error.to_string())?
        {
            states.insert(state.folder_id, state);
        }
    }
    Ok(FolderManagementData {
        folders,
        states,
        shortcuts,
    })
}

async fn save_folder(backend: Backend, editor: FolderEditor) -> Result<String, String> {
    let name = editor.name.trim().to_owned();
    if name.is_empty() {
        return Err("a folder needs a name".into());
    }
    match (editor.kind, editor.id) {
        (FolderKind::Local, None) => {
            backend
                .folders()
                .add(NewFolder {
                    account_id: None,
                    name: name.clone(),
                    kind: FolderKind::Local,
                    remote_name: None,
                })
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!("Created local folder {name}"))
        }
        (FolderKind::Local, Some(id)) => {
            backend
                .folders()
                .update(
                    id,
                    NewFolder {
                        account_id: None,
                        name: name.clone(),
                        kind: FolderKind::Local,
                        remote_name: None,
                    },
                )
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!("Renamed local folder to {name}"))
        }
        (FolderKind::Remote, None) => {
            let account_id = editor
                .account_id
                .ok_or_else(|| "remote folder has no account".to_owned())?;
            backend
                .create_remote_mailbox(account_id, name.clone())
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!("Created server mailbox {name}"))
        }
        (FolderKind::Remote, Some(id)) => {
            let account_id = editor
                .account_id
                .ok_or_else(|| "remote folder has no account".to_owned())?;
            backend
                .rename_remote_mailbox(account_id, id, name.clone())
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!("Renamed server mailbox to {name}"))
        }
    }
}

async fn load_folder_deletion_impact(
    backend: Backend,
    id: FolderId,
) -> Result<FolderDeletionImpact, String> {
    backend
        .folders()
        .deletion_impact(id)
        .await
        .map_err(|error| error.to_string())
}

async fn delete_folder(
    backend: Backend,
    folder: Folder,
    disposition: FolderDeleteDisposition,
) -> Result<String, String> {
    match folder.kind {
        FolderKind::Local => backend
            .folders()
            .remove_with_disposition(folder.id, disposition)
            .await
            .map_err(|error| error.to_string())?,
        FolderKind::Remote => {
            let account_id = folder
                .account_id
                .ok_or_else(|| "remote folder has no account".to_owned())?;
            backend
                .delete_remote_mailbox(account_id, folder.id, disposition)
                .await
                .map_err(|error| error.to_string())?;
        }
    }
    Ok(format!("Deleted folder {}", folder.name))
}

async fn set_folder_subscription(
    backend: Backend,
    account_id: AccountId,
    folder_id: FolderId,
    subscribed: bool,
) -> Result<String, String> {
    backend
        .subscribe_remote_mailbox(account_id, folder_id, subscribed)
        .await
        .map_err(|error| error.to_string())?;
    Ok(if subscribed {
        "Subscribed to server mailbox".into()
    } else {
        "Unsubscribed from server mailbox".into()
    })
}

async fn bind_folder_shortcut(
    backend: Backend,
    folder_id: FolderId,
    digit: u8,
) -> Result<String, String> {
    backend
        .folders()
        .bind_shortcut(digit, folder_id)
        .await
        .map_err(|error| error.to_string())?;
    Ok(format!("Folder bound to {digit}"))
}

async fn load_contact_management(backend: Backend) -> Result<ContactManagementData, String> {
    let contacts_api = backend.contacts();
    let meta_contacts_api = backend.meta_contacts();
    let contacts = contacts_api.list();
    let relationships = contacts_api.relationships();
    let meta_contacts = meta_contacts_api.list();
    let suggestions = meta_contacts_api.mailing_list_suggestions(3, 200);
    let (contacts, relationships, meta_contacts, suggestions) =
        tokio::try_join!(contacts, relationships, meta_contacts, suggestions)
            .map_err(|error| error.to_string())?;
    Ok(ContactManagementData {
        contacts,
        relationships: relationships
            .into_iter()
            .map(|relationship| (relationship.contact_id, relationship))
            .collect(),
        meta_contacts,
        suggestions,
    })
}

fn apply_contact_management(app: &mut App, data: ContactManagementData) {
    app.contacts = data.contacts;
    app.contact_relationships = data.relationships;
    app.meta_contacts = data.meta_contacts;
    app.mailing_list_suggestions = data.suggestions;
}

const fn next_relationship_kind(value: RelationshipKind) -> RelationshipKind {
    match value {
        RelationshipKind::Person => RelationshipKind::Organization,
        RelationshipKind::Organization => RelationshipKind::Merchant,
        RelationshipKind::Merchant => RelationshipKind::Newsletter,
        RelationshipKind::Newsletter => RelationshipKind::AutomatedService,
        RelationshipKind::AutomatedService => RelationshipKind::Other,
        RelationshipKind::Other => RelationshipKind::Person,
    }
}

async fn save_contact(
    backend: Backend,
    editor: ContactEditor,
) -> Result<ContactSaveOutput, String> {
    let display_name = editor.display_name.trim().to_owned();
    if display_name.is_empty() {
        return Err("a contact needs a display name".into());
    }
    let addresses = parse_recipient_list(&editor.addresses)?;
    if addresses.is_empty() {
        return Err("a contact needs at least one email address".into());
    }
    let existing = match editor.id {
        Some(id) => Some(
            backend
                .contacts()
                .get(id)
                .await
                .map_err(|error| error.to_string())?,
        ),
        None => None,
    };
    let new_contact = NewContact {
        display_name,
        addresses: addresses
            .into_iter()
            .map(|address| ContactAddress {
                accepted_name: existing.as_ref().and_then(|contact| {
                    contact
                        .addresses
                        .iter()
                        .find(|candidate| {
                            lizard_mail_backend::mailbox_identity(&candidate.address)
                                == lizard_mail_backend::mailbox_identity(&address)
                        })
                        .and_then(|candidate| candidate.accepted_name.clone())
                }),
                address,
            })
            .collect(),
    };
    let mut relationship = editor.relationship;
    relationship.may_create_obligations = relationship.warm_route == WarmRoute::Action;
    let contacts = backend.contacts();
    let contact = if let Some(id) = editor.id {
        let contact = contacts
            .update(id, new_contact)
            .await
            .map_err(|error| error.to_string())?;
        relationship = contacts
            .set_relationship(id, relationship)
            .await
            .map_err(|error| error.to_string())?;
        contact
    } else {
        let contact = contacts
            .add_with_relationship(
                new_contact,
                lizard_mail_backend::NewContactRelationship {
                    kind: relationship.kind,
                    warm_route: relationship.warm_route,
                    may_create_obligations: relationship.may_create_obligations,
                    notify: relationship.notify,
                    remote_content: relationship.remote_content,
                },
            )
            .await
            .map_err(|error| error.to_string())?;
        relationship.contact_id = contact.id;
        relationship.updated_at = contact.updated_at;
        contact
    };
    Ok(ContactSaveOutput {
        contact,
        relationship,
        origin: editor.origin,
    })
}

async fn delete_contact(backend: Backend, id: ContactId) -> Result<(), String> {
    backend
        .contacts()
        .remove(id)
        .await
        .map_err(|error| error.to_string())
}

async fn load_contact_history(
    backend: Backend,
    id: ContactId,
) -> Result<Vec<ContactAddressHistoryEntry>, String> {
    backend
        .contacts()
        .address_history(id)
        .await
        .map_err(|error| error.to_string())
}

async fn load_contact_keys(backend: Backend, id: ContactId) -> Result<ContactKeyView, String> {
    let contact = backend
        .contacts()
        .get(id)
        .await
        .map_err(|error| error.to_string())?;
    let mut certificates = BTreeMap::new();
    for address in &contact.addresses {
        for certificate in backend
            .openpgp()
            .certificates_for_address(&address.address)
            .await
            .map_err(|error| error.to_string())?
        {
            certificates
                .entry(certificate.fingerprint.clone())
                .or_insert(certificate);
        }
    }
    Ok(ContactKeyView {
        contact_id: id,
        certificates: certificates.into_values().collect(),
        import_path: String::new(),
    })
}

async fn read_bounded_file(path: &Path, maximum: u64) -> Result<Vec<u8>, String> {
    let metadata = tokio::fs::metadata(path)
        .await
        .map_err(|error| format!("could not inspect {}: {error}", path.display()))?;
    if metadata.len() > maximum {
        return Err(format!(
            "{} is larger than the {} limit",
            path.display(),
            human_bytes(maximum)
        ));
    }
    tokio::fs::read(path)
        .await
        .map_err(|error| format!("could not read {}: {error}", path.display()))
}

async fn import_contact_key(backend: Backend, view: ContactKeyView) -> Result<String, String> {
    let path = expanded_user_path(&view.import_path)?;
    let bytes = read_bounded_file(&path, 4 * 1024 * 1024).await?;
    let certificate = backend
        .openpgp()
        .import_public_certificate(&bytes, OpenPgpCertificateSource::Manual)
        .await
        .map_err(|error| error.to_string())?;
    let contact = backend
        .contacts()
        .get(view.contact_id)
        .await
        .map_err(|error| error.to_string())?;
    for address in &contact.addresses {
        backend
            .openpgp()
            .set_binding(
                &address.address,
                &certificate.fingerprint,
                OpenPgpBindingState::Candidate,
                OpenPgpCertificateSource::Manual,
            )
            .await
            .map_err(|error| error.to_string())?;
    }
    Ok(format!(
        "Imported {} as a candidate for {} address(es)",
        certificate.fingerprint,
        contact.addresses.len()
    ))
}

async fn set_contact_key_state(
    backend: Backend,
    contact_id: ContactId,
    fingerprint: String,
    state: OpenPgpBindingState,
) -> Result<String, String> {
    let contact = backend
        .contacts()
        .get(contact_id)
        .await
        .map_err(|error| error.to_string())?;
    for address in &contact.addresses {
        backend
            .openpgp()
            .set_binding(
                &address.address,
                &fingerprint,
                state,
                OpenPgpCertificateSource::Manual,
            )
            .await
            .map_err(|error| error.to_string())?;
    }
    Ok(format!("Set key {fingerprint} to {state:?}"))
}

async fn merge_contacts(
    backend: Backend,
    target: ContactId,
    source: ContactId,
) -> Result<Contact, String> {
    backend
        .contacts()
        .merge(target, source)
        .await
        .map_err(|error| error.to_string())
}

async fn transfer_contacts(
    backend: Backend,
    editor: ContactTransferEditor,
) -> Result<String, String> {
    let path = expanded_user_path(&editor.path)?;
    if editor.exporting {
        let bytes = backend
            .contacts()
            .export_vcards()
            .await
            .map_err(|error| error.to_string())?;
        write_new_file(&path, &bytes).await?;
        Ok(format!("Exported contacts to {}", path.display()))
    } else {
        let bytes = read_bounded_file(&path, 16 * 1024 * 1024).await?;
        let result = backend
            .contacts()
            .import_vcards(&bytes, Some(path.display().to_string()))
            .await
            .map_err(|error| error.to_string())?;
        Ok(format!(
            "Imported {} contact(s); skipped {} duplicate(s)",
            result.imported.len(),
            result.skipped_duplicate_contacts
        ))
    }
}

fn meta_contact_input(value: &MetaContactEditor) -> NewMetaContact {
    NewMetaContact {
        name: value.name.trim().to_owned(),
        kind: value.kind,
        list_id: (value.kind == MetaContactKind::MailingList)
            .then(|| value.list_id.trim().to_owned())
            .filter(|value| !value.is_empty()),
        warm_route: value.warm_route,
        show_in_main: value.show_in_main,
        remote_folder_id: value.remote_folder_id,
        member_contact_ids: value.member_contact_ids.clone(),
    }
}

async fn toggle_meta_member(
    backend: Backend,
    mut meta: MetaContact,
    contact_id: ContactId,
) -> Result<String, String> {
    if let Some(index) = meta
        .member_contact_ids
        .iter()
        .position(|candidate| *candidate == contact_id)
    {
        meta.member_contact_ids.remove(index);
    } else {
        meta.member_contact_ids.push(contact_id);
    }
    let member_contact_ids = meta.member_contact_ids.clone();
    let name = meta.name.clone();
    backend
        .meta_contacts()
        .update(
            meta.id,
            NewMetaContact {
                name: meta.name,
                kind: meta.kind,
                list_id: meta.list_id,
                warm_route: meta.warm_route,
                show_in_main: meta.show_in_main,
                remote_folder_id: meta.remote_folder_id,
                member_contact_ids,
            },
        )
        .await
        .map_err(|error| error.to_string())?;
    Ok(format!("Updated membership in {name}"))
}

async fn save_meta_contact(
    backend: Backend,
    editor: MetaContactEditor,
) -> Result<MetaContact, String> {
    let value = meta_contact_input(&editor);
    match editor.id {
        Some(id) => backend.meta_contacts().update(id, value).await,
        None => backend.meta_contacts().add(value).await,
    }
    .map_err(|error| error.to_string())
}

async fn delete_meta_contact(backend: Backend, id: MetaContactId) -> Result<(), String> {
    backend
        .meta_contacts()
        .remove(id)
        .await
        .map_err(|error| error.to_string())
}

async fn dismiss_mailing_list(backend: Backend, list_id: String) -> Result<String, String> {
    backend
        .meta_contacts()
        .dismiss_mailing_list_suggestion(&list_id)
        .await
        .map_err(|error| error.to_string())?;
    Ok(format!("Dismissed mailing-list suggestion for {list_id}"))
}

fn safe_attachment_name(attachment: &Attachment) -> String {
    attachment
        .name
        .as_deref()
        .and_then(|name| name.rsplit(['/', '\\']).next())
        .map(str::trim)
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
        })
        .filter(|name| !name.trim().is_empty() && name != "." && name != "..")
        .unwrap_or_else(|| format!("attachment-{}.bin", attachment.ordinal + 1))
}

const BLUE_ATTACHMENT_EXPORT_HELP: &str =
    "Use Trust Once or add this sender to Contacts to export attachments.";

fn security_evidence_text(message: &Message) -> String {
    let mut sections = Vec::new();
    sections.push(format!(
        "IDENTITY AND THREADING\nVisible From: {}\nSender fields: {}\nReply-To: {}\nThread source: {:?}\nSender trust at thread creation: {:?}",
        message.summary.from_address.as_deref().unwrap_or("(missing)"),
        if message.sender_addresses.is_empty() {
            "(none)".into()
        } else {
            message.sender_addresses.join(", ")
        },
        if message.reply_to_addresses.is_empty() {
            "(same as From)".into()
        } else {
            message.reply_to_addresses.join(", ")
        },
        message.threading.source,
        message.threading.sender_trust,
    ));
    let signatures = if message.dkim.signatures.is_empty() {
        "  No DKIM-Signature headers were present.".into()
    } else {
        message
            .dkim
            .signatures
            .iter()
            .enumerate()
            .map(|(index, signature)| {
                format!(
                    "  {}. {:?} · domain {} · selector {} · aligned {:?} · algorithm {} · key bits {:?}{}{}",
                    index + 1,
                    signature.status,
                    signature.signing_domain.as_deref().unwrap_or("(missing)"),
                    signature.selector.as_deref().unwrap_or("(missing)"),
                    signature.from_domain_aligned,
                    signature.algorithm.as_deref().unwrap_or("(unknown)"),
                    signature.key_bits,
                    signature
                        .reason_code
                        .as_deref()
                        .map(|reason| format!(" · {reason}"))
                        .unwrap_or_default(),
                    signature
                        .reason
                        .as_deref()
                        .map(|reason| format!(" · {}", safe_single_line(reason)))
                        .unwrap_or_default(),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    sections.push(format!(
        "DKIM (verified from the locally stored bytes)\nOverall: {:?}\nEvaluated: {}\n{}{}",
        message.dkim.status,
        format_full_time(message.dkim.evaluated_at),
        signatures,
        message
            .dkim
            .detail
            .as_deref()
            .map(|detail| format!("\nDetail: {}", safe_single_line(detail)))
            .unwrap_or_default(),
    ));
    let delivery = if message.delivery_authentication.observations.is_empty() {
        "No trusted delivery-time Authentication-Results observations.".into()
    } else {
        message
            .delivery_authentication
            .observations
            .iter()
            .enumerate()
            .map(|(observation_index, observation)| {
                let headers = observation
                    .headers
                    .iter()
                    .map(|header| {
                        let methods = header
                            .methods
                            .iter()
                            .map(|method| {
                                format!("{:?} {}={:?}", method.kind, method.method, method.result)
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        format!(
                            "    {:?} from {} · trust {:?} · parse {:?} · {}",
                            header.kind,
                            header
                                .authserv_id
                                .as_deref()
                                .unwrap_or("(missing authserv-id)"),
                            header.trust,
                            header.parse_status,
                            if methods.is_empty() {
                                "no methods"
                            } else {
                                &methods
                            },
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                format!(
                    "  Observation {} · account {:?}{}\n{}",
                    observation_index + 1,
                    observation.account_id,
                    if observation.limited {
                        " · limited"
                    } else {
                        ""
                    },
                    headers,
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    sections.push(format!("DELIVERY-TIME AUTHENTICATION\n{delivery}"));
    sections.push(format!(
        "SPAM EVIDENCE\nUser correction: {:?}\nProvider verdict: {:?}\nProvider observations: {}\nLocal Bayesian assessment: {}",
        message.user_classification,
        message.provider_spam.verdict,
        message.provider_spam.evidence.len(),
        message.local_spam.as_ref().map_or_else(
            || "pending or unavailable".into(),
            |assessment| format!(
                "{:?} · score {:.4} · model {} · influential tokens: {}{}",
                assessment.verdict,
                assessment.score,
                assessment.model_version,
                assessment
                    .evidence
                    .iter()
                    .map(|evidence| format!("{} ({:.3})", evidence.token, evidence.probability))
                    .collect::<Vec<_>>()
                    .join(", "),
                assessment.domain_prior.as_ref().map(|prior| format!(
                    "\nAuthenticated popular domain {} · {} · {:.0}% spam prior · score before prior {:.4}",
                    safe_single_line(&prior.domain), prior.authentication.label(),
                    prior.prior * 100.0, prior.unadjusted_score,
                )).unwrap_or_default(),
            )
        ),
    ));
    sections.push(format!(
        "OPENPGP\nEncryption: {:?}\nProtected headers: {}\nProtected-header mismatch: {}\nSignatures: {:#?}\nDetail: {}",
        message.openpgp.encryption,
        message.openpgp.protected_headers,
        message.openpgp.protected_header_mismatch,
        message.openpgp.signatures,
        message.openpgp.detail.as_deref().unwrap_or("(none)"),
    ));
    let findings = if message.findings.is_empty() {
        "No heuristic findings.".into()
    } else {
        message
            .findings
            .iter()
            .map(|finding| {
                format!(
                    "  {:?} · {} · {:?}/{:?} · {}\n    evidence: {}",
                    finding.severity,
                    finding.code,
                    finding.presentation,
                    finding.target_kind,
                    finding_summary(finding),
                    finding.evidence,
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    sections.push(format!("HEURISTIC FINDINGS\n{findings}"));
    sections.join("\n\n")
}

async fn render_mail(
    html: String,
    viewport: ReaderViewport,
    remote_images: Arc<Vec<EncodedRemoteImage>>,
    cancellation: RenderCancellation,
) -> Result<RenderedPixels, String> {
    tokio::task::spawn_blocking(move || {
        let mut job = RenderJob::new(html, viewport.width, RENDER_HEIGHT);
        job.selection_geometry = true;
        job.raster_scale = viewport.scale;
        job.remote_images = Arc::unwrap_or_clone(remote_images);
        let mut frame = render_gui_isolated_cancellable(&job, &cancellation)
            .map_err(|error| error.to_string())?;
        let height = compact_reader_height(&frame);
        frame
            .rgba
            .truncate(frame.width as usize * height as usize * 4);
        Ok(RenderedPixels {
            rgba: frame.rgba,
            width: frame.width,
            height,
            raster_scale: frame.raster_scale,
            viewport,
            selection_text: frame.selection_text,
            selection_fragments: frame.selection_fragments,
            selection_complete: frame.selection_complete,
            links: frame.reader_links,
            remote_image_sources: frame.remote_image_sources,
            remote_images_decoded: frame.remote_images_decoded,
        })
    })
    .await
    .map_err(|_| "renderer task did not complete".to_owned())?
}

fn compact_reader_height(frame: &lizard::runtime::RenderFrame) -> u32 {
    let Some(layout_height) = frame.reader_content_height else {
        return frame.height;
    };
    let geometry_bottom = frame
        .selection_fragments
        .iter()
        .map(|f| f.y + f.height)
        .chain(
            frame
                .reader_links
                .iter()
                .flat_map(|link| link.rectangles.iter().map(|rect| rect.bottom())),
        )
        .max()
        .unwrap_or(0);
    let minimum_css_height = layout_height.max(((geometry_bottom + 59) / 60) as u32);
    let minimum = (f64::from(minimum_css_height) * f64::from(frame.raster_scale)).ceil() as u32;
    let row_bytes = frame.width as usize * 4;
    let Some(last_pixel) = frame.rgba.get(frame.rgba.len().saturating_sub(4)..) else {
        return frame.height;
    };
    // Layout supplies the content extent. Only remove uniform trailing canvas
    // rows so that painted overflow beyond the boxes is still visible.
    let mut height = frame.height;
    while height > minimum {
        let start = (height - 1) as usize * row_bytes;
        if !frame.rgba[start..start + row_bytes]
            .chunks_exact(4)
            .all(|pixel| pixel == last_pixel)
        {
            break;
        }
        height -= 1;
    }
    height
}

async fn set_work(
    backend: Backend,
    thread: ThreadId,
    status: ThreadWorkStatus,
) -> Result<String, String> {
    let snoozed_until =
        (status == ThreadWorkStatus::Snoozed).then(|| Utc::now().timestamp() + 24 * 60 * 60);
    backend
        .threads()
        .set_work_state(thread, status, snoozed_until)
        .await
        .map_err(|error| error.to_string())?;
    Ok(match status {
        ThreadWorkStatus::Active => "Conversation is active".into(),
        ThreadWorkStatus::Waiting => "Moved to Waiting".into(),
        ThreadWorkStatus::Snoozed => "Snoozed until tomorrow".into(),
        ThreadWorkStatus::Done => "Marked done".into(),
    })
}

async fn route_thread(
    backend: Backend,
    thread: ThreadId,
    route: WarmRoute,
) -> Result<String, String> {
    backend
        .threads()
        .set_route_override(thread, Some(route))
        .await
        .map_err(|error| error.to_string())?;
    Ok(match route {
        WarmRoute::Action => "Moved conversation to Action".into(),
        WarmRoute::Fyi => "Moved conversation to FYI".into(),
    })
}

async fn save_task(
    backend: Backend,
    message: MessageId,
    description: String,
) -> Result<MailTask, String> {
    backend
        .mail_tasks()
        .upsert(NewMailTask {
            message_id: message,
            description,
        })
        .await
        .map_err(|error| error.to_string())
}

async fn complete_task(
    backend: Backend,
    id: lizard_mail_backend::MailTaskId,
) -> Result<MailTask, String> {
    backend
        .mail_tasks()
        .set_status(id, MailTaskStatus::Done)
        .await
        .map_err(|error| error.to_string())
}

async fn load_tasks(backend: Backend) -> Result<Vec<MailTask>, String> {
    backend
        .mail_tasks()
        .list(Some(MailTaskStatus::Open), 500)
        .await
        .map_err(|error| error.to_string())
}

async fn delete_task(backend: Backend, id: MailTaskId) -> Result<(), String> {
    backend
        .mail_tasks()
        .remove(id)
        .await
        .map_err(|error| error.to_string())
}

async fn load_organization(backend: Backend) -> Result<OrganizationData, String> {
    let saved_searches = backend.saved_searches();
    let tags_api = backend.tags();
    let filter_rules = backend.filter_rules();
    let heuristics_api = backend.heuristics();
    let (searches, tags, filters, heuristics) = tokio::try_join!(
        saved_searches.list(),
        tags_api.list(None),
        filter_rules.list(),
        heuristics_api.list(),
    )
    .map_err(|error| error.to_string())?;
    Ok(OrganizationData {
        searches,
        tags,
        filters,
        heuristics,
    })
}

async fn save_saved_search(
    backend: Backend,
    editor: SavedSearchEditor,
) -> Result<SavedSearch, String> {
    let value = NewSavedSearch {
        name: editor.name,
        query: editor.query,
    };
    match editor.id {
        Some(id) => backend.saved_searches().update(id, value).await,
        None => backend.saved_searches().add(value).await,
    }
    .map_err(|error| error.to_string())
}

async fn delete_saved_search(backend: Backend, id: SavedSearchId) -> Result<(), String> {
    backend
        .saved_searches()
        .remove(id)
        .await
        .map_err(|error| error.to_string())
}

async fn run_saved_search(
    backend: Backend,
    queue: Queue,
    id: SavedSearchId,
) -> Result<(SavedSearch, PagedMessages), String> {
    let saved = backend
        .saved_searches()
        .get(id)
        .await
        .map_err(|error| error.to_string())?;
    let page =
        load_search_page(backend, queue, saved.query.clone(), None, MESSAGE_PAGE_SIZE).await?;
    Ok((saved, page))
}

async fn save_global_tag(
    backend: Backend,
    editor: (Option<TagId>, Option<AccountId>, String),
) -> Result<UserTag, String> {
    match editor {
        (Some(id), _, name) => backend.tags().rename(id, name).await,
        (None, Some(account_id), name) => backend.tags().add(NewUserTag { account_id, name }).await,
        _ => return Err("choose an account for the new tag".into()),
    }
    .map_err(|error| error.to_string())
}

async fn delete_global_tag(backend: Backend, id: TagId) -> Result<(), String> {
    backend
        .tags()
        .remove(id)
        .await
        .map_err(|error| error.to_string())
}

fn split_rule_parts(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
}

fn rule_assignment<'a>(part: &'a str, operator: &str) -> Option<(&'a str, &'a str)> {
    let (left, right) = part.split_once(operator)?;
    Some((left.trim(), right.trim()))
}

fn resolve_rule_account(value: &str, accounts: &[Account]) -> Result<AccountId, String> {
    if let Ok(id) = value.trim().parse::<AccountId>() {
        if accounts.iter().any(|account| account.id == id) {
            return Ok(id);
        }
    }
    accounts
        .iter()
        .find(|account| account.name.eq_ignore_ascii_case(value.trim()))
        .map(|account| account.id)
        .ok_or_else(|| format!("unknown account {value:?}"))
}

fn resolve_rule_folder(value: &str, folders: &[Folder]) -> Result<FolderId, String> {
    if let Ok(id) = value.trim().parse::<FolderId>() {
        if folders.iter().any(|folder| folder.id == id) {
            return Ok(id);
        }
    }
    let matches = folders
        .iter()
        .filter(|folder| folder.name.eq_ignore_ascii_case(value.trim()))
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [folder] => Ok(folder.id),
        [] => Err(format!("unknown folder {value:?}")),
        _ => Err(format!("folder name {value:?} is ambiguous; use its UUID")),
    }
}

fn parse_rule_bytes(value: &str) -> Result<u64, String> {
    let value = value.trim().to_ascii_lowercase();
    let (number, multiplier) = if let Some(number) = value.strip_suffix("gib") {
        (number, 1024_u64 * 1024 * 1024)
    } else if let Some(number) = value.strip_suffix("gb") {
        (number, 1_000_000_000)
    } else if let Some(number) = value.strip_suffix("mib") {
        (number, 1024_u64 * 1024)
    } else if let Some(number) = value.strip_suffix("mb") {
        (number, 1_000_000)
    } else if let Some(number) = value.strip_suffix("kib") {
        (number, 1024)
    } else if let Some(number) = value.strip_suffix("kb") {
        (number, 1_000)
    } else {
        (value.as_str(), 1)
    };
    number
        .trim()
        .parse::<u64>()
        .ok()
        .and_then(|number| number.checked_mul(multiplier))
        .ok_or_else(|| "invalid or oversized byte count".into())
}

fn parse_rule_bool(value: &str) -> Result<bool, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" => Ok(true),
        "false" | "no" | "0" => Ok(false),
        _ => Err("attachment must be true or false".into()),
    }
}

fn parse_search_bytes(value: &str) -> Result<u64, String> {
    let value = value.trim();
    let split = value
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(value.len());
    let amount = value[..split]
        .parse::<u64>()
        .map_err(|_| "invalid search byte count".to_owned())?;
    let multiplier = match value[split..].to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1024,
        "m" | "mb" => 1024 * 1024,
        "g" | "gb" => 1024 * 1024 * 1024,
        _ => return Err("search byte sizes use b, k/kb, m/mb, or g/gb".into()),
    };
    amount
        .checked_mul(multiplier)
        .filter(|value| *value <= i64::MAX as u64)
        .ok_or_else(|| "invalid or oversized search byte count".into())
}

fn looks_like_complete_address(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !value.chars().any(char::is_whitespace)
}

fn filter_conditions_from_search(
    source: &str,
    accounts: &[Account],
    folders: &[Folder],
) -> Result<(Vec<FilterCondition>, String), String> {
    fn collect(
        expression: QueryExpr,
        accounts: &[Account],
        folders: &[Folder],
        output: &mut Vec<FilterCondition>,
    ) -> Result<(), String> {
        match expression {
            QueryExpr::And(items) => {
                for item in items {
                    collect(item, accounts, folders, output)?;
                }
            }
            QueryExpr::Or(_) => return Err("OR searches need one rule for each branch".into()),
            QueryExpr::Not(_) => {
                return Err("negative searches are outside the finite filter vocabulary".into())
            }
            QueryExpr::Term(term) => {
                let value = term.value.trim();
                if value.is_empty() {
                    return Err("a search check has an empty value".into());
                }
                output.push(match term.field.as_deref() {
                    None => return Err("Plain terms search both the subject and body. Use subject: or body: to choose one field before creating a rule.".into()),
                    Some("body") => FilterCondition::BodyContains {
                        value: value.into(),
                    },
                    Some("subject") => FilterCondition::SubjectContains {
                        value: value.into(),
                    },
                    Some("from") if looks_like_complete_address(value) => {
                        FilterCondition::SenderAddressEquals {
                            value: value.into(),
                        }
                    }
                    Some("from") => return Err("from: is a contains search; use a complete email address before converting it".into()),
                    Some("list") => FilterCondition::ListIdEquals {
                        value: value.trim_matches(['<', '>']).to_ascii_lowercase(),
                    },
                    Some("has") if value.eq_ignore_ascii_case("attachment") => {
                        FilterCondition::HasAttachment { value: true }
                    }
                    Some("larger") => FilterCondition::SizeAtLeast {
                        bytes: parse_search_bytes(value)?
                            .checked_add(1)
                            .ok_or_else(|| "larger value is too large".to_owned())?,
                    },
                    Some("smaller") => FilterCondition::SizeAtMost {
                        bytes: parse_search_bytes(value)?
                            .checked_sub(1)
                            .ok_or_else(|| "smaller:0 can never match".to_owned())?,
                    },
                    Some("account") => FilterCondition::Account {
                        id: resolve_rule_account(value, accounts)?,
                    },
                    Some("in" | "label") => FilterCondition::DeliveryFolder {
                        id: resolve_rule_folder(value, folders)?,
                    },
                    Some(field) => return Err(format!("{field}: has no safe finite-filter equivalent")),
                });
            }
        }
        Ok(())
    }

    let expression = parse_query(source).map_err(|error| format!("invalid search: {error}"))?;
    let mut conditions = Vec::new();
    collect(expression, accounts, folders, &mut conditions)?;
    if conditions.is_empty() {
        return Err("the search contains no translatable checks".into());
    }
    Ok((
        conditions,
        "Converted from the current search. Every check must match before the actions run.".into(),
    ))
}

fn parse_filter_conditions(
    source: &str,
    accounts: &[Account],
    folders: &[Folder],
) -> Result<Vec<FilterCondition>, String> {
    let mut conditions = Vec::new();
    for part in split_rule_parts(source) {
        let invalid = || format!("unrecognized condition {part:?}; use the examples shown");
        let condition = if let Some((key, value)) = rule_assignment(part, "~") {
            if value.is_empty() {
                return Err(format!("{key} needs a value"));
            }
            match key.to_ascii_lowercase().as_str() {
                "subject" => FilterCondition::SubjectContains {
                    value: value.into(),
                },
                "body" => FilterCondition::BodyContains {
                    value: value.into(),
                },
                _ => return Err(invalid()),
            }
        } else if let Some((key, value)) = rule_assignment(part, "=") {
            if value.is_empty() {
                return Err(format!("{key} needs a value"));
            }
            match key.to_ascii_lowercase().as_str() {
                "from" | "sender" => FilterCondition::SenderAddressEquals {
                    value: value.into(),
                },
                "domain" => FilterCondition::SenderDomainEquals {
                    value: value.into(),
                },
                "list" | "list-id" => FilterCondition::ListIdEquals {
                    value: value.into(),
                },
                "attachment" => FilterCondition::HasAttachment {
                    value: parse_rule_bool(value)?,
                },
                "type" => FilterCondition::AttachmentDeclaredType {
                    value: value.into(),
                },
                "min" => FilterCondition::SizeAtLeast {
                    bytes: parse_rule_bytes(value)?,
                },
                "max" => FilterCondition::SizeAtMost {
                    bytes: parse_rule_bytes(value)?,
                },
                "to" => FilterCondition::DeliveredTo {
                    address: value.into(),
                },
                "account" => FilterCondition::Account {
                    id: resolve_rule_account(value, accounts)?,
                },
                "folder" => FilterCondition::DeliveryFolder {
                    id: resolve_rule_folder(value, folders)?,
                },
                _ => return Err(invalid()),
            }
        } else {
            return Err(invalid());
        };
        conditions.push(condition);
    }
    Ok(conditions)
}

fn parse_filter_actions(source: &str, folders: &[Folder]) -> Result<Vec<FilterAction>, String> {
    let mut actions = Vec::new();
    for part in split_rule_parts(source) {
        if part.eq_ignore_ascii_case("stop") {
            actions.push(FilterAction::Stop);
            continue;
        }
        let (key, value) =
            rule_assignment(part, "=").ok_or_else(|| format!("unrecognized action {part:?}"))?;
        actions.push(match key.to_ascii_lowercase().as_str() {
            "add" => FilterAction::AddToLocalFolder {
                folder_id: resolve_rule_folder(value, folders)?,
            },
            "remove" => FilterAction::RemoveFromLocalFolder {
                folder_id: resolve_rule_folder(value, folders)?,
            },
            "move" => FilterAction::MoveToLocalFolder {
                folder_id: resolve_rule_folder(value, folders)?,
            },
            "move-remote" => {
                let (source, destination) = value
                    .split_once("->")
                    .ok_or_else(|| "move-remote requires source -> destination".to_owned())?;
                FilterAction::MoveToRemoteFolder {
                    source_folder_id: resolve_rule_folder(source.trim(), folders)?,
                    destination_folder_id: resolve_rule_folder(destination.trim(), folders)?,
                }
            }
            "trash" => FilterAction::TrashRemote {
                source_folder_id: resolve_rule_folder(value, folders)?,
            },
            "delete" => FilterAction::DeleteRemote {
                source_folder_id: resolve_rule_folder(value, folders)?,
            },
            _ => return Err(format!("unrecognized action {part:?}")),
        });
    }
    if actions.is_empty() {
        return Err("add at least one action".into());
    }
    Ok(actions)
}

fn folder_rule_name(id: FolderId, folders: &[Folder]) -> String {
    folders
        .iter()
        .find(|folder| folder.id == id)
        .map(|folder| folder.name.clone())
        .unwrap_or_else(|| id.to_string())
}

fn format_filter_conditions(conditions: &[FilterCondition]) -> String {
    conditions
        .iter()
        .map(|condition| match condition {
            FilterCondition::SenderAddressEquals { value } => format!("from={value}"),
            FilterCondition::SenderDomainEquals { value } => format!("domain={value}"),
            FilterCondition::ListIdEquals { value } => format!("list-id={value}"),
            FilterCondition::SubjectContains { value } => format!("subject~{value}"),
            FilterCondition::BodyContains { value } => format!("body~{value}"),
            FilterCondition::HasAttachment { value } => format!("attachment={value}"),
            FilterCondition::AttachmentDeclaredType { value } => format!("type={value}"),
            FilterCondition::SizeAtLeast { bytes } => format!("min={bytes}"),
            FilterCondition::SizeAtMost { bytes } => format!("max={bytes}"),
            FilterCondition::DeliveredTo { address } => format!("to={address}"),
            FilterCondition::Account { id } => format!("account={id}"),
            FilterCondition::DeliveryFolder { id } => format!("folder={id}"),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn format_filter_actions(actions: &[FilterAction], folders: &[Folder]) -> String {
    actions
        .iter()
        .map(|action| match action {
            FilterAction::AddToLocalFolder { folder_id } => {
                format!("add={}", folder_rule_name(*folder_id, folders))
            }
            FilterAction::RemoveFromLocalFolder { folder_id } => {
                format!("remove={}", folder_rule_name(*folder_id, folders))
            }
            FilterAction::MoveToLocalFolder { folder_id } => {
                format!("move={}", folder_rule_name(*folder_id, folders))
            }
            FilterAction::MoveToRemoteFolder {
                source_folder_id,
                destination_folder_id,
            } => format!(
                "move-remote={}->{}",
                folder_rule_name(*source_folder_id, folders),
                folder_rule_name(*destination_folder_id, folders)
            ),
            FilterAction::TrashRemote { source_folder_id } => {
                format!("trash={}", folder_rule_name(*source_folder_id, folders))
            }
            FilterAction::DeleteRemote { source_folder_id } => {
                format!("delete={}", folder_rule_name(*source_folder_id, folders))
            }
            FilterAction::Stop => "stop".into(),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn filter_input(
    editor: &FilterEditor,
    accounts: &[Account],
    folders: &[Folder],
) -> Result<NewFilterRule, String> {
    let priority = editor
        .priority
        .trim()
        .parse::<i32>()
        .map_err(|_| "priority must be a whole number".to_owned())?;
    Ok(NewFilterRule {
        name: editor.name.trim().to_owned(),
        priority,
        enabled: editor.enabled,
        conditions: parse_filter_conditions(&editor.conditions, accounts, folders)?,
        actions: parse_filter_actions(&editor.actions, folders)?,
    })
}

fn filter_preview_token(rule: &NewFilterRule) -> String {
    format!("{rule:?}")
}

async fn preview_filter(
    backend: Backend,
    rule: NewFilterRule,
) -> Result<FilterRulePreview, String> {
    backend
        .filter_rules()
        .preview(&rule)
        .await
        .map_err(|error| error.to_string())
}

async fn save_filter(
    backend: Backend,
    id: Option<FilterRuleId>,
    rule: NewFilterRule,
) -> Result<FilterRule, String> {
    match id {
        Some(id) => backend.filter_rules().update(id, rule).await,
        None => backend.filter_rules().add(rule).await,
    }
    .map_err(|error| error.to_string())
}

async fn replay_filter(backend: Backend, id: FilterRuleId) -> Result<FilterRuleReplay, String> {
    backend
        .filter_rules()
        .replay(id)
        .await
        .map_err(|error| error.to_string())
}

async fn load_latest_filter_application(
    backend: Backend,
    id: FilterRuleId,
) -> Result<Option<FilterRuleApplication>, String> {
    backend
        .filter_rules()
        .latest_active_application(id)
        .await
        .map_err(|error| error.to_string())
}

async fn undo_filter(
    backend: Backend,
    id: FilterRuleId,
    revision: u32,
    message_id: MessageId,
) -> Result<String, String> {
    let result = backend
        .filter_rules()
        .undo(id, revision, message_id)
        .await
        .map_err(|error| error.to_string())?;
    Ok(format!(
        "Undid the rule application · {} local folders restored · {} queued server reversals",
        result.restored_local_folders.len(),
        result.queued_inverse_mutations.len()
    ))
}

async fn delete_filter(backend: Backend, id: FilterRuleId) -> Result<(), String> {
    backend
        .filter_rules()
        .remove(id)
        .await
        .map_err(|error| error.to_string())
}

fn heuristic_input(editor: &HeuristicEditor) -> NewHeuristic {
    NewHeuristic {
        name: editor.name.trim().to_owned(),
        source: editor.source.text().trim_end().to_owned(),
        source_kind: HeuristicSourceKind::User,
        enabled: editor.enabled,
    }
}

async fn preview_heuristic(
    backend: Backend,
    value: NewHeuristic,
) -> Result<HeuristicPreview, String> {
    backend
        .heuristics()
        .preview(&value, &[])
        .await
        .map_err(|error| error.to_string())
}

async fn save_heuristic(
    backend: Backend,
    id: Option<HeuristicId>,
    value: NewHeuristic,
) -> Result<Heuristic, String> {
    match id {
        Some(id) => backend.heuristics().update(id, value).await,
        None => backend.heuristics().add(value).await,
    }
    .map_err(|error| error.to_string())
}

async fn reevaluate_heuristics(backend: Backend) -> Result<String, String> {
    let result = backend
        .heuristics()
        .reevaluate_stale(10_000)
        .await
        .map_err(|error| error.to_string())?;
    Ok(format!(
        "Re-evaluated {} message(s); {} remain stale",
        result.evaluated_messages, result.remaining_stale_messages
    ))
}

async fn delete_heuristic(backend: Backend, id: HeuristicId) -> Result<(), String> {
    backend
        .heuristics()
        .remove(id)
        .await
        .map_err(|error| error.to_string())
}

async fn load_calendars(
    backend: Backend,
) -> Result<(Vec<CalendarAccount>, Vec<CalendarCollection>), String> {
    let accounts = backend.calendar_accounts();
    let calendars = backend.calendars();
    tokio::try_join!(accounts.list(), calendars.list(None)).map_err(|error| error.to_string())
}

async fn save_calendar_account(
    backend: Backend,
    mut editor: CalendarAccountEditor,
) -> Result<CalendarAccount, String> {
    if editor.name.trim().is_empty()
        || editor.base_url.trim().is_empty()
        || editor.username.trim().is_empty()
    {
        return Err("name, HTTPS CalDAV URL, and username are required".into());
    }
    let has_new_credential = !editor.secret.is_empty();
    if let Some(id) = editor.id {
        let credential_ref = editor
            .original_credential_ref
            .clone()
            .ok_or_else(|| "calendar account is missing its credential reference".to_owned())?;
        let mut account = backend
            .calendar_accounts()
            .update(
                id,
                NewCalendarAccount {
                    name: editor.name.trim().into(),
                    base_url: editor.base_url.trim().into(),
                    username: editor.username.trim().into(),
                    credential_ref,
                },
            )
            .await
            .map_err(|error| error.to_string())?;
        if has_new_credential {
            let secret = std::mem::take(&mut *editor.secret);
            account = backend
                .calendar_accounts()
                .set_credential(id, editor.authentication.credential(secret))
                .await
                .map_err(|error| error.to_string())?;
        }
        Ok(account)
    } else {
        if !has_new_credential {
            return Err(format!("enter the {}", editor.authentication.label()));
        }
        let secret = std::mem::take(&mut *editor.secret);
        backend
            .calendar_accounts()
            .add_with_credential(
                editor.name.trim(),
                editor.base_url.trim(),
                editor.username.trim(),
                editor.authentication.credential(secret),
            )
            .await
            .map_err(|error| error.to_string())
    }
}

async fn delete_calendar_account(backend: Backend, id: CalendarAccountId) -> Result<(), String> {
    backend
        .calendar_accounts()
        .remove(id)
        .await
        .map_err(|error| error.to_string())
}

async fn discover_calendars(
    backend: Backend,
    id: CalendarAccountId,
    config: CalDavEngineConfig,
    in_process_test_adapter: bool,
) -> Result<String, String> {
    let report = if in_process_test_adapter {
        backend
            .managed_caldav_engine_in_process(config)
            .map_err(|error| error.to_string())?
            .discover(id)
            .await
    } else {
        backend
            .managed_caldav_engine(config)
            .map_err(|error| error.to_string())?
            .discover(id)
            .await
    }
    .map_err(|error| error.to_string())?;
    Ok(format!(
        "Discovered {} calendar(s); removed {} stale collection(s)",
        report.calendars.len(),
        report.removed_calendar_ids.len()
    ))
}

async fn load_calendar_events(
    backend: Backend,
    id: CalendarId,
    cursor: Option<String>,
) -> Result<(Vec<CalendarEvent>, Option<String>), String> {
    let page = backend
        .calendars()
        .list_events(CalendarEventFilter {
            calendar_id: id,
            page_size: MESSAGE_PAGE_SIZE,
            cursor,
        })
        .await
        .map_err(|error| error.to_string())?;
    Ok((page.items, page.next_cursor))
}

async fn sync_calendar(
    backend: Backend,
    id: CalendarId,
    config: CalDavEngineConfig,
    in_process_test_adapter: bool,
) -> Result<String, String> {
    let report = if in_process_test_adapter {
        backend
            .managed_caldav_engine_in_process(config)
            .map_err(|error| error.to_string())?
            .sync_calendar(id)
            .await
    } else {
        backend
            .managed_caldav_engine(config)
            .map_err(|error| error.to_string())?
            .sync_calendar(id)
            .await
    }
    .map_err(|error| error.to_string())?;
    Ok(format!(
        "Calendar synchronized · {} new · {} updated · {} removed",
        report.created, report.updated, report.deleted
    ))
}

async fn draft_calendar_event(
    backend: Backend,
    message_id: MessageId,
) -> Result<CalendarEventDraft, String> {
    backend
        .calendars()
        .draft_from_message(message_id)
        .await
        .map_err(|error| error.to_string())
}

fn format_calendar_moment(moment: &CalendarMoment) -> String {
    match moment {
        CalendarMoment::Date { value } => value.format("%Y-%m-%d").to_string(),
        CalendarMoment::Utc { value } => value.to_rfc3339(),
        CalendarMoment::Local { value, timezone } => {
            format!("{} [{timezone}]", value.format("%Y-%m-%d %H:%M"))
        }
        CalendarMoment::Floating { value } => value.format("%Y-%m-%d %H:%M").to_string(),
    }
}

fn parse_calendar_moment(value: &str) -> Result<Option<CalendarMoment>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if let Ok(value) = NaiveDate::parse_from_str(value, "%Y-%m-%d") {
        return Ok(Some(CalendarMoment::Date { value }));
    }
    if let Ok(value) = DateTime::parse_from_rfc3339(value) {
        return Ok(Some(CalendarMoment::Utc {
            value: value.with_timezone(&Utc),
        }));
    }
    if let Ok(value) = NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M") {
        return Ok(Some(CalendarMoment::Floating { value }));
    }
    Err("use YYYY-MM-DD, YYYY-MM-DD HH:MM, or an RFC 3339 timestamp".into())
}

fn blank_calendar_event(calendar_id: CalendarId) -> CalendarEventEditor {
    CalendarEventEditor {
        id: None,
        calendar_id,
        uid: None,
        summary: String::new(),
        description: String::new(),
        location: String::new(),
        starts_at: String::new(),
        ends_at: String::new(),
        attendees: String::new(),
        status: "CONFIRMED".into(),
        source_message_id: None,
    }
}

fn calendar_editor_from_draft(
    calendar_id: CalendarId,
    draft: CalendarEventDraft,
) -> CalendarEventEditor {
    CalendarEventEditor {
        id: None,
        calendar_id,
        uid: draft.uid,
        summary: draft.summary,
        description: draft.description.unwrap_or_default(),
        location: draft.location.unwrap_or_default(),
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
        attendees: draft
            .attendees
            .into_iter()
            .map(|attendee| attendee.address)
            .collect::<Vec<_>>()
            .join(", "),
        status: draft.status.unwrap_or_else(|| "CONFIRMED".into()),
        source_message_id: draft.source_message_id,
    }
}

fn calendar_editor_from_event(event: &CalendarEvent) -> CalendarEventEditor {
    CalendarEventEditor {
        id: Some(event.id),
        calendar_id: event.calendar_id,
        uid: Some(event.uid.clone()),
        summary: event.summary.clone().unwrap_or_default(),
        description: event.description.clone().unwrap_or_default(),
        location: event.location.clone().unwrap_or_default(),
        starts_at: event
            .starts_at
            .as_ref()
            .map(format_calendar_moment)
            .unwrap_or_default(),
        ends_at: event
            .ends_at
            .as_ref()
            .map(format_calendar_moment)
            .unwrap_or_default(),
        attendees: event
            .attendees
            .iter()
            .map(|attendee| attendee.address.clone())
            .collect::<Vec<_>>()
            .join(", "),
        status: event.status.clone().unwrap_or_else(|| "CONFIRMED".into()),
        source_message_id: event.source_message_id,
    }
}

fn calendar_draft_from_editor(editor: &CalendarEventEditor) -> Result<CalendarEventDraft, String> {
    if editor.summary.trim().is_empty() {
        return Err("event summary is required".into());
    }
    let attendees = editor
        .attendees
        .split([',', ';'])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|address| CalendarAttendee {
            address: address.to_owned(),
            display_name: None,
            role: None,
            participation_status: None,
            rsvp: None,
        })
        .collect();
    Ok(CalendarEventDraft {
        uid: editor.uid.clone(),
        summary: editor.summary.trim().into(),
        description: (!editor.description.trim().is_empty())
            .then(|| editor.description.trim().into()),
        location: (!editor.location.trim().is_empty()).then(|| editor.location.trim().into()),
        starts_at: parse_calendar_moment(&editor.starts_at)?,
        ends_at: parse_calendar_moment(&editor.ends_at)?,
        attendees,
        status: (!editor.status.trim().is_empty()).then(|| editor.status.trim().into()),
        source_message_id: editor.source_message_id,
    })
}

async fn save_calendar_event(
    backend: Backend,
    editor: CalendarEventEditor,
    config: CalDavEngineConfig,
    in_process_test_adapter: bool,
) -> Result<CalendarEvent, String> {
    let draft = calendar_draft_from_editor(&editor)?;
    if in_process_test_adapter {
        let engine = backend
            .managed_caldav_engine_in_process(config)
            .map_err(|error| error.to_string())?;
        match editor.id {
            Some(id) => engine.update_event(id, draft).await,
            None => engine.create_event(editor.calendar_id, draft).await,
        }
    } else {
        let engine = backend
            .managed_caldav_engine(config)
            .map_err(|error| error.to_string())?;
        match editor.id {
            Some(id) => engine.update_event(id, draft).await,
            None => engine.create_event(editor.calendar_id, draft).await,
        }
    }
    .map_err(|error| error.to_string())
}

async fn delete_calendar_event(
    backend: Backend,
    id: CalendarEventId,
    config: CalDavEngineConfig,
    in_process_test_adapter: bool,
) -> Result<(), String> {
    if in_process_test_adapter {
        backend
            .managed_caldav_engine_in_process(config)
            .map_err(|error| error.to_string())?
            .delete_event(id)
            .await
    } else {
        backend
            .managed_caldav_engine(config)
            .map_err(|error| error.to_string())?
            .delete_event(id)
            .await
    }
    .map_err(|error| error.to_string())
}

async fn load_openpgp(backend: Backend, accounts: Vec<Account>) -> Result<OpenPgpData, String> {
    let search = backend
        .openpgp()
        .search_status()
        .await
        .map_err(|error| error.to_string())?;
    let mut providers = HashMap::new();
    for account in accounts {
        providers.insert(
            account.id,
            backend
                .openpgp()
                .providers(account.id)
                .await
                .map_err(|error| error.to_string())?,
        );
    }
    Ok(OpenPgpData { search, providers })
}

async fn set_openpgp_search(
    backend: Backend,
    enabled: bool,
) -> Result<OpenPgpSearchStatus, String> {
    backend
        .openpgp()
        .set_encrypted_search(enabled)
        .await
        .map_err(|error| error.to_string())
}

async fn register_openpgp_provider(
    backend: Backend,
    account_id: AccountId,
    mut editor: OpenPgpEditor,
) -> Result<String, String> {
    let home =
        (!editor.gnu_pg_home.trim().is_empty()).then(|| PathBuf::from(editor.gnu_pg_home.trim()));
    let provider = match editor.mode {
        OpenPgpEditorMode::GenerateSoftware => {
            backend
                .openpgp()
                .generate_software_key_with_profile(
                    account_id,
                    editor.user_id.trim(),
                    editor.signing_profile,
                )
                .await
        }
        OpenPgpEditorMode::ImportSoftware => {
            let path = PathBuf::from(editor.key_path.trim());
            let metadata = tokio::fs::metadata(&path)
                .await
                .map_err(|error| format!("could not inspect {}: {error}", path.display()))?;
            if !metadata.is_file() {
                return Err(format!("{} is not a regular file", path.display()));
            }
            if metadata.len() > OPENPGP_IMPORT_MAX_BYTES {
                return Err(format!(
                    "secret-key file is larger than the {} import limit",
                    human_bytes(OPENPGP_IMPORT_MAX_BYTES)
                ));
            }
            let bytes = tokio::fs::read(&path)
                .await
                .map_err(|error| format!("could not read {}: {error}", path.display()))?;
            backend
                .openpgp()
                .import_software_secret_key(
                    account_id,
                    bytes,
                    lizard_mail_backend::SecretValue::new(std::mem::take(&mut *editor.passphrase)),
                )
                .await
        }
        OpenPgpEditorMode::RegisterGnuPg => {
            backend
                .openpgp()
                .register_gnupg_key(account_id, editor.fingerprint.trim(), home)
                .await
        }
        OpenPgpEditorMode::RegisterYubiKey => {
            backend
                .openpgp()
                .register_yubikey(
                    account_id,
                    editor.fingerprint.trim(),
                    editor.card_serial.trim(),
                    home,
                )
                .await
        }
    }
    .map_err(|error| error.to_string())?;
    Ok(format!(
        "Configured {:?} provider {}",
        provider.kind, provider.fingerprint
    ))
}

async fn set_default_openpgp_provider(
    backend: Backend,
    account_id: AccountId,
    fingerprint: String,
) -> Result<String, String> {
    backend
        .openpgp()
        .set_default_provider(account_id, &fingerprint)
        .await
        .map_err(|error| error.to_string())?;
    Ok(format!("{fingerprint} is now the default key"))
}

async fn remove_openpgp_provider(
    backend: Backend,
    account_id: AccountId,
    fingerprint: String,
) -> Result<String, String> {
    backend
        .openpgp()
        .remove_provider(account_id, &fingerprint)
        .await
        .map_err(|error| error.to_string())?;
    Ok(format!("Removed key provider {fingerprint}"))
}

async fn load_storage(backend: Backend, accounts: Vec<Account>) -> Result<StorageData, String> {
    let usage = backend
        .storage()
        .usage()
        .await
        .map_err(|error| error.to_string())?;
    let mut settings = Vec::new();
    let storage = backend.storage();
    let lifecycle = backend.data_lifecycle();
    for account in accounts {
        let (quota, policy) = tokio::try_join!(
            storage.account_quota(account.id),
            lifecycle.body_policy(account.id),
        )
        .map_err(|error| error.to_string())?;
        settings.push(StorageAccountSettings {
            account_id: account.id,
            quota: quota.max_bytes.map(human_bytes).unwrap_or_default(),
            offline: policy.offline,
            retention: policy.retention,
            retain_starred: policy.retain_starred,
        });
    }
    Ok(StorageData {
        usage,
        accounts: settings,
    })
}

fn parse_optional_bytes(value: &str) -> Result<Option<u64>, String> {
    let value = value.trim();
    if value.is_empty() {
        Ok(None)
    } else {
        parse_rule_bytes(value).map(Some)
    }
}

async fn save_storage_account(
    backend: Backend,
    settings: StorageAccountSettings,
) -> Result<String, String> {
    let remote = backend.is_remote();
    if !remote {
        let quota = parse_optional_bytes(&settings.quota)?;
        backend
            .storage()
            .set_account_quota(settings.account_id, quota)
            .await
            .map_err(|error| error.to_string())?;
    }
    backend
        .data_lifecycle()
        .set_body_policy(AccountBodyPolicy {
            account_id: settings.account_id,
            offline: settings.offline,
            retention: settings.retention,
            retain_starred: settings.retain_starred,
            updated_at: 0,
        })
        .await
        .map_err(|error| error.to_string())?;
    Ok(if remote {
        "Offline policy saved"
    } else {
        "Storage quota and offline policy saved"
    }
    .into())
}

async fn run_retention(backend: Backend, account_id: AccountId) -> Result<String, String> {
    let report = backend
        .data_lifecycle()
        .apply_retention(account_id, 10_000)
        .await
        .map_err(|error| error.to_string())?;
    Ok(format!(
        "Retention examined {} message(s), evicted {}, and reclaimed {}",
        report.examined,
        report.evicted.len(),
        human_bytes(report.reclaimed_bytes)
    ))
}

async fn run_storage_audit(backend: Backend, full: bool) -> Result<IntegrityAuditReport, String> {
    backend
        .storage()
        .audit(IntegrityAuditOptions {
            verify_blob_hashes: full,
            report_orphan_blobs: true,
            max_issues: 10_000,
        })
        .await
        .map_err(|error| error.to_string())
}

async fn run_storage_transfer(
    backend: Backend,
    editor: StorageTransferEditor,
) -> Result<String, String> {
    match editor.kind {
        StorageTransferKind::ExportMail => {
            let report = backend
                .data_lifecycle()
                .export_mail(
                    MailSelection::All,
                    editor.format,
                    PathBuf::from(editor.destination),
                    MailTransferLimits::default(),
                )
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!(
                "Exported {} messages ({})",
                report.messages,
                human_bytes(report.raw_bytes)
            ))
        }
        StorageTransferKind::ImportMail => {
            let report = backend
                .data_lifecycle()
                .import_mail(
                    PathBuf::from(editor.source),
                    editor.format,
                    None,
                    MailTransferLimits::default(),
                )
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!(
                "Imported {} messages ({})",
                report.messages.len(),
                human_bytes(report.raw_bytes)
            ))
        }
        StorageTransferKind::BackupProfile => {
            let report = backend
                .data_lifecycle()
                .backup_profile(PathBuf::from(editor.destination))
                .await
                .map_err(|error| error.to_string())?;
            Ok(format!(
                "Profile backup created at {} ({} files)",
                report.destination.display(),
                report.files
            ))
        }
        StorageTransferKind::RestoreProfile => {
            let report: ProfileRestoreReport = restore_profile_backup(
                PathBuf::from(editor.source),
                PathBuf::from(editor.destination),
            )
            .await
            .map_err(|error| error.to_string())?;
            Ok(format!(
                "Restored profile to {} ({} files)",
                report.destination.display(),
                report.files
            ))
        }
    }
}

fn save_preferences_task(app: &App) -> Task<UiMessage> {
    let Some(backend) = app.backend.clone() else {
        return Task::none();
    };
    let appearance = app.appearance.preference_value().to_owned();
    let compact_rows = app.compact_rows;
    let desktop_notifications = app.notifications.enabled;
    let allow_executable_attachments = app.allow_executable_attachments;
    let external_editor = app.external_editor.clone();
    Task::perform(
        async move {
            let preferences = backend.preferences();
            preferences
                .set("gui.appearance", &appearance)
                .await
                .map_err(|error| error.to_string())?;
            preferences
                .set("gui.compact_rows", &compact_rows)
                .await
                .map_err(|error| error.to_string())?;
            preferences
                .set("gui.desktop_notifications", &desktop_notifications)
                .await
                .map_err(|error| error.to_string())?;
            preferences
                .set(
                    ALLOW_EXECUTABLE_ATTACHMENTS_PREFERENCE,
                    &allow_executable_attachments,
                )
                .await
                .map_err(|error| error.to_string())?;
            preferences
                .set("gui.external_editor", &external_editor)
                .await
                .map_err(|error| error.to_string())?;
            Ok(())
        },
        UiMessage::PreferencesSaved,
    )
}

fn email_document(message: &Message) -> String {
    let body = message
        .body_html
        .clone()
        .unwrap_or_else(|| plain_email_document(message));
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><style>
html,body{{margin:0;padding:0;background:#f7f4ec;color:#20242b}}
body{{padding:28px;font:16px/1.55 system-ui,sans-serif;overflow-wrap:break-word}}
img{{max-width:100%;height:auto}} table{{max-width:100%;border-collapse:collapse}}
a{{color:#1459a6;text-decoration:underline;overflow-wrap:break-word;word-break:normal}} pre{{white-space:pre-wrap;font:15px/1.55 monospace}}
blockquote{{border-left:3px solid #c9c2b4;margin-left:0;padding-left:16px;color:#555}}
</style></head><body>{body}</body></html>"#
    )
}

fn plain_email_document(message: &Message) -> String {
    use linkify::{LinkFinder, LinkKind};

    let known = message
        .links
        .iter()
        .map(|link| link.destination.as_str())
        .collect::<HashSet<_>>();
    let mut finder = LinkFinder::new();
    finder.kinds(&[LinkKind::Url]);
    let mut output = String::from("<pre>");
    for span in finder.spans(&message.body_text) {
        let escaped = escape_html(span.as_str());
        if span.kind().is_some() && known.contains(span.as_str()) {
            output.push_str(&format!(r#"<a href="{escaped}">{escaped}</a>"#));
        } else {
            output.push_str(&escaped);
        }
    }
    output.push_str("</pre>");
    output
}

fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn profile_from_args() -> PathBuf {
    let mut arguments = env::args_os().skip(1);
    while let Some(argument) = arguments.next() {
        if argument == "--profile" {
            if let Some(path) = arguments.next() {
                return PathBuf::from(path);
            }
        } else if !argument.to_string_lossy().starts_with('-') {
            return PathBuf::from(argument);
        }
    }
    default_profile_dir()
}

fn default_profile_dir() -> PathBuf {
    // Retain the established profile paths so Parr Mail upgrades open
    // existing mail, contacts, credentials, and device pairings.
    #[cfg(target_os = "windows")]
    if let Some(base) = env::var_os("LOCALAPPDATA") {
        return PathBuf::from(base).join("Lizard Mail");
    }
    #[cfg(target_os = "macos")]
    if let Some(home) = env::var_os("HOME") {
        return PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("Lizard Mail");
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    if let Some(base) = env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(base).join("lizard-mail");
    }
    env::var_os("HOME").map_or_else(
        || PathBuf::from(".lizard-mail"),
        |home| PathBuf::from(home).join(".local/share/lizard-mail"),
    )
}

fn format_time(timestamp: i64) -> String {
    Local
        .timestamp_opt(timestamp, 0)
        .single()
        .map(|value| value.format("%b %-d").to_string())
        .unwrap_or_else(|| "unknown".into())
}

fn format_full_time(timestamp: i64) -> String {
    format_local_datetime(timestamp, "%a, %b %-d · %-I:%M %p")
}

fn format_local_datetime(timestamp: i64, pattern: &str) -> String {
    Local
        .timestamp_opt(timestamp, 0)
        .single()
        .map(|value| value.format(pattern).to_string())
        .unwrap_or_else(|| "unknown time".into())
}

fn parse_port(value: &str, protocol: &str) -> Result<u16, String> {
    value
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| format!("{protocol} port must be a number from 1 through 65535"))
}

fn parse_recipient_list(value: &str) -> Result<Vec<String>, String> {
    let mut recipients = Vec::new();
    for raw in value.split([',', ';']) {
        let address = raw.trim();
        if address.is_empty() {
            continue;
        }
        if address.len() > 320 || address.chars().any(char::is_control) || !address.contains('@') {
            return Err(format!("Invalid recipient address: {address:?}"));
        }
        let identity = lizard_mail_backend::mailbox_identity(address);
        if !recipients
            .iter()
            .any(|existing: &String| lizard_mail_backend::mailbox_identity(existing) == identity)
        {
            recipients.push(address.to_owned());
        }
    }
    Ok(recipients)
}

fn parse_trusted_authserv_ids(value: &str) -> Result<Vec<String>, String> {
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

const fn imap_security_label(value: ImapSecurity) -> &'static str {
    match value {
        ImapSecurity::ImplicitTls => "TLS",
        ImapSecurity::StartTls => "STARTTLS",
    }
}

const fn smtp_security_label(value: SmtpSecurity) -> &'static str {
    match value {
        SmtpSecurity::ImplicitTls => "TLS",
        SmtpSecurity::StartTls => "STARTTLS",
    }
}

fn sync_state_label(state: &ImapAccountSyncState) -> String {
    match state.status {
        ImapAccountSyncStatus::Idle if state.last_success_at.is_none() => {
            "Not synchronized yet".into()
        }
        ImapAccountSyncStatus::Idle => "Idle".into(),
        ImapAccountSyncStatus::Connecting => "Connecting securely…".into(),
        ImapAccountSyncStatus::Authenticating => "Authenticating…".into(),
        ImapAccountSyncStatus::Discovering => "Discovering mailboxes…".into(),
        ImapAccountSyncStatus::Synchronizing => "Synchronizing newest headers first…".into(),
        ImapAccountSyncStatus::Hydrating => "Downloading and verifying local copies…".into(),
        ImapAccountSyncStatus::Waiting => "Waiting for server changes".into(),
        ImapAccountSyncStatus::Backoff => "Waiting before retry".into(),
        ImapAccountSyncStatus::Error => state.last_error.as_ref().map_or_else(
            || "Synchronization error".into(),
            |error| format!("Error · {}", shorten(error, 90)),
        ),
        ImapAccountSyncStatus::Stopped => "Stopped".into(),
    }
}

fn account_sync_label(app: &App, id: AccountId) -> String {
    let state = app.account_states.get(&id);
    if app.syncing_accounts.contains(&id) {
        return state
            .filter(|state| {
                matches!(
                    state.status,
                    ImapAccountSyncStatus::Connecting
                        | ImapAccountSyncStatus::Authenticating
                        | ImapAccountSyncStatus::Discovering
                        | ImapAccountSyncStatus::Synchronizing
                        | ImapAccountSyncStatus::Hydrating
                )
            })
            .map_or_else(|| "Starting synchronization…".into(), sync_state_label);
    }
    if app.sync_queue.contains(&id) {
        return "Synchronization queued".into();
    }
    if let Some(error) = app.account_sync_errors.get(&id) {
        return format!("Synchronization failed · {}", shorten(error, 200));
    }
    state.map_or_else(|| "Not synchronized yet".into(), sync_state_label)
}

fn pending_submission_count(values: &[Submission]) -> usize {
    values
        .iter()
        .filter(|submission| submission.status != SubmissionStatus::Sent)
        .count()
}

fn human_bytes(value: u64) -> String {
    if value >= 1024 * 1024 {
        format!("{:.1} MiB", value as f64 / (1024.0 * 1024.0))
    } else if value >= 1024 {
        format!("{:.1} KiB", value as f64 / 1024.0)
    } else {
        format!("{value} B")
    }
}

fn media_type_for_path(path: &std::path::Path) -> &'static str {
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

fn shorten(value: &str, maximum: usize) -> String {
    if value.chars().count() <= maximum {
        return value.to_owned();
    }
    value
        .chars()
        .take(maximum.saturating_sub(1))
        .chain(std::iter::once('…'))
        .collect()
}

fn shorten_subject(subject: &str, maximum: usize) -> String {
    let mut clusters = subject.grapheme_indices(true);
    if let Some((end, _)) = clusters.nth(maximum.saturating_sub(1)) {
        if maximum == 0 || clusters.next().is_some() {
            return format!("{}…", &subject[..end]);
        }
    }
    subject.to_owned()
}

fn subject_text<'a>(
    subject: impl iced::advanced::text::IntoFragment<'a>,
) -> iced::widget::Text<'a> {
    let subject = subject.into_fragment();
    let shaping = if subject.is_ascii() {
        text::Shaping::Basic
    } else {
        text::Shaping::Advanced
    };
    text(subject).shaping(shaping)
}

fn compact_path(path: &std::path::Path) -> String {
    shorten(&path.display().to_string(), 48)
}

const fn inbox_accent(class: InboxClass) -> Color {
    match class {
        InboxClass::Warm => ACTION,
        InboxClass::Cold => COLD,
        InboxClass::Spam => SPAM,
    }
}

fn empty_state<'a>(title: &'a str, copy: &'a str) -> Element<'a, UiMessage> {
    container(
        column![
            text(title).size(17).color(Color::WHITE),
            text(copy).size(12).color(MUTED)
        ]
        .spacing(7)
        .align_x(alignment::Horizontal::Center),
    )
    .center_x(Length::Fill)
    .center_y(Length::Fill)
    .into()
}

fn count_badge(count: u64, accent: Color) -> Element<'static, UiMessage> {
    container(text(count.to_string()).size(10).color(Color::WHITE))
        .padding([3, 7])
        .style(panel(accent, accent))
        .into()
}

fn reader_action(
    label: &'static str,
    explanation: &'static str,
    accent: Color,
    message: impl Into<Option<UiMessage>>,
) -> Element<'static, UiMessage> {
    delayed_tooltip::help(
        button(
            text(label)
                .size(12)
                .font(reader_control_font())
                .wrapping(text::Wrapping::None),
        )
        .padding([8, 10])
        .style(reader_control_button(accent))
        .on_press_maybe(message.into()),
        explanation,
    )
}

const fn reader_control_font() -> Font {
    Font {
        weight: font::Weight::Semibold,
        ..Font::DEFAULT
    }
}

fn reader_control_button(accent: Color) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let active = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let disabled = status == button::Status::Disabled;
        button::Style {
            background: Some(Background::Color(Color::from_rgba(
                accent.r,
                accent.g,
                accent.b,
                if disabled {
                    0.04
                } else if active {
                    0.22
                } else {
                    0.10
                },
            ))),
            // Reader controls sit on a light paper surface. The general nav
            // style is intentionally light-on-dark and was nearly invisible
            // here, especially for orange and green accents.
            text_color: if disabled { MUTED } else { INK },
            border: Border {
                color: accent,
                width: if active { 1.5 } else { 1.0 },
                radius: border::Radius::from(6.0),
            },
            shadow: Shadow::default(),
        }
    }
}

fn help_tooltip<'a>(
    control: impl Into<Element<'a, UiMessage>>,
    explanation: impl Into<String>,
) -> Element<'a, UiMessage> {
    styled_help_tooltip(control, explanation, tooltip::Position::FollowCursor).into()
}

fn styled_help_tooltip<'a>(
    control: impl Into<Element<'a, UiMessage>>,
    explanation: impl Into<String>,
    position: tooltip::Position,
) -> tooltip::Tooltip<'a, UiMessage> {
    tooltip(
        control,
        container(text(explanation.into()).size(12).color(INK)).max_width(420),
        position,
    )
    .padding(10)
    .style(panel(PAPER, LINE))
}

fn panel(background: Color, line: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        text_color: None,
        background: Some(Background::Color(background)),
        border: Border {
            color: line,
            width: 1.0,
            radius: border::Radius::from(0.0),
        },
        shadow: Shadow::default(),
    }
}

fn nav_button(active: bool, accent: Color) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        if status == button::Status::Disabled {
            return button::Style {
                text_color: MUTED,
                ..button::Style::default()
            };
        }
        let hover = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let background = if active {
            Color::from_rgba(accent.r, accent.g, accent.b, 0.22)
        } else if hover {
            Color::from_rgba(accent.r, accent.g, accent.b, 0.12)
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(Background::Color(background)),
            text_color: if active {
                Color::WHITE
            } else {
                Color::from_rgb(0.76, 0.79, 0.84)
            },
            border: Border {
                color: if active { accent } else { Color::TRANSPARENT },
                width: 1.0,
                radius: border::Radius::from(6.0),
            },
            shadow: Shadow::default(),
        }
    }
}

fn message_button(
    selected: bool,
    accent: Color,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hover = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if selected {
                Color::from_rgba(accent.r, accent.g, accent.b, 0.18)
            } else if hover {
                Color::from_rgb(0.105, 0.127, 0.165)
            } else {
                Color::from_rgb(0.086, 0.106, 0.141)
            })),
            text_color: Color::WHITE,
            border: Border {
                color: if selected { accent } else { LINE },
                width: 1.0,
                radius: border::Radius::from(7.0),
            },
            shadow: Shadow::default(),
        }
    }
}

fn transparent_button(_: &Theme, status: button::Status) -> button::Style {
    button::Style {
        background: None,
        text_color: if status == button::Status::Hovered {
            ACTION
        } else {
            Color::WHITE
        },
        border: Border::default(),
        shadow: Shadow::default(),
    }
}

fn search_style(_: &Theme, status: text_input::Status) -> text_input::Style {
    let focused = matches!(status, text_input::Status::Focused);
    text_input::Style {
        background: Background::Color(Color::from_rgb(0.055, 0.069, 0.094)),
        border: Border {
            color: if focused { COLD } else { LINE },
            width: 1.0,
            radius: border::Radius::from(6.0),
        },
        icon: MUTED,
        placeholder: Color::from_rgb(0.42, 0.46, 0.53),
        value: Color::WHITE,
        selection: Color::from_rgba(COLD.r, COLD.g, COLD.b, 0.35),
    }
}

fn rule_style(color: Color) -> impl Fn(&Theme) -> iced::widget::rule::Style {
    move |_| iced::widget::rule::Style {
        color,
        width: 1,
        radius: border::Radius::from(0.0),
        fill_mode: iced::widget::rule::FillMode::Full,
    }
}

#[cfg(test)]
mod tests {
    use lizard_mail_backend::AccountKind;

    fn account(id: AccountId, name: &str) -> Account {
        Account {
            id,
            name: name.into(),
            kind: AccountKind::Imap,
            credential_ref: None,
            imap: None,
            jmap: None,
            trusted_authserv_ids: Vec::new(),
            created_at: 0,
        }
    }

    #[test]
    fn manual_sync_queues_each_idle_account_once() {
        let (mut app, _) = App::new(PathBuf::new());
        let active = AccountId::new();
        let already_queued = AccountId::new();
        let idle = AccountId::new();
        app.accounts = vec![
            account(active, "Active"),
            account(already_queued, "Queued"),
            account(idle, "Idle"),
        ];
        app.syncing_accounts.insert(active);
        app.sync_queue.push_back(already_queued);

        assert_eq!(queue_all_account_syncs(&mut app), 1);
        assert_eq!(
            app.sync_queue.iter().copied().collect::<Vec<_>>(),
            vec![already_queued, idle]
        );
        assert_eq!(queue_all_account_syncs(&mut app), 0);
    }

    #[tokio::test]
    async fn spam_reader_uses_plaintext_and_disables_active_content() {
        use lizard_mail_backend::IngestMessage;

        let profile = tempfile::tempdir().unwrap();
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let destination = "https://spam.example.test/track";
        let id = backend
            .messages()
            .ingest(IngestMessage {
                raw: format!(
                    "From: Sender <sender@example.test>\r\nTo: reader@example.test\r\nSubject: Restricted Spam\r\nContent-Type: multipart/alternative; boundary=parts\r\n\r\n--parts\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSafe plaintext fallback\r\n--parts\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>HTML presentation</p><a href='{destination}'>Open me</a><img src='https://spam.example.test/pixel.png'>\r\n--parts--\r\n"
                )
                .into_bytes(),
                remote: None,
                received_at: None,
                user_classification: Some(UserClassification::Spam),
            })
            .await
            .unwrap();
        let (message, actionable_once, preference) =
            load_message(backend.clone(), id).await.unwrap();
        assert_eq!(message.summary.inbox_class, InboxClass::Spam);
        assert!(message.body_html.is_some());
        assert!(message.body_text.contains("Safe plaintext fallback"));

        let mut app = App::new(profile.path().to_path_buf()).0;
        app.backend = Some(backend);
        app.active_tab = Some(id);
        app.loaded.insert(
            id,
            LoadedMail {
                links: reader_links::details(&message),
                message: *message,
                actionable_once,
                fallback_text: OnceCell::new(),
                remote: reader_remote::RemoteImages::new(preference),
                toolbar: reader_toolbar::Metadata::default(),
                toolbar_request: 0,
            },
        );
        app.rendered.insert(
            id,
            RenderedMail {
                handle: iced::widget::image::Handle::from_rgba(1, 1, vec![255; 4]),
                viewport: app.reader_viewport,
                display_size: Size::new(1.0, 1.0),
                selection_text: Arc::default(),
                selection_fragments: Arc::default(),
                links: Arc::default(),
                with_remote_images: false,
            },
        );

        let mail = &app.loaded[&id];
        assert!(mail.uses_plaintext_reader());
        assert!(!reader_remote::eligible(mail));
        assert!(mail.links.iter().all(|link| {
            link.disabled
                == Some(
                    "Links in Spam can be copied. Opening is disabled; after rescue, normal Blue or Warm restrictions apply.",
                )
        }));

        let _ = maybe_render_active(&mut app, id);
        assert!(!app.loading_reader);
        assert!(app.reader_work.is_none());
        assert!(!app.rendered.contains_key(&id));
    }

    #[test]
    fn account_sync_failure_survives_a_refresh_and_clears_after_success() {
        let (mut app, _) = App::new(PathBuf::new());
        let id = AccountId::new();
        let idle = ImapAccountSyncState {
            account_id: id,
            capabilities: vec![],
            status: ImapAccountSyncStatus::Idle,
            last_attempt_at: None,
            last_success_at: None,
            next_retry_at: None,
            failure_count: 0,
            last_error: None,
            organization_sync: Default::default(),
            hydration_completed_messages: 0,
            hydration_total_messages: 0,
        };
        let _ = update(
            &mut app,
            UiMessage::AccountSynced(id, Err("IMAP sync worker is unavailable".into())),
        );
        let _ = update(
            &mut app,
            UiMessage::AccountStatesLoaded(Ok(HashMap::from([(id, idle)]))),
        );
        app.status = "Mail list refreshed".into();
        assert_eq!(
            account_sync_label(&app, id),
            "Synchronization failed · IMAP sync worker is unavailable"
        );
        app.syncing_accounts.insert(id);
        assert_eq!(account_sync_label(&app, id), "Starting synchronization…");
        let _ = update(
            &mut app,
            UiMessage::AccountSynced(
                id,
                Ok(initial_setup::SyncOutput::Regular(ImapAccountSyncReport {
                    account_id: id,
                    capabilities: vec![],
                    mutations: Default::default(),
                    folders: vec![],
                    offline_downloaded_messages: 0,
                    offline_download_failures: 0,
                    offline_copy_complete: true,
                    evicted_cached_bodies: 0,
                })),
            ),
        );
        assert_eq!(account_sync_label(&app, id), "Not synchronized yet");
    }

    #[test]
    fn closing_all_tabs_cancels_pending_reader_work() {
        let (mut app, _) = App::new(PathBuf::new());
        app.tabs = (0..2)
            .map(|index| ReaderTab {
                id: MessageId::new(),
                thread_id: ThreadId::new(),
                inbox_class: InboxClass::Warm,
                subject: format!("Message {index}"),
            })
            .collect();
        let id = app.tabs[1].id;
        let cancellation = RenderCancellation::default();
        app.active_tab = Some(id);
        app.loading_reader = true;
        app.restricted_overrides.insert(id);
        app.reader_work = Some(ReaderWork {
            id,
            request: 1,
            operation: ReaderOperation::Render(cancellation.clone()),
        });

        let _ = update(&mut app, UiMessage::CloseAllTabs);
        let _ = update(
            &mut app,
            UiMessage::MessageRendered(id, 1, false, Err("stale render".into())),
        );
        assert!(cancellation.is_cancelled());
        assert!(app.tabs.is_empty());
        assert!(app.active_tab.is_none());
        assert!(app.reader_work.is_none());
        assert!(!app.loading_reader);
        assert!(app.restricted_overrides.is_empty());
        assert_eq!(app.status, "Closed all reader tabs");
    }

    #[test]
    fn reader_classification_edge_follows_the_active_tab() {
        let (mut app, _) = App::new(PathBuf::new());
        app.tabs = [InboxClass::Warm, InboxClass::Cold, InboxClass::Spam]
            .into_iter()
            .map(|inbox_class| ReaderTab {
                id: MessageId::new(),
                thread_id: ThreadId::new(),
                inbox_class,
                subject: format!("{inbox_class:?} message"),
            })
            .collect();

        for (index, accent) in [ACTION, COLD, SPAM].into_iter().enumerate() {
            app.active_tab = Some(app.tabs[index].id);
            assert_eq!(
                app.active_reader_tab()
                    .map(|tab| inbox_accent(tab.inbox_class)),
                Some(accent),
            );
        }

        app.active_tab = None;
        assert!(app.active_reader_tab().is_none());
    }

    #[cfg(feature = "test-harness")]
    #[test]
    fn reader_classification_edge_renders_each_inbox_color_at_fixed_height() {
        use iced::advanced::{graphics::Viewport, mouse, renderer};
        use iced_runtime::user_interface::{Cache, UserInterface};

        let viewport = Viewport::with_physical_size(Size::new(80, 12), 1.0);
        for (inbox_class, accent) in [
            (InboxClass::Warm, ACTION),
            (InboxClass::Cold, COLD),
            (InboxClass::Spam, SPAM),
        ] {
            let mut renderer = iced::Renderer::Secondary(iced_tiny_skia::Renderer::new(
                Font::DEFAULT,
                iced::Pixels(16.0),
            ));
            let mut ui = UserInterface::build(
                reader_classification_edge(inbox_class),
                viewport.logical_size(),
                Cache::default(),
                &mut renderer,
            );
            ui.draw(
                &mut renderer,
                &Theme::Dark,
                &renderer::Style {
                    text_color: Color::WHITE,
                },
                mouse::Cursor::Unavailable,
            );
            let iced::Renderer::Secondary(mut renderer) = renderer else {
                unreachable!()
            };
            let mut pixels = tiny_skia::Pixmap::new(80, 12).unwrap();
            let mut mask = tiny_skia::Mask::new(80, 12).unwrap();
            renderer.draw::<&str>(
                &mut pixels.as_mut(),
                &mut mask,
                &viewport,
                &[iced::Rectangle::with_size(viewport.logical_size())],
                Color::BLACK,
                &[],
            );

            let [red, green, blue, alpha] = accent.into_rgba8();
            let row = |y: usize| pixels.data().chunks_exact(80 * 4).nth(y).unwrap().to_vec();
            assert!(
                row((READER_CLASSIFICATION_EDGE_HEIGHT / 2.0) as usize)
                    .chunks_exact(4)
                    .all(|pixel| pixel == [blue, green, red, alpha]),
                "the {inbox_class:?} reader edge should use its inbox color",
            );
            assert!(
                row(READER_CLASSIFICATION_EDGE_HEIGHT as usize)
                    .chunks_exact(4)
                    .all(|pixel| pixel == [0, 0, 0, 255]),
                "the reader edge should remain exactly {READER_CLASSIFICATION_EDGE_HEIGHT}px high",
            );
        }
    }

    #[tokio::test]
    async fn blue_sender_decisions_separate_one_conversation_from_future_mail() {
        use lizard_mail_backend::IngestMessage;

        let profile = tempfile::tempdir().unwrap();
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let sender = "new@example.test";
        let (mut app, _) = App::new(profile.path().to_path_buf());
        app.backend = Some(backend.clone());
        app.queue = Queue::Cold;

        for (index, subject) in ["One request", "Unrelated note"].iter().enumerate() {
            let msg = format!("From: Claimed Name <{sender}>\r\nTo: reader@example.test\r\nSubject: {subject}\r\nMessage-ID: <blue-{index}@example.test>\r\n\r\nHello there.");
            let id = backend
                .messages()
                .ingest(IngestMessage::local(msg.into_bytes()))
                .await
                .unwrap();
            let (message, actionable_once, preference) =
                load_message(backend.clone(), id).await.unwrap();
            assert_eq!(message.summary.inbox_class, InboxClass::Cold);
            assert!(!actionable_once);
            let thread = message.summary.thread_id;
            app.loaded.insert(
                id,
                LoadedMail {
                    links: reader_links::details(&message),
                    message: *message,
                    actionable_once,
                    fallback_text: OnceCell::new(),
                    remote: reader_remote::RemoteImages::new(preference),
                    toolbar: reader_toolbar::Metadata::default(),
                    toolbar_request: 0,
                },
            );
            app.active_tab = Some(id);
            app.restricted_overrides.insert(id);
            let _ = update(&mut app, UiMessage::OpenReaderTask(id));
            assert!(app.reader_task_editor.is_none());
            let _ = update(&mut app, UiMessage::SaveTask(id));
            assert!(app.status.starts_with("Use Trust Once"));

            if index == 0 {
                let result =
                    apply_blue_decision(backend.clone(), thread, BlueDecision::TrustOnce).await;
                assert!(result.is_ok());
                let position = ReaderPosition::capture(&app, id, thread);
                let _ = update(
                    &mut app,
                    UiMessage::BlueMessageReviewed(
                        position,
                        thread,
                        BlueDecision::TrustOnce,
                        result,
                    ),
                );
                assert_eq!(app.queue, Queue::Action);
                assert!(!app.loaded[&id].needs_sender_review());
                assert!(
                    backend
                        .threads()
                        .work_state(thread)
                        .await
                        .unwrap()
                        .actionable_once
                );
                assert!(backend.contacts().list().await.unwrap().is_empty());
                let _ = update(&mut app, UiMessage::OpenReaderTask(id));
                assert_eq!(
                    app.reader_task_editor.as_ref().unwrap().description,
                    *subject
                );
                let _ = update(&mut app, UiMessage::ShowReaderControls(id, false));
                assert!(!app.reader_controls_collapsed);
                let _ = update(&mut app, UiMessage::CancelReaderTask);
                assert!(app.reader_task_editor.is_none());
                app.queue = Queue::Cold;
            } else {
                let _ = update(&mut app, UiMessage::AddSenderContact(id));
                assert_eq!(app.screen, Screen::ContactEdit);
                let _ = update(&mut app, UiMessage::ContactEditCancel);
                assert_eq!(app.screen, Screen::Mail);
                assert!(backend.contacts().list().await.unwrap().is_empty());
                let _ = update(&mut app, UiMessage::AddSenderContact(id));
                let mut editor = app.contact_editor.take().unwrap();
                assert_eq!(editor.addresses, sender);
                assert_eq!(editor.sender_address.as_deref(), Some(sender));
                assert_eq!(editor.display_name, "Claimed Name");
                assert_eq!(editor.relationship.warm_route, WarmRoute::Fyi);
                editor.display_name = "Verified Name".into();
                let saved = save_contact(backend.clone(), editor).await.unwrap();
                assert_eq!(saved.contact.display_name, "Verified Name");
                let persisted = backend
                    .contacts()
                    .relationship(saved.contact.id)
                    .await
                    .unwrap();
                assert_eq!(persisted.warm_route, WarmRoute::Fyi);
                assert!(!persisted.may_create_obligations);
                let _ = update(&mut app, UiMessage::ContactSaved(Ok(saved)));
                assert_eq!(app.screen, Screen::Mail);
                assert!(!app.loaded.contains_key(&id));
            }
        }
    }

    #[cfg(feature = "test-harness")]
    #[tokio::test]
    async fn reader_controls_follow_pointer_without_resetting_scroll() {
        use iced::advanced::{mouse, widget::operation};
        use iced::futures::StreamExt;
        use iced_runtime::user_interface::{Cache, UserInterface};
        use lizard_mail_backend::IngestMessage;

        struct Offset(f32);
        impl operation::Operation for Offset {
            fn container(
                &mut self,
                _: Option<&iced::advanced::widget::Id>,
                _: iced::Rectangle,
                operate: &mut dyn FnMut(&mut dyn operation::Operation),
            ) {
                operate(self);
            }

            fn scrollable(
                &mut self,
                _: &mut dyn operation::Scrollable,
                _: Option<&iced::advanced::widget::Id>,
                _: iced::Rectangle,
                _: iced::Rectangle,
                translation: iced::Vector,
            ) {
                self.0 = translation.y;
            }
        }

        let profile = tempfile::tempdir().unwrap();
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let id = backend
            .ingest(IngestMessage::local(
                format!(
                    "From: friend@example.test\r\nSubject: Reader test\r\n\r\n{}",
                    "A line of text\r\n".repeat(120)
                )
                .into_bytes(),
            ))
            .await
            .unwrap();
        let (message, _, preference) = load_message(backend.clone(), id).await.unwrap();
        let (mut app, _) = App::new(profile.path().to_path_buf());
        app.backend = Some(backend.clone());
        app.set_active_reader(Some(id));
        app.restricted_overrides.insert(id);
        app.loaded.insert(
            id,
            LoadedMail {
                links: reader_links::details(&message),
                message: *message,
                actionable_once: true,
                fallback_text: OnceCell::new(),
                remote: reader_remote::RemoteImages::new(preference),
                toolbar: reader_toolbar::Metadata::default(),
                toolbar_request: 0,
            },
        );
        app.rendered.insert(
            id,
            RenderedMail {
                handle: iced::widget::image::Handle::from_rgba(
                    700,
                    1_200,
                    vec![255; 700 * 1_200 * 4],
                ),
                viewport: app.reader_viewport,
                display_size: Size::new(700.0, 1_200.0),
                selection_text: Arc::default(),
                selection_fragments: Arc::default(),
                links: Arc::default(),
                with_remote_images: false,
            },
        );
        let mut renderer = iced::Renderer::Secondary(iced_tiny_skia::Renderer::new(
            Font::DEFAULT,
            iced::Pixels(16.0),
        ));
        let mut cache = Cache::default();
        let mut send = |app: &mut App, y, event| {
            let mut ui = UserInterface::build(
                reader_message(app, &app.loaded[&id]),
                Size::new(700.0, 550.0),
                std::mem::take(&mut cache),
                &mut renderer,
            );
            let mut messages = Vec::new();
            ui.update(
                &[event],
                mouse::Cursor::Available(iced::Point::new(100.0, y)),
                &mut renderer,
                &mut iced::advanced::clipboard::Null,
                &mut messages,
            );
            let mut offset = Offset(0.0);
            ui.operate(&renderer, &mut offset);
            cache = ui.into_cache();
            for message in messages {
                let _ = update(app, message);
            }
            offset.0
        };
        let move_pointer = |y| {
            iced::Event::Mouse(mouse::Event::CursorMoved {
                position: iced::Point::new(100.0, y),
            })
        };
        let redraw = |at| iced::Event::Window(iced::window::Event::RedrawRequested(at));
        let delay = reader_hover::FOLD_DELAY;
        let entered = Instant::now();
        send(&mut app, 470.0, redraw(entered));
        send(
            &mut app,
            470.0,
            redraw(entered + delay - Duration::from_millis(1)),
        );
        assert!(!app.reader_controls_collapsed);
        send(&mut app, 28.0, move_pointer(28.0));
        send(&mut app, 28.0, redraw(entered + delay));
        assert!(
            !app.reader_controls_collapsed,
            "moving through the body cancels the fold"
        );

        let reentered = entered + delay;
        send(&mut app, 470.0, redraw(reentered));
        let scrolled = send(
            &mut app,
            470.0,
            iced::Event::Mouse(mouse::Event::WheelScrolled {
                delta: mouse::ScrollDelta::Pixels { x: 0.0, y: -180.0 },
            }),
        );
        assert!(scrolled > 0.0);
        assert!(
            !app.reader_controls_collapsed,
            "scrolling still allows the hover delay"
        );
        assert_eq!(send(&mut app, 470.0, redraw(reentered + delay)), scrolled);
        assert!(app.reader_controls_collapsed);
        assert_eq!(send(&mut app, 28.0, move_pointer(28.0)), scrolled);
        assert!(!app.reader_controls_collapsed);

        let _ = update(&mut app, UiMessage::OpenReaderTask(id));
        let save = update(&mut app, UiMessage::SaveTask(id));
        let mut save = iced_runtime::task::into_stream(save).expect("save task action");
        while let Some(action) = save.next().await {
            if let iced_runtime::Action::Output(message) = action {
                let _ = update(&mut app, message);
            }
        }
        assert!(app.reader_task_editor.is_none());
        let tasks = load_tasks(backend).await.unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].message_id, id);
        assert_eq!(tasks[0].description, "Reader test");

        app.rendered.remove(&id);
        let entered = Instant::now();
        send(&mut app, 450.0, redraw(entered));
        assert!(!app.reader_controls_collapsed);
        send(&mut app, 450.0, redraw(entered + delay));
        assert!(
            app.reader_controls_collapsed,
            "plaintext also folds the controls"
        );
    }

    #[tokio::test]
    async fn reader_link_review_and_opening_require_the_current_message_policy() {
        use super::*;
        use lizard_mail_backend::{FindingId, HeuristicFinding, HeuristicId, IngestMessage};

        let profile = tempfile::tempdir().unwrap();
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let destination = "https://example.test/actual";
        let id = backend.messages().ingest(IngestMessage::local(format!(
            "From: Sender <sender@example.test>\r\nTo: Reader <reader@example.test>\r\nSubject: Link\r\nContent-Type: text/html\r\n\r\n<a href='{destination}'>Read more</a>"
        ).into_bytes())).await.unwrap();
        let mut message = backend.messages().get(id).await.unwrap();
        let target = message
            .links
            .iter()
            .find(|link| link.destination == destination)
            .unwrap()
            .id
            .clone();
        message.summary.inbox_class = InboxClass::Warm;
        message.dkim.status = DkimAuthenticationStatus::Pass;
        message.dkim.signatures = vec![lizard_mail_backend::DkimSignatureEvidence {
            header_index: Some(0),
            status: DkimSignatureStatus::Pass,
            reason_code: None,
            reason: None,
            signing_domain: Some("example.test".into()),
            selector: Some("test".into()),
            identity: None,
            algorithm: Some("ed25519-sha256".into()),
            signed_headers: vec!["from".into()],
            from_domain_aligned: Some(true),
            key_bits: None,
            key_testing: false,
            body_hash_matches: Some(true),
            dns_key_record: None,
            raw_header_value: None,
        }];
        message.findings = vec![HeuristicFinding {
            id: FindingId::new(),
            message_id: id,
            heuristic_id: HeuristicId::new(),
            heuristic_version: 1,
            code: "test_link_finding".into(),
            presentation: FindingPresentation::MessageAnnotation,
            severity: FindingSeverity::Information,
            target_kind: FindingTargetKind::Link,
            target_id: Some(target),
            text: Some("The real destination differs from the label".into()),
            evidence: Default::default(),
            source_kind: HeuristicSourceKind::User,
            created_at: 0,
            dismissed_at: None,
        }];
        let (mut app, _) = App::new(profile.path().to_path_buf());
        app.backend = Some(backend);
        app.active_tab = Some(id);
        app.loaded.insert(
            id,
            LoadedMail {
                links: reader_links::details(&message),
                message,
                actionable_once: false,
                fallback_text: OnceCell::new(),
                remote: reader_remote::RemoteImages::new(RemoteImagePreference {
                    policy: RemoteContentPolicy::Ask,
                    manual_override: false,
                }),
                toolbar: reader_toolbar::Metadata::default(),
                toolbar_request: 0,
            },
        );

        let _ = update(
            &mut app,
            UiMessage::OpenLink(id, "https://unlisted.test".into()),
        );
        assert_eq!(app.screen, Screen::Mail);
        let _ = update(&mut app, UiMessage::OpenLink(id, destination.into()));
        assert_eq!(app.screen, Screen::LinkReview);
        assert_eq!(app.pending_link, Some((id, destination.into())));
        assert!(!app.status.starts_with("Opening link"));

        let reviewed = app.loaded[&id].links[0].findings.clone();
        // Inspect the launch transition without polling the platform opener.
        let _ = update(&mut app, UiMessage::ConfirmOpenLink);
        assert_eq!(app.screen, Screen::Mail);
        assert!(app.pending_link.is_none());
        assert_eq!(app.status, "Checking link security…");
        let fresh = app.loaded[&id].message.clone();
        let mut changed = fresh.clone();
        changed.findings[0].text = Some("New link evidence".into());
        let _ = update(
            &mut app,
            UiMessage::ReaderLinkChecked {
                id,
                destination: destination.into(),
                reviewed: Some(reviewed.clone()),
                result: Ok(Box::new(changed)),
            },
        );
        assert_eq!(app.screen, Screen::LinkReview);
        assert_eq!(app.status, "Checking link security…");
        let _ = update(&mut app, UiMessage::ConfirmOpenLink);
        let reviewed = app.loaded[&id].links[0].findings.clone();
        let fresh = app.loaded[&id].message.clone();
        let _ = update(
            &mut app,
            UiMessage::ReaderLinkChecked {
                id,
                destination: destination.into(),
                reviewed: Some(reviewed),
                result: Ok(Box::new(fresh)),
            },
        );
        assert!(app.status.starts_with("Opening link"));

        for (inbox_class, dkim) in [
            (InboxClass::Cold, DkimAuthenticationStatus::Pass),
            (InboxClass::Warm, DkimAuthenticationStatus::Unsigned),
        ] {
            let mail = app.loaded.get_mut(&id).unwrap();
            mail.message.summary.inbox_class = inbox_class;
            mail.message.dkim.status = dkim;
            mail.links = reader_links::details(&mail.message);
            let _ = update(&mut app, UiMessage::OpenLink(id, destination.into()));
            assert_eq!(app.screen, Screen::Mail);
            assert!(app.pending_link.is_none());
            assert_ne!(app.status, "Opening link in the default browser…");
            assert_eq!(app.loaded[&id].links[0].destination, destination);
        }

        let mail = app.loaded.get_mut(&id).unwrap();
        mail.message.summary.inbox_class = InboxClass::Warm;
        mail.message.dkim.status = DkimAuthenticationStatus::Pass;
        // A passing but unaligned relay signature makes the aggregate Pass.
        // The provider report must still keep links and images restricted.
        let expired = lizard_mail_backend::DkimSignatureEvidence {
            header_index: Some(0),
            status: DkimSignatureStatus::Neutral,
            reason_code: Some("signature_expired".into()),
            reason: None,
            signing_domain: Some("example.test".into()),
            selector: Some("mail".into()),
            identity: None,
            algorithm: Some("ed25519-sha256".into()),
            signed_headers: vec!["from".into()],
            from_domain_aligned: Some(true),
            key_bits: None,
            key_testing: false,
            body_hash_matches: Some(true),
            dns_key_record: None,
            raw_header_value: Some("v=1; a=ed25519-sha256; d=example.test; s=mail; x=200; h=from; bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; b=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==".into()),
        };
        let relay = lizard_mail_backend::DkimSignatureEvidence {
            header_index: Some(1),
            status: DkimSignatureStatus::Pass,
            signing_domain: Some("relay.example".into()),
            from_domain_aligned: Some(false),
            ..expired.clone()
        };
        mail.message.dkim.signatures = vec![expired, relay];
        mail.message.delivery_authentication = serde_json::from_value(serde_json::json!({
            "observations": [{
                "account_id": AccountId::new(), "limited": false,
                "headers": [{
                    "header_index": 1, "kind": "authentication_results",
                    "authserv_id": "mx.example.test", "parse_status": "complete",
                    "trust": "trusted", "raw_header_value": "",
                    "methods": [{
                        "kind": "dkim", "method": "dkim", "result": "pass", "raw_result": "pass",
                        "properties": [
                            {"namespace": "header", "name": "d", "value": "example.test"},
                            {"namespace": "header", "name": "s", "value": "mail"},
                        ]
                    }]
                }]
            }]
        }))
        .unwrap();
        assert_eq!(dkim_summary(&mail.message), "Provider reports DKIM pass");
        assert!(!message_is_blocked(&mail.message));
        assert!(!reader_remote::eligible(mail));
        mail.links = reader_links::details(&mail.message);
        assert_eq!(mail.links[0].destination, destination);
        assert!(!mail.links[0].findings.is_empty());
        let _ = update(&mut app, UiMessage::OpenLink(id, destination.into()));
        assert_eq!(app.screen, Screen::Mail);
        assert!(app.pending_link.is_none());
        assert!(app.status.contains("You can copy link addresses"));

        let mail = app.loaded.get_mut(&id).unwrap();
        mail.message.findings[0].presentation = FindingPresentation::OpenInterstitial;
        mail.message.findings[0].severity = FindingSeverity::Danger;
        assert!(
            message_is_blocked(&mail.message),
            "independent warnings still block opening"
        );
    }

    #[test]
    fn reader_compacts_empty_canvas_without_cutting_painted_overflow() {
        let mut frame = lizard::runtime::RenderFrame {
            width: 4,
            height: 100,
            raster_scale: 1.0,
            rgba: vec![255; 4 * 100 * 4],
            metadata: Default::default(),
            selection_text: String::new(),
            selection_fragments: Vec::new(),
            selection_complete: true,
            reader_links: Vec::new(),
            reader_content_height: Some(20),
            remote_image_sources: Vec::new(),
            remote_images_decoded: 0,
        };
        assert_eq!(super::compact_reader_height(&frame), 20);
        frame.rgba[26 * 4 * 4] = 0;
        assert_eq!(super::compact_reader_height(&frame), 27);

        frame.raster_scale = 1.5;
        assert_eq!(super::compact_reader_height(&frame), 30);
        frame.rgba[40 * 4 * 4] = 0;
        assert_eq!(super::compact_reader_height(&frame), 41);
    }

    use super::*;

    #[test]
    fn embedded_parr_logo_decodes_and_reuses_its_image_handle() {
        assert!(window::icon::from_file_data(PARR_LOGO_PNG, None).is_ok());
        assert_eq!(parr_logo_handle(), parr_logo_handle());
    }

    #[test]
    fn plain_text_is_escaped_before_rendering() {
        assert_eq!(
            escape_html("<script>& \"quote\""),
            "&lt;script&gt;&amp; &quot;quote&quot;"
        );
    }

    #[test]
    fn shortening_is_unicode_safe() {
        assert_eq!(shorten("Abigail Marie", 8), "Abigail…");
        assert_eq!(shorten("郵便", 8), "郵便");
        assert_eq!(shorten_subject("A❤️BC", 3), "A❤️…");
        assert_eq!(shorten_subject("A❤️B", 3), "A❤️B");
        assert_eq!(shorten_subject("A👩‍🦰BC", 3), "A👩‍🦰…");
    }

    #[cfg(feature = "test-harness")]
    #[test]
    fn openpgp_form_shows_only_fields_used_by_the_provider_mode() {
        use iced::advanced::widget::{operation, Id};
        use iced_runtime::user_interface::{Cache, UserInterface};
        use OpenPgpEditorMode::*;

        #[derive(Default)]
        struct Inputs(Vec<Id>);
        impl operation::Operation for Inputs {
            fn container(
                &mut self,
                _: Option<&Id>,
                _: iced::Rectangle,
                visit: &mut dyn FnMut(&mut dyn operation::Operation),
            ) {
                visit(self);
            }

            fn text_input(&mut self, _: &mut dyn operation::TextInput, id: Option<&Id>) {
                self.0.push(id.expect("named OpenPGP input").clone());
            }
        }

        let (mut app, _) = App::new(PathBuf::new());
        let mut renderer = iced::Renderer::Secondary(iced_tiny_skia::Renderer::new(
            Font::DEFAULT,
            iced::Pixels(16.0),
        ));
        let cases: [(OpenPgpEditorMode, &[&str]); 4] = [
            (GenerateSoftware, &["openpgp-user-id"]),
            (ImportSoftware, &["openpgp-key-path", "openpgp-passphrase"]),
            (
                RegisterGnuPg,
                &["openpgp-fingerprint", "openpgp-gnupg-home"],
            ),
            (
                RegisterYubiKey,
                &[
                    "openpgp-fingerprint",
                    "openpgp-card-serial",
                    "openpgp-gnupg-home",
                ],
            ),
        ];
        let mut cache = Cache::default();
        for (mode, expected) in cases {
            assert_eq!(app.openpgp_editor.mode, mode);
            let mut ui = UserInterface::build(
                openpgp_settings_view(&app),
                Size::new(750.0, 680.0),
                cache,
                &mut renderer,
            );
            let mut inputs = Inputs::default();
            ui.operate(&renderer, &mut inputs);
            assert_eq!(
                inputs.0,
                expected.iter().map(|id| Id::new(*id)).collect::<Vec<_>>()
            );
            cache = ui.into_cache();
            let _ = update(&mut app, UiMessage::OpenPgpCycleMode);
        }
    }

    #[cfg(feature = "test-harness")]
    #[tokio::test]
    async fn mime_encoded_heart_subject_uses_font_fallback() {
        use iced::advanced::{graphics::Viewport, mouse, renderer};
        use iced_runtime::user_interface::{Cache, UserInterface};
        use lizard_mail_backend::IngestMessage;

        let profile = tempfile::tempdir().unwrap();
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let raw = b"From: friend@example.test\r\nSubject: =?UTF-8?Q?Love_=E2=9D=A4=EF=B8=8F_?=\r\n =?UTF-8?B?8J+ptw==?=\r\n\r\nHello.";
        let id = backend
            .ingest(IngestMessage::local(raw.to_vec()))
            .await
            .unwrap();
        let message = backend.messages().get(id).await.unwrap();
        let subject = message.summary.subject.as_deref().unwrap();
        assert_eq!(subject, "Love ❤️ 🩷");

        // Pixel coverage here depends on an installed font with the pink heart glyph.
        let has_pink_heart = {
            let mut fonts = iced_tiny_skia::graphics::text::font_system()
                .write()
                .unwrap();
            let fonts = fonts.raw();
            let id = fonts
                .db()
                .faces()
                .find(|face| {
                    face.families
                        .iter()
                        .any(|(name, _)| name == "Noto Color Emoji")
                })
                .map(|face| face.id);
            id.and_then(|id| fonts.get_font(id))
                .is_some_and(|font| font.as_swash().charmap().map('🩷') != 0)
        };
        if !has_pink_heart {
            return;
        }
        let viewport = Viewport::with_physical_size(Size::new(300, 60), 1.0);
        let mut renderer = iced::Renderer::Secondary(iced_tiny_skia::Renderer::new(
            Font::DEFAULT,
            iced::Pixels(16.0),
        ));
        let label: Element<'_, UiMessage> = subject_text(subject).size(26).color(INK).into();
        let mut ui = UserInterface::build(
            label,
            viewport.logical_size(),
            Cache::default(),
            &mut renderer,
        );
        ui.draw(
            &mut renderer,
            &Theme::Light,
            &renderer::Style { text_color: INK },
            mouse::Cursor::Unavailable,
        );
        let iced::Renderer::Secondary(mut renderer) = renderer else {
            unreachable!()
        };
        let mut pixels = tiny_skia::Pixmap::new(300, 60).unwrap();
        let mut mask = tiny_skia::Mask::new(300, 60).unwrap();
        renderer.draw::<&str>(
            &mut pixels.as_mut(),
            &mut mask,
            &viewport,
            &[iced::Rectangle::with_size(viewport.logical_size())],
            Color::WHITE,
            &[],
        );
        assert!(
            pixels
                .pixels()
                .iter()
                .any(|pixel| pixel.red() > 160 && pixel.red().saturating_sub(pixel.green()) > 32),
            "the subject should display the colored emoji glyph"
        );
    }

    #[test]
    fn workflow_mapping_is_stable() {
        assert_eq!(Queue::Action.workflow(), WorkflowView::WarmAction);
        assert_eq!(Queue::Fyi.workflow(), WorkflowView::WarmFyi);
        assert_eq!(Queue::Cold.workflow(), WorkflowView::ColdReview);
        assert_eq!(Queue::Spam.workflow(), WorkflowView::SpamQuarantine);
        assert_eq!(Queue::Waiting.workflow(), WorkflowView::Deferred);
        assert_eq!(Queue::Done.workflow(), WorkflowView::Done);
    }

    #[test]
    fn reader_width_comes_from_window_geometry() {
        assert_eq!(
            reader_width_for_window(DEFAULT_WINDOW_WIDTH as f32),
            DEFAULT_RENDER_WIDTH
        );
        assert_eq!(reader_width_for_window(1_000.0), 380);
        assert_eq!(reader_width_for_window(400.0), 320);
        assert_eq!(reader_width_for_window(12_000.0), 4_096);
    }

    #[test]
    fn attachment_names_are_reduced_to_safe_leaf_names() {
        let attachment = Attachment {
            id: "attachment-1".into(),
            ordinal: 0,
            mime_part_id: 1,
            name: Some("..\\folder/quarterly-report.pdf".into()),
            declared_media_type: Some("application/pdf".into()),
            detected_media_type: Some("application/pdf".into()),
            decoded_size: 42,
            inline: false,
            content_id: None,
            decode_state: lizard_mail_backend::MimeDecodeState::Complete,
        };
        assert_eq!(safe_attachment_name(&attachment), "quarterly-report.pdf");
    }

    #[test]
    fn an_empty_profile_bootstraps_without_onboarding_state() {
        let profile = tempfile::tempdir().expect("temporary profile");
        let runtime = tokio::runtime::Runtime::new().expect("test runtime");
        let data = runtime
            .block_on(async {
                let backend = Backend::open(BackendConfig::new(profile.path()))
                    .await
                    .unwrap();
                bootstrap_backend(backend).await
            })
            .expect("empty profile should open");
        assert!(data.accounts.is_empty());
        assert!(data.folders.is_empty());
        assert!(data.contacts.is_empty());
        assert!(data.tasks.is_empty());
        assert!(data.drafts.is_empty());
        assert!(data.submissions.is_empty());
        assert!(Queue::ALL
            .into_iter()
            .all(|queue| data.queues.get(&queue).is_some_and(|loaded| loaded
                .page
                .items
                .is_empty()
                && loaded.page.next_cursor.is_none()
                && loaded.count == 0)));
    }

    #[test]
    fn search_to_filter_preserves_only_finite_implicit_and_checks() {
        let (conditions, explanation) = filter_conditions_from_search(
            "from:person@example.com subject:invoice has:attachment larger:10k",
            &[],
            &[],
        )
        .expect("finite search should convert");
        assert_eq!(conditions.len(), 4);
        assert!(matches!(
            &conditions[0],
            FilterCondition::SenderAddressEquals { value } if value == "person@example.com"
        ));
        assert!(matches!(
            &conditions[1],
            FilterCondition::SubjectContains { value } if value == "invoice"
        ));
        assert!(matches!(
            &conditions[2],
            FilterCondition::HasAttachment { value: true }
        ));
        assert!(matches!(
            &conditions[3],
            FilterCondition::SizeAtLeast { bytes } if *bytes == 10 * 1024 + 1
        ));
        assert!(explanation.contains("Every check"));

        assert!(
            filter_conditions_from_search("{from:a@example.com from:b@example.com}", &[], &[])
                .is_err()
        );
        assert!(filter_conditions_from_search("-subject:spam", &[], &[]).is_err());
        assert!(filter_conditions_from_search("from:partial", &[], &[]).is_err());
        assert!(filter_conditions_from_search("invoice", &[], &[]).is_err());
        let (body, _) = filter_conditions_from_search("body:invoice", &[], &[]).unwrap();
        assert!(
            matches!(body.as_slice(), [FilterCondition::BodyContains { value }] if value == "invoice")
        );
    }

    #[test]
    fn manual_filter_language_rejects_ambiguous_values() {
        let conditions = parse_filter_conditions(
            "domain=example.com; subject~invoice; attachment=false; min=2mib",
            &[],
            &[],
        )
        .expect("valid conditions");
        assert_eq!(conditions.len(), 4);
        assert!(matches!(
            conditions[2],
            FilterCondition::HasAttachment { value: false }
        ));
        assert!(parse_filter_conditions("attachment=perhaps", &[], &[]).is_err());
        assert!(parse_filter_actions("stop", &[]).is_ok());
        assert!(parse_filter_actions("delete=missing", &[]).is_err());
    }

    #[test]
    fn calendar_editor_preserves_explicit_time_semantics() {
        assert!(matches!(
            parse_calendar_moment("2030-04-05").expect("date"),
            Some(CalendarMoment::Date { .. })
        ));
        assert!(matches!(
            parse_calendar_moment("2030-04-05 09:30").expect("floating"),
            Some(CalendarMoment::Floating { .. })
        ));
        assert!(matches!(
            parse_calendar_moment("2030-04-05T09:30:00Z").expect("UTC"),
            Some(CalendarMoment::Utc { .. })
        ));
        assert!(parse_calendar_moment("tomorrow morning").is_err());
    }

    #[test]
    fn storage_byte_input_is_bounded_and_unit_aware() {
        assert_eq!(parse_optional_bytes("").expect("unlimited"), None);
        assert_eq!(
            parse_optional_bytes("2gib").expect("quota"),
            Some(2 * 1024 * 1024 * 1024)
        );
        assert!(parse_optional_bytes("infinity").is_err());
        assert!(parse_rule_bytes("18446744073709551615gib").is_err());
    }

    #[test]
    fn recipient_and_authserv_inputs_are_bounded_and_deduplicated() {
        assert_eq!(
            parse_recipient_list("alice@example.com; ALICE@example.com, bob@example.net")
                .expect("valid recipients"),
            vec!["alice@example.com", "ALICE@example.com", "bob@example.net"]
        );
        assert!(parse_recipient_list("not an address").is_err());
        assert_eq!(
            parse_trusted_authserv_ids("MX.Example.COM., mx.example.com")
                .expect("valid authserv IDs"),
            vec!["mx.example.com"]
        );
        assert!(parse_trusted_authserv_ids("bad auth service").is_err());
    }

    #[test]
    fn account_setup_and_sending_state_are_durable() {
        let profile = tempfile::tempdir().expect("temporary profile");
        let runtime = tokio::runtime::Runtime::new().expect("test runtime");
        runtime.block_on(async {
            let backend = Backend::open(BackendConfig::new(profile.path()))
                .await
                .expect("open profile");
            let mut editor = AccountEditor::new();
            editor.name = "Test account".into();
            editor.sender_name = "Test Sender".into();
            editor.username = "me@example.com".into();
            editor.imap_host = "imap.example.com".into();
            editor.smtp_host = "smtp.example.com".into();
            editor.secret = Zeroizing::new("correct horse battery staple".into());
            let saved = save_account(backend.clone(), editor, CancellationToken::new())
                .await
                .expect("save account");
            assert_eq!(saved.account.name, "Test account");
            assert!(saved.smtp.is_some());

            let mut draft = create_new_draft(backend.clone(), saved.account.id)
                .await
                .expect("create draft");
            let mut content = draft.content.clone();
            content.to_addresses = vec!["friend@example.net".into()];
            content.subject = "Durable hello".into();
            content.body_text = "Hello from the GUI".into();
            draft = save_draft(backend.clone(), draft.id, draft.revision, content)
                .await
                .expect("save draft");
            let identity = backend.account_identities()
                .get(draft.content.identity_id.expect("saved From identity"))
                .await
                .expect("load reviewed From identity");
            assert_eq!(identity.display_name.as_deref(), Some("Test Sender"));
            let submission = enqueue_draft(backend.clone(), draft.id, draft.revision, DraftSendReview {
                identity_id: identity.id,
                identity_revision: identity.revision,
                signing_key_override: None,
            })
                .await
                .expect("queue draft");
            assert_eq!(submission.status, SubmissionStatus::Pending);
            assert_eq!(backend.outbox().list().await.expect("list outbox").len(), 1);
            assert!(backend
                .drafts()
                .list()
                .await
                .expect("list drafts")
                .iter()
                .any(
                    |candidate| candidate.id == draft.id && candidate.status == DraftStatus::Queued
                ));
        });
    }

    #[test]
    fn a_blank_sender_name_uses_only_the_mail_address() {
        let profile = tempfile::tempdir().expect("temporary profile");
        let runtime = tokio::runtime::Runtime::new().expect("test runtime");
        runtime.block_on(async {
            let backend = Backend::open(BackendConfig::new(profile.path()))
                .await
                .expect("open profile");
            let mut editor = AccountEditor::new();
            editor.name = "Work".into();
            editor.username = "me@example.com".into();
            editor.imap_host = "imap.example.com".into();
            editor.smtp_host = "smtp.example.com".into();
            editor.secret = Zeroizing::new("test password".into());
            let saved = save_account(backend.clone(), editor, CancellationToken::new())
                .await
                .expect("save account");
            assert_eq!(saved.account.name, "Work");
            assert!(saved.smtp.is_some());
            let identities = backend.account_identities().list(saved.account.id).await.unwrap();
            assert_eq!(identities.len(), 1);
            assert_eq!(identities[0].email_address, "me@example.com");
            assert!(identities[0].display_name.is_none());
        });
    }

    #[test]
    fn reader_export_never_overwrites_an_existing_file() {
        let profile = tempfile::tempdir().expect("temporary profile");
        let export_directory = tempfile::tempdir().expect("temporary export directory");
        let destination = export_directory.path().join("message.eml");
        let runtime = tokio::runtime::Runtime::new().expect("test runtime");
        runtime.block_on(async {
            let backend = Backend::open(BackendConfig::new(profile.path()))
                .await
                .expect("open profile");
            let raw = b"From: sender@example.com\r\nTo: reader@example.net\r\nSubject: Export test\r\nMessage-ID: <export@example.com>\r\n\r\nExact body\r\n".to_vec();
            let message_id = backend
                .messages()
                .ingest(lizard_mail_backend::IngestMessage::local(raw.clone()))
                .await
                .expect("ingest message");
            export_target(
                backend.clone(),
                ExportTarget::RawMessage(message_id),
                &destination,
            )
            .await
            .expect("export raw message");
            assert_eq!(tokio::fs::read(&destination).await.expect("read export"), raw);

            let error = export_target(
                backend,
                ExportTarget::RawMessage(message_id),
                &destination,
            )
            .await
            .expect_err("existing export must not be overwritten");
            assert!(error.contains("could not create"));
            assert_eq!(tokio::fs::read(&destination).await.expect("read export"), raw);
        });
    }

    #[tokio::test]
    async fn blue_attachments_are_listed_by_size_and_export_requires_trust() {
        let profile = tempfile::tempdir().unwrap();
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let raw =
            b"From: sender@example.test\r\nTo: reader@example.test\r\nSubject: Attachments\r\n\
              MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=files\r\n\r\n\
              --files\r\nContent-Type: text/plain\r\n\r\nBody\r\n\
              --files\r\nContent-Type: application/octet-stream\r\n\
              Content-Disposition: attachment; filename=small.txt\r\n\
              Content-Transfer-Encoding: base64\r\n\r\neA==\r\n\
              --files\r\nContent-Type: application/octet-stream\r\n\
              Content-Disposition: attachment; filename=large.txt\r\n\
              Content-Transfer-Encoding: base64\r\n\r\nbGFyZ2U=\r\n--files--\r\n";
        let message_id = backend
            .messages()
            .ingest(lizard_mail_backend::IngestMessage::local(raw.to_vec()))
            .await
            .unwrap();
        let message = backend.messages().get(message_id).await.unwrap();
        assert_eq!(message.summary.inbox_class, InboxClass::Cold);
        let attachments = attachments_by_size(&message);
        assert_eq!(
            attachments
                .iter()
                .map(|item| item.decoded_size)
                .collect::<Vec<_>>(),
            [5, 1]
        );
        let target = ExportTarget::Attachment {
            message_id,
            attachment_id: attachments[0].id.clone(),
        };
        let destination = profile.path().join("large.txt");
        assert_eq!(
            export_target(backend.clone(), target.clone(), &destination)
                .await
                .unwrap_err(),
            BLUE_ATTACHMENT_EXPORT_HELP
        );
        assert!(!destination.exists());

        apply_blue_decision(
            backend.clone(),
            message.summary.thread_id,
            BlueDecision::TrustOnce,
        )
        .await
        .unwrap();
        export_target(backend.clone(), target.clone(), &destination)
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(&destination).await.unwrap(), b"large");
        assert!(export_target(backend, target, &destination).await.is_err());
    }

    #[test]
    fn folder_contact_and_group_management_are_durable() {
        let profile = tempfile::tempdir().expect("temporary profile");
        let runtime = tokio::runtime::Runtime::new().expect("test runtime");
        runtime.block_on(async {
            let backend = Backend::open(BackendConfig::new(profile.path()))
                .await
                .expect("open profile");

            save_folder(
                backend.clone(),
                FolderEditor {
                    id: None,
                    account_id: None,
                    kind: FolderKind::Local,
                    name: "Receipts".into(),
                },
            )
            .await
            .expect("create local folder");
            let folder = backend
                .folders()
                .list(None)
                .await
                .expect("list folders")
                .into_iter()
                .find(|folder| folder.name == "Receipts")
                .expect("created folder");
            bind_folder_shortcut(backend.clone(), folder.id, 5)
                .await
                .expect("bind shortcut");
            assert_eq!(
                backend.folders().shortcuts().await.expect("list shortcuts")[0].folder_id,
                folder.id
            );

            let mut contact_editor = ContactEditor::new();
            contact_editor.display_name = "Abigail Marie".into();
            contact_editor.addresses = "abigail@example.com, work@example.net".into();
            contact_editor.relationship.warm_route = WarmRoute::Fyi;
            contact_editor.relationship.may_create_obligations = false;
            let saved = save_contact(backend.clone(), contact_editor)
                .await
                .expect("save contact");
            assert_eq!(saved.relationship.warm_route, WarmRoute::Fyi);
            assert!(!saved.relationship.may_create_obligations);

            let group = save_meta_contact(
                backend.clone(),
                MetaContactEditor {
                    id: None,
                    name: "Project team".into(),
                    kind: MetaContactKind::ContactGroup,
                    list_id: String::new(),
                    warm_route: WarmRoute::Action,
                    show_in_main: true,
                    remote_folder_id: None,
                    member_contact_ids: vec![saved.contact.id],
                },
            )
            .await
            .expect("save contact group");
            assert_eq!(group.member_contact_ids, vec![saved.contact.id]);

            let reloaded = load_contact_management(backend.clone())
                .await
                .expect("reload contact management");
            assert_eq!(reloaded.contacts.len(), 1);
            assert_eq!(reloaded.meta_contacts.len(), 1);

            delete_meta_contact(backend.clone(), group.id)
                .await
                .expect("remove group");
            delete_contact(backend.clone(), saved.contact.id)
                .await
                .expect("remove contact");
            delete_folder(
                backend.clone(),
                folder,
                FolderDeleteDisposition::KeepInInbox,
            )
            .await
            .expect("remove folder");
            assert!(backend
                .folders()
                .list(None)
                .await
                .expect("list folders")
                .is_empty());
            assert!(backend
                .contacts()
                .list()
                .await
                .expect("list contacts")
                .is_empty());
        });
    }
}
