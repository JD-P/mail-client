use chrono::{DateTime, Duration, Local, NaiveDate, NaiveDateTime, TimeZone, Utc};
use lizard_mail_backend::http_api::{CalDavClient, MailClient as Backend};
use lizard_mail_backend::{
    attachment_export_decision_for, parse_query, Account, AccountBodyPolicy, AccountId,
    AccountKind, AccountRemovalImpact, ArchiveInspection, ArchiveLimits, Attachment,
    AttachmentExportDecision, BackendError, BodyRetentionPolicy, CalDavEngineConfig,
    CalDavIsolationConfig, CalendarAccount, CalendarAccountId, CalendarCollection,
    CalendarDiscoveryReport, CalendarEvent, CalendarEventDraft, CalendarEventFilter,
    CalendarEventId, CalendarId, CalendarMoment, CalendarSyncReport, Contact, ContactAddress,
    ContactAddressHistoryEntry, ContactId, ContactMessageGroupFilter, ContactRelationship,
    ContactSuggestion, Draft, DraftAttachmentDisposition, FilterAction, FilterCondition,
    FilterRule, FilterRuleEvaluation, FilterRuleId, FindingPresentation, FindingSeverity, Folder,
    FolderDeleteDisposition, FolderDeletionImpact, FolderId, FolderKind, Heuristic,
    HeuristicEvaluation, HeuristicId, HeuristicSourceKind, ImapAccountEngineConfig,
    ImapAccountSyncReport, ImapAccountSyncState, ImapCredential, ImapMailboxSyncState,
    ImapSecurity, InboxClass, IntegrityAuditOptions, MailExportFormat, MailSelection, MailTask,
    MailTaskId, MailTaskStatus, MailTransferLimits, MailingListSuggestion, Message,
    MessageContentAvailability, MessageDirection, MessageFilter, MessageId, MessageInstance,
    MessagePriority, MessageSummary, MetaContact, MetaContactId, MetaContactKind,
    MetaContactMessageGroupFilter, MimeStructure, NewAccount, NewCalendarAccount, NewContact,
    NewContactRelationship, NewDraftAttachment, NewFilterRule, NewFolder, NewHeuristic,
    NewMailTask, NewMetaContact, NewSavedSearch, NewUserTag, OAuthAccountSetup,
    OAuthConnectedAccount, OAuthMailConfig, OAuthMailRegistration, OAuthProvider,
    OfflineDownloadPolicy, OpenPgpBindingState, OpenPgpCertificate, OpenPgpCertificateSource,
    OpenPgpDraftSecurity, OpenPgpSearchPolicy, OpenPgpSearchStatus, OpenPgpSecretKeyProvider,
    OpenPgpSigningKeyState, OpenPgpSigningProfile, QueryExpr, QueryTerm, RelationshipKind,
    RemoteContentPolicy, ReplyAudience, Result, SavedSearch, SavedSearchId, SearchRequest,
    SecretValue, SendingLimits, SimilarityPreview, SimilarityRule, SmtpAccount, SmtpAuthMethod,
    SmtpEngineConfig, SmtpSecurity, SmtpSettings, Submission, SubmissionId, SubmissionStatus,
    TagId, Thread, ThreadFilter, ThreadId, ThreadSummary, ThreadWorkStatus,
    UninspectableArchiveWarning, UserClassification, UserTag, WarmRoute, WorkflowView,
    ALLOW_EXECUTABLE_ATTACHMENTS_PREFERENCE, DEFAULT_SIMILARITY_CUTOFF_MILLIS,
};
use serde::{Deserialize, Serialize};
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
pub mod carddav;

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
    LocalDeleteConfirm,
    Onboarding,
    OnboardingEdit,
    OnboardingReview,
    SimilarityPreview,
    Queue(WorkflowView),
    Reader,
    MessageEvidence,
    MessageAttachments,
    AttachmentReview,
    MessageExport,
    RawMessage,
    ComposeAccount,
    Compose,
    ComposeAttachments,
    ComposeAttachmentPath,
    ComposeReview,
    OutgoingDrafts,
    OutgoingOutbox,
    OutgoingSent,
    SearchInput,
    SearchResults,
    Folders,
    FolderBind,
    FolderMessages,
    MetaContactPeople,
    ContactMessages,
    MessageMove,
    FolderEdit,
    FolderDeleteConfirm,
    SnoozeEdit,
    Tags,
    TagEdit,
    MessageTags,
    SavedViews,
    SavedViewEdit,
    Contacts,
    CardDav,
    ContactEdit,
    ContactHistory,
    ContactMerge,
    ContactKeys,
    ContactGroups,
    ContactTransfer,
    MetaContacts,
    MetaContactEdit,
    MetaContactMembers,
    MailingListSuggestions,
    SpamExplanation,
    SpamDeleteConfirm,
    SpamEmptyConfirm,
    CalendarAccounts,
    CalendarAccountEdit,
    CalendarAccountDeleteConfirm,
    Calendars,
    CalendarEvents,
    CalendarEventDetail,
    CalendarEventDeleteConfirm,
    CalendarEventEdit,
    CalendarEventCreated,
    Rules,
    FilterRuleEdit,
    HeuristicEdit,
    TaskEdit,
    Settings,
    EncryptionSettings,
    OpenPgpKeyEdit,
    OpenPgpProviderDeleteConfirm,
    StorageSettings,
    StorageTransfer,
    AttachmentSecuritySettings,
    AppearanceSettings,
    ExternalEditorEdit,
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

fn account_port(value: &str, protocol: &str) -> Result<u16> {
    value.parse::<u16>().ok().filter(|port| *port > 0).ok_or_else(|| {
        BackendError::InvalidInput(format!("{protocol} port must be a number from 1 through 65535"))
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountField {
    Protocol,
    Name,
    Username,
    Host,
    Port,
    Security,
    Authentication,
    OAuthClientId,
    Secret,
    AuthservIds,
    SmtpHost,
    SmtpPort,
    SmtpSecurity,
}

impl AccountField {
    const ALL: [Self; 13] = [
        Self::Protocol,
        Self::Name,
        Self::Username,
        Self::Host,
        Self::Port,
        Self::Security,
        Self::Authentication,
        Self::OAuthClientId,
        Self::Secret,
        Self::AuthservIds,
        Self::SmtpHost,
        Self::SmtpPort,
        Self::SmtpSecurity,
    ];
}

pub struct AccountEditor {
    pub account_id: Option<AccountId>,
    original_kind: Option<AccountKind>,
    pub jmap: bool,
    pub name: String,
    pub username: String,
    pub host: String,
    pub jmap_url: String,
    pub port: String,
    pub security: ImapSecurity,
    pub authentication: AccountAuthentication,
    pub oauth_provider: Option<OAuthProvider>,
    pub oauth_client_id: String,
    pub oauth_reconnect: bool,
    had_managed_oauth: bool,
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
            original_kind: None,
            jmap: false,
            name: "Personal".into(),
            username: String::new(),
            host: String::new(),
            jmap_url: String::new(),
            port: "993".into(),
            security: ImapSecurity::ImplicitTls,
            authentication: AccountAuthentication::Password,
            oauth_provider: None,
            oauth_client_id: String::new(),
            oauth_reconnect: false,
            had_managed_oauth: false,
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
        if let Some(settings) = &account.jmap {
            return Ok(Self {
                jmap: true,
                account_id: Some(account.id),
                original_kind: Some(AccountKind::Jmap),
                name: account.name.clone(),
                username: settings.username.clone(),
                jmap_url: settings.session_url.clone(),
                authentication,
                original_authentication: Some(authentication),
                selected_field: AccountField::Name,
                trusted_authserv_ids: account.trusted_authserv_ids.join(", "),
                credential_ref: account.credential_ref.clone(),
                smtp_host: smtp.map(|smtp| smtp.settings.host.clone()).unwrap_or_default(),
                smtp_port: smtp.map(|smtp| smtp.settings.port.to_string()).unwrap_or_else(|| "465".into()),
                smtp_security: smtp.map(|smtp| smtp.settings.security).unwrap_or(SmtpSecurity::ImplicitTls),
                original_smtp_settings: smtp.map(|smtp| smtp.settings.clone()),
                original_smtp_credential_ref: smtp.map(|smtp| smtp.credential_ref.clone()),
                ..Self::new()
            });
        }
        let settings = account
            .imap
            .as_ref()
            .ok_or_else(|| BackendError::InvalidInput("account is missing IMAP settings".into()))?;
        Ok(Self {
            account_id: Some(account.id),
            original_kind: Some(AccountKind::Imap),
            jmap: false,
            name: account.name.clone(),
            username: settings.username.clone(),
            host: settings.host.clone(),
            jmap_url: String::new(),
            port: settings.port.to_string(),
            security: settings.security,
            authentication,
            oauth_provider: None,
            oauth_client_id: String::new(),
            oauth_reconnect: false,
            had_managed_oauth: false,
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
        } else if self.oauth_provider == Some(OAuthProvider::Google) {
            "enter if required by your desktop OAuth registration"
        } else if self.account_id.is_some() && !self.switching_connection() {
            "unchanged"
        } else {
            "required"
        }
    }

    pub(crate) fn fields(&self) -> impl Iterator<Item = AccountField> + '_ {
        AccountField::ALL.into_iter().filter(|field| match field {
            AccountField::Host | AccountField::Username if self.jmap => {
                self.account_id.is_none() || self.switching_connection()
            }
            AccountField::Port | AccountField::Security | AccountField::SmtpHost
            | AccountField::SmtpPort | AccountField::SmtpSecurity if self.jmap => false,
            AccountField::OAuthClientId => self.oauth_provider.is_some(),
            AccountField::Secret => self.oauth_provider != Some(OAuthProvider::Microsoft),
            _ => true,
        })
    }

    pub(crate) fn switching_connection(&self) -> bool {
        self.original_kind.is_some_and(|kind| (kind == AccountKind::Jmap) != self.jmap)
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
    pub impact: FolderDeletionImpact,
    pub choices: Vec<(FolderDeleteDisposition, String)>,
    pub selected_choice: usize,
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
    pub inbox_class: InboxClass,
    pub actionable_once: bool,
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
    pub event_id: Option<CalendarEventId>,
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
    pub updated: bool,
    pub thread_id: Option<ThreadId>,
    pub return_screen: Screen,
}

pub struct SnoozeEditor {
    pub thread_id: ThreadId,
    pub value: String,
    pub return_screen: Screen,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionLayout {
    #[default]
    Chronological,
    Sender,
    Priority,
}

/// Presentation used by warm mail collections. This is deliberately a UI
/// projection: switching to People never changes trust, contacts, folders, or
/// workflow state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarmListMode {
    #[default]
    Mail,
    People,
    Tasks,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeopleRow {
    pub identity: PeopleIdentity,
    pub display_name: String,
    pub latest_address: String,
    pub latest_received_at: i64,
    pub message_count: u64,
    pub unread_count: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeopleIdentity {
    Contact(ContactId),
    MetaContact(MetaContactId),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaletteChoice {
    #[default]
    Standard,
    HighContrast,
    Monochrome,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeybindingPreset {
    #[default]
    Standard,
    Vim,
    Emacs,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TuiPreferences {
    #[serde(default)]
    pub action_layout: ActionLayout,
    #[serde(default)]
    pub warm_list_mode: WarmListMode,
    #[serde(default)]
    pub palette: PaletteChoice,
    #[serde(default)]
    pub compact_rows: bool,
    #[serde(default)]
    pub key_hints: bool,
    #[serde(default)]
    pub external_editor: Option<String>,
    #[serde(default)]
    pub keybinding_preset: KeybindingPreset,
    #[serde(default = "default_spam_retention_days")]
    pub spam_retention_days: u32,
}

impl Default for TuiPreferences {
    fn default() -> Self {
        Self {
            action_layout: ActionLayout::Chronological,
            warm_list_mode: WarmListMode::Mail,
            palette: PaletteChoice::Standard,
            compact_rows: false,
            key_hints: true,
            external_editor: None,
            keybinding_preset: KeybindingPreset::Standard,
            spam_retention_days: default_spam_retention_days(),
        }
    }
}

const fn default_spam_retention_days() -> u32 {
    // Permanent deletion must be an explicit user choice. A saved non-zero
    // preference still enables the hourly retention job for existing users.
    0
}

pub struct TagEditor {
    pub tag_id: Option<TagId>,
    pub account_id: AccountId,
    pub name: String,
    pub return_screen: Screen,
}

pub struct SavedViewEditor {
    pub id: Option<SavedSearchId>,
    pub name: String,
    pub query: String,
    pub selected_field: usize,
}

pub struct FilterEditor {
    pub id: Option<FilterRuleId>,
    pub name: String,
    pub priority: String,
    pub enabled: bool,
    /// Semicolon-separated declarative checks; parsed into the backend's
    /// finite FilterCondition vocabulary on save.
    pub conditions: String,
    /// Semicolon-separated organization actions; never arbitrary code.
    pub actions: String,
    pub selected_field: usize,
    pub preview: Option<RulePreviewDisplay>,
    /// Human-readable account of a mechanically translated search. This is
    /// presentation only; the finite condition vector remains authoritative.
    pub explanation: Option<String>,
}

pub struct HeuristicEditor {
    pub id: Option<HeuristicId>,
    pub name: String,
    pub enabled: bool,
    pub source: String,
    pub selected_field: usize,
    pub preview: Option<RulePreviewDisplay>,
}

pub struct RulePreviewDisplay {
    pub summary: String,
    pub samples: Vec<String>,
}

pub struct TaskEditor {
    pub task_id: Option<MailTaskId>,
    pub message_id: MessageId,
    pub description: String,
    pub return_screen: Screen,
    pub return_selected: usize,
}

pub struct MetaContactEditor {
    pub id: Option<MetaContactId>,
    pub name: String,
    pub kind: MetaContactKind,
    pub list_id: String,
    pub warm_route: WarmRoute,
    pub show_in_main: bool,
    pub remote_folder_id: Option<FolderId>,
    pub member_contact_ids: Vec<ContactId>,
    pub selected_field: usize,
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
            selected_field: 0,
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
            selected_field: 0,
        }
    }
}

pub struct ContactTransferEditor {
    pub path: String,
    pub exporting: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenPgpKeyEditorMode {
    GenerateSoftware,
    ImportSoftware,
    RegisterGnuPg,
    RegisterYubiKey,
    ImportPublicCertificate,
}

pub struct OpenPgpKeyEditor {
    pub mode: OpenPgpKeyEditorMode,
    pub signing_profile: OpenPgpSigningProfile,
    pub account_index: usize,
    pub value: String,
    pub auxiliary: String,
    pub gnu_pg_home: String,
    pub selected_field: usize,
    pub passphrase_entered: bool,
    passphrase: Zeroizing<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageTransferMode {
    BackupProfile,
    ExportMail,
    ImportMail,
    SetAccountQuota,
}

pub struct StorageTransferEditor {
    pub mode: StorageTransferMode,
    pub format: MailExportFormat,
    pub account_id: Option<AccountId>,
    pub value: String,
}

#[derive(Default)]
pub struct ManagementState {
    pub drafts: Vec<Draft>,
    pub submissions: Vec<Submission>,
    pub tags: Vec<UserTag>,
    pub message_tags: HashSet<TagId>,
    pub tag_editor: Option<TagEditor>,
    pub tag_return_screen: Screen,
    pub tag_message_id: Option<MessageId>,
    pub saved_views: Vec<SavedSearch>,
    pub saved_view_editor: Option<SavedViewEditor>,
    pub saved_view_return_screen: Screen,
    pub filter_rules: Vec<FilterRule>,
    pub heuristics: Vec<Heuristic>,
    pub similarity_rules: Vec<SimilarityRule>,
    pub rule_tab: usize,
    pub filter_editor: Option<FilterEditor>,
    pub heuristic_editor: Option<HeuristicEditor>,
    pub contact_history: Vec<ContactAddressHistoryEntry>,
    pub active_contact_id: Option<ContactId>,
    pub merge_target: Option<ContactId>,
    pub contact_certificates: Vec<OpenPgpCertificate>,
    pub contact_transfer: Option<ContactTransferEditor>,
    pub selected_calendar_event: Option<CalendarEvent>,
    pub pending_calendar_event_delete: Option<CalendarEventId>,
    pub snooze_editor: Option<SnoozeEditor>,
    pub onboarding_review: Option<lizard_mail_backend::OnboardingReview>,
    pub openpgp_search: Option<OpenPgpSearchStatus>,
    pub openpgp_providers: Vec<OpenPgpSecretKeyProvider>,
    pub openpgp_key_editor: Option<OpenPgpKeyEditor>,
    pub pending_openpgp_provider_delete: Option<(AccountId, String)>,
    pub body_policies: HashMap<AccountId, AccountBodyPolicy>,
    pub storage_usage: Option<lizard_mail_backend::StorageUsage>,
    pub storage_audit: Option<lizard_mail_backend::IntegrityAuditReport>,
    pub storage_quotas: HashMap<AccountId, lizard_mail_backend::AccountStorageQuota>,
    pub storage_transfer: Option<StorageTransferEditor>,
    pub pending_spam_message: Option<MessageId>,
    pub heuristic_evaluations: Vec<HeuristicEvaluation>,
    pub filter_evaluations: Vec<FilterRuleEvaluation>,
    pub mail_tasks: Vec<MailTask>,
    pub task_editor: Option<TaskEditor>,
    pub spam_return_screen: Screen,
    pub preferences: TuiPreferences,
    pub settings_return_screen: Screen,
    pub external_editor_value: Option<String>,
}

impl Default for Screen {
    fn default() -> Self {
        Self::Queue(WorkflowView::WarmAction)
    }
}

struct SmtpWorkerTask {
    cancellation: CancellationToken,
    handle: JoinHandle<Result<()>>,
}

struct AccountSyncTask {
    account_id: AccountId,
    announce: bool,
    begin_contact_onboarding: bool,
    handle: JoinHandle<Result<MailSyncReport>>,
}

enum MailSyncReport {
    Imap(ImapAccountSyncReport),
    Jmap(lizard_mail_backend::JmapSyncReport),
}

struct OAuthAccountTask {
    handle: JoinHandle<Result<OAuthConnectedAccount>>,
    cancel: CancellationToken,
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
        updated: bool,
    },
}

struct CalendarTask {
    handle: JoinHandle<Result<CalendarTaskOutput>>,
}

struct SpamRetentionReport {
    deleted_messages: u64,
    accounts: HashSet<AccountId>,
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
    AddressBooks,
    DirectoryKey(crossterm::event::KeyEvent),
    DirectoryPaste(Zeroizing<String>),
    CompleteRecipient(usize),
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
    ConfirmAttachmentExport,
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
    OutgoingDrafts,
    OutgoingOutbox,
    OutgoingSent,
    OutgoingResume,
    OutgoingDeleteDraft,
    OutgoingRetry,
    OutgoingReconnect,
    OutgoingCancel,
    SearchStart,
    SearchSubmit,
    SearchCancel,
    SearchSave,
    SearchCreateRule,
    TaskStart,
    TaskEdit,
    TaskSave,
    TaskComplete,
    TaskDelete,
    SavedViews,
    SavedViewNew,
    SavedViewEdit,
    SavedViewSave,
    SavedViewDelete,
    Folders,
    FolderOpenShortcut(u8),
    FolderBeginBind,
    FolderBind(u8),
    FolderNew,
    FolderRename,
    FolderSave,
    FolderDelete,
    FolderPreviousDeleteChoice,
    FolderNextDeleteChoice,
    FolderConfirmDelete,
    FolderToggleSubscription,
    MessageMoveStart,
    MessageMoveConfirm,
    TrashMessage,
    ConfirmLocalDelete,
    ReportMalicious,
    RescueSpam,
    ExplainSpam,
    SpamDeleteNow,
    SpamConfirmDeleteNow,
    SpamEmpty,
    SpamConfirmEmpty,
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
    Tags,
    TagNew,
    TagRename,
    TagSave,
    TagDelete,
    MessageTags,
    MessageTagToggle,
    Accounts,
    Help,
    MarkDone,
    Reopen,
    MarkWaiting,
    SnoozeStart,
    SnoozeConfirm,
    SnoozePresetDays(i64),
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
    OnboardingToggleNotify,
    OnboardingCycleRemoteContent,
    OnboardingSkip,
    OnboardingFinish,
    OnboardingRerun,
    AccountNew,
    AccountNewJmap,
    AccountEdit,
    AccountSave,
    AccountSync,
    AccountDelete,
    AccountConfirmDelete,
    AccountForceDelete,
    AccountCancelDelete,
    ContactEdit,
    ContactProfile,
    ContactNew,
    ContactAddSender,
    ContactSave,
    ContactHistory,
    ContactKeys,
    ContactGroups,
    ContactGroupToggle,
    ContactKeyAccept,
    ContactKeyRetire,
    ContactMerge,
    ContactMergeConfirm,
    ContactTransfer,
    ContactTransferToggle,
    ContactTransferConfirm,
    MetaContacts,
    MetaContactNewGroup,
    MetaContactNewList,
    MetaContactEdit,
    MetaContactSave,
    MetaContactDelete,
    MetaContactMembers,
    MetaContactToggleMember,
    MailingListSuggestions,
    MailingListAccept,
    MailingListDismiss,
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
    CalendarEventOpen,
    CalendarEventEditExisting,
    CalendarEventDelete,
    CalendarEventConfirmDelete,
    CalendarEventFromMessage,
    CalendarEventSave,
    CalendarEventMarkDone,
    CalendarEventKeepOpen,
    MessageEvidence,
    Rules,
    RuleCycleTab,
    RuleNew,
    RuleEdit,
    RuleSave,
    RuleToggle,
    RuleDelete,
    RuleReplay,
    RuleUndo,
    Settings,
    SettingsOpen,
    EncryptionToggleSearch,
    OpenPgpGenerateKey,
    OpenPgpImportSecretKey,
    OpenPgpRegisterGnuPg,
    OpenPgpRegisterYubiKey,
    OpenPgpImportPublicCertificate,
    OpenPgpSaveKey,
    OpenPgpSetDefaultProvider,
    OpenPgpDeleteProvider,
    OpenPgpConfirmDeleteProvider,
    StorageCycleOffline,
    StorageCycleRetention,
    StorageCycleSpamRetention,
    StorageAudit,
    StorageBeginBackup,
    StorageBeginExport,
    StorageBeginImport,
    StorageBeginQuota,
    StorageCycleTransferFormat,
    StorageConfirmTransfer,
    SecurityToggleExecutableAttachments,
    AppearanceCyclePalette,
    AppearanceToggleCompact,
    AppearanceToggleHints,
    AppearanceCycleKeybindings,
    AppearanceEditExternalEditor,
    AppearanceSaveExternalEditor,
    ActionCycleLayout,
    ToggleWarmListMode,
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
    pub jmap_submission_accounts: HashSet<AccountId>,
    pub account_editor: Option<AccountEditor>,
    pub compose_editor: Option<ComposeEditor>,
    pub compose_draft_security: Option<OpenPgpDraftSecurity>,
    pub compose_account_candidates: Vec<AccountId>,
    pub compose_attachment_path: Option<String>,
    pub compose_attachment_selected: usize,
    compose_return_screen: Screen,
    compose_return_selected: usize,
    pub message_attachment_view: Option<MessageAttachmentView>,
    pub attachment_export_warning: Option<UninspectableArchiveWarning>,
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
    pub pending_account_delete_impact: Option<AccountRemovalImpact>,
    pending_local_delete: Option<(MessageId, ThreadId, Screen)>,
    pub onboarding_account: Option<AccountId>,
    pub suggestions: Vec<ContactSuggestion>,
    pub onboarding_edit: Option<OnboardingEdit>,
    pub similarity_preview: Option<SimilarityPreview>,
    pub similarity_selected: usize,
    similarity_return_screen: Option<Screen>,
    pub contacts: Vec<Contact>,
    pub directory: carddav::State,
    pub contact_relationships: HashMap<ContactId, ContactRelationship>,
    pub contact_editor: Option<ContactEditor>,
    pub meta_contacts: Vec<MetaContact>,
    pub mailing_list_suggestions: Vec<MailingListSuggestion>,
    pub meta_contact_editor: Option<MetaContactEditor>,
    pub active_meta_contact_id: Option<MetaContactId>,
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
    caldav_config: CalDavEngineConfig,
    caldav_isolation: CalDavIsolationConfig,
    pub management: ManagementState,
    pub contact_names: HashMap<String, String>,
    /// The selected person while drilling into an exact-sender virtual inbox.
    /// This is presentation state only; opening the view never moves mail.
    pub warm_people_contact_id: Option<ContactId>,
    pub warm_people_meta_id: Option<MetaContactId>,
    people_group_return_screen: Screen,
    people_group_return_selected: usize,
    warm_people_list_selected: usize,
    pub warm_people_rows: Vec<PeopleRow>,
    pub contact_messages: Vec<MessageSummary>,
    pub contact_messages_has_more: bool,
    contact_messages_return_screen: Screen,
    contact_messages_folder_id: Option<FolderId>,
    pub status: Option<String>,
    pub background_status: Option<String>,
    pub security_override: bool,
    pub allow_executable_attachments: bool,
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
    oauth_account_task: Option<OAuthAccountTask>,
    sync_queue: VecDeque<QueuedSync>,
    auto_sync: bool,
    auto_sync_interval: StdDuration,
    last_auto_sync: Option<Instant>,
    last_sync_progress_refresh: Option<Instant>,
    smtp_worker: Option<SmtpWorkerTask>,
    spam_retention_task: Option<JoinHandle<Result<SpamRetentionReport>>>,
    last_spam_retention: Option<Instant>,
    pending_submission: Option<SubmissionId>,
    last_submission_refresh: Option<Instant>,
    server_events: Option<lizard_mail_backend::EventSubscription>,
    pub quit: bool,
}

impl MailApp {
    pub async fn open(backend: impl Into<Backend>) -> Result<Self> {
        let backend = backend.into();
        let accounts = backend.accounts().list().await?;
        let contacts = backend.contacts().list().await?;
        let meta_contacts = backend.meta_contacts().list().await?;
        let contact_relationships = backend
            .contacts()
            .relationships()
            .await?
            .into_iter()
            .map(|relationship| (relationship.contact_id, relationship))
            .collect();
        let mut onboarding_account = None;
        for account in &accounts {
            if backend
                .onboarding()
                .state(account.id)
                .await?
                .completed_at
                .is_none()
            {
                onboarding_account = Some(account.id);
                break;
            }
        }
        let suggestions = if let Some(account_id) = onboarding_account {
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
        };
        let mut initial_onboarding_review = None;
        if let Some(account_id) = onboarding_account {
            if suggestions.is_empty() {
                let review = backend.onboarding().review(account_id).await?;
                if review.accepted_contacts > 0 || review.dismissed_senders > 0 {
                    initial_onboarding_review = Some(review);
                } else {
                    if !backend.is_read_only() {
                        backend.onboarding().complete(account_id, false).await?;
                    }
                    onboarding_account = None;
                }
            }
        }
        let screen = if accounts.is_empty() {
            Screen::AccountEdit
        } else if initial_onboarding_review.is_some() {
            Screen::OnboardingReview
        } else if suggestions.is_empty() {
            Screen::Queue(WorkflowView::WarmAction)
        } else {
            Screen::Onboarding
        };
        let mut smtp_accounts = HashMap::new();
        let mut jmap_submission_accounts = HashSet::new();
        for account in &accounts {
            if account.kind == AccountKind::Jmap && backend.jmap().can_submit(account.id).await? {
                jmap_submission_accounts.insert(account.id);
            }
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
        let preferences = backend
            .preferences()
            .get::<TuiPreferences>("tui.preferences")
            .await?
            .unwrap_or_default();
        let allow_executable_attachments = backend
            .preferences()
            .get::<bool>(ALLOW_EXECUTABLE_ATTACHMENTS_PREFERENCE)
            .await?
            .unwrap_or(false);
        let server_events =
            matches!(backend, Backend::Http(_)).then(|| backend.events().subscribe());
        let directory = carddav::State::open(&backend).await;
        let mut app = Self {
            backend,
            directory,
            screen,
            previous_screen: Screen::Queue(WorkflowView::WarmAction),
            threads: Vec::new(),
            selected: 0,
            current_thread: None,
            account_editor: accounts.is_empty().then(AccountEditor::new),
            accounts,
            account_states: HashMap::new(),
            smtp_accounts,
            jmap_submission_accounts,
            pending_account_delete: None,
            pending_account_delete_impact: None,
            pending_local_delete: None,
            compose_editor: None,
            compose_draft_security: None,
            compose_account_candidates: Vec::new(),
            compose_attachment_path: None,
            compose_attachment_selected: 0,
            compose_return_screen: Screen::Queue(WorkflowView::WarmAction),
            compose_return_selected: 0,
            message_attachment_view: None,
            attachment_export_warning: None,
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
            meta_contacts,
            mailing_list_suggestions: Vec::new(),
            meta_contact_editor: None,
            active_meta_contact_id: None,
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
            caldav_config: CalDavEngineConfig::default(),
            caldav_isolation: CalDavIsolationConfig::default(),
            management: ManagementState {
                preferences,
                onboarding_review: initial_onboarding_review,
                ..ManagementState::default()
            },
            contact_names: HashMap::new(),
            warm_people_contact_id: None,
            warm_people_meta_id: None,
            people_group_return_screen: Screen::Queue(WorkflowView::WarmAction),
            people_group_return_selected: 0,
            warm_people_list_selected: 0,
            warm_people_rows: Vec::new(),
            contact_messages: Vec::new(),
            contact_messages_has_more: false,
            contact_messages_return_screen: Screen::Queue(WorkflowView::WarmAction),
            contact_messages_folder_id: None,
            status: None,
            background_status: None,
            security_override: false,
            allow_executable_attachments,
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
            oauth_account_task: None,
            sync_queue: VecDeque::new(),
            auto_sync: false,
            auto_sync_interval: DEFAULT_AUTO_SYNC_INTERVAL,
            last_auto_sync: None,
            last_sync_progress_refresh: None,
            smtp_worker: Some(smtp_worker),
            spam_retention_task: None,
            last_spam_retention: None,
            pending_submission: None,
            last_submission_refresh: None,
            server_events,
            quit: false,
        };
        app.rebuild_contact_names();
        app.refresh_folders().await?;
        app.initialize_default_folder_shortcuts().await?;
        app.refresh().await?;
        Ok(app)
    }

    /// Override CalDAV protocol and isolation settings for an embedding or
    /// integration harness. The normal TUI keeps the fail-closed defaults.
    pub fn configure_caldav(
        &mut self,
        config: CalDavEngineConfig,
        isolation: CalDavIsolationConfig,
    ) {
        self.caldav_config = config;
        self.caldav_isolation = isolation;
    }

    fn caldav_engine(&self) -> Result<CalDavClient> {
        self.backend.managed_caldav_engine_with_isolation(
            self.caldav_config.clone(),
            self.caldav_isolation.clone(),
        )
    }

    pub async fn refresh(&mut self) -> Result<()> {
        match self.screen {
            Screen::CardDav => self.directory.reload(&self.backend).await?,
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
                self.apply_action_layout();
                if self.management.preferences.warm_list_mode == WarmListMode::People
                    && matches!(workflow, WorkflowView::WarmAction | WorkflowView::WarmFyi)
                {
                    self.refresh_people_rows(Some(workflow), None).await?;
                } else {
                    self.warm_people_rows.clear();
                }
                if self.management.preferences.warm_list_mode == WarmListMode::Tasks
                    && matches!(workflow, WorkflowView::WarmAction | WorkflowView::WarmFyi)
                {
                    self.refresh_mail_tasks().await?;
                }
                self.clamp_selection();
            }
            Screen::Contacts => {
                self.refresh_contacts().await?;
                self.refresh_meta_contacts().await?;
                self.refresh_mailing_list_suggestions().await?;
                self.clamp_selection();
            }
            Screen::MetaContacts | Screen::MetaContactMembers | Screen::ContactGroups => {
                self.refresh_meta_contacts().await?;
                self.refresh_contacts().await?;
                self.clamp_selection();
            }
            Screen::MailingListSuggestions => {
                self.refresh_mailing_list_suggestions().await?;
                self.clamp_selection();
            }
            Screen::MetaContactPeople => {
                self.refresh_people_rows_for_active_group().await?;
                self.clamp_selection();
            }
            Screen::Folders | Screen::FolderBind => {
                self.refresh_folders().await?;
                self.clamp_selection();
            }
            Screen::FolderMessages => {
                self.refresh_folder_messages().await?;
                if self.management.preferences.warm_list_mode == WarmListMode::People {
                    self.refresh_people_rows(None, self.current_folder_id)
                        .await?;
                }
            }
            Screen::ContactMessages => {
                self.refresh_contact_messages().await?;
                self.refresh_contact_source_people_rows().await?;
            }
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
            Screen::OutgoingDrafts | Screen::OutgoingOutbox | Screen::OutgoingSent => {
                self.refresh_outgoing().await?;
            }
            Screen::Tags => self.refresh_tags().await?,
            Screen::SavedViews => self.refresh_saved_views().await?,
            Screen::Rules => self.refresh_rules().await?,
            Screen::EncryptionSettings => self.refresh_encryption_settings().await?,
            Screen::StorageSettings => self.refresh_storage_settings().await?,
            Screen::Compose
            | Screen::ComposeAccount
            | Screen::ComposeAttachments
            | Screen::ComposeAttachmentPath
            | Screen::ComposeReview
            | Screen::MessageAttachments
            | Screen::AttachmentReview
            | Screen::MessageExport
            | Screen::RawMessage
            | Screen::MessageMove
            | Screen::SpamExplanation
            | Screen::SearchInput
            | Screen::SearchResults
            | Screen::FolderEdit
            | Screen::FolderDeleteConfirm
            | Screen::LocalDeleteConfirm
            | Screen::AccountEdit
            | Screen::AccountDeleteConfirm
            | Screen::CalendarAccountEdit
            | Screen::CalendarAccountDeleteConfirm
            | Screen::CalendarEventEdit
            | Screen::CalendarEventCreated
            | Screen::CalendarEventDetail
            | Screen::CalendarEventDeleteConfirm
            | Screen::Onboarding
            | Screen::OnboardingEdit
            | Screen::OnboardingReview
            | Screen::ContactEdit
            | Screen::ContactHistory
            | Screen::ContactMerge
            | Screen::ContactKeys
            | Screen::ContactTransfer
            | Screen::MetaContactEdit
            | Screen::SimilarityPreview
            | Screen::MessageEvidence
            | Screen::SnoozeEdit
            | Screen::TagEdit
            | Screen::MessageTags
            | Screen::SavedViewEdit
            | Screen::FilterRuleEdit
            | Screen::HeuristicEdit
            | Screen::TaskEdit
            | Screen::SpamDeleteConfirm
            | Screen::SpamEmptyConfirm
            | Screen::Settings
            | Screen::AttachmentSecuritySettings
            | Screen::AppearanceSettings
            | Screen::OpenPgpKeyEdit
            | Screen::OpenPgpProviderDeleteConfirm
            | Screen::StorageTransfer
            | Screen::ExternalEditorEdit
            | Screen::Help => {}
        }
        Ok(())
    }

    pub async fn dispatch(&mut self, command: AppCommand) -> Result<()> {
        if self.screen == Screen::AccountEdit
            && self.account_signing_in()
            && !matches!(command, AppCommand::Back | AppCommand::Quit)
        {
            return Ok(());
        }
        self.status = None;
        match command {
            AppCommand::AddressBooks => {
                self.directory.reload(&self.backend).await?;
                self.screen = Screen::CardDav;
            }
            AppCommand::DirectoryKey(key) => self.directory_key(key).await?,
            AppCommand::DirectoryPaste(value) => self.directory.paste(&value),
            AppCommand::CompleteRecipient(i) => self.complete_recipient(i),
            AppCommand::Quit => {
                if let Some(worker) = &self.smtp_worker {
                    worker.cancellation.cancel();
                }
                if let Some(task) = &self.calendar_task {
                    task.handle.abort();
                }
                if let Some(task) = &self.oauth_account_task {
                    task.cancel.cancel();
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
            AppCommand::ConfirmAttachmentExport => self.confirm_attachment_export(),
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
            AppCommand::OutgoingDrafts => self.open_outgoing(Screen::OutgoingDrafts).await?,
            AppCommand::OutgoingOutbox => self.open_outgoing(Screen::OutgoingOutbox).await?,
            AppCommand::OutgoingSent => self.open_outgoing(Screen::OutgoingSent).await?,
            AppCommand::OutgoingResume => self.resume_selected_draft().await?,
            AppCommand::OutgoingDeleteDraft => self.delete_selected_draft().await?,
            AppCommand::OutgoingRetry => self.retry_selected_submission().await?,
            AppCommand::OutgoingReconnect => {
                if self.backend.access() != lizard_mail_backend::http_api::Access::Admin {
                    self.status =
                        Some("Reconnecting an account requires backend admin access".into());
                    return Ok(());
                }
                if let Some(id) = self
                    .visible_submissions(false)
                    .get(self.selected)
                    .filter(|submission| submission.awaits_oauth_reconnect())
                    .map(|submission| submission.account_id)
                {
                    self.begin_account_edit(id).await?;
                }
            }
            AppCommand::OutgoingCancel => self.cancel_selected_submission().await?,
            AppCommand::SearchStart => self.begin_search(),
            AppCommand::SearchSubmit => self.submit_search().await?,
            AppCommand::SearchCancel => self.cancel_search().await?,
            AppCommand::SearchSave => self.begin_save_search(),
            AppCommand::SearchCreateRule => self.begin_rule_from_search(),
            AppCommand::TaskStart => self.begin_mail_task().await?,
            AppCommand::TaskEdit => self.edit_selected_mail_task(),
            AppCommand::TaskSave => self.save_mail_task().await?,
            AppCommand::TaskComplete => self.complete_selected_mail_task().await?,
            AppCommand::TaskDelete => self.delete_selected_mail_task().await?,
            AppCommand::SavedViews => self.open_saved_views().await?,
            AppCommand::SavedViewNew => self.begin_new_saved_view(),
            AppCommand::SavedViewEdit => self.begin_edit_saved_view(),
            AppCommand::SavedViewSave => self.save_saved_view().await?,
            AppCommand::SavedViewDelete => self.delete_saved_view().await?,
            AppCommand::Folders => self.open_folders().await?,
            AppCommand::FolderOpenShortcut(digit) => self.open_folder_shortcut(digit).await?,
            AppCommand::FolderBeginBind => self.begin_folder_bind(),
            AppCommand::FolderBind(digit) => self.bind_selected_folder(digit).await?,
            AppCommand::FolderNew => self.begin_new_folder(),
            AppCommand::FolderRename => self.begin_folder_rename(),
            AppCommand::FolderSave => self.save_folder().await?,
            AppCommand::FolderDelete => self.begin_folder_delete().await?,
            AppCommand::FolderPreviousDeleteChoice => self.cycle_folder_delete_choice(-1),
            AppCommand::FolderNextDeleteChoice => self.cycle_folder_delete_choice(1),
            AppCommand::FolderConfirmDelete => self.confirm_folder_delete().await?,
            AppCommand::FolderToggleSubscription => self.toggle_folder_subscription().await?,
            AppCommand::MessageMoveStart => self.begin_message_move().await?,
            AppCommand::MessageMoveConfirm => self.confirm_message_move().await?,
            AppCommand::TrashMessage => {
                if self.tasks_mode() {
                    self.delete_selected_mail_task().await?;
                } else {
                    self.trash_selected_message().await?;
                }
            }
            AppCommand::ConfirmLocalDelete => self.confirm_local_delete().await?,
            AppCommand::ReportMalicious => self.report_selected_malicious().await?,
            AppCommand::RescueSpam => self.rescue_selected_spam().await?,
            AppCommand::ExplainSpam => self.explain_selected_spam().await?,
            AppCommand::SpamDeleteNow => self.begin_spam_delete(),
            AppCommand::SpamConfirmDeleteNow => self.confirm_spam_delete().await?,
            AppCommand::SpamEmpty => self.begin_empty_spam(),
            AppCommand::SpamConfirmEmpty => self.confirm_empty_spam().await?,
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
            AppCommand::Tags => self.open_tags().await?,
            AppCommand::TagNew => self.begin_new_tag(),
            AppCommand::TagRename => self.begin_tag_rename(),
            AppCommand::TagSave => self.save_tag().await?,
            AppCommand::TagDelete => self.delete_tag().await?,
            AppCommand::MessageTags => self.open_message_tags().await?,
            AppCommand::MessageTagToggle => self.toggle_message_tag().await?,
            AppCommand::Accounts => self.open_accounts().await?,
            AppCommand::Help => {
                self.previous_screen = self.screen;
                self.screen = Screen::Help;
                self.reset_reader_scroll();
            }
            AppCommand::MarkDone => {
                if self.tasks_mode() {
                    self.complete_selected_mail_task().await?;
                } else {
                    self.set_selected_work_state(ThreadWorkStatus::Done).await?;
                }
            }
            AppCommand::Reopen => {
                self.set_selected_work_state(ThreadWorkStatus::Active)
                    .await?
            }
            AppCommand::MarkWaiting => {
                self.set_selected_work_state(ThreadWorkStatus::Waiting)
                    .await?
            }
            AppCommand::SnoozeStart => self.begin_snooze(),
            AppCommand::SnoozeConfirm => self.confirm_snooze().await?,
            AppCommand::SnoozePresetDays(days) => self.confirm_snooze_days(days).await?,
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
            AppCommand::OnboardingToggleNotify => self.toggle_onboarding_notify(),
            AppCommand::OnboardingCycleRemoteContent => self.cycle_onboarding_remote_content(),
            AppCommand::OnboardingSkip => self.skip_onboarding().await?,
            AppCommand::OnboardingFinish => self.finish_onboarding().await?,
            AppCommand::OnboardingRerun => self.rerun_onboarding().await?,
            AppCommand::AccountNew => self.begin_new_account(false),
            AppCommand::AccountNewJmap => self.begin_new_account(true),
            AppCommand::AccountEdit => self.begin_selected_account_edit().await?,
            AppCommand::AccountSave => self.save_account().await?,
            AppCommand::AccountSync => self.sync_selected_account()?,
            AppCommand::AccountDelete => self.begin_account_delete().await?,
            AppCommand::AccountConfirmDelete => self.confirm_account_delete().await?,
            AppCommand::AccountForceDelete => self.force_account_delete().await?,
            AppCommand::AccountCancelDelete => self.cancel_account_delete(),
            AppCommand::ContactEdit => self.begin_selected_contact_edit().await?,
            AppCommand::ContactProfile => self.open_sender_profile().await?,
            AppCommand::ContactNew => self.begin_new_contact(),
            AppCommand::ContactAddSender => self.begin_sender_contact().await?,
            AppCommand::ContactSave => self.save_contact().await?,
            AppCommand::ContactHistory => self.open_contact_history().await?,
            AppCommand::ContactKeys => self.open_contact_keys().await?,
            AppCommand::ContactGroups => self.open_contact_groups().await?,
            AppCommand::ContactGroupToggle => self.toggle_selected_contact_group().await?,
            AppCommand::ContactKeyAccept => {
                self.set_selected_contact_key(OpenPgpBindingState::Accepted)
                    .await?
            }
            AppCommand::ContactKeyRetire => {
                self.set_selected_contact_key(OpenPgpBindingState::Retired)
                    .await?
            }
            AppCommand::ContactMerge => self.begin_contact_merge(),
            AppCommand::ContactMergeConfirm => self.confirm_contact_merge().await?,
            AppCommand::ContactTransfer => self.begin_contact_transfer(),
            AppCommand::ContactTransferToggle => self.toggle_contact_transfer(),
            AppCommand::ContactTransferConfirm => self.confirm_contact_transfer().await?,
            AppCommand::MetaContacts => self.open_meta_contacts().await?,
            AppCommand::MetaContactNewGroup => {
                self.begin_new_meta_contact(MetaContactKind::ContactGroup)
            }
            AppCommand::MetaContactNewList => {
                self.begin_new_meta_contact(MetaContactKind::MailingList)
            }
            AppCommand::MetaContactEdit => self.begin_edit_meta_contact(),
            AppCommand::MetaContactSave => self.save_meta_contact().await?,
            AppCommand::MetaContactDelete => self.delete_meta_contact().await?,
            AppCommand::MetaContactMembers => self.open_meta_contact_members(),
            AppCommand::MetaContactToggleMember => self.toggle_meta_contact_member().await?,
            AppCommand::MailingListSuggestions => self.open_mailing_list_suggestions().await?,
            AppCommand::MailingListAccept => self.accept_mailing_list_suggestion(),
            AppCommand::MailingListDismiss => self.dismiss_mailing_list_suggestion().await?,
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
            AppCommand::CalendarEventOpen => self.open_calendar_event_detail(),
            AppCommand::CalendarEventEditExisting => self.begin_existing_calendar_event().await?,
            AppCommand::CalendarEventDelete => self.begin_calendar_event_delete(),
            AppCommand::CalendarEventConfirmDelete => self.confirm_calendar_event_delete().await?,
            AppCommand::CalendarEventFromMessage => self.begin_calendar_event().await?,
            AppCommand::CalendarEventSave => self.save_calendar_event().await?,
            AppCommand::CalendarEventMarkDone => self.finish_calendar_event(true).await?,
            AppCommand::CalendarEventKeepOpen => self.finish_calendar_event(false).await?,
            AppCommand::MessageEvidence => self.open_message_evidence().await?,
            AppCommand::Rules => self.open_rules().await?,
            AppCommand::RuleCycleTab => self.cycle_rule_tab(),
            AppCommand::RuleNew => self.begin_new_rule(),
            AppCommand::RuleEdit => self.begin_edit_rule(),
            AppCommand::RuleSave => self.save_rule().await?,
            AppCommand::RuleToggle => self.toggle_rule().await?,
            AppCommand::RuleDelete => self.delete_rule().await?,
            AppCommand::RuleReplay => self.replay_rule().await?,
            AppCommand::RuleUndo => self.undo_rule().await?,
            AppCommand::Settings => self.open_settings(),
            AppCommand::SettingsOpen => self.open_selected_setting().await?,
            AppCommand::EncryptionToggleSearch => self.toggle_encrypted_search().await?,
            AppCommand::OpenPgpGenerateKey => {
                self.begin_openpgp_key(OpenPgpKeyEditorMode::GenerateSoftware)
            }
            AppCommand::OpenPgpImportSecretKey => {
                self.begin_openpgp_key(OpenPgpKeyEditorMode::ImportSoftware)
            }
            AppCommand::OpenPgpRegisterGnuPg => {
                self.begin_openpgp_key(OpenPgpKeyEditorMode::RegisterGnuPg)
            }
            AppCommand::OpenPgpRegisterYubiKey => {
                self.begin_openpgp_key(OpenPgpKeyEditorMode::RegisterYubiKey)
            }
            AppCommand::OpenPgpImportPublicCertificate => {
                self.begin_openpgp_key(OpenPgpKeyEditorMode::ImportPublicCertificate)
            }
            AppCommand::OpenPgpSaveKey => self.save_openpgp_key().await?,
            AppCommand::OpenPgpSetDefaultProvider => self.set_default_openpgp_provider().await?,
            AppCommand::OpenPgpDeleteProvider => self.begin_delete_openpgp_provider(),
            AppCommand::OpenPgpConfirmDeleteProvider => {
                self.confirm_delete_openpgp_provider().await?
            }
            AppCommand::StorageCycleOffline => self.cycle_storage_offline().await?,
            AppCommand::StorageCycleRetention => self.cycle_storage_retention().await?,
            AppCommand::StorageCycleSpamRetention => self.cycle_spam_retention().await?,
            AppCommand::StorageAudit => self.run_storage_audit().await?,
            AppCommand::StorageBeginBackup => {
                self.begin_storage_transfer(StorageTransferMode::BackupProfile)
            }
            AppCommand::StorageBeginExport => {
                self.begin_storage_transfer(StorageTransferMode::ExportMail)
            }
            AppCommand::StorageBeginImport => {
                self.begin_storage_transfer(StorageTransferMode::ImportMail)
            }
            AppCommand::StorageBeginQuota => {
                self.begin_storage_transfer(StorageTransferMode::SetAccountQuota)
            }
            AppCommand::StorageCycleTransferFormat => self.cycle_storage_transfer_format(),
            AppCommand::StorageConfirmTransfer => self.confirm_storage_transfer().await?,
            AppCommand::SecurityToggleExecutableAttachments => {
                self.toggle_executable_attachments().await?
            }
            AppCommand::AppearanceCyclePalette => self.cycle_palette().await?,
            AppCommand::AppearanceToggleCompact => self.toggle_compact_rows().await?,
            AppCommand::AppearanceToggleHints => self.toggle_key_hints().await?,
            AppCommand::AppearanceCycleKeybindings => self.cycle_keybinding_preset().await?,
            AppCommand::AppearanceEditExternalEditor => self.begin_external_editor_edit(),
            AppCommand::AppearanceSaveExternalEditor => self.save_external_editor().await?,
            AppCommand::ActionCycleLayout => self.cycle_action_layout().await?,
            AppCommand::ToggleWarmListMode => self.toggle_warm_list_mode().await?,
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
        self.poll_directory().await?;
        if let Some(events) = &mut self.server_events {
            let mut changed = false;
            let mut directory_changed = false;
            let mut directory_status = false;
            while let Some(event) = events.try_recv() {
                directory_status |= self.screen == Screen::CardDav
                    && event
                        .as_ref()
                        .is_ok_and(|event| event.kind == "carddav_status");
                directory_changed |= event.as_ref().map_or(true, |event| {
                    event.kind.starts_with("contact_")
                        || matches!(event.kind.as_str(), "carddav_changed" | "contacts_merged")
                });
                changed |= event.map_or(true, |event| {
                    [
                        "message_",
                        "thread_",
                        "draft_",
                        "submission_",
                        "account_",
                        "contact_",
                        "folder_",
                    ]
                    .iter()
                    .any(|prefix| event.kind.starts_with(prefix))
                });
            }
            if directory_changed {
                self.refresh_contacts().await?;
            }
            if directory_changed || directory_status {
                self.directory.reload(&self.backend).await?;
            }
            if (changed || directory_changed)
                && matches!(
                    self.screen,
                    Screen::Queue(_)
                        | Screen::FolderMessages
                        | Screen::ContactMessages
                        | Screen::SearchResults
                        | Screen::Accounts
                        | Screen::OutgoingDrafts
                        | Screen::OutgoingOutbox
                        | Screen::OutgoingSent
                )
            {
                self.refresh().await?;
            }
        }
        self.collect_finished_reader_tasks().await;
        self.collect_smtp_worker().await;
        self.refresh_pending_submission(Instant::now()).await?;
        self.refresh_running_sync_progress(Instant::now()).await?;
        self.collect_finished_sync().await?;
        self.collect_oauth_account().await?;
        self.collect_finished_calendar_task().await?;
        self.collect_spam_retention().await?;
        self.schedule_spam_retention(Instant::now());
        self.schedule_auto_sync(Instant::now());
        self.start_next_queued_sync()
    }

    async fn collect_spam_retention(&mut self) -> Result<()> {
        let Some(task) = self.spam_retention_task.take() else {
            return Ok(());
        };
        if !task.is_finished() {
            self.spam_retention_task = Some(task);
            return Ok(());
        }
        match task.await {
            Ok(Ok(report)) => {
                for account_id in report.accounts {
                    self.enqueue_sync(account_id, false, false);
                }
                if report.deleted_messages > 0 {
                    self.status = Some(format!(
                        "Spam retention permanently deleted {} expired message(s)",
                        report.deleted_messages
                    ));
                    if self.screen == Screen::Queue(WorkflowView::SpamQuarantine) {
                        self.refresh().await?;
                    }
                }
            }
            Ok(Err(error)) => {
                self.status = Some(format!("Spam retention could not run: {error}"));
            }
            Err(error) if error.is_cancelled() => {}
            Err(error) => {
                self.status = Some(format!("Spam retention stopped unexpectedly: {error}"));
            }
        }
        Ok(())
    }

    fn schedule_spam_retention(&mut self, now: Instant) {
        let days = self.management.preferences.spam_retention_days;
        if days == 0
            || self.backend.is_read_only()
            || self.spam_retention_task.is_some()
            || self
                .last_spam_retention
                .is_some_and(|last| now.duration_since(last) < StdDuration::from_secs(60 * 60))
        {
            return;
        }
        self.last_spam_retention = Some(now);
        let backend = self.backend.clone();
        let cutoff = Utc::now()
            .timestamp()
            .saturating_sub(i64::from(days) * 86_400);
        self.spam_retention_task = Some(tokio::spawn(async move {
            purge_expired_spam(backend, cutoff).await
        }));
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
                updated,
            })) => {
                if updated {
                    self.management.selected_calendar_event = Some(event.clone());
                }
                self.calendar_event_editor = None;
                if self.screen == Screen::CalendarEventEdit {
                    self.screen = Screen::CalendarEventCreated;
                }
                self.calendar_event_completion = Some(CalendarEventCompletion {
                    summary: event.summary.unwrap_or_else(|| "(untitled)".into()),
                    updated,
                    thread_id: source_thread_id,
                    return_screen,
                });
                self.status = Some(if updated {
                    "Calendar event updated".into()
                } else {
                    "Calendar event created".into()
                });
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
        if self.accounts.iter().any(|account| account.id == account_id && account.jmap.is_some()) {
            return Ok(());
        }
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
                Screen::Queue(_)
                    | Screen::Folders
                    | Screen::FolderMessages
                    | Screen::ContactMessages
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
                    .fetch_remote_message_content(message_id)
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
            Ok(MailSyncReport::Imap(report)) => {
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
                } else if matches!(self.screen, Screen::Queue(_) | Screen::ContactMessages) {
                    self.refresh().await?;
                }
            }
            Ok(MailSyncReport::Jmap(report)) => {
                if report.download_failures > 0 || report.messages + report.removed > 0 || task.announce {
                    self.background_status = Some(format!(
                        "JMAP synchronized · {} message changes · {} bodies verified · {} pending retry",
                        report.messages + report.removed, report.downloaded, report.download_failures
                    ));
                } else {
                    self.background_status = None;
                }
                if task.begin_contact_onboarding {
                    self.begin_contact_onboarding(task.account_id).await?;
                } else if matches!(self.screen, Screen::Queue(_) | Screen::ContactMessages) {
                    self.refresh().await?;
                }
            }
            Err(error) => {
                self.background_status = Some(format!("Synchronization failed: {error}"));
            }
        }
        Ok(())
    }

    /// Queue one header synchronization per configured mail account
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
            .filter(|account| matches!(account.kind, AccountKind::Imap | AccountKind::Jmap))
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
        let backend = self.backend.clone();
        let jmap = self.accounts.iter().any(|account| account.id == request.account_id && account.kind == AccountKind::Jmap);
        self.background_status = Some(if jmap { "Synchronizing JMAP mail…" } else { "Synchronizing in an isolated worker…" }.into());
        self.account_sync_task = Some(AccountSyncTask {
            account_id: request.account_id,
            announce: request.announce,
            begin_contact_onboarding: request.begin_contact_onboarding,
            handle: tokio::spawn(async move {
                if jmap {
                    backend.jmap().sync_once(request.account_id).await.map(MailSyncReport::Jmap)
                } else {
                    backend.managed_imap_account_engine(ImapAccountEngineConfig::default())?
                        .sync_once(request.account_id).await.map(MailSyncReport::Imap)
                }
            }),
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
        if self.management.preferences.warm_list_mode != WarmListMode::Mail
            && matches!(
                self.screen,
                Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi)
            )
        {
            return None;
        }
        self.threads.get(self.selected)
    }

    pub fn selected_folder_message(&self) -> Option<&MessageSummary> {
        if self.management.preferences.warm_list_mode == WarmListMode::People {
            return None;
        }
        self.folder_messages.get(self.selected)
    }

    pub fn selected_contact_message(&self) -> Option<&MessageSummary> {
        self.contact_messages.get(self.selected)
    }

    pub fn selected_mail_task(&self) -> Option<&MailTask> {
        self.management.mail_tasks.get(self.selected)
    }

    fn selected_mail_thread_id(&self) -> Option<ThreadId> {
        match self.screen {
            Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi)
                if self.management.preferences.warm_list_mode == WarmListMode::Tasks =>
            {
                self.selected_mail_task().map(|task| task.thread_id)
            }
            Screen::Queue(_) => self.selected_thread().map(|thread| thread.id),
            Screen::ContactMessages => self
                .selected_contact_message()
                .map(|message| message.thread_id),
            _ => None,
        }
    }

    pub fn warm_list_mode(&self) -> WarmListMode {
        self.management.preferences.warm_list_mode
    }

    fn tasks_mode(&self) -> bool {
        self.management.preferences.warm_list_mode == WarmListMode::Tasks
            && (matches!(
                self.screen,
                Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi)
            ) || (self.screen == Screen::Reader
                && matches!(
                    self.previous_screen,
                    Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi)
                )))
    }

    pub fn people_contact(&self) -> Option<&Contact> {
        let contact_id = self.warm_people_contact_id?;
        self.contacts
            .iter()
            .find(|contact| contact.id == contact_id)
    }

    pub fn people_meta_contact(&self) -> Option<&MetaContact> {
        let id = self.warm_people_meta_id?;
        self.meta_contacts.iter().find(|meta| meta.id == id)
    }

    pub fn people_rows(&self) -> &[PeopleRow] {
        &self.warm_people_rows
    }

    pub fn visible_threads(&self) -> Vec<&ThreadSummary> {
        self.threads.iter().collect()
    }

    pub fn visible_folder_messages(&self) -> Vec<&MessageSummary> {
        self.folder_messages.iter().collect()
    }

    fn restore_people_selection(&mut self, contact_id: ContactId) {
        self.restore_people_identity(PeopleIdentity::Contact(contact_id));
    }

    fn restore_people_identity(&mut self, identity: PeopleIdentity) {
        self.selected = self
            .people_rows()
            .iter()
            .position(|person| person.identity == identity)
            .unwrap_or(self.warm_people_list_selected);
        self.clamp_selection();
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
                message.dkim_blocks_opening()
                    || message.findings.iter().any(|finding| {
                        finding.dismissed_at.is_none()
                            && finding.presentation == FindingPresentation::OpenInterstitial
                            && finding.severity >= FindingSeverity::Warning
                    })
            })
    }

    pub(crate) fn reader_links_restricted(&self) -> bool {
        self.security_override
            || self.reader_is_blocked()
            || self
                .current_thread
                .as_ref()
                .and_then(|thread| thread.messages.last())
                .is_some_and(|message| message.provider_dkim_pass().is_some())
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
        if let Some(name) = lizard_mail_backend::mailbox_identity(address)
            .and_then(|identity| self.contact_names.get(&identity))
        {
            return format!("{name} <{address}>");
        }
        match claimed_name.filter(|name| !name.trim().is_empty()) {
            Some(name) => format!("{address} claims to be {name}"),
            None => address.to_owned(),
        }
    }

    pub fn contact_name(&self, address: &str) -> Option<&str> {
        self.contact_names
            .get(&lizard_mail_backend::mailbox_identity(address)?)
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

    async fn refresh_meta_contacts(&mut self) -> Result<()> {
        self.meta_contacts = self.backend.meta_contacts().list().await?;
        Ok(())
    }

    async fn refresh_mailing_list_suggestions(&mut self) -> Result<()> {
        self.mailing_list_suggestions = self
            .backend
            .meta_contacts()
            .mailing_list_suggestions(3, 200)
            .await?;
        Ok(())
    }

    async fn open_meta_contacts(&mut self) -> Result<()> {
        self.previous_screen = self.screen;
        self.screen = Screen::MetaContacts;
        self.selected = 0;
        self.refresh_meta_contacts().await?;
        self.refresh_mailing_list_suggestions().await?;
        Ok(())
    }

    fn begin_new_meta_contact(&mut self, kind: MetaContactKind) {
        self.meta_contact_editor = Some(MetaContactEditor::new(kind));
        self.screen = Screen::MetaContactEdit;
    }

    fn begin_edit_meta_contact(&mut self) {
        let Some(meta) = self.meta_contacts.get(self.selected) else {
            return;
        };
        self.meta_contact_editor = Some(MetaContactEditor::from_meta_contact(meta));
        self.screen = Screen::MetaContactEdit;
    }

    async fn save_meta_contact(&mut self) -> Result<()> {
        let Some(editor) = self.meta_contact_editor.take() else {
            return Ok(());
        };
        let value = NewMetaContact {
            name: editor.name.clone(),
            kind: editor.kind,
            list_id: (editor.kind == MetaContactKind::MailingList).then(|| editor.list_id.clone()),
            warm_route: editor.warm_route,
            show_in_main: editor.show_in_main,
            remote_folder_id: editor.remote_folder_id,
            member_contact_ids: editor.member_contact_ids.clone(),
        };
        let saved = match editor.id {
            Some(id) => self.backend.meta_contacts().update(id, value).await,
            None => self.backend.meta_contacts().add(value).await,
        };
        let saved = match saved {
            Ok(saved) => saved,
            Err(error) => {
                self.meta_contact_editor = Some(editor);
                return Err(error);
            }
        };
        self.refresh_meta_contacts().await?;
        self.selected = self
            .meta_contacts
            .iter()
            .position(|meta| meta.id == saved.id)
            .unwrap_or(0);
        self.screen = Screen::MetaContacts;
        self.status = Some(match saved.kind {
            MetaContactKind::ContactGroup => {
                "Contact group saved; press m to choose overlapping members".into()
            }
            MetaContactKind::MailingList => {
                "Mailing-list contact saved; unknown posters remain Cold".into()
            }
        });
        Ok(())
    }

    async fn delete_meta_contact(&mut self) -> Result<()> {
        let Some(meta) = self.meta_contacts.get(self.selected).cloned() else {
            return Ok(());
        };
        self.backend.meta_contacts().remove(meta.id).await?;
        self.refresh_meta_contacts().await?;
        self.clamp_selection();
        self.status = Some(format!(
            "Removed virtual {} {:?}; contacts and messages were not deleted",
            meta.name, meta.kind
        ));
        Ok(())
    }

    fn open_meta_contact_members(&mut self) {
        let Some(meta) = self.meta_contacts.get(self.selected) else {
            return;
        };
        self.active_meta_contact_id = Some(meta.id);
        self.screen = Screen::MetaContactMembers;
        self.selected = 0;
    }

    async fn toggle_meta_contact_member(&mut self) -> Result<()> {
        let (Some(meta_id), Some(contact)) = (
            self.active_meta_contact_id,
            self.contacts.get(self.selected).cloned(),
        ) else {
            return Ok(());
        };
        let Some(meta) = self
            .meta_contacts
            .iter()
            .find(|meta| meta.id == meta_id)
            .cloned()
        else {
            return Ok(());
        };
        let mut member_contact_ids = meta.member_contact_ids.clone();
        if let Some(position) = member_contact_ids.iter().position(|id| *id == contact.id) {
            member_contact_ids.remove(position);
        } else {
            member_contact_ids.push(contact.id);
        }
        let value = NewMetaContact {
            name: meta.name,
            kind: meta.kind,
            list_id: meta.list_id,
            warm_route: meta.warm_route,
            show_in_main: meta.show_in_main,
            remote_folder_id: meta.remote_folder_id,
            member_contact_ids,
        };
        if let Err(error) = self.backend.meta_contacts().update(meta_id, value).await {
            self.status = Some(error.to_string());
            return Ok(());
        }
        self.refresh_meta_contacts().await?;
        self.status =
            Some("Meta-contact membership updated; overlapping virtual groups are allowed".into());
        Ok(())
    }

    async fn open_mailing_list_suggestions(&mut self) -> Result<()> {
        self.refresh_mailing_list_suggestions().await?;
        self.screen = Screen::MailingListSuggestions;
        self.selected = 0;
        Ok(())
    }

    fn accept_mailing_list_suggestion(&mut self) {
        let Some(suggestion) = self.mailing_list_suggestions.get(self.selected).cloned() else {
            return;
        };
        let mut editor = MetaContactEditor::new(MetaContactKind::MailingList);
        editor.name = suggestion.proposed_name;
        editor.list_id = suggestion.list_id;
        editor.member_contact_ids = suggestion.known_contact_ids;
        self.meta_contact_editor = Some(editor);
        self.screen = Screen::MetaContactEdit;
        self.status = Some(
            "Choose Action/FYI and whether list mail belongs in the ordinary mail view, then Ctrl-S"
                .into(),
        );
    }

    async fn dismiss_mailing_list_suggestion(&mut self) -> Result<()> {
        let Some(suggestion) = self.mailing_list_suggestions.get(self.selected).cloned() else {
            return Ok(());
        };
        self.backend
            .meta_contacts()
            .dismiss_mailing_list_suggestion(&suggestion.list_id)
            .await?;
        self.refresh_mailing_list_suggestions().await?;
        self.clamp_selection();
        self.status = Some("Mailing-list suggestion dismissed".into());
        Ok(())
    }

    async fn refresh_mail_tasks(&mut self) -> Result<()> {
        self.management.mail_tasks = self
            .backend
            .mail_tasks()
            .list(Some(MailTaskStatus::Open), 500)
            .await?;
        Ok(())
    }

    async fn begin_mail_task(&mut self) -> Result<()> {
        let Some((message_id, _)) = self.selected_message_identity() else {
            self.status = Some("Select a message before adding a task".into());
            return Ok(());
        };
        let existing = self.backend.mail_tasks().for_message(message_id).await?;
        self.management.task_editor = Some(TaskEditor {
            task_id: existing.as_ref().map(|task| task.id),
            message_id,
            description: existing.map(|task| task.description).unwrap_or_default(),
            return_screen: self.screen,
            return_selected: self.selected,
        });
        self.screen = Screen::TaskEdit;
        self.status = Some("Describe the concrete next step in one line".into());
        Ok(())
    }

    fn edit_selected_mail_task(&mut self) {
        let Some(task) = self.selected_mail_task().cloned() else {
            return;
        };
        self.management.task_editor = Some(TaskEditor {
            task_id: Some(task.id),
            message_id: task.message_id,
            description: task.description,
            return_screen: self.screen,
            return_selected: self.selected,
        });
        self.screen = Screen::TaskEdit;
    }

    async fn save_mail_task(&mut self) -> Result<()> {
        let Some(editor) = self.management.task_editor.take() else {
            return Ok(());
        };
        let return_screen = editor.return_screen;
        let return_selected = editor.return_selected;
        let description = editor.description.trim().to_owned();
        if description.is_empty() {
            self.status = Some("A task needs a one-line description".into());
            self.management.task_editor = Some(editor);
            return Ok(());
        }
        if let Err(error) = self
            .backend
            .mail_tasks()
            .upsert(NewMailTask {
                message_id: editor.message_id,
                description,
            })
            .await
        {
            self.management.task_editor = Some(editor);
            return Err(error);
        }
        self.screen = return_screen;
        self.selected = return_selected;
        if self.management.preferences.warm_list_mode == WarmListMode::Tasks {
            self.refresh_mail_tasks().await?;
            self.clamp_selection();
        }
        self.status = Some(if editor.task_id.is_some() {
            "Task updated".into()
        } else {
            "Task added to the Tasks view".into()
        });
        Ok(())
    }

    async fn complete_selected_mail_task(&mut self) -> Result<()> {
        let Some(task) = self.selected_mail_task().cloned() else {
            return Ok(());
        };
        self.backend
            .mail_tasks()
            .set_status(task.id, MailTaskStatus::Done)
            .await?;
        self.management.mail_tasks.remove(self.selected);
        self.advance_after_task_removal();
        self.status = Some("Task completed; the underlying conversation was not changed".into());
        Ok(())
    }

    async fn delete_selected_mail_task(&mut self) -> Result<()> {
        let Some(task) = self.selected_mail_task().cloned() else {
            return Ok(());
        };
        self.backend.mail_tasks().remove(task.id).await?;
        self.management.mail_tasks.remove(self.selected);
        self.advance_after_task_removal();
        self.status = Some("Task removed; the underlying message was not deleted".into());
        Ok(())
    }

    fn advance_after_task_removal(&mut self) {
        self.selected = self
            .selected
            .min(self.management.mail_tasks.len().saturating_sub(1));
        if self.screen != Screen::Reader {
            return;
        }
        self.cancel_reader_tasks();
        self.current_thread = None;
        self.security_override = false;
        self.reset_reader_scroll();
        self.clear_reader_html();
        if let Some(task) = self.selected_mail_task().cloned() {
            self.reader_target_message_id = Some(task.message_id);
            self.start_reader_load(task.thread_id);
        } else {
            self.reader_target_message_id = None;
            self.screen = self.previous_screen;
        }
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
        for account in &self.accounts {
            for state in self.backend.remote_mailbox_states(account).await? {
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
                // A folder may contain mail from every trust class. People is
                // an explicit warm-only projection; never let a remote folder
                // silently turn Cold or Spam mail into a known relationship.
                inbox_class: (self.management.preferences.warm_list_mode == WarmListMode::People)
                    .then_some(InboxClass::Warm),
                page_size: 200,
                ..MessageFilter::default()
            })
            .await?;
        self.folder_messages_has_more = page.next_cursor.is_some();
        self.folder_messages = page.items;
        self.clamp_selection();
        Ok(())
    }

    async fn refresh_people_rows(
        &mut self,
        workflow: Option<WorkflowView>,
        folder_id: Option<FolderId>,
    ) -> Result<()> {
        let groups = self
            .backend
            .messages()
            .contact_message_groups(ContactMessageGroupFilter {
                folder_id,
                inbox_class: folder_id.map(|_| InboxClass::Warm),
                workflow,
                ..ContactMessageGroupFilter::default()
            })
            .await?;
        let contacts = self
            .contacts
            .iter()
            .map(|contact| (contact.id, contact))
            .collect::<HashMap<_, _>>();
        let mut rows = groups
            .into_iter()
            .filter_map(|group| {
                let contact = contacts.get(&group.contact_id)?;
                Some(PeopleRow {
                    identity: PeopleIdentity::Contact(group.contact_id),
                    display_name: contact.display_name.clone(),
                    latest_address: group.latest_from_address,
                    latest_received_at: group.latest_received_at,
                    message_count: group.message_count,
                    unread_count: group.unread_count,
                })
            })
            .collect::<Vec<_>>();
        let meta_groups = self
            .backend
            .messages()
            .meta_contact_message_groups(MetaContactMessageGroupFilter {
                folder_id,
                workflow,
                ..MetaContactMessageGroupFilter::default()
            })
            .await?;
        let meta_contacts = self
            .meta_contacts
            .iter()
            .map(|meta| (meta.id, meta))
            .collect::<HashMap<_, _>>();
        rows.extend(meta_groups.into_iter().filter_map(|group| {
            let meta = meta_contacts.get(&group.meta_contact_id)?;
            let latest_address = match meta.kind {
                MetaContactKind::ContactGroup => {
                    format!("contact group · {} members", meta.member_contact_ids.len())
                }
                MetaContactKind::MailingList => meta
                    .list_id
                    .clone()
                    .unwrap_or_else(|| "mailing list".into()),
            };
            Some(PeopleRow {
                identity: PeopleIdentity::MetaContact(meta.id),
                display_name: meta.name.clone(),
                latest_address,
                latest_received_at: group.latest_received_at,
                message_count: group.message_count,
                unread_count: group.unread_count,
            })
        }));
        rows.sort_by(|left, right| {
            right
                .latest_received_at
                .cmp(&left.latest_received_at)
                .then_with(|| left.display_name.cmp(&right.display_name))
        });
        self.warm_people_rows = rows;
        Ok(())
    }

    async fn refresh_people_rows_for_active_group(&mut self) -> Result<()> {
        let Some(meta_id) = self.active_meta_contact_id else {
            self.warm_people_rows.clear();
            return Ok(());
        };
        let Some(meta) = self.meta_contacts.iter().find(|meta| meta.id == meta_id) else {
            self.warm_people_rows.clear();
            return Ok(());
        };
        if meta.kind != MetaContactKind::ContactGroup {
            self.warm_people_rows.clear();
            return Ok(());
        }
        let (workflow, folder_id, inbox_class) = match self.people_group_return_screen {
            Screen::Queue(workflow @ (WorkflowView::WarmAction | WorkflowView::WarmFyi)) => {
                (Some(workflow), None, None)
            }
            Screen::FolderMessages => (None, self.current_folder_id, Some(InboxClass::Warm)),
            _ => (None, None, Some(InboxClass::Warm)),
        };
        let groups = self
            .backend
            .messages()
            .contact_message_groups(ContactMessageGroupFilter {
                folder_id,
                inbox_class,
                workflow,
                meta_contact_id: Some(meta.id),
                ..ContactMessageGroupFilter::default()
            })
            .await?;
        let contacts = self
            .contacts
            .iter()
            .map(|contact| (contact.id, contact))
            .collect::<HashMap<_, _>>();
        self.warm_people_rows = groups
            .into_iter()
            .filter_map(|group| {
                let contact = contacts.get(&group.contact_id)?;
                Some(PeopleRow {
                    identity: PeopleIdentity::Contact(group.contact_id),
                    display_name: contact.display_name.clone(),
                    latest_address: group.latest_from_address,
                    latest_received_at: group.latest_received_at,
                    message_count: group.message_count,
                    unread_count: group.unread_count,
                })
            })
            .collect();
        Ok(())
    }

    async fn refresh_contact_messages(&mut self) -> Result<()> {
        if let Some(meta_id) = self.warm_people_meta_id {
            let Some(meta) = self.meta_contacts.iter().find(|meta| meta.id == meta_id) else {
                self.contact_messages.clear();
                self.contact_messages_has_more = false;
                return Ok(());
            };
            let Some(list_id) = meta.list_id.clone() else {
                self.contact_messages.clear();
                self.contact_messages_has_more = false;
                return Ok(());
            };
            let folder_id = match self.contact_messages_return_screen {
                Screen::FolderMessages => self.contact_messages_folder_id,
                _ => None,
            };
            let page = self
                .backend
                .messages()
                .list(MessageFilter {
                    folder_id,
                    list_ids: vec![list_id],
                    direction: Some(MessageDirection::Incoming),
                    exclude_spam: true,
                    page_size: 200,
                    ..MessageFilter::default()
                })
                .await?;
            self.contact_messages_has_more = page.next_cursor.is_some();
            self.contact_messages = page.items;
            self.clamp_selection();
            return Ok(());
        }
        let Some(contact_id) = self.warm_people_contact_id else {
            self.contact_messages.clear();
            self.contact_messages_has_more = false;
            return Ok(());
        };
        let Some(contact) = self
            .contacts
            .iter()
            .find(|contact| contact.id == contact_id)
        else {
            self.contact_messages.clear();
            self.contact_messages_has_more = false;
            return Ok(());
        };
        let (workflow, folder_id, inbox_class) = match self.contact_messages_return_screen {
            Screen::Queue(workflow @ (WorkflowView::WarmAction | WorkflowView::WarmFyi)) => {
                (Some(workflow), None, None)
            }
            Screen::FolderMessages => (
                None,
                self.contact_messages_folder_id,
                Some(InboxClass::Warm),
            ),
            Screen::MetaContactPeople => match self.people_group_return_screen {
                Screen::Queue(workflow @ (WorkflowView::WarmAction | WorkflowView::WarmFyi)) => {
                    (Some(workflow), None, None)
                }
                Screen::FolderMessages => (
                    None,
                    self.contact_messages_folder_id,
                    Some(InboxClass::Warm),
                ),
                _ => (None, None, Some(InboxClass::Warm)),
            },
            _ => (None, None, Some(InboxClass::Warm)),
        };
        let page = self
            .backend
            .messages()
            .list(MessageFilter {
                folder_id,
                inbox_class,
                workflow,
                from_addresses: contact
                    .addresses
                    .iter()
                    .map(|address| address.address.clone())
                    .collect(),
                direction: Some(MessageDirection::Incoming),
                exclude_meta_mailing_lists: true,
                page_size: 200,
                ..MessageFilter::default()
            })
            .await?;
        self.contact_messages_has_more = page.next_cursor.is_some();
        self.contact_messages = page.items;
        self.clamp_selection();
        Ok(())
    }

    async fn refresh_contact_source_people_rows(&mut self) -> Result<()> {
        match self.contact_messages_return_screen {
            Screen::Queue(workflow @ (WorkflowView::WarmAction | WorkflowView::WarmFyi)) => {
                self.refresh_people_rows(Some(workflow), None).await
            }
            Screen::FolderMessages => {
                self.refresh_people_rows(None, self.contact_messages_folder_id)
                    .await
            }
            Screen::MetaContactPeople => self.refresh_people_rows_for_active_group().await,
            _ => {
                self.warm_people_rows.clear();
                Ok(())
            }
        }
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
        if self.management.preferences.warm_list_mode == WarmListMode::Tasks {
            self.management.preferences.warm_list_mode = WarmListMode::Mail;
            self.persist_tui_preferences().await?;
        }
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

    async fn toggle_folder_subscription(&mut self) -> Result<()> {
        if self.account_sync_task.is_some() {
            self.status = Some("Wait for account synchronization to finish".into());
            return Ok(());
        }
        let Some(folder) = self.folders.get(self.selected).cloned() else {
            return Ok(());
        };
        let Some(account_id) = folder.account_id else {
            self.status = Some("Local folders do not have server subscriptions".into());
            return Ok(());
        };
        if folder.kind != FolderKind::Remote {
            self.status = Some("Only server folders can be subscribed or unsubscribed".into());
            return Ok(());
        }
        let subscribed = !self
            .folder_states
            .get(&folder.id)
            .and_then(|state| state.subscribed)
            .unwrap_or(false);
        self.backend
            .subscribe_remote_mailbox(account_id, folder.id, subscribed)
            .await?;
        self.refresh_folders().await?;
        self.status = Some(if subscribed {
            "Subscribed to server folder".into()
        } else {
            "Unsubscribed from server folder; local cache is retained".into()
        });
        Ok(())
    }

    fn begin_new_folder(&mut self) {
        let selected = self.folders.get(self.selected);
        let (account_id, kind) = selected
            .map(|folder| (folder.account_id, folder.kind))
            .unwrap_or_else(|| {
                self.accounts
                    .iter()
                    .find(|account| matches!(account.kind, AccountKind::Imap | AccountKind::Jmap))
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
        let name = if self.accounts.iter().any(|account| {
            folder.account_id == Some(account.id) && account.jmap.is_some()
        }) {
            folder.name.clone()
        } else {
            folder.remote_name.clone().unwrap_or_else(|| folder.name.clone())
        };
        self.folder_editor = Some(FolderEditor {
            mode: FolderEditorMode::Rename,
            folder_id: Some(folder.id),
            account_id: folder.account_id,
            kind: folder.kind,
            name,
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
                    .create_remote_mailbox(account_id, name)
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
                    .rename_remote_mailbox(account_id, folder_id, name)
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

    async fn begin_folder_delete(&mut self) -> Result<()> {
        let Some(folder) = self.folders.get(self.selected) else {
            return Ok(());
        };
        if folder.kind == FolderKind::Remote && self.account_sync_task.is_some() {
            self.status = Some("Wait for the current account synchronization to finish".into());
            return Ok(());
        }
        let folder = folder.clone();
        let jmap = self.accounts.iter().any(|account| {
            folder.account_id == Some(account.id) && account.jmap.is_some()
        });
        let impact = self.backend.folders().deletion_impact(folder.id).await?;
        if jmap && impact.messages > 0 {
            self.status = Some("Move the messages out of this mailbox before deleting it".into());
            return Ok(());
        }
        let expected_name = if jmap {
            folder.name.clone()
        } else {
            folder.remote_name.clone().unwrap_or_else(|| folder.name.clone())
        };
        let mut choices = Vec::new();
        if folder.kind == FolderKind::Local
            || !folder
                .remote_name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case("INBOX"))
        {
            choices.push((
                FolderDeleteDisposition::KeepInInbox,
                "Keep otherwise-unowned messages in Inbox".into(),
            ));
        }
        for destination in self.folders.iter().filter(|destination| {
            destination.id != folder.id
                && destination.kind == folder.kind
                && (folder.kind == FolderKind::Local || destination.account_id == folder.account_id)
        }) {
            choices.push((
                FolderDeleteDisposition::MoveToFolder(destination.id),
                format!("Move otherwise-unowned messages to {}", destination.name),
            ));
        }
        choices.push((
            FolderDeleteDisposition::DeleteUnowned,
            "Delete messages owned only by this folder".into(),
        ));
        self.folder_delete_editor = Some(FolderDeleteEditor {
            folder_id: folder.id,
            expected_name,
            typed_name: String::new(),
            impact,
            choices,
            selected_choice: 0,
        });
        self.screen = Screen::FolderDeleteConfirm;
        Ok(())
    }

    fn cycle_folder_delete_choice(&mut self, delta: isize) {
        let Some(editor) = self.folder_delete_editor.as_mut() else {
            return;
        };
        let len = editor.choices.len();
        if len == 0 {
            return;
        }
        editor.selected_choice = editor
            .selected_choice
            .saturating_add_signed(delta)
            .min(len - 1);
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
        let Some((disposition, _)) = editor.choices.get(editor.selected_choice) else {
            self.status = Some("Choose what should happen to folder messages".into());
            self.folder_delete_editor = Some(editor);
            return Ok(());
        };
        let disposition = *disposition;
        let folder = self.backend.folders().get(editor.folder_id).await?;
        if folder.kind == FolderKind::Remote && self.account_sync_task.is_some() {
            self.status = Some("Wait for the current account synchronization to finish".into());
            self.folder_delete_editor = Some(editor);
            return Ok(());
        }
        match folder.kind {
            FolderKind::Local => {
                self.backend
                    .folders()
                    .remove_with_disposition(folder.id, disposition)
                    .await?
            }
            FolderKind::Remote => {
                let account_id = folder.account_id.ok_or_else(|| {
                    BackendError::InvalidInput("remote folder is missing an account".into())
                })?;
                self.backend
                    .delete_remote_mailbox(account_id, folder.id, disposition)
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
                let message = self
                    .reader_target_message_id
                    .and_then(|id| {
                        thread
                            .messages
                            .iter()
                            .find(|message| message.summary.id == id)
                    })
                    .or_else(|| thread.messages.last())?;
                Some((message.summary.id, message.summary.thread_id))
            }),
            Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi)
                if self.management.preferences.warm_list_mode == WarmListMode::Tasks =>
            {
                self.selected_mail_task()
                    .map(|task| (task.message_id, task.thread_id))
            }
            Screen::Queue(_) => self
                .selected_thread()
                .map(|thread| (thread.latest_message_id, thread.id)),
            Screen::SearchResults => self
                .search_results
                .get(self.selected)
                .map(|message| (message.id, message.thread_id)),
            Screen::FolderMessages => self
                .selected_folder_message()
                .map(|message| (message.id, message.thread_id)),
            Screen::ContactMessages => self
                .selected_contact_message()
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
            Screen::ContactMessages
                if self.contact_messages_return_screen == Screen::FolderMessages =>
            {
                self.contact_messages_folder_id
            }
            Screen::Reader
                if self.previous_screen == Screen::ContactMessages
                    && self.contact_messages_return_screen == Screen::FolderMessages =>
            {
                self.contact_messages_folder_id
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
            if message.instances.is_empty() {
                self.pending_local_delete = Some((message_id, thread_id, self.screen));
                self.screen = Screen::LocalDeleteConfirm;
            } else {
                self.status = Some("This message is already in Trash".into());
            }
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

    async fn confirm_local_delete(&mut self) -> Result<()> {
        let Some((message_id, thread_id, return_screen)) = self.pending_local_delete.take() else {
            return Ok(());
        };
        self.backend
            .messages()
            .delete_local_only(message_id)
            .await?;
        self.screen = return_screen;
        self.status = Some("Permanently deleted the local-only message".into());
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

    fn begin_spam_delete(&mut self) {
        let Some((message_id, _)) = self.selected_message_identity() else {
            return;
        };
        self.management.pending_spam_message = Some(message_id);
        self.management.spam_return_screen = self.screen;
        self.screen = Screen::SpamDeleteConfirm;
    }

    async fn confirm_spam_delete(&mut self) -> Result<()> {
        let Some(message_id) = self.management.pending_spam_message.take() else {
            return Ok(());
        };
        self.permanently_delete_message(message_id).await?;
        self.screen = self.management.spam_return_screen;
        self.status = Some("Permanent deletion queued; this cannot be undone".into());
        self.refresh().await
    }

    fn begin_empty_spam(&mut self) {
        self.management.spam_return_screen = self.screen;
        self.screen = Screen::SpamEmptyConfirm;
    }

    async fn confirm_empty_spam(&mut self) -> Result<()> {
        let mut cursor = None;
        let mut ids = Vec::new();
        loop {
            let page = self
                .backend
                .messages()
                .list(MessageFilter {
                    inbox_class: Some(InboxClass::Spam),
                    page_size: 200,
                    cursor: cursor.clone(),
                    ..MessageFilter::default()
                })
                .await?;
            ids.extend(page.items.into_iter().map(|message| message.id));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        let count = ids.len();
        for message_id in ids {
            self.permanently_delete_message(message_id).await?;
        }
        self.screen = Screen::Queue(WorkflowView::SpamQuarantine);
        self.status = Some(format!(
            "Permanent deletion queued for {count} spam message(s); this cannot be undone"
        ));
        self.refresh().await
    }

    async fn permanently_delete_message(&mut self, message_id: MessageId) -> Result<()> {
        let message = self.backend.messages().get(message_id).await?;
        if message.instances.is_empty() {
            return self.backend.messages().delete_local_only(message_id).await;
        }
        let mut accounts = HashSet::new();
        for instance in message.instances {
            self.backend
                .imap_mutations()
                .delete(message_id, instance.folder_id)
                .await?;
            accounts.insert(instance.account_id);
        }
        for account_id in accounts {
            self.enqueue_sync(account_id, false, false);
        }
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
            Screen::ContactMessages => {
                self.contact_messages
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

    async fn open_sender_profile(&mut self) -> Result<()> {
        let Some((message_id, _)) = self.selected_message_identity() else {
            return Ok(());
        };
        let message = self.backend.messages().get(message_id).await?;
        let Some(address) = message.summary.from_address.as_deref() else {
            self.status = Some("This message has no usable From address".into());
            return Ok(());
        };
        let Some(contact) = self
            .contacts
            .iter()
            .find(|contact| {
                contact.addresses.iter().any(|candidate| {
                    lizard_mail_backend::mailbox_identity(&candidate.address)
                        == lizard_mail_backend::mailbox_identity(address)
                })
            })
            .cloned()
        else {
            return self.begin_sender_contact().await;
        };
        let relationship = self.backend.contacts().relationship(contact.id).await?;
        self.contact_editor = Some(ContactEditor::new(contact, relationship));
        self.contact_return_screen = self.screen;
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
        if lizard_mail_backend::mailbox_identity(&address)
            .is_some_and(|identity| self.contact_names.contains_key(&identity))
        {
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
                    .find(|existing| {
                        lizard_mail_backend::mailbox_identity(&existing.address)
                            == lizard_mail_backend::mailbox_identity(address)
                    })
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
            self.screen = self.contact_return_screen;
            self.status = Some("Contact and future-mail workflow updated".into());
        }
        Ok(())
    }

    async fn open_contact_history(&mut self) -> Result<()> {
        let Some(contact) = self.selected_contact().cloned() else {
            return Ok(());
        };
        self.management.active_contact_id = Some(contact.id);
        self.management.contact_history =
            self.backend.contacts().address_history(contact.id).await?;
        self.screen = Screen::ContactHistory;
        self.selected = 0;
        Ok(())
    }

    async fn open_contact_keys(&mut self) -> Result<()> {
        let contact = if self.screen == Screen::ContactKeys {
            match self.management.active_contact_id {
                Some(id) => self.backend.contacts().get(id).await?,
                None => return Ok(()),
            }
        } else {
            let Some(contact) = self.selected_contact().cloned() else {
                return Ok(());
            };
            contact
        };
        self.management.active_contact_id = Some(contact.id);
        let mut certificates = HashMap::<String, OpenPgpCertificate>::new();
        for address in &contact.addresses {
            for certificate in self
                .backend
                .openpgp()
                .certificates_for_address(&address.address)
                .await?
            {
                certificates
                    .entry(certificate.fingerprint.clone())
                    .or_insert(certificate);
            }
        }
        self.management.contact_certificates = certificates.into_values().collect();
        self.management
            .contact_certificates
            .sort_by(|left, right| left.fingerprint.cmp(&right.fingerprint));
        self.screen = Screen::ContactKeys;
        self.selected = 0;
        Ok(())
    }

    async fn open_contact_groups(&mut self) -> Result<()> {
        let Some(contact) = self.selected_contact().cloned() else {
            return Ok(());
        };
        self.management.active_contact_id = Some(contact.id);
        self.refresh_meta_contacts().await?;
        self.screen = Screen::ContactGroups;
        self.selected = 0;
        Ok(())
    }

    async fn toggle_selected_contact_group(&mut self) -> Result<()> {
        let (Some(contact_id), Some(meta)) = (
            self.management.active_contact_id,
            self.meta_contacts.get(self.selected).cloned(),
        ) else {
            return Ok(());
        };
        let mut member_contact_ids = meta.member_contact_ids.clone();
        if let Some(position) = member_contact_ids.iter().position(|id| *id == contact_id) {
            member_contact_ids.remove(position);
        } else {
            member_contact_ids.push(contact_id);
        }
        let value = NewMetaContact {
            name: meta.name,
            kind: meta.kind,
            list_id: meta.list_id,
            warm_route: meta.warm_route,
            show_in_main: meta.show_in_main,
            remote_folder_id: meta.remote_folder_id,
            member_contact_ids,
        };
        if let Err(error) = self.backend.meta_contacts().update(meta.id, value).await {
            self.status = Some(error.to_string());
            return Ok(());
        }
        self.refresh_meta_contacts().await?;
        self.status = Some("Contact group membership updated".into());
        Ok(())
    }

    async fn set_selected_contact_key(&mut self, state: OpenPgpBindingState) -> Result<()> {
        let (Some(contact_id), Some(certificate)) = (
            self.management.active_contact_id,
            self.management
                .contact_certificates
                .get(self.selected)
                .cloned(),
        ) else {
            return Ok(());
        };
        let contact = self.backend.contacts().get(contact_id).await?;
        for address in &contact.addresses {
            self.backend
                .openpgp()
                .set_binding(
                    &address.address,
                    &certificate.fingerprint,
                    state,
                    OpenPgpCertificateSource::Manual,
                )
                .await?;
        }
        self.status = Some(format!(
            "Certificate {} marked {state:?} for all contact addresses",
            certificate.fingerprint
        ));
        self.open_contact_keys().await
    }

    fn begin_contact_merge(&mut self) {
        let Some(source_id) = self.selected_contact().map(|contact| contact.id) else {
            return;
        };
        self.management.merge_target = Some(source_id);
        self.screen = Screen::ContactMerge;
        self.selected = self
            .contacts
            .iter()
            .position(|contact| contact.id != source_id)
            .unwrap_or(0);
    }

    async fn confirm_contact_merge(&mut self) -> Result<()> {
        let (Some(source_id), Some(target_id)) = (
            self.management.merge_target.take(),
            self.contacts.get(self.selected).map(|contact| contact.id),
        ) else {
            return Ok(());
        };
        if source_id == target_id {
            self.status = Some("Choose a different contact as the merge destination".into());
            self.management.merge_target = Some(source_id);
            return Ok(());
        }
        self.backend.contacts().merge(target_id, source_id).await?;
        self.screen = Screen::Contacts;
        self.refresh_contacts().await?;
        self.selected = self
            .contacts
            .iter()
            .position(|contact| contact.id == target_id)
            .unwrap_or(0);
        self.status =
            Some("Contacts merged; destination identity and policy were preserved".into());
        Ok(())
    }

    fn begin_contact_transfer(&mut self) {
        self.management.contact_transfer = Some(ContactTransferEditor {
            path: String::new(),
            exporting: true,
        });
        self.screen = Screen::ContactTransfer;
    }

    fn toggle_contact_transfer(&mut self) {
        if let Some(editor) = &mut self.management.contact_transfer {
            editor.exporting = !editor.exporting;
        }
    }

    async fn confirm_contact_transfer(&mut self) -> Result<()> {
        let Some(editor) = self.management.contact_transfer.take() else {
            return Ok(());
        };
        let path = PathBuf::from(editor.path.trim());
        if path.as_os_str().is_empty() {
            self.status = Some("Enter a vCard file path".into());
            self.management.contact_transfer = Some(editor);
            return Ok(());
        }
        if editor.exporting {
            let bytes = self.backend.contacts().export_vcards().await?;
            let mut options = tokio::fs::OpenOptions::new();
            options.write(true).create_new(true);
            let mut file = options
                .open(&path)
                .await
                .map_err(|source| BackendError::Io {
                    path: path.clone(),
                    source,
                })?;
            file.write_all(&bytes)
                .await
                .map_err(|source| BackendError::Io {
                    path: path.clone(),
                    source,
                })?;
            file.sync_all().await.map_err(|source| BackendError::Io {
                path: path.clone(),
                source,
            })?;
            self.status = Some(format!("Contacts exported to {}", path.display()));
        } else {
            let metadata = tokio::fs::metadata(&path)
                .await
                .map_err(|source| BackendError::Io {
                    path: path.clone(),
                    source,
                })?;
            if metadata.len() > 16 * 1024 * 1024 {
                self.management.contact_transfer = Some(editor);
                return Err(BackendError::InvalidInput(
                    "vCard import exceeds the 16 MiB limit".into(),
                ));
            }
            let bytes = tokio::fs::read(&path)
                .await
                .map_err(|source| BackendError::Io {
                    path: path.clone(),
                    source,
                })?;
            let report = self
                .backend
                .contacts()
                .import_vcards(&bytes, Some(path.display().to_string()))
                .await?;
            self.status = Some(format!(
                "Imported {} contact(s); skipped {} duplicate(s)",
                report.imported.len(),
                report.skipped_duplicate_contacts
            ));
        }
        self.screen = Screen::Contacts;
        self.refresh_contacts().await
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

    fn begin_rule_from_search(&mut self) {
        let (conditions, explanation) = match filter_conditions_from_search(
            &self.search_query,
            &self.accounts,
            &self.folders,
        ) {
            Ok(value) => value,
            Err(error) => {
                self.status = Some(format!(
                    "This search cannot become a safe filter yet: {error}"
                ));
                return;
            }
        };
        let mut name = format!("Search: {}", self.search_query.trim());
        if name.chars().count() > 96 {
            name = name.chars().take(95).collect::<String>();
            name.push('…');
        }
        self.management.rule_tab = 0;
        self.management.filter_editor = Some(FilterEditor {
            id: None,
            name,
            priority: "100".into(),
            enabled: true,
            conditions: format_filter_conditions(&conditions),
            actions: String::new(),
            selected_field: 4,
            preview: None,
            explanation: Some(explanation),
        });
        self.screen = Screen::FilterRuleEdit;
        self.status = Some(
            "Search translated into finite checks; choose an action, then Ctrl-S for an affected-message preview"
                .into(),
        );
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
        let actionable_once = if message.summary.inbox_class == InboxClass::Cold {
            self.backend
                .threads()
                .work_state(message.summary.thread_id)
                .await?
                .actionable_once
        } else {
            false
        };
        let mime_structure = self.backend.mime().structure(message_id).await?;
        self.message_attachment_view = Some(MessageAttachmentView {
            message_id,
            subject: message
                .summary
                .subject
                .unwrap_or_else(|| "(no subject)".into()),
            attachments: message.attachments,
            findings: message.findings,
            inbox_class: message.summary.inbox_class,
            actionable_once,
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
        match attachment_export_decision_for(
            view.inbox_class,
            &view.findings,
            attachment,
            view.actionable_once,
            self.allow_executable_attachments,
        ) {
            AttachmentExportDecision::Block(block) => {
                self.status = Some(block.message().into());
                return;
            }
            AttachmentExportDecision::Confirm(warning) => {
                self.attachment_export_warning = Some(warning);
                self.screen = Screen::AttachmentReview;
                return;
            }
            AttachmentExportDecision::Allow => {}
        }
        self.open_attachment_export_editor();
    }

    fn confirm_attachment_export(&mut self) {
        if self.screen != Screen::AttachmentReview
            || self.attachment_export_warning.take().is_none()
        {
            return;
        }
        self.open_attachment_export_editor();
    }

    fn open_attachment_export_editor(&mut self) {
        let Some(view) = &self.message_attachment_view else {
            return;
        };
        let Some(attachment) = view.attachments.get(view.selected) else {
            return;
        };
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
        self.status = Some(if self.can_submit(account_id) {
            if resumed {
                format!("Resumed saved reply to {recipient_summary}")
            } else {
                format!("Replying to {recipient_summary}")
            }
        } else {
            format!(
                "Draft created for {recipient_summary}; sending is unavailable for this account"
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
            .filter(|account| matches!(account.kind, AccountKind::Imap | AccountKind::Jmap))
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
        self.status = Some(if self.can_submit(account_id) {
            "New message draft created".into()
        } else {
            "Draft created; sending is unavailable for this account".into()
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
        self.compose_draft_security = Some(
            self.backend
                .openpgp()
                .draft_security(editor.draft.id)
                .await?,
        );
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
        let allow_ineligible_signing_key = self
            .compose_draft_security
            .as_ref()
            .filter(|security| security.draft_id == editor.draft.id)
            .is_some_and(|security| {
                matches!(
                    security.sender_key_state,
                    OpenPgpSigningKeyState::Revoked | OpenPgpSigningKeyState::Expired
                )
            });
        let submission = match self
            .backend
            .outbox()
            .enqueue_with_openpgp_override(
                editor.draft.id,
                editor.draft.revision,
                SendingLimits::default(),
                allow_ineligible_signing_key,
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
        self.compose_draft_security = None;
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

    async fn open_outgoing(&mut self, screen: Screen) -> Result<()> {
        if !matches!(
            self.screen,
            Screen::OutgoingDrafts | Screen::OutgoingOutbox | Screen::OutgoingSent
        ) {
            self.previous_screen = self.screen;
        }
        self.screen = screen;
        self.selected = 0;
        self.refresh_outgoing().await
    }

    async fn refresh_outgoing(&mut self) -> Result<()> {
        self.management.drafts = self.backend.drafts().list().await?;
        self.management
            .drafts
            .retain(|draft| draft.status == lizard_mail_backend::DraftStatus::Editing);
        self.management.submissions = self.backend.outbox().list().await?;
        self.clamp_selection();
        Ok(())
    }

    async fn resume_selected_draft(&mut self) -> Result<()> {
        let Some(draft) = self.management.drafts.get(self.selected).cloned() else {
            return Ok(());
        };
        if draft.status != lizard_mail_backend::DraftStatus::Editing {
            self.status = Some("Only an editing draft can be resumed".into());
            return Ok(());
        }
        self.compose_return_screen = Screen::OutgoingDrafts;
        self.compose_return_selected = self.selected;
        let mode = if draft.content.parent_message_id.is_some() {
            ComposeMode::Reply
        } else {
            ComposeMode::New
        };
        self.compose_editor = Some(ComposeEditor::new(draft, mode));
        self.screen = Screen::Compose;
        Ok(())
    }

    async fn delete_selected_draft(&mut self) -> Result<()> {
        let Some(draft) = self.management.drafts.get(self.selected).cloned() else {
            return Ok(());
        };
        self.backend
            .drafts()
            .delete(draft.id, draft.revision)
            .await?;
        self.status = Some("Draft permanently deleted".into());
        self.refresh_outgoing().await
    }

    fn visible_submissions(&self, sent: bool) -> Vec<&Submission> {
        self.management
            .submissions
            .iter()
            .filter(|submission| (submission.status == SubmissionStatus::Sent) == sent)
            .collect()
    }

    async fn retry_selected_submission(&mut self) -> Result<()> {
        let id = self
            .visible_submissions(false)
            .get(self.selected)
            .map(|submission| submission.id);
        if let Some(id) = id {
            self.backend.outbox().retry(id).await?;
            self.status = Some("Submission queued for retry".into());
            self.refresh_outgoing().await?;
        }
        Ok(())
    }

    async fn cancel_selected_submission(&mut self) -> Result<()> {
        let id = self
            .visible_submissions(false)
            .get(self.selected)
            .map(|submission| submission.id);
        if let Some(id) = id {
            self.backend.outbox().cancel(id).await?;
            self.status = Some("Submission cancelled".into());
            self.refresh_outgoing().await?;
        }
        Ok(())
    }

    async fn open_saved_views(&mut self) -> Result<()> {
        self.previous_screen = self.screen;
        self.screen = Screen::SavedViews;
        self.selected = 0;
        self.refresh_saved_views().await
    }

    async fn refresh_saved_views(&mut self) -> Result<()> {
        self.management.saved_views = self.backend.saved_searches().list().await?;
        self.clamp_selection();
        Ok(())
    }

    fn begin_save_search(&mut self) {
        if self.search_query.trim().is_empty() {
            self.status = Some("Run a search before saving it as a view".into());
            return;
        }
        self.management.saved_view_editor = Some(SavedViewEditor {
            id: None,
            name: String::new(),
            query: self.search_query.clone(),
            selected_field: 0,
        });
        self.management.saved_view_return_screen = self.screen;
        self.screen = Screen::SavedViewEdit;
    }

    fn begin_new_saved_view(&mut self) {
        self.management.saved_view_editor = Some(SavedViewEditor {
            id: None,
            name: String::new(),
            query: String::new(),
            selected_field: 0,
        });
        self.management.saved_view_return_screen = self.screen;
        self.screen = Screen::SavedViewEdit;
    }

    fn begin_edit_saved_view(&mut self) {
        let Some(view) = self.management.saved_views.get(self.selected).cloned() else {
            return;
        };
        self.management.saved_view_editor = Some(SavedViewEditor {
            id: Some(view.id),
            name: view.name,
            query: view.query,
            selected_field: 0,
        });
        self.management.saved_view_return_screen = self.screen;
        self.screen = Screen::SavedViewEdit;
    }

    async fn save_saved_view(&mut self) -> Result<()> {
        let Some(editor) = self.management.saved_view_editor.take() else {
            return Ok(());
        };
        if editor.name.trim().is_empty() || editor.query.trim().is_empty() {
            self.status = Some("A saved view needs both a name and query".into());
            self.management.saved_view_editor = Some(editor);
            return Ok(());
        }
        let value = NewSavedSearch {
            name: editor.name.trim().to_owned(),
            query: editor.query.trim().to_owned(),
        };
        if let Some(id) = editor.id {
            self.backend.saved_searches().update(id, value).await?;
        } else {
            self.backend.saved_searches().add(value).await?;
        }
        self.screen = Screen::SavedViews;
        self.status = Some("Saved view updated".into());
        self.refresh_saved_views().await
    }

    async fn delete_saved_view(&mut self) -> Result<()> {
        let Some(id) = self
            .management
            .saved_views
            .get(self.selected)
            .map(|view| view.id)
        else {
            return Ok(());
        };
        self.backend.saved_searches().remove(id).await?;
        self.status = Some("Saved view removed; no mail was changed".into());
        self.refresh_saved_views().await
    }

    async fn open_tags(&mut self) -> Result<()> {
        self.previous_screen = self.screen;
        self.screen = Screen::Tags;
        self.selected = 0;
        self.refresh_tags().await
    }

    async fn refresh_tags(&mut self) -> Result<()> {
        self.management.tags = self.backend.tags().list(None).await?;
        self.clamp_selection();
        Ok(())
    }

    fn begin_new_tag(&mut self) {
        let Some(account_id) = self.accounts.first().map(|account| account.id) else {
            self.status = Some("Add a mail account before creating an account-scoped tag".into());
            return;
        };
        self.management.tag_editor = Some(TagEditor {
            tag_id: None,
            account_id,
            name: String::new(),
            return_screen: self.screen,
        });
        self.screen = Screen::TagEdit;
    }

    fn begin_tag_rename(&mut self) {
        let Some(tag) = self.management.tags.get(self.selected).cloned() else {
            return;
        };
        self.management.tag_editor = Some(TagEditor {
            tag_id: Some(tag.id),
            account_id: tag.account_id,
            name: tag.name,
            return_screen: self.screen,
        });
        self.screen = Screen::TagEdit;
    }

    async fn save_tag(&mut self) -> Result<()> {
        let Some(editor) = self.management.tag_editor.take() else {
            return Ok(());
        };
        if editor.name.trim().is_empty() {
            self.status = Some("Tag name cannot be empty".into());
            self.management.tag_editor = Some(editor);
            return Ok(());
        }
        let saved = if let Some(id) = editor.tag_id {
            self.backend.tags().rename(id, editor.name).await?
        } else {
            self.backend
                .tags()
                .add(NewUserTag {
                    account_id: editor.account_id,
                    name: editor.name,
                })
                .await?
        };
        let return_screen = editor.return_screen;
        self.refresh_tags().await?;
        self.selected = self
            .management
            .tags
            .iter()
            .position(|tag| tag.id == saved.id)
            .unwrap_or(0);
        self.screen = return_screen;
        self.status = Some("Tag saved".into());
        Ok(())
    }

    async fn delete_tag(&mut self) -> Result<()> {
        let Some(id) = self.management.tags.get(self.selected).map(|tag| tag.id) else {
            return Ok(());
        };
        self.backend.tags().remove(id).await?;
        self.status = Some("Tag removed from local and synchronized message state".into());
        self.refresh_tags().await
    }

    async fn open_message_tags(&mut self) -> Result<()> {
        let Some((message_id, _)) = self.selected_message_identity() else {
            return Ok(());
        };
        let message = self.backend.messages().get(message_id).await?;
        let accounts = message
            .instances
            .iter()
            .map(|instance| instance.account_id)
            .collect::<HashSet<_>>();
        self.management.tags = self
            .backend
            .tags()
            .list(None)
            .await?
            .into_iter()
            .filter(|tag| accounts.contains(&tag.account_id))
            .collect();
        self.management.message_tags = self
            .backend
            .tags()
            .for_message(message_id)
            .await?
            .into_iter()
            .map(|tag| tag.id)
            .collect();
        self.management.tag_message_id = Some(message_id);
        self.management.tag_return_screen = self.screen;
        self.screen = Screen::MessageTags;
        self.selected = 0;
        Ok(())
    }

    async fn toggle_message_tag(&mut self) -> Result<()> {
        let (Some(message_id), Some(tag)) = (
            self.management.tag_message_id,
            self.management.tags.get(self.selected).cloned(),
        ) else {
            return Ok(());
        };
        let present = !self.management.message_tags.contains(&tag.id);
        self.backend
            .tags()
            .set_for_message(message_id, tag.id, present)
            .await?;
        if present {
            self.management.message_tags.insert(tag.id);
        } else {
            self.management.message_tags.remove(&tag.id);
        }
        self.status = Some(if present {
            format!("Applied tag {}", tag.name)
        } else {
            format!("Removed tag {}", tag.name)
        });
        Ok(())
    }

    async fn open_rules(&mut self) -> Result<()> {
        self.previous_screen = self.screen;
        self.screen = Screen::Rules;
        self.selected = 0;
        self.refresh_rules().await
    }

    async fn refresh_rules(&mut self) -> Result<()> {
        self.management.filter_rules = self.backend.filter_rules().list().await?;
        self.management.heuristics = self.backend.heuristics().list().await?;
        self.management.similarity_rules = self.backend.similarity_rules().list().await?;
        self.clamp_selection();
        Ok(())
    }

    fn cycle_rule_tab(&mut self) {
        self.management.rule_tab = (self.management.rule_tab + 1) % 3;
        self.selected = 0;
    }

    fn begin_new_rule(&mut self) {
        match self.management.rule_tab {
            0 => {
                self.management.filter_editor = Some(FilterEditor {
                    id: None,
                    name: String::new(),
                    priority: "100".into(),
                    enabled: true,
                    conditions: String::new(),
                    actions: String::new(),
                    selected_field: 0,
                    preview: None,
                    explanation: None,
                });
                self.screen = Screen::FilterRuleEdit;
            }
            1 => {
                self.management.heuristic_editor = Some(HeuristicEditor {
                    id: None,
                    name: String::new(),
                    enabled: true,
                    source: "# Parr Mail Rules (compiled, not Python)\n".into(),
                    selected_field: 0,
                    preview: None,
                });
                self.screen = Screen::HeuristicEdit;
            }
            _ => {
                self.status = Some(
                    "Similarity rules are created from a message after a visible match preview"
                        .into(),
                );
            }
        }
    }

    fn begin_edit_rule(&mut self) {
        match self.management.rule_tab {
            0 => {
                let Some(rule) = self.management.filter_rules.get(self.selected) else {
                    return;
                };
                self.management.filter_editor = Some(FilterEditor {
                    id: Some(rule.id),
                    name: rule.name.clone(),
                    priority: rule.priority.to_string(),
                    enabled: rule.enabled,
                    conditions: format_filter_conditions(&rule.conditions),
                    actions: format_filter_actions(&rule.actions, &self.folders),
                    selected_field: 0,
                    preview: None,
                    explanation: None,
                });
                self.screen = Screen::FilterRuleEdit;
            }
            1 => {
                let Some(rule) = self.management.heuristics.get(self.selected) else {
                    return;
                };
                self.management.heuristic_editor = Some(HeuristicEditor {
                    id: Some(rule.id),
                    name: rule.name.clone(),
                    enabled: rule.enabled,
                    source: rule.source.clone(),
                    selected_field: 0,
                    preview: None,
                });
                self.screen = Screen::HeuristicEdit;
            }
            _ => {
                self.status = Some(
                    "Similarity rules are deliberately immutable; remove one and create a new preview to change it"
                        .into(),
                );
            }
        }
    }

    async fn save_rule(&mut self) -> Result<()> {
        match self.screen {
            Screen::FilterRuleEdit => {
                let Some(mut editor) = self.management.filter_editor.take() else {
                    return Ok(());
                };
                let priority = match editor.priority.trim().parse::<i32>() {
                    Ok(value) => value,
                    Err(_) => {
                        self.status = Some("Filter priority must be a whole number".into());
                        self.management.filter_editor = Some(editor);
                        return Ok(());
                    }
                };
                let conditions = match parse_filter_conditions(
                    &editor.conditions,
                    &self.accounts,
                    &self.folders,
                ) {
                    Ok(value) => value,
                    Err(error) => {
                        self.status = Some(error.to_string());
                        self.management.filter_editor = Some(editor);
                        return Ok(());
                    }
                };
                let actions = match parse_filter_actions(&editor.actions, &self.folders) {
                    Ok(value) => value,
                    Err(error) => {
                        self.status = Some(error.to_string());
                        self.management.filter_editor = Some(editor);
                        return Ok(());
                    }
                };
                if editor.name.trim().is_empty() || actions.is_empty() {
                    self.status = Some("A filter needs a name and at least one action".into());
                    self.management.filter_editor = Some(editor);
                    return Ok(());
                }
                let candidate = NewFilterRule {
                    name: editor.name.trim().to_owned(),
                    priority,
                    enabled: editor.enabled,
                    conditions,
                    actions,
                };
                if editor.preview.is_none() {
                    let preview = self.backend.filter_rules().preview(&candidate).await?;
                    let sample_ids = preview
                        .samples
                        .iter()
                        .map(|sample| sample.message_id)
                        .collect::<Vec<_>>();
                    let labels = self.preview_message_labels(&sample_ids).await?;
                    editor.preview = Some(RulePreviewDisplay {
                        summary: format!(
                            "{} match · {} placement changes · {} need content · {} need decryption",
                            preview.matching_messages,
                            preview.affected_messages,
                            preview.pending_content_messages,
                            preview.pending_decryption_messages
                        ),
                        samples: preview
                            .samples
                            .iter()
                            .take(6)
                            .map(|sample| {
                                format!(
                                    "{} — {:?}{}",
                                    labels
                                        .get(&sample.message_id)
                                        .cloned()
                                        .unwrap_or_else(|| sample.message_id.to_string()),
                                    sample.status,
                                    if sample.would_change {
                                        " · placement changes"
                                    } else {
                                        ""
                                    }
                                )
                            })
                            .collect(),
                    });
                    self.management.filter_editor = Some(editor);
                    self.status = Some(
                        "Preview ready below; press Ctrl-S again to save this exact rule".into(),
                    );
                    return Ok(());
                }
                if let Some(id) = editor.id {
                    self.backend.filter_rules().update(id, candidate).await?;
                } else {
                    self.backend.filter_rules().add(candidate).await?;
                }
                self.status = Some("Rule saved; press r to replay it over existing mail".into());
            }
            Screen::HeuristicEdit => {
                let Some(mut editor) = self.management.heuristic_editor.take() else {
                    return Ok(());
                };
                if editor.name.trim().is_empty() || editor.source.trim().is_empty() {
                    self.status = Some("A heuristic needs a name and source".into());
                    self.management.heuristic_editor = Some(editor);
                    return Ok(());
                }
                let candidate = NewHeuristic {
                    name: editor.name.trim().to_owned(),
                    source: editor.source.clone(),
                    source_kind: HeuristicSourceKind::User,
                    enabled: editor.enabled,
                };
                if editor.preview.is_none() {
                    let preview = self.backend.heuristics().preview(&candidate, &[]).await?;
                    let sample_ids = preview
                        .samples
                        .iter()
                        .map(|sample| sample.message_id)
                        .collect::<Vec<_>>();
                    let labels = self.preview_message_labels(&sample_ids).await?;
                    editor.preview = Some(RulePreviewDisplay {
                        summary: format!(
                            "{} evaluated · {} affected · {} findings · {} need content · {} need decryption · {} failed",
                            preview.evaluated_messages,
                            preview.affected_messages,
                            preview.finding_count,
                            preview.pending_content_messages,
                            preview.pending_decryption_messages,
                            preview.failed_messages
                        ),
                        samples: preview
                            .samples
                            .iter()
                            .take(6)
                            .map(|sample| {
                                let finding_codes = sample
                                    .findings
                                    .iter()
                                    .take(3)
                                    .map(|finding| finding.code.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                format!(
                                    "{} — {:?}{}",
                                    labels
                                        .get(&sample.message_id)
                                        .cloned()
                                        .unwrap_or_else(|| sample.message_id.to_string()),
                                    sample.status,
                                    if finding_codes.is_empty() {
                                        String::new()
                                    } else {
                                        format!(" · {finding_codes}")
                                    }
                                )
                            })
                            .collect(),
                    });
                    self.management.heuristic_editor = Some(editor);
                    self.status = Some(
                        "Preview ready below; press Ctrl-S again to save this exact heuristic"
                            .into(),
                    );
                    return Ok(());
                }
                if let Some(id) = editor.id {
                    self.backend.heuristics().update(id, candidate).await?;
                } else {
                    self.backend.heuristics().add(candidate).await?;
                }
                self.status = Some(
                    "Heuristic saved; versioned findings will re-evaluate in the background".into(),
                );
            }
            _ => return Ok(()),
        }
        self.screen = Screen::Rules;
        self.refresh_rules().await
    }

    async fn preview_message_labels(
        &self,
        message_ids: &[MessageId],
    ) -> Result<HashMap<MessageId, String>> {
        if message_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let mut labels = HashMap::new();
        for message_id in message_ids.iter().copied() {
            let message = self.backend.messages().get(message_id).await?;
            let sender = message
                .summary
                .from_address
                .as_deref()
                .unwrap_or("unknown sender");
            let subject = message.summary.subject.as_deref().unwrap_or("(no subject)");
            labels.insert(
                message.summary.id,
                format!(
                    "{} · {sender} · {subject}",
                    format_app_timestamp(message.summary.received_at)
                ),
            );
        }
        Ok(labels)
    }

    async fn toggle_rule(&mut self) -> Result<()> {
        match self.management.rule_tab {
            0 => {
                let Some(rule) = self.management.filter_rules.get(self.selected).cloned() else {
                    return Ok(());
                };
                self.backend
                    .filter_rules()
                    .update(
                        rule.id,
                        NewFilterRule {
                            name: rule.name,
                            priority: rule.priority,
                            enabled: !rule.enabled,
                            conditions: rule.conditions,
                            actions: rule.actions,
                        },
                    )
                    .await?;
            }
            1 => {
                let Some(rule) = self.management.heuristics.get(self.selected).cloned() else {
                    return Ok(());
                };
                self.backend
                    .heuristics()
                    .update(
                        rule.id,
                        NewHeuristic {
                            name: rule.name,
                            source: rule.source,
                            source_kind: rule.source_kind,
                            enabled: !rule.enabled,
                        },
                    )
                    .await?;
            }
            _ => {
                self.status = Some(
                    "Similarity rules cannot be toggled: remove and recreate after preview".into(),
                );
                return Ok(());
            }
        }
        self.status = Some("Rule state updated".into());
        self.refresh_rules().await
    }

    async fn delete_rule(&mut self) -> Result<()> {
        match self.management.rule_tab {
            0 => {
                if let Some(id) = self
                    .management
                    .filter_rules
                    .get(self.selected)
                    .map(|r| r.id)
                {
                    self.backend.filter_rules().remove(id).await?;
                }
            }
            1 => {
                if let Some(id) = self.management.heuristics.get(self.selected).map(|r| r.id) {
                    self.backend.heuristics().remove(id).await?;
                }
            }
            _ => {
                if let Some(id) = self
                    .management
                    .similarity_rules
                    .get(self.selected)
                    .map(|r| r.id)
                {
                    self.backend.similarity_rules().remove(id).await?;
                }
            }
        }
        self.status = Some("Rule removed".into());
        self.refresh_rules().await
    }

    async fn replay_rule(&mut self) -> Result<()> {
        if self.management.rule_tab != 0 {
            self.status = Some(
                "Only organization filters need explicit retroactive replay; heuristics re-evaluate when their version changes"
                    .into(),
            );
            return Ok(());
        }
        let Some(id) = self
            .management
            .filter_rules
            .get(self.selected)
            .map(|rule| rule.id)
        else {
            return Ok(());
        };
        let report = self.backend.filter_rules().replay(id).await?;
        self.status = Some(format!(
            "Replay: {} matched; {} newly changed; {} already applied; {} need content; {} need decryption",
            report.matching_messages,
            report.newly_applied_messages,
            report.already_applied_messages,
            report.pending_content_messages,
            report.pending_decryption_messages
        ));
        Ok(())
    }

    async fn undo_rule(&mut self) -> Result<()> {
        if self.management.rule_tab != 0 {
            self.status =
                Some("Undo applies to a filter's most recent still-active application".into());
            return Ok(());
        }
        let Some(rule) = self.management.filter_rules.get(self.selected).cloned() else {
            return Ok(());
        };
        let Some(application) = self
            .backend
            .filter_rules()
            .latest_active_application(rule.id)
            .await?
        else {
            self.status = Some("This filter has no applied change left to undo".into());
            return Ok(());
        };
        self.backend
            .filter_rules()
            .undo(
                application.rule_id,
                application.rule_revision,
                application.message_id,
            )
            .await?;
        self.status = Some("Undid the filter's most recent active placement change".into());
        Ok(())
    }

    fn open_settings(&mut self) {
        self.management.settings_return_screen = self.screen;
        self.previous_screen = self.screen;
        self.screen = Screen::Settings;
        self.selected = 0;
    }

    async fn open_selected_setting(&mut self) -> Result<()> {
        let setting = self.selected_setting_index();
        self.selected = 0;
        match setting {
            0 => {
                self.screen = Screen::EncryptionSettings;
                self.refresh_encryption_settings().await
            }
            1 => {
                self.screen = Screen::StorageSettings;
                self.refresh_storage_settings().await
            }
            2 => {
                self.screen = Screen::AttachmentSecuritySettings;
                Ok(())
            }
            _ => {
                self.screen = Screen::AppearanceSettings;
                Ok(())
            }
        }
    }

    fn selected_setting_index(&self) -> usize {
        self.selected.min(3)
    }

    async fn refresh_encryption_settings(&mut self) -> Result<()> {
        self.management.openpgp_search = Some(self.backend.openpgp().search_status().await?);
        self.management.openpgp_providers.clear();
        for account in &self.accounts {
            self.management
                .openpgp_providers
                .extend(self.backend.openpgp().providers(account.id).await?);
        }
        self.clamp_selection();
        Ok(())
    }

    async fn toggle_encrypted_search(&mut self) -> Result<()> {
        let enabled = !matches!(
            self.management
                .openpgp_search
                .as_ref()
                .map(|status| status.policy),
            Some(OpenPgpSearchPolicy::Enabled)
        );
        self.management.openpgp_search =
            Some(self.backend.openpgp().set_encrypted_search(enabled).await?);
        self.status = Some(if enabled {
            "Encrypted-mail search enabled; decrypted searchable copies may be stored on disk"
                .into()
        } else {
            "Encrypted-mail search disabled; persistent decrypted derivatives were removed".into()
        });
        Ok(())
    }

    fn begin_openpgp_key(&mut self, mode: OpenPgpKeyEditorMode) {
        if self.accounts.is_empty() && mode != OpenPgpKeyEditorMode::ImportPublicCertificate {
            self.status =
                Some("Add a mail account before configuring a private-key provider".into());
            return;
        }
        self.management.openpgp_key_editor = Some(OpenPgpKeyEditor {
            mode,
            signing_profile: OpenPgpSigningProfile::default(),
            account_index: 0,
            value: String::new(),
            auxiliary: String::new(),
            gnu_pg_home: String::new(),
            selected_field: if mode == OpenPgpKeyEditorMode::ImportPublicCertificate {
                1
            } else {
                0
            },
            passphrase_entered: false,
            passphrase: Zeroizing::new(String::new()),
        });
        self.screen = Screen::OpenPgpKeyEdit;
    }

    async fn save_openpgp_key(&mut self) -> Result<()> {
        let Some(mut editor) = self.management.openpgp_key_editor.take() else {
            return Ok(());
        };
        let account_id = self
            .accounts
            .get(editor.account_index)
            .map(|account| account.id);
        let value = editor.value.trim().to_owned();
        let home = nonempty_value(&editor.gnu_pg_home).map(PathBuf::from);
        let result = match editor.mode {
            OpenPgpKeyEditorMode::GenerateSoftware => {
                let Some(account_id) = account_id else {
                    self.management.openpgp_key_editor = Some(editor);
                    return Ok(());
                };
                self.backend
                    .openpgp()
                    .generate_software_key_with_profile(account_id, &value, editor.signing_profile)
                    .await
                    .map(|_| {
                        "Generated a modern OpenPGP identity and stored it in the credential vault"
                            .to_owned()
                    })
            }
            OpenPgpKeyEditorMode::ImportSoftware => {
                let Some(account_id) = account_id else {
                    self.management.openpgp_key_editor = Some(editor);
                    return Ok(());
                };
                let bytes = match read_bounded_key_file(&value).await {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        self.management.openpgp_key_editor = Some(editor);
                        return Err(error);
                    }
                };
                let passphrase = SecretValue::new(std::mem::take(&mut *editor.passphrase));
                self.backend
                    .openpgp()
                    .import_software_secret_key(account_id, bytes, passphrase)
                    .await
                    .map(|_| "Imported the secret key into the credential vault".to_owned())
            }
            OpenPgpKeyEditorMode::RegisterGnuPg => {
                let Some(account_id) = account_id else {
                    self.management.openpgp_key_editor = Some(editor);
                    return Ok(());
                };
                self.backend
                    .openpgp()
                    .register_gnupg_key(account_id, &value, home)
                    .await
                    .map(|_| {
                        "Registered the existing GnuPG-owned key without copying it".to_owned()
                    })
            }
            OpenPgpKeyEditorMode::RegisterYubiKey => {
                let Some(account_id) = account_id else {
                    self.management.openpgp_key_editor = Some(editor);
                    return Ok(());
                };
                self.backend
                    .openpgp()
                    .register_yubikey(account_id, &value, editor.auxiliary.trim(), home)
                    .await
                    .map(|_| {
                        "Registered the YubiKey; PIN handling remains with gpg-agent/scdaemon"
                            .to_owned()
                    })
            }
            OpenPgpKeyEditorMode::ImportPublicCertificate => {
                let bytes = match read_bounded_key_file(&value).await {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        self.management.openpgp_key_editor = Some(editor);
                        return Err(error);
                    }
                };
                self.backend
                    .openpgp()
                    .import_public_certificate(&bytes, OpenPgpCertificateSource::Manual)
                    .await
                    .map(|certificate| {
                        format!("Imported public certificate {}", certificate.fingerprint)
                    })
            }
        };
        match result {
            Ok(status) => {
                self.screen = Screen::EncryptionSettings;
                self.status = Some(status);
                self.refresh_encryption_settings().await
            }
            Err(error) => {
                editor.passphrase_entered = false;
                self.management.openpgp_key_editor = Some(editor);
                Err(error)
            }
        }
    }

    async fn set_default_openpgp_provider(&mut self) -> Result<()> {
        let Some(provider) = self
            .management
            .openpgp_providers
            .get(self.selected)
            .cloned()
        else {
            return Ok(());
        };
        self.backend
            .openpgp()
            .set_default_provider(provider.account_id, &provider.fingerprint)
            .await?;
        self.status = Some(format!(
            "{} is now the default OpenPGP provider",
            provider.fingerprint
        ));
        self.refresh_encryption_settings().await
    }

    fn begin_delete_openpgp_provider(&mut self) {
        let Some(provider) = self.management.openpgp_providers.get(self.selected) else {
            return;
        };
        self.management.pending_openpgp_provider_delete =
            Some((provider.account_id, provider.fingerprint.clone()));
        self.screen = Screen::OpenPgpProviderDeleteConfirm;
    }

    async fn confirm_delete_openpgp_provider(&mut self) -> Result<()> {
        let Some((account_id, fingerprint)) =
            self.management.pending_openpgp_provider_delete.take()
        else {
            return Ok(());
        };
        self.backend
            .openpgp()
            .remove_provider(account_id, &fingerprint)
            .await?;
        self.screen = Screen::EncryptionSettings;
        self.status = Some(
            "OpenPGP provider removed; externally owned GnuPG/YubiKey material was not deleted"
                .into(),
        );
        self.refresh_encryption_settings().await
    }

    async fn refresh_storage_settings(&mut self) -> Result<()> {
        self.management.storage_usage = Some(self.backend.storage().usage().await?);
        self.management.body_policies.clear();
        self.management.storage_quotas.clear();
        for account in &self.accounts {
            self.management.body_policies.insert(
                account.id,
                self.backend
                    .data_lifecycle()
                    .body_policy(account.id)
                    .await?,
            );
            self.management.storage_quotas.insert(
                account.id,
                self.backend.storage().account_quota(account.id).await?,
            );
        }
        self.clamp_selection();
        Ok(())
    }

    async fn cycle_storage_offline(&mut self) -> Result<()> {
        let Some(account_id) = self.accounts.get(self.selected).map(|account| account.id) else {
            return Ok(());
        };
        let mut policy = self
            .management
            .body_policies
            .get(&account_id)
            .cloned()
            .unwrap_or_else(|| AccountBodyPolicy::local_mirror(account_id));
        policy.offline = match policy.offline {
            OfflineDownloadPolicy::All => OfflineDownloadPolicy::RecentDays { days: 30 },
            OfflineDownloadPolicy::RecentDays { .. }
            | OfflineDownloadPolicy::SelectedFolders { .. } => OfflineDownloadPolicy::OnDemand,
            OfflineDownloadPolicy::OnDemand => OfflineDownloadPolicy::All,
        };
        let policy = self
            .backend
            .data_lifecycle()
            .set_body_policy(policy)
            .await?;
        self.management.body_policies.insert(account_id, policy);
        self.status = Some(
            "Offline policy changed; synchronization will apply it without deleting canonical server mail"
                .into(),
        );
        Ok(())
    }

    async fn cycle_storage_retention(&mut self) -> Result<()> {
        let Some(account_id) = self.accounts.get(self.selected).map(|account| account.id) else {
            return Ok(());
        };
        let mut policy = self
            .management
            .body_policies
            .get(&account_id)
            .cloned()
            .unwrap_or_else(|| AccountBodyPolicy::local_mirror(account_id));
        policy.retention = match policy.retention {
            BodyRetentionPolicy::KeepAll => BodyRetentionPolicy::EvictRemoteAfterDays { days: 90 },
            BodyRetentionPolicy::EvictRemoteAfterDays { days: 90 } => {
                BodyRetentionPolicy::EvictRemoteAfterDays { days: 30 }
            }
            BodyRetentionPolicy::EvictRemoteAfterDays { .. } => BodyRetentionPolicy::KeepAll,
        };
        let policy = self
            .backend
            .data_lifecycle()
            .set_body_policy(policy)
            .await?;
        self.management.body_policies.insert(account_id, policy);
        self.status = Some(
            "Body-cache retention changed; pinned, local-only, and unrecoverable mail remains protected"
                .into(),
        );
        Ok(())
    }

    async fn cycle_spam_retention(&mut self) -> Result<()> {
        self.management.preferences.spam_retention_days =
            match self.management.preferences.spam_retention_days {
                7 => 30,
                30 => 90,
                90 => 0,
                _ => 7,
            };
        self.last_spam_retention = None;
        self.persist_tui_preferences().await?;
        self.status = Some(if self.management.preferences.spam_retention_days == 0 {
            "Automatic Spam deletion disabled; Empty Spam and Delete Now remain available".into()
        } else {
            format!(
                "Spam will be permanently deleted after {} days",
                self.management.preferences.spam_retention_days
            )
        });
        Ok(())
    }

    async fn run_storage_audit(&mut self) -> Result<()> {
        self.status = Some("Auditing database, blobs, and search projection…".into());
        let report = self
            .backend
            .storage()
            .audit(IntegrityAuditOptions::default())
            .await?;
        self.status = Some(format!(
            "Integrity audit complete: {} issue{}{}",
            report.issues.len(),
            if report.issues.len() == 1 { "" } else { "s" },
            if report.omitted_issues == 0 {
                String::new()
            } else {
                format!(", {} omitted", report.omitted_issues)
            }
        ));
        self.management.storage_usage = Some(report.usage.clone());
        self.management.storage_audit = Some(report);
        Ok(())
    }

    fn begin_storage_transfer(&mut self, mode: StorageTransferMode) {
        let account_id = self.accounts.get(self.selected).map(|account| account.id);
        if mode == StorageTransferMode::SetAccountQuota && account_id.is_none() {
            self.status = Some("Select an account before setting its storage quota".into());
            return;
        }
        let value = if mode == StorageTransferMode::SetAccountQuota {
            account_id
                .and_then(|id| self.management.storage_quotas.get(&id))
                .and_then(|quota| quota.max_bytes)
                .map(|bytes| bytes.to_string())
                .unwrap_or_default()
        } else {
            String::new()
        };
        self.management.storage_transfer = Some(StorageTransferEditor {
            mode,
            format: MailExportFormat::Mbox,
            account_id,
            value,
        });
        self.screen = Screen::StorageTransfer;
    }

    fn cycle_storage_transfer_format(&mut self) {
        if let Some(editor) = &mut self.management.storage_transfer {
            editor.format = match editor.format {
                MailExportFormat::Mbox => MailExportFormat::Maildir,
                MailExportFormat::Maildir => MailExportFormat::EmlDirectory,
                MailExportFormat::EmlDirectory => MailExportFormat::Mbox,
            };
        }
    }

    async fn confirm_storage_transfer(&mut self) -> Result<()> {
        let Some(editor) = self.management.storage_transfer.take() else {
            return Ok(());
        };
        let value = editor.value.trim().to_owned();
        let result: Result<String> = match editor.mode {
            StorageTransferMode::SetAccountQuota => {
                let Some(account_id) = editor.account_id else {
                    self.management.storage_transfer = Some(editor);
                    return Ok(());
                };
                async {
                    let max_bytes = if value.is_empty() || value.eq_ignore_ascii_case("unlimited") {
                        None
                    } else {
                        Some(parse_rule_bytes(&value)?)
                    };
                    let quota = self
                        .backend
                        .storage()
                        .set_account_quota(account_id, max_bytes)
                        .await?;
                    Ok(format!(
                        "Account storage quota set to {}",
                        quota
                            .max_bytes
                            .map(format_storage_bytes)
                            .unwrap_or_else(|| "unlimited".into())
                    ))
                }
                .await
            }
            StorageTransferMode::BackupProfile => {
                async {
                    let path = absolute_transfer_path(&value)?;
                    let report = self.backend.data_lifecycle().backup_profile(path).await?;
                    Ok(format!(
                        "Profile backup wrote {} files ({}) without rebuildable search state",
                        report.files,
                        format_storage_bytes(report.bytes)
                    ))
                }
                .await
            }
            StorageTransferMode::ExportMail => {
                async {
                    let path = absolute_transfer_path(&value)?;
                    let report = self
                        .backend
                        .data_lifecycle()
                        .export_mail(
                            MailSelection::All,
                            editor.format.clone(),
                            path,
                            MailTransferLimits::default(),
                        )
                        .await?;
                    Ok(format!(
                        "Exported {} messages ({}) losslessly",
                        report.messages,
                        format_storage_bytes(report.raw_bytes)
                    ))
                }
                .await
            }
            StorageTransferMode::ImportMail => {
                async {
                    let path = absolute_transfer_path(&value)?;
                    let report = self
                        .backend
                        .data_lifecycle()
                        .import_mail(
                            path,
                            editor.format.clone(),
                            None,
                            MailTransferLimits::default(),
                        )
                        .await?;
                    Ok(format!(
                        "Imported {} messages ({}) without changing RFC 5322 bytes",
                        report.messages.len(),
                        format_storage_bytes(report.raw_bytes)
                    ))
                }
                .await
            }
        };
        match result {
            Ok(status) => {
                self.screen = Screen::StorageSettings;
                self.status = Some(status);
                self.refresh_storage_settings().await
            }
            Err(error) => {
                self.management.storage_transfer = Some(editor);
                Err(error)
            }
        }
    }

    async fn persist_tui_preferences(&self) -> Result<()> {
        self.backend
            .preferences()
            .set("tui.preferences", &self.management.preferences)
            .await
    }

    async fn toggle_executable_attachments(&mut self) -> Result<()> {
        self.allow_executable_attachments = !self.allow_executable_attachments;
        self.backend
            .preferences()
            .set(
                ALLOW_EXECUTABLE_ATTACHMENTS_PREFERENCE,
                &self.allow_executable_attachments,
            )
            .await?;
        self.status = Some(if self.allow_executable_attachments {
            "Executable attachment export enabled; deceptive double extensions and executable archives remain blocked"
                .into()
        } else {
            "Executable attachment export disabled".into()
        });
        Ok(())
    }

    async fn cycle_palette(&mut self) -> Result<()> {
        self.management.preferences.palette = match self.management.preferences.palette {
            PaletteChoice::Standard => PaletteChoice::HighContrast,
            PaletteChoice::HighContrast => PaletteChoice::Monochrome,
            PaletteChoice::Monochrome => PaletteChoice::Standard,
        };
        self.persist_tui_preferences().await?;
        self.status = Some("Palette preference saved".into());
        Ok(())
    }

    async fn toggle_compact_rows(&mut self) -> Result<()> {
        self.management.preferences.compact_rows = !self.management.preferences.compact_rows;
        self.persist_tui_preferences().await?;
        self.status = Some("Message-row density preference saved".into());
        Ok(())
    }

    async fn toggle_key_hints(&mut self) -> Result<()> {
        self.management.preferences.key_hints = !self.management.preferences.key_hints;
        self.persist_tui_preferences().await?;
        self.status = Some("Key-hint preference saved".into());
        Ok(())
    }

    async fn cycle_keybinding_preset(&mut self) -> Result<()> {
        self.management.preferences.keybinding_preset =
            match self.management.preferences.keybinding_preset {
                KeybindingPreset::Standard => KeybindingPreset::Vim,
                KeybindingPreset::Vim => KeybindingPreset::Emacs,
                KeybindingPreset::Emacs => KeybindingPreset::Standard,
            };
        self.persist_tui_preferences().await?;
        self.status =
            Some("Keybinding preset saved; safety-critical confirmations remain fixed".into());
        Ok(())
    }

    fn begin_external_editor_edit(&mut self) {
        self.management.external_editor_value = Some(
            self.management
                .preferences
                .external_editor
                .clone()
                .unwrap_or_default(),
        );
        self.screen = Screen::ExternalEditorEdit;
    }

    async fn save_external_editor(&mut self) -> Result<()> {
        let Some(value) = self.management.external_editor_value.take() else {
            return Ok(());
        };
        let value = value.trim();
        self.management.preferences.external_editor = if value.is_empty() {
            None
        } else {
            let path = PathBuf::from(value);
            if !path.is_absolute() {
                self.status = Some("External editor must be an absolute executable path".into());
                self.management.external_editor_value = Some(value.to_owned());
                return Ok(());
            }
            Some(value.to_owned())
        };
        self.persist_tui_preferences().await?;
        self.screen = Screen::AppearanceSettings;
        self.status =
            Some("External editor preference saved; Ctrl-E opens it from the composer".into());
        Ok(())
    }

    async fn cycle_action_layout(&mut self) -> Result<()> {
        self.management.preferences.action_layout = match self.management.preferences.action_layout
        {
            ActionLayout::Chronological => ActionLayout::Sender,
            ActionLayout::Sender => ActionLayout::Priority,
            ActionLayout::Priority => ActionLayout::Chronological,
        };
        self.persist_tui_preferences().await?;
        if self.screen == Screen::Queue(WorkflowView::WarmAction) {
            self.apply_action_layout();
            self.clamp_selection();
        }
        self.status = Some("Action inbox layout changed".into());
        Ok(())
    }

    async fn toggle_warm_list_mode(&mut self) -> Result<()> {
        let available = matches!(
            self.screen,
            Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi)
                | Screen::FolderMessages
        );
        if !available {
            return Ok(());
        }
        self.management.preferences.warm_list_mode = if self.screen == Screen::FolderMessages {
            match self.management.preferences.warm_list_mode {
                WarmListMode::Mail => WarmListMode::People,
                WarmListMode::People | WarmListMode::Tasks => WarmListMode::Mail,
            }
        } else {
            match self.management.preferences.warm_list_mode {
                WarmListMode::Mail => WarmListMode::People,
                WarmListMode::People => WarmListMode::Tasks,
                WarmListMode::Tasks => WarmListMode::Mail,
            }
        };
        self.warm_people_contact_id = None;
        self.warm_people_meta_id = None;
        self.warm_people_list_selected = 0;
        self.selected = 0;
        self.persist_tui_preferences().await?;
        self.refresh().await?;
        self.status = Some(match self.management.preferences.warm_list_mode {
            WarmListMode::Mail => "Mail view: every message in this collection is visible".into(),
            WarmListMode::People if self.screen == Screen::FolderMessages => {
                "People view: showing the folder's Warm mail only; Cold and Spam remain in Mail view"
                    .into()
            }
            WarmListMode::People => {
                "People view: contacts are sorted by their newest incoming message".into()
            }
            WarmListMode::Tasks => {
                "Tasks view: explicit next steps, anchored to exact messages".into()
            }
        });
        self.clamp_selection();
        Ok(())
    }

    fn apply_action_layout(&mut self) {
        if self.screen != Screen::Queue(WorkflowView::WarmAction) {
            return;
        }
        match self.management.preferences.action_layout {
            ActionLayout::Chronological => {}
            ActionLayout::Sender => self.threads.sort_by(|left, right| {
                work_tier(left)
                    .cmp(&work_tier(right))
                    .then_with(|| {
                        left.latest_from_address
                            .as_deref()
                            .unwrap_or_default()
                            .to_ascii_lowercase()
                            .cmp(
                                &right
                                    .latest_from_address
                                    .as_deref()
                                    .unwrap_or_default()
                                    .to_ascii_lowercase(),
                            )
                    })
                    .then_with(|| right.latest_received_at.cmp(&left.latest_received_at))
            }),
            ActionLayout::Priority => self.threads.sort_by(|left, right| {
                work_tier(left)
                    .cmp(&work_tier(right))
                    .then_with(|| {
                        priority_tier(right.latest_priority)
                            .cmp(&priority_tier(left.latest_priority))
                    })
                    .then_with(|| right.latest_received_at.cmp(&left.latest_received_at))
            }),
        }
    }

    async fn refresh_accounts(&mut self) -> Result<()> {
        self.accounts = self.backend.accounts().list().await?;
        self.account_states.clear();
        self.smtp_accounts.clear();
        self.jmap_submission_accounts.clear();
        // Reading durable sync state does not touch the network or parse any
        // server input, so this does not bypass the isolated production sync
        // path used below.
        for account in &self.accounts {
            if account.kind == AccountKind::Jmap && self.backend.jmap().can_submit(account.id).await? {
                self.jmap_submission_accounts.insert(account.id);
            }
            match self.backend.sending().smtp_account(account.id).await {
                Ok(smtp) => {
                    self.smtp_accounts.insert(account.id, smtp);
                }
                Err(BackendError::NotFound { .. }) => {}
                Err(error) => return Err(error),
            }
            if let Some(state) = self.backend.remote_account_state(account).await? {
                self.account_states.insert(account.id, state);
            }
        }
        self.clamp_selection();
        Ok(())
    }

    fn can_submit(&self, account: AccountId) -> bool {
        self.smtp_accounts.contains_key(&account) || self.jmap_submission_accounts.contains(&account)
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
        let authentication = if self
            .backend
            .credential_uses_oauth(&account.credential_ref)
            .await?
        {
            AccountAuthentication::OAuthAccessToken
        } else {
            AccountAuthentication::Password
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
        let engine = self.caldav_engine()?;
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
        let engine = self.caldav_engine()?;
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

    fn open_calendar_event_detail(&mut self) {
        let Some(event) = self.calendar_events.get(self.selected).cloned() else {
            return;
        };
        self.management.selected_calendar_event = Some(event);
        self.screen = Screen::CalendarEventDetail;
        self.reset_reader_scroll();
    }

    async fn begin_existing_calendar_event(&mut self) -> Result<()> {
        let Some(event) = self.management.selected_calendar_event.clone() else {
            return Ok(());
        };
        self.calendar_collections = self.backend.calendars().list(None).await?;
        self.calendar_event_editor = Some(CalendarEventEditor {
            event_id: Some(event.id),
            calendar_id: event.calendar_id,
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
            location: event.location.clone().unwrap_or_default(),
            description: event.description.clone().unwrap_or_default(),
            draft: CalendarEventDraft {
                uid: Some(event.uid.clone()),
                summary: event.summary.clone().unwrap_or_default(),
                description: event.description.clone(),
                location: event.location.clone(),
                starts_at: event.starts_at.clone(),
                ends_at: event.ends_at.clone(),
                attendees: event.attendees.clone(),
                status: event.status.clone(),
                source_message_id: event.source_message_id,
            },
            selected_field: CalendarEventField::Summary,
            return_screen: Screen::CalendarEventDetail,
            source_thread_id: None,
        });
        self.screen = Screen::CalendarEventEdit;
        Ok(())
    }

    fn begin_calendar_event_delete(&mut self) {
        let Some(id) = self
            .management
            .selected_calendar_event
            .as_ref()
            .map(|event| event.id)
        else {
            return;
        };
        self.management.pending_calendar_event_delete = Some(id);
        self.screen = Screen::CalendarEventDeleteConfirm;
    }

    async fn confirm_calendar_event_delete(&mut self) -> Result<()> {
        let Some(id) = self.management.pending_calendar_event_delete.take() else {
            return Ok(());
        };
        self.caldav_engine()?.delete_event(id).await?;
        self.management.selected_calendar_event = None;
        self.screen = Screen::CalendarEvents;
        self.refresh_calendar_events().await?;
        self.status = Some("Calendar event deleted from the server".into());
        Ok(())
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
            event_id: None,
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
        let engine = match self.caldav_engine() {
            Ok(engine) => engine,
            Err(error) => {
                self.calendar_event_editor = Some(editor);
                return Err(error);
            }
        };
        let calendar_id = editor.calendar_id;
        let event_id = editor.event_id;
        let draft = editor.draft.clone();
        let source_thread_id = editor.source_thread_id;
        self.calendar_event_editor = Some(editor);
        self.status = Some(if event_id.is_some() {
            "Updating calendar event…".into()
        } else {
            "Creating calendar event…".into()
        });
        self.calendar_background_status = self.status.clone();
        self.calendar_task = Some(CalendarTask {
            handle: tokio::spawn(async move {
                let event = if let Some(event_id) = event_id {
                    engine.update_event(event_id, draft).await?
                } else {
                    engine.create_event(calendar_id, draft).await?
                };
                Ok(CalendarTaskOutput::Event {
                    event,
                    return_screen,
                    source_thread_id,
                    updated: event_id.is_some(),
                })
            }),
        });
        Ok(())
    }

    async fn finish_calendar_event(&mut self, mark_done: bool) -> Result<()> {
        let Some(completion) = self.calendar_event_completion.take() else {
            return Ok(());
        };
        let operation = if completion.updated {
            "updated"
        } else {
            "created"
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
                self.status = Some(format!("Event {operation} and conversation marked done"));
                return Ok(());
            }
        }
        self.screen = completion.return_screen;
        self.status = Some(if mark_done {
            format!("Event {operation}; this item is not linked to a conversation")
        } else {
            format!("Event {operation}; conversation left active")
        });
        Ok(())
    }

    fn begin_new_account(&mut self, jmap: bool) {
        if self.account_sync_task.is_some() {
            self.status = Some("Wait for the current account synchronization to finish".into());
            return;
        }
        let mut editor = AccountEditor::new();
        editor.jmap = jmap;
        self.account_editor = Some(editor);
        self.screen = Screen::AccountEdit;
    }

    async fn begin_selected_account_edit(&mut self) -> Result<()> {
        let Some(id) = self.selected_account().map(|account| account.id) else {
            return Ok(());
        };
        self.begin_account_edit(id).await
    }

    async fn begin_account_edit(&mut self, id: AccountId) -> Result<()> {
        if self.account_sync_task.is_some() {
            self.status = Some("Wait for the current account synchronization to finish".into());
            return Ok(());
        }
        let account = self.backend.accounts().get(id).await?;
        let authentication = match account.credential_ref.as_deref() {
            Some(reference) => {
                if self.backend.credential_uses_oauth(reference).await? {
                    AccountAuthentication::OAuthAccessToken
                } else {
                    AccountAuthentication::Password
                }
            }
            None => AccountAuthentication::Password,
        };
        let smtp = match self.backend.sending().smtp_account(id).await {
            Ok(smtp) => Some(smtp),
            Err(error) if error.code() == lizard_mail_backend::ErrorCode::NotFound => None,
            Err(error) => return Err(error),
        };
        let mut editor = AccountEditor::from_account(&account, authentication, smtp.as_ref())?;
        if let Some(status) = self.backend.oauth_account_status(account.id).await? {
            editor.oauth_provider = Some(status.provider);
            editor.oauth_client_id = status.client_id;
            editor.oauth_reconnect = status.reconnect_required;
            editor.had_managed_oauth = true;
        }
        self.account_editor = Some(editor);
        self.screen = Screen::AccountEdit;
        Ok(())
    }

    async fn save_account(&mut self) -> Result<()> {
        if self.oauth_account_task.is_some() {
            return Ok(());
        }
        if self.account_sync_task.is_some() {
            self.status = Some("Wait for the current account synchronization to finish".into());
            return Ok(());
        }
        let Some(mut editor) = self.account_editor.take() else {
            return Ok(());
        };
        if editor.switching_connection() {
            let saved = self.save_changed_connection(&mut editor).await;
            match saved {
                Ok(account) => self.finish_account_save(account.id, false).await?,
                Err(error) => {
                    self.account_editor = Some(editor);
                    self.status = Some(format!("Could not change the mail connection: {error}"));
                }
            }
            return Ok(());
        }
        if editor.jmap {
            let trusted = match parse_trusted_authserv_ids(&editor.trusted_authserv_ids) {
                Ok(trusted) => trusted,
                Err(error) => {
                    self.account_editor = Some(editor);
                    self.status = Some(error);
                    return Ok(());
                }
            };
            if !editor.secret_entered
                && editor.original_authentication.is_some_and(|previous| previous != editor.authentication)
            {
                self.account_editor = Some(editor);
                self.status = Some("Enter a credential to change the sign-in method".into());
                return Ok(());
            }
            let credential = editor.secret_entered.then(|| editor.authentication.credential(std::mem::take(&mut *editor.secret)));
            let result = if let Some(id) = editor.account_id {
                self.backend.jmap().update_account(id, editor.name.clone(), credential).await
            } else if let Some(credential) = credential {
                self.backend.jmap().add_account(lizard_mail_backend::NewJmapAccount {
                    name: editor.name.clone(),
                    settings: lizard_mail_backend::JmapSettings {
                        session_url: editor.jmap_url.trim().into(), username: editor.username.trim().into(),
                    },
                    sender_name: None,
                }, credential).await
            } else {
                Err(BackendError::InvalidInput("Enter your JMAP credential".into()))
            };
            match result {
                Ok(account) => {
                    self.backend.accounts().set_trusted_authserv_ids(account.id, trusted).await?;
                    self.screen = Screen::Accounts;
                    self.refresh_accounts().await?;
                    self.enqueue_sync(account.id, true, true);
                    self.start_next_queued_sync()?;
                }
                Err(error) => {
                    editor.secret_entered = false;
                    self.account_editor = Some(editor);
                    self.status = Some(format!("Could not save JMAP account: {error}"));
                }
            }
            return Ok(());
        }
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
                auth: if editor.oauth_provider.is_some()
                    || editor.authentication == AccountAuthentication::OAuthAccessToken
                {
                    SmtpAuthMethod::XOAuth2
                } else {
                    SmtpAuthMethod::Password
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
        if let Some(provider) = editor.oauth_provider {
            let config = OAuthMailConfig {
                registration: OAuthMailRegistration {
                    provider,
                    client_id: editor.oauth_client_id.trim().to_owned(),
                    client_secret: (!editor.secret.is_empty())
                        .then(|| std::mem::take(&mut *editor.secret)),
                },
                imap: lizard_mail_backend::ImapSettings {
                    host,
                    port,
                    username,
                    security: editor.security,
                },
                smtp: smtp_settings,
            };
            let setup = OAuthAccountSetup {
                account_id: editor.account_id,
                previous_reference: editor.credential_ref.clone(),
                name,
                sender_name: None,
                trusted_authserv_ids,
            };
            editor.secret_entered = false;
            self.account_editor = Some(editor);
            self.status = Some("Complete sign-in in your browser…".into());
            let backend = self.backend.clone();
            let cancel = CancellationToken::new();
            let cancel_sign_in = cancel.clone();
            self.oauth_account_task = Some(OAuthAccountTask {
                handle: tokio::spawn(async move {
                    backend
                        .connect_oauth_mail(config, setup, cancel_sign_in)
                        .await
                }),
                cancel,
            });
            return Ok(());
        }
        let authentication_changed = editor
            .original_authentication
            .is_some_and(|original| original != editor.authentication)
            || editor.had_managed_oauth;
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
        let new_account = editor.account_id.is_none();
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
        self.finish_account_save(saved.id, new_account).await
    }

    async fn save_changed_connection(&self, editor: &mut AccountEditor) -> Result<Account> {
        use lizard_mail_backend::{ImapSettings, JmapSettings, MailConnectionChange, MailConnectionSettings};

        let id = editor.account_id.ok_or_else(|| BackendError::InvalidInput("open a saved account to switch protocols".into()))?;
        let expected_kind = editor.original_kind.ok_or_else(|| BackendError::InvalidInput("the saved account protocol is unavailable".into()))?;
        if editor.secret.is_empty() {
            return Err(BackendError::InvalidInput("enter the credential for the new connection".into()));
        }
        let username = editor.username.trim();
        let settings = if editor.jmap {
            MailConnectionSettings::Jmap(JmapSettings {
                session_url: editor.jmap_url.trim().into(),
                username: username.into(),
            })
        } else {
            MailConnectionSettings::Imap(ImapSettings {
                host: editor.host.trim().into(),
                port: account_port(&editor.port, "IMAP")?,
                username: username.into(),
                security: editor.security,
            })
        };
        let smtp_host = editor.smtp_host.trim();
        let smtp = if !editor.jmap && !smtp_host.is_empty() {
            Some(SmtpSettings {
                host: smtp_host.into(),
                port: account_port(&editor.smtp_port, "SMTP")?,
                username: username.into(),
                security: editor.smtp_security,
                auth: if editor.authentication == AccountAuthentication::Password {
                    SmtpAuthMethod::Password
                } else {
                    SmtpAuthMethod::XOAuth2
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
            name: editor.name.clone(),
            settings,
            trusted_authserv_ids: parse_trusted_authserv_ids(&editor.trusted_authserv_ids)
                .map_err(BackendError::InvalidInput)?,
            smtp,
        };
        editor.secret_entered = false;
        let credential = editor.authentication.credential(std::mem::take(&mut *editor.secret));
        self.backend.accounts().change_connection(id, change, credential).await
    }

    async fn collect_oauth_account(&mut self) -> Result<()> {
        let Some(task) = self.oauth_account_task.take() else {
            return Ok(());
        };
        if !task.handle.is_finished() {
            self.oauth_account_task = Some(task);
            return Ok(());
        }
        match task.handle.await {
            Ok(Ok(connected)) => {
                let new = self
                    .account_editor
                    .as_ref()
                    .is_some_and(|editor| editor.account_id.is_none());
                self.finish_account_save(connected.account.id, new).await
            }
            Ok(Err(error)) => {
                self.status = Some(format!("Could not connect account: {error}"));
                Ok(())
            }
            Err(_) => {
                self.status = Some("Browser sign-in stopped".into());
                Ok(())
            }
        }
    }

    pub(crate) fn account_signing_in(&self) -> bool {
        self.oauth_account_task.is_some()
    }

    async fn finish_account_save(&mut self, id: AccountId, new_account: bool) -> Result<()> {
        self.screen = Screen::Accounts;
        self.account_editor = None;
        self.refresh_accounts().await?;
        if let Some(index) = self.accounts.iter().position(|account| account.id == id) {
            self.selected = index;
        }
        self.status = Some("Account saved. Starting synchronization…".into());
        self.enqueue_sync(id, true, new_account);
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
        self.suggestions = self
            .backend
            .onboarding()
            .contact_suggestions(
                account_id,
                (Utc::now() - Duration::days(183)).timestamp(),
                20,
            )
            .await?;
        self.selected = 0;
        if self.suggestions.is_empty() {
            self.management.onboarding_review =
                Some(self.backend.onboarding().review(account_id).await?);
            self.screen = Screen::OnboardingReview;
            Ok(())
        } else {
            self.screen = Screen::Onboarding;
            Ok(())
        }
    }

    async fn begin_account_delete(&mut self) -> Result<()> {
        if self.account_sync_task.is_some() {
            self.status = Some("Wait for the current account synchronization to finish".into());
            return Ok(());
        }
        if let Some(account_id) = self.selected_account().map(|account| account.id) {
            let impact = self.backend.accounts().removal_impact(account_id).await?;
            self.pending_account_delete = Some(account_id);
            self.pending_account_delete_impact = Some(impact);
            self.screen = Screen::AccountDeleteConfirm;
        }
        Ok(())
    }

    async fn confirm_account_delete(&mut self) -> Result<()> {
        if self
            .pending_account_delete_impact
            .is_some_and(AccountRemovalImpact::has_unsent_mail)
        {
            self.status = Some(
                "Refusing ordinary removal because unsent mail exists; press uppercase X to discard it and remove the account"
                    .into(),
            );
            return Ok(());
        }
        self.remove_pending_account(false).await
    }

    async fn force_account_delete(&mut self) -> Result<()> {
        self.remove_pending_account(true).await
    }

    async fn remove_pending_account(&mut self, force: bool) -> Result<()> {
        let Some(account_id) = self.pending_account_delete.take() else {
            return Ok(());
        };
        self.pending_account_delete_impact = None;
        if force {
            self.backend
                .accounts()
                .remove_with_unsent(account_id)
                .await?;
        } else {
            self.backend.accounts().remove(account_id).await?;
        }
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
        self.pending_account_delete_impact = None;
        self.screen = Screen::Accounts;
    }

    fn move_editor_field(&mut self, delta: isize) {
        if self.screen == Screen::OpenPgpKeyEdit {
            if let Some(editor) = &mut self.management.openpgp_key_editor {
                let last_field = if editor.mode == OpenPgpKeyEditorMode::GenerateSoftware {
                    2
                } else {
                    4
                };
                editor.selected_field = editor
                    .selected_field
                    .saturating_add_signed(delta)
                    .min(last_field);
                if editor.mode == OpenPgpKeyEditorMode::ImportPublicCertificate
                    && editor.selected_field == 0
                {
                    editor.selected_field = if delta < 0 { 4 } else { 1 };
                }
            }
        } else if self.screen == Screen::SavedViewEdit {
            if let Some(editor) = &mut self.management.saved_view_editor {
                editor.selected_field = editor.selected_field.saturating_add_signed(delta).min(1);
            }
        } else if self.screen == Screen::MetaContactEdit {
            if let Some(editor) = &mut self.meta_contact_editor {
                let fields: &[usize] = match (editor.id.is_none(), editor.kind) {
                    (true, MetaContactKind::ContactGroup) => &[0, 1, 5],
                    (true, MetaContactKind::MailingList) => &[0, 1, 2, 3, 4, 5],
                    (false, MetaContactKind::ContactGroup) => &[0, 5],
                    (false, MetaContactKind::MailingList) => &[0, 2, 3, 4, 5],
                };
                let index = fields
                    .iter()
                    .position(|field| *field == editor.selected_field)
                    .unwrap_or(0);
                editor.selected_field =
                    fields[index.saturating_add_signed(delta).min(fields.len() - 1)];
            }
        } else if self.screen == Screen::FilterRuleEdit {
            if let Some(editor) = &mut self.management.filter_editor {
                editor.selected_field = editor.selected_field.saturating_add_signed(delta).min(4);
            }
        } else if self.screen == Screen::HeuristicEdit {
            if let Some(editor) = &mut self.management.heuristic_editor {
                editor.selected_field = editor.selected_field.saturating_add_signed(delta).min(2);
            }
        } else if let Some(editor) = &mut self.calendar_event_editor {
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
        let fields = editor.fields().collect::<Vec<_>>();
        let index = fields
            .iter()
            .position(|field| *field == editor.selected_field)
            .unwrap_or(0);
        editor.selected_field = fields[index.saturating_add_signed(delta).min(fields.len() - 1)];
    }

    fn toggle_account_choice(&mut self) {
        let browser_sign_in = self.backend.access() == lizard_mail_backend::http_api::Access::Admin;
        let Some(editor) = &mut self.account_editor else {
            return;
        };
        match editor.selected_field {
            AccountField::Protocol => {
                editor.jmap = !editor.jmap;
                editor.oauth_provider = None;
                editor.oauth_client_id.clear();
                editor.secret.clear();
                editor.secret_entered = false;
            }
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
                match (editor.oauth_provider, editor.authentication) {
                    (None, AccountAuthentication::Password) => {
                        editor.authentication = AccountAuthentication::OAuthAccessToken;
                    }
                    (None, _) if browser_sign_in && !editor.jmap && !editor.switching_connection() => {
                        editor.oauth_provider = Some(OAuthProvider::Google)
                    }
                    (Some(OAuthProvider::Google), _) => {
                        editor.oauth_provider = Some(OAuthProvider::Microsoft)
                    }
                    _ => {
                        editor.oauth_provider = None;
                        editor.authentication = AccountAuthentication::Password;
                    }
                }
                editor.secret.clear();
                editor.secret_entered = false;
                if let Some(provider) = editor.oauth_provider {
                    editor.oauth_client_id.clear();
                    editor.oauth_reconnect = false;
                    let imap = provider.imap_settings(editor.username.trim().to_owned());
                    let smtp = provider.smtp_settings(imap.username.clone());
                    editor.host = imap.host;
                    editor.port = imap.port.to_string();
                    editor.security = imap.security;
                    editor.smtp_host = smtp.host;
                    editor.smtp_port = smtp.port.to_string();
                    editor.smtp_security = smtp.security;
                }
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
        if self.screen == Screen::MetaContactEdit {
            if let Some(editor) = &mut self.meta_contact_editor {
                match editor.selected_field {
                    1 if editor.id.is_none() => {
                        editor.kind = match editor.kind {
                            MetaContactKind::ContactGroup => MetaContactKind::MailingList,
                            MetaContactKind::MailingList => MetaContactKind::ContactGroup,
                        };
                    }
                    3 => {
                        if editor.kind == MetaContactKind::MailingList {
                            editor.warm_route = match editor.warm_route {
                                WarmRoute::Action => WarmRoute::Fyi,
                                WarmRoute::Fyi => WarmRoute::Action,
                            };
                        }
                    }
                    4 if editor.kind == MetaContactKind::MailingList => {
                        editor.show_in_main = !editor.show_in_main
                    }
                    5 => cycle_meta_remote_folder(editor, &self.folders),
                    _ => {}
                }
            }
            return;
        }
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
        if self.screen == Screen::MetaContactEdit
            && self
                .meta_contact_editor
                .as_ref()
                .is_some_and(|editor| matches!(editor.selected_field, 1 | 3 | 4 | 5))
        {
            self.toggle_editor_choice();
            return;
        }
        if self.screen == Screen::OpenPgpKeyEdit {
            if let Some(editor) = &mut self.management.openpgp_key_editor {
                match (editor.mode, editor.selected_field) {
                    (_, 0) => {
                        if !self.accounts.is_empty() {
                            editor.account_index = (editor.account_index + 1) % self.accounts.len();
                        }
                        return;
                    }
                    (OpenPgpKeyEditorMode::GenerateSoftware, 2) => {
                        editor.signing_profile = editor.signing_profile.next();
                        return;
                    }
                    _ => {}
                }
            }
        }
        if self.screen == Screen::FilterRuleEdit {
            if let Some(editor) = &mut self.management.filter_editor {
                if editor.selected_field == 2 {
                    editor.enabled = !editor.enabled;
                    editor.preview = None;
                    return;
                }
            }
        }
        if self.screen == Screen::HeuristicEdit {
            if let Some(editor) = &mut self.management.heuristic_editor {
                if editor.selected_field == 1 {
                    editor.enabled = !editor.enabled;
                    editor.preview = None;
                    return;
                }
            }
        }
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
        match self.screen {
            Screen::TagEdit => {
                if let Some(editor) = &mut self.management.tag_editor {
                    editor.name.pop();
                }
                return;
            }
            Screen::SnoozeEdit => {
                if let Some(editor) = &mut self.management.snooze_editor {
                    editor.value.pop();
                }
                return;
            }
            Screen::ContactTransfer => {
                if let Some(editor) = &mut self.management.contact_transfer {
                    editor.path.pop();
                }
                return;
            }
            Screen::SavedViewEdit => {
                if let Some(editor) = &mut self.management.saved_view_editor {
                    if editor.selected_field == 0 {
                        editor.name.pop();
                    } else {
                        editor.query.pop();
                    }
                }
                return;
            }
            Screen::TaskEdit => {
                if let Some(editor) = &mut self.management.task_editor {
                    editor.description.pop();
                }
                return;
            }
            Screen::MetaContactEdit => {
                if let Some(editor) = &mut self.meta_contact_editor {
                    match editor.selected_field {
                        0 => {
                            editor.name.pop();
                        }
                        2 => {
                            editor.list_id.pop();
                        }
                        _ => {}
                    }
                }
                return;
            }
            Screen::FilterRuleEdit => {
                if let Some(editor) = &mut self.management.filter_editor {
                    editor.preview = None;
                    match editor.selected_field {
                        0 => {
                            editor.name.pop();
                        }
                        1 => {
                            editor.priority.pop();
                        }
                        3 => {
                            editor.conditions.pop();
                            editor.explanation = None;
                        }
                        4 => {
                            editor.actions.pop();
                        }
                        _ => {}
                    }
                }
                return;
            }
            Screen::HeuristicEdit => {
                if let Some(editor) = &mut self.management.heuristic_editor {
                    editor.preview = None;
                    if editor.selected_field == 0 {
                        editor.name.pop();
                    } else if editor.selected_field == 2 {
                        editor.source.pop();
                    }
                }
                return;
            }
            Screen::OpenPgpKeyEdit => {
                if let Some(editor) = &mut self.management.openpgp_key_editor {
                    match editor.selected_field {
                        1 => {
                            editor.value.pop();
                        }
                        2 => {
                            editor.auxiliary.pop();
                        }
                        3 => {
                            editor.gnu_pg_home.pop();
                        }
                        4 => {
                            editor.passphrase.pop();
                            editor.passphrase_entered = !editor.passphrase.is_empty();
                        }
                        _ => {}
                    }
                }
                return;
            }
            Screen::StorageTransfer => {
                if let Some(editor) = &mut self.management.storage_transfer {
                    editor.value.pop();
                }
                return;
            }
            Screen::ExternalEditorEdit => {
                if let Some(value) = &mut self.management.external_editor_value {
                    value.pop();
                }
                return;
            }
            _ => {}
        }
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
            AccountField::Host if editor.jmap => {
                editor.jmap_url.pop();
            }
            AccountField::Host => {
                editor.host.pop();
            }
            AccountField::Port => {
                editor.port.pop();
            }
            AccountField::OAuthClientId => {
                editor.oauth_client_id.pop();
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
            AccountField::Protocol | AccountField::Security | AccountField::Authentication | AccountField::SmtpSecurity => {}
        }
    }

    fn edit_character(&mut self, character: char) {
        if self.screen == Screen::HeuristicEdit && character == '\n' {
            if let Some(editor) = &mut self.management.heuristic_editor {
                editor.preview = None;
                if editor.selected_field == 2 && editor.source.len() < 256 * 1024 {
                    editor.source.push('\n');
                }
            }
            return;
        }
        if character.is_control() {
            return;
        }
        match self.screen {
            Screen::TagEdit => {
                if let Some(editor) = &mut self.management.tag_editor {
                    if editor.name.len() < 64 {
                        editor.name.push(character);
                    }
                }
                return;
            }
            Screen::SnoozeEdit => {
                if let Some(editor) = &mut self.management.snooze_editor {
                    if editor.value.len() < 32 {
                        editor.value.push(character);
                    }
                }
                return;
            }
            Screen::ContactTransfer => {
                if let Some(editor) = &mut self.management.contact_transfer {
                    if editor.path.len() < 32 * 1024 {
                        editor.path.push(character);
                    }
                }
                return;
            }
            Screen::SavedViewEdit => {
                if let Some(editor) = &mut self.management.saved_view_editor {
                    if editor.selected_field == 0 && editor.name.len() < 512 {
                        editor.name.push(character);
                    } else if editor.selected_field == 1 && editor.query.len() < 8 * 1024 {
                        editor.query.push(character);
                    }
                }
                return;
            }
            Screen::FilterRuleEdit => {
                if let Some(editor) = &mut self.management.filter_editor {
                    editor.preview = None;
                    match editor.selected_field {
                        0 if editor.name.len() < 512 => editor.name.push(character),
                        1 if editor.priority.len() < 12
                            && (character.is_ascii_digit()
                                || (character == '-' && editor.priority.is_empty())) =>
                        {
                            editor.priority.push(character)
                        }
                        3 if editor.conditions.len() < 64 * 1024 => {
                            editor.conditions.push(character);
                            editor.explanation = None;
                        }
                        4 if editor.actions.len() < 64 * 1024 => editor.actions.push(character),
                        _ => {}
                    }
                }
                return;
            }
            Screen::TaskEdit => {
                if let Some(editor) = &mut self.management.task_editor {
                    if editor.description.len() < 500 && !character.is_control() {
                        editor.description.push(character);
                    }
                }
                return;
            }
            Screen::MetaContactEdit => {
                if let Some(editor) = &mut self.meta_contact_editor {
                    match editor.selected_field {
                        0 if editor.name.len() < 256 && !character.is_control() => {
                            editor.name.push(character)
                        }
                        2 if editor.list_id.len() < 998 && !character.is_whitespace() => {
                            editor.list_id.push(character)
                        }
                        _ => {}
                    }
                }
                return;
            }
            Screen::HeuristicEdit => {
                if let Some(editor) = &mut self.management.heuristic_editor {
                    editor.preview = None;
                    if editor.selected_field == 0 && editor.name.len() < 512 {
                        editor.name.push(character);
                    } else if editor.selected_field == 2 && editor.source.len() < 256 * 1024 {
                        editor.source.push(character);
                    }
                }
                return;
            }
            Screen::OpenPgpKeyEdit => {
                if let Some(editor) = &mut self.management.openpgp_key_editor {
                    match editor.selected_field {
                        1 if editor.value.len() < 32 * 1024 => editor.value.push(character),
                        2 if editor.mode != OpenPgpKeyEditorMode::GenerateSoftware
                            && editor.auxiliary.len() < 512 =>
                        {
                            editor.auxiliary.push(character)
                        }
                        3 if editor.gnu_pg_home.len() < 32 * 1024 => {
                            editor.gnu_pg_home.push(character)
                        }
                        4 if editor.passphrase.len() < 16 * 1024 => {
                            editor.passphrase.push(character);
                            editor.passphrase_entered = true;
                        }
                        _ => {}
                    }
                }
                return;
            }
            Screen::StorageTransfer => {
                if let Some(editor) = &mut self.management.storage_transfer {
                    if editor.value.len() < 32 * 1024 {
                        editor.value.push(character);
                    }
                }
                return;
            }
            Screen::ExternalEditorEdit => {
                if let Some(value) = &mut self.management.external_editor_value {
                    if value.len() < 32 * 1024 {
                        value.push(character);
                    }
                }
                return;
            }
            _ => {}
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
            AccountField::Host if editor.jmap && editor.jmap_url.len() < 4096 && character.is_ascii_graphic() => {
                editor.jmap_url.push(character)
            }
            AccountField::Host if !editor.jmap && editor.host.len() < 253 && !character.is_whitespace() => {
                editor.host.push(character)
            }
            AccountField::Port if editor.port.len() < 5 && character.is_ascii_digit() => {
                editor.port.push(character)
            }
            AccountField::OAuthClientId
                if editor.oauth_client_id.len() < 1024 && character.is_ascii_graphic() =>
            {
                editor.oauth_client_id.push(character);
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
            AccountField::Protocol
            | AccountField::Name
            | AccountField::Username
            | AccountField::Host
            | AccountField::Port
            | AccountField::Security
            | AccountField::Authentication
            | AccountField::OAuthClientId
            | AccountField::AuthservIds
            | AccountField::SmtpHost
            | AccountField::SmtpPort
            | AccountField::SmtpSecurity
            | AccountField::Secret => {}
        }
    }

    fn edit_paste(&mut self, value: &str) {
        if self.screen == Screen::HeuristicEdit {
            for character in value.chars() {
                match character {
                    '\r' => {}
                    '\n' => self.edit_character('\n'),
                    '\t' => self.edit_character(' '),
                    _ if !character.is_control() => self.edit_character(character),
                    _ => {}
                }
            }
            return;
        }
        if matches!(
            self.screen,
            Screen::TagEdit
                | Screen::SnoozeEdit
                | Screen::ContactTransfer
                | Screen::SavedViewEdit
                | Screen::FilterRuleEdit
                | Screen::TaskEdit
                | Screen::MetaContactEdit
                | Screen::OpenPgpKeyEdit
                | Screen::StorageTransfer
                | Screen::ExternalEditorEdit
        ) || self.search_editor.is_some()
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
        self.warm_people_contact_id = None;
        self.warm_people_meta_id = None;
        self.warm_people_list_selected = 0;
        self.screen = Screen::Queue(workflow);
        self.previous_screen = self.screen;
        self.selected = 0;
        self.current_thread = None;
        self.security_override = false;
        self.reset_reader_scroll();
        self.clear_reader_html();
        self.refresh().await
    }

    async fn open_selected_people_row(
        &mut self,
        return_screen: Screen,
        folder_id: Option<FolderId>,
    ) -> Result<()> {
        let Some(person) = self.people_rows().get(self.selected).cloned() else {
            return Ok(());
        };
        self.warm_people_list_selected = self.selected;
        match person.identity {
            PeopleIdentity::Contact(contact_id) => {
                self.warm_people_contact_id = Some(contact_id);
                self.warm_people_meta_id = None;
                self.contact_messages_return_screen = return_screen;
                self.contact_messages_folder_id = folder_id;
                self.screen = Screen::ContactMessages;
                self.selected = 0;
                self.refresh_contact_messages().await?;
            }
            PeopleIdentity::MetaContact(meta_id) => {
                let Some(meta) = self
                    .meta_contacts
                    .iter()
                    .find(|meta| meta.id == meta_id)
                    .cloned()
                else {
                    return Ok(());
                };
                match meta.kind {
                    MetaContactKind::ContactGroup => {
                        self.active_meta_contact_id = Some(meta_id);
                        self.people_group_return_screen = return_screen;
                        self.people_group_return_selected = self.warm_people_list_selected;
                        self.screen = Screen::MetaContactPeople;
                        self.selected = 0;
                        self.refresh_people_rows_for_active_group().await?;
                    }
                    MetaContactKind::MailingList => {
                        self.warm_people_contact_id = None;
                        self.warm_people_meta_id = Some(meta_id);
                        self.contact_messages_return_screen = return_screen;
                        self.contact_messages_folder_id = folder_id;
                        self.screen = Screen::ContactMessages;
                        self.selected = 0;
                        self.refresh_contact_messages().await?;
                    }
                }
            }
        }
        Ok(())
    }

    async fn open_selected(&mut self) -> Result<()> {
        match self.screen {
            Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi)
                if self.management.preferences.warm_list_mode == WarmListMode::People =>
            {
                self.open_selected_people_row(self.screen, None).await?;
            }
            Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi)
                if self.management.preferences.warm_list_mode == WarmListMode::Tasks =>
            {
                if let Some(task) = self.selected_mail_task().cloned() {
                    self.previous_screen = self.screen;
                    self.screen = Screen::Reader;
                    self.current_thread = None;
                    self.reader_target_message_id = Some(task.message_id);
                    self.security_override = false;
                    self.reset_reader_scroll();
                    self.clear_reader_html();
                    self.start_reader_load(task.thread_id);
                }
            }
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
                if let Some(folder_id) = self.folders.get(self.selected).map(|folder| folder.id) {
                    if self.management.preferences.warm_list_mode == WarmListMode::Tasks {
                        self.management.preferences.warm_list_mode = WarmListMode::Mail;
                        self.persist_tui_preferences().await?;
                    }
                    self.current_folder_id = Some(folder_id);
                    self.folder_list_selected = self.selected;
                    self.screen = Screen::FolderMessages;
                    self.selected = 0;
                    self.refresh_folder_messages().await?;
                }
            }
            Screen::FolderMessages => {
                if self.management.preferences.warm_list_mode == WarmListMode::People {
                    self.open_selected_people_row(Screen::FolderMessages, self.current_folder_id)
                        .await?;
                } else if let Some(result) = self.selected_folder_message().cloned() {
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
            Screen::ContactMessages => {
                if let Some(result) = self.selected_contact_message().cloned() {
                    self.previous_screen = Screen::ContactMessages;
                    self.screen = Screen::Reader;
                    self.current_thread = None;
                    self.reader_target_message_id = Some(result.id);
                    self.security_override = false;
                    self.reset_reader_scroll();
                    self.clear_reader_html();
                    self.start_reader_load(result.thread_id);
                }
            }
            Screen::MetaContactPeople => {
                let folder_id = (self.people_group_return_screen == Screen::FolderMessages)
                    .then_some(self.current_folder_id)
                    .flatten();
                self.open_selected_people_row(Screen::MetaContactPeople, folder_id)
                    .await?;
            }
            Screen::SavedViews => {
                if let Some(view) = self.management.saved_views.get(self.selected).cloned() {
                    self.search_return_screen = Screen::SavedViews;
                    self.search_return_selected = self.selected;
                    self.execute_search(view.query).await?;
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
            Screen::ContactMessages => {
                let contact_id = self.warm_people_contact_id.take();
                let meta_id = self.warm_people_meta_id.take();
                self.screen = self.contact_messages_return_screen;
                if self.screen == Screen::FolderMessages {
                    self.current_folder_id = self.contact_messages_folder_id;
                }
                if let Some(contact_id) = contact_id {
                    self.restore_people_selection(contact_id);
                } else if let Some(meta_id) = meta_id {
                    self.restore_people_identity(PeopleIdentity::MetaContact(meta_id));
                }
            }
            Screen::MetaContactPeople => {
                let meta_id = self.active_meta_contact_id.take();
                self.screen = self.people_group_return_screen;
                self.selected = self.people_group_return_selected;
                self.refresh().await?;
                if let Some(meta_id) = meta_id {
                    self.restore_people_identity(PeopleIdentity::MetaContact(meta_id));
                }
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
            Screen::LocalDeleteConfirm => {
                let return_screen = self
                    .pending_local_delete
                    .take()
                    .map_or(Screen::Reader, |(_, _, screen)| screen);
                self.screen = return_screen;
                self.status = Some("Trash cancelled".into());
            }
            Screen::MessageAttachments => {
                let return_screen = self
                    .message_attachment_view
                    .as_ref()
                    .map_or(Screen::Reader, |view| view.return_screen);
                self.message_attachment_view = None;
                self.screen = return_screen;
            }
            Screen::AttachmentReview => {
                self.attachment_export_warning = None;
                self.screen = Screen::MessageAttachments;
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
            Screen::OutgoingDrafts | Screen::OutgoingOutbox | Screen::OutgoingSent => {
                self.screen = self.previous_screen;
                self.selected = 0;
                self.refresh().await?;
            }
            Screen::MessageEvidence => {
                self.screen = Screen::Reader;
                self.reset_reader_scroll();
            }
            Screen::SnoozeEdit => {
                if let Some(editor) = self.management.snooze_editor.take() {
                    self.screen = editor.return_screen;
                }
            }
            Screen::Tags => {
                self.screen = self.previous_screen;
                self.refresh().await?;
            }
            Screen::TagEdit => {
                let return_screen = self
                    .management
                    .tag_editor
                    .take()
                    .map(|editor| editor.return_screen)
                    .unwrap_or(Screen::Tags);
                self.screen = return_screen;
            }
            Screen::MessageTags => {
                self.screen = self.management.tag_return_screen;
                self.management.tag_message_id = None;
                self.management.message_tags.clear();
            }
            Screen::SavedViews => {
                self.screen = self.previous_screen;
                self.refresh().await?;
            }
            Screen::SavedViewEdit => {
                self.management.saved_view_editor = None;
                self.screen = self.management.saved_view_return_screen;
            }
            Screen::Rules => {
                self.screen = self.previous_screen;
                self.refresh().await?;
            }
            Screen::FilterRuleEdit => {
                self.management.filter_editor = None;
                self.screen = Screen::Rules;
            }
            Screen::HeuristicEdit => {
                self.management.heuristic_editor = None;
                self.screen = Screen::Rules;
            }
            Screen::TaskEdit => {
                if let Some(editor) = self.management.task_editor.take() {
                    self.screen = editor.return_screen;
                    self.selected = editor.return_selected;
                }
            }
            Screen::Settings => {
                self.screen = self.management.settings_return_screen;
                self.refresh().await?;
            }
            Screen::EncryptionSettings
            | Screen::StorageSettings
            | Screen::AttachmentSecuritySettings
            | Screen::AppearanceSettings => {
                self.screen = Screen::Settings;
                self.selected = 0;
            }
            Screen::OpenPgpKeyEdit => {
                self.management.openpgp_key_editor = None;
                self.screen = Screen::EncryptionSettings;
            }
            Screen::OpenPgpProviderDeleteConfirm => {
                self.management.pending_openpgp_provider_delete = None;
                self.screen = Screen::EncryptionSettings;
            }
            Screen::StorageTransfer => {
                self.management.storage_transfer = None;
                self.screen = Screen::StorageSettings;
            }
            Screen::ExternalEditorEdit => {
                self.management.external_editor_value = None;
                self.screen = Screen::AppearanceSettings;
            }
            Screen::MetaContacts => {
                self.screen = self.previous_screen;
                self.refresh().await?;
            }
            Screen::MetaContactEdit => {
                self.meta_contact_editor = None;
                self.screen = Screen::MetaContacts;
            }
            Screen::MetaContactMembers | Screen::MailingListSuggestions => {
                self.active_meta_contact_id = None;
                self.screen = Screen::MetaContacts;
                self.refresh_meta_contacts().await?;
                self.clamp_selection();
            }
            Screen::CardDav => self.screen = Screen::Contacts,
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
                if let Some(task) = &self.oauth_account_task {
                    task.cancel.cancel();
                    self.status = Some("Cancelling browser sign-in…".into());
                    return Ok(());
                }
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
            Screen::ContactHistory
            | Screen::ContactMerge
            | Screen::ContactKeys
            | Screen::ContactGroups => {
                self.screen = Screen::Contacts;
                self.management.active_contact_id = None;
                self.management.merge_target = None;
                self.selected = 0;
                self.refresh_contacts().await?;
            }
            Screen::ContactTransfer => {
                self.management.contact_transfer = None;
                self.screen = Screen::Contacts;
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
            Screen::SpamDeleteConfirm | Screen::SpamEmptyConfirm => {
                self.management.pending_spam_message = None;
                self.screen = self.management.spam_return_screen;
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
            Screen::CalendarEventDetail => {
                self.management.selected_calendar_event = None;
                self.screen = Screen::CalendarEvents;
                self.reset_reader_scroll();
            }
            Screen::CalendarEventDeleteConfirm => {
                self.management.pending_calendar_event_delete = None;
                self.screen = Screen::CalendarEventDetail;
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
            Screen::ContactMessages => self
                .selected_mail_thread_id()
                .and_then(|id| self.threads.iter().find(|thread| thread.id == id))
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
            Screen::Queue(_) | Screen::ContactMessages => self.selected_mail_thread_id(),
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

    fn begin_snooze(&mut self) {
        let id = match self.screen {
            Screen::Reader => self.current_thread.as_ref().map(|thread| thread.summary.id),
            Screen::Queue(_) | Screen::ContactMessages => self.selected_mail_thread_id(),
            _ => None,
        };
        let Some(thread_id) = id else { return };
        let tomorrow = (Local::now() + Duration::days(1))
            .date_naive()
            .and_hms_opt(9, 0, 0)
            .expect("09:00 is valid");
        self.management.snooze_editor = Some(SnoozeEditor {
            thread_id,
            value: tomorrow.format("%Y-%m-%d %H:%M").to_string(),
            return_screen: self.screen,
        });
        self.screen = Screen::SnoozeEdit;
    }

    async fn confirm_snooze(&mut self) -> Result<()> {
        let Some(editor) = self.management.snooze_editor.take() else {
            return Ok(());
        };
        let naive = match NaiveDateTime::parse_from_str(editor.value.trim(), "%Y-%m-%d %H:%M") {
            Ok(value) => value,
            Err(_) => {
                self.status = Some("Use a local date and time like 2026-12-01 09:00".into());
                self.management.snooze_editor = Some(editor);
                return Ok(());
            }
        };
        let Some(local) = Local.from_local_datetime(&naive).single() else {
            self.status = Some(
                "That local time is ambiguous or does not exist because of a clock change".into(),
            );
            self.management.snooze_editor = Some(editor);
            return Ok(());
        };
        if local <= Local::now() {
            self.status = Some("Snooze time must be in the future".into());
            self.management.snooze_editor = Some(editor);
            return Ok(());
        }
        self.apply_snooze(editor, local.timestamp()).await
    }

    async fn confirm_snooze_days(&mut self, days: i64) -> Result<()> {
        let Some(editor) = self.management.snooze_editor.take() else {
            return Ok(());
        };
        let until = (Utc::now() + Duration::days(days.max(1))).timestamp();
        self.apply_snooze(editor, until).await
    }

    async fn apply_snooze(&mut self, editor: SnoozeEditor, until: i64) -> Result<()> {
        self.backend
            .threads()
            .set_work_state(editor.thread_id, ThreadWorkStatus::Snoozed, Some(until))
            .await?;
        let was_reader = editor.return_screen == Screen::Reader;
        self.status = Some(format!(
            "Conversation snoozed until {}",
            format_app_timestamp(until)
        ));
        if was_reader {
            self.cancel_reader_tasks();
            self.screen = self.previous_screen;
            self.current_thread = None;
            self.clear_reader_html();
        } else {
            self.screen = editor.return_screen;
        }
        self.refresh().await?;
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
            Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi)
            | Screen::ContactMessages => self.selected_mail_thread_id(),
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
            Screen::ContactMessages => match self.contact_messages_return_screen {
                Screen::Queue(workflow) => Some(workflow),
                _ => None,
            },
            Screen::Reader => match self.previous_screen {
                Screen::Queue(workflow) => Some(workflow),
                Screen::ContactMessages => match self.contact_messages_return_screen {
                    Screen::Queue(workflow) => Some(workflow),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        }
    }

    async fn remove_current_reader_and_advance(&mut self, id: ThreadId) -> Result<()> {
        if self.previous_screen == Screen::ContactMessages {
            let next_index = self.selected;
            self.cancel_reader_tasks();
            self.screen = Screen::ContactMessages;
            self.current_thread = None;
            self.security_override = false;
            self.reset_reader_scroll();
            self.clear_reader_html();
            self.refresh_contact_messages().await?;
            if let Some(next) = self.contact_messages.get(next_index).cloned() {
                self.selected = next_index;
                self.previous_screen = Screen::ContactMessages;
                self.screen = Screen::Reader;
                self.reader_target_message_id = Some(next.id);
                self.start_reader_load(next.thread_id);
            }
            return Ok(());
        }
        if self.previous_screen == Screen::FolderMessages {
            let next = self.selected.saturating_add(1);
            let next_message = self
                .visible_folder_messages()
                .get(next)
                .map(|message| (message.id, message.thread_id));
            if let Some((message_id, thread_id)) = next_message {
                self.selected = next;
                self.cancel_reader_tasks();
                self.reader_target_message_id = Some(message_id);
                self.current_thread = None;
                self.security_override = false;
                self.reset_reader_scroll();
                self.clear_reader_html();
                self.start_reader_load(thread_id);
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
            let visible = self.visible_threads();
            let active_count = visible
                .iter()
                .take_while(|thread| thread.work_state.status != ThreadWorkStatus::Done)
                .count();
            let next_id = (next_index < active_count).then(|| visible[next_index].id);
            if let Some(next_id) = next_id {
                self.selected = next_index;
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
            Screen::Queue(_) | Screen::ContactMessages => {
                if let Some(id) = self.selected_mail_thread_id() {
                    Some(self.backend.threads().get(id).await?)
                } else {
                    None
                }
            }
            _ => None,
        };
        let seed_message_id = thread.as_ref().and_then(|thread| {
            thread.messages.iter().rev().find_map(|message| {
                let address = lizard_mail_backend::mailbox_identity(
                    message.summary.from_address.as_deref()?,
                )?;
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

    async fn open_message_evidence(&mut self) -> Result<()> {
        let Some(message_id) = self
            .current_thread
            .as_ref()
            .and_then(|thread| thread.messages.last())
            .map(|message| message.summary.id)
        else {
            return Ok(());
        };
        self.management.heuristic_evaluations =
            self.backend.heuristics().evaluations(message_id).await?;
        self.management.filter_evaluations =
            self.backend.filter_rules().evaluations(message_id).await?;
        self.screen = Screen::MessageEvidence;
        self.reset_reader_scroll();
        Ok(())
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
            if let Some(account_id) = self.onboarding_account {
                self.management.onboarding_review =
                    Some(self.backend.onboarding().review(account_id).await?);
                self.screen = Screen::OnboardingReview;
                self.selected = 0;
                Ok(())
            } else {
                self.switch_queue(WorkflowView::WarmAction).await
            }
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

    fn toggle_onboarding_notify(&mut self) {
        if let Some(edit) = &mut self.onboarding_edit {
            edit.relationship.notify = !edit.relationship.notify;
        }
    }

    fn cycle_onboarding_remote_content(&mut self) {
        if let Some(edit) = &mut self.onboarding_edit {
            edit.relationship.remote_content = match edit.relationship.remote_content {
                RemoteContentPolicy::Ask => RemoteContentPolicy::Allow,
                RemoteContentPolicy::Allow => RemoteContentPolicy::Block,
                RemoteContentPolicy::Block => RemoteContentPolicy::Ask,
            };
        }
    }

    async fn skip_onboarding(&mut self) -> Result<()> {
        let Some(account_id) = self.onboarding_account else {
            return Ok(());
        };
        self.backend.onboarding().complete(account_id, true).await?;
        self.suggestions.clear();
        self.management.onboarding_review = None;
        self.status = Some("Contact suggestions skipped; you can rerun them from Accounts".into());
        self.switch_queue(WorkflowView::WarmAction).await
    }

    async fn finish_onboarding(&mut self) -> Result<()> {
        let Some(account_id) = self.onboarding_account else {
            return self.switch_queue(WorkflowView::WarmAction).await;
        };
        self.backend
            .onboarding()
            .complete(account_id, false)
            .await?;
        self.management.onboarding_review = None;
        self.status = Some("Contact bootstrap complete".into());
        self.switch_queue(WorkflowView::WarmAction).await
    }

    async fn rerun_onboarding(&mut self) -> Result<()> {
        let Some(account_id) = self.selected_account().map(|account| account.id) else {
            return Ok(());
        };
        self.backend.onboarding().reset(account_id).await?;
        self.begin_contact_onboarding(account_id).await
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
            Screen::MetaContacts => self.meta_contacts.len(),
            Screen::MetaContactMembers => self.contacts.len(),
            Screen::MailingListSuggestions => self.mailing_list_suggestions.len(),
            Screen::MetaContactPeople => self.people_rows().len(),
            Screen::CalendarAccounts => self.calendar_accounts.len(),
            Screen::Calendars => self.calendar_collections.len(),
            Screen::CalendarEvents => self.calendar_events.len(),
            Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi)
                if self.management.preferences.warm_list_mode == WarmListMode::Tasks =>
            {
                self.management.mail_tasks.len()
            }
            Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi)
                if self.management.preferences.warm_list_mode == WarmListMode::People =>
            {
                self.people_rows().len()
            }
            Screen::Queue(_) => self.threads.len(),
            Screen::ContactMessages => self.contact_messages.len(),
            Screen::SearchResults => self.search_results.len(),
            Screen::Folders | Screen::FolderBind => self.folders.len(),
            Screen::FolderMessages
                if self.management.preferences.warm_list_mode == WarmListMode::People =>
            {
                self.people_rows().len()
            }
            Screen::FolderMessages => self.folder_messages.len(),
            Screen::OutgoingDrafts => self.management.drafts.len(),
            Screen::OutgoingOutbox => self.visible_submissions(false).len(),
            Screen::OutgoingSent => self.visible_submissions(true).len(),
            Screen::Tags | Screen::MessageTags => self.management.tags.len(),
            Screen::SavedViews => self.management.saved_views.len(),
            Screen::ContactHistory => self.management.contact_history.len(),
            Screen::ContactMerge => self.contacts.len(),
            Screen::ContactKeys => self.management.contact_certificates.len(),
            Screen::ContactGroups => self.meta_contacts.len(),
            Screen::Rules => match self.management.rule_tab {
                0 => self.management.filter_rules.len(),
                1 => self.management.heuristics.len(),
                _ => self.management.similarity_rules.len(),
            },
            Screen::Settings => 4,
            Screen::StorageSettings => self.accounts.len(),
            Screen::EncryptionSettings => self.management.openpgp_providers.len(),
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
        if self.tasks_mode() {
            let tasks = &self.management.mail_tasks;
            if tasks.is_empty() {
                return;
            }
            let next = self
                .selected
                .saturating_add_signed(delta)
                .min(tasks.len().saturating_sub(1));
            if next == self.selected {
                self.status = Some(if delta < 0 {
                    "Already at the first task".into()
                } else {
                    "Already at the last task".into()
                });
                return;
            }
            let task = tasks[next].clone();
            self.selected = next;
            self.cancel_reader_tasks();
            self.reader_target_message_id = Some(task.message_id);
            self.current_thread = None;
            self.security_override = false;
            self.reset_reader_scroll();
            self.clear_reader_html();
            self.start_reader_load(task.thread_id);
            return;
        }
        if self.previous_screen == Screen::SearchResults {
            let messages = &self.search_results;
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
        if self.previous_screen == Screen::ContactMessages {
            let messages = &self.contact_messages;
            if messages.is_empty() {
                return;
            }
            let next = self
                .selected
                .saturating_add_signed(delta)
                .min(messages.len().saturating_sub(1));
            if next == self.selected {
                self.status = Some(if delta < 0 {
                    "Already at the first message from this contact".into()
                } else {
                    "Already at the last message from this contact".into()
                });
                return;
            }
            let (message_id, thread_id) = (messages[next].id, messages[next].thread_id);
            self.selected = next;
            self.cancel_reader_tasks();
            self.reader_target_message_id = Some(message_id);
            self.current_thread = None;
            self.security_override = false;
            self.reset_reader_scroll();
            self.clear_reader_html();
            self.start_reader_load(thread_id);
            return;
        }
        if self.previous_screen == Screen::FolderMessages {
            let messages = self.visible_folder_messages();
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
            let (message_id, thread_id) = (messages[next].id, messages[next].thread_id);
            self.selected = next;
            self.cancel_reader_tasks();
            self.reader_target_message_id = Some(message_id);
            self.current_thread = None;
            self.security_override = false;
            self.reset_reader_scroll();
            self.clear_reader_html();
            self.start_reader_load(thread_id);
            return;
        }
        let threads = self.visible_threads();
        if threads.is_empty() {
            return;
        }
        let next = self
            .selected
            .saturating_add_signed(delta)
            .min(threads.len().saturating_sub(1));
        if next == self.selected {
            self.status = Some(if delta < 0 {
                "Already at the first conversation in this inbox".into()
            } else {
                "Already at the last conversation in this inbox".into()
            });
            return;
        }
        let thread_id = threads[next].id;
        self.selected = next;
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
            Screen::Reader
                | Screen::SpamExplanation
                | Screen::RawMessage
                | Screen::MessageEvidence
                | Screen::CalendarEventDetail
                | Screen::Help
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
        if self.screen != Screen::Reader || self.reader_links_restricted() {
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
        if self.reader_links_restricted() {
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
        if self.reader_links_restricted() {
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
            Screen::MetaContacts => self.meta_contacts.len(),
            Screen::MetaContactMembers => self.contacts.len(),
            Screen::MailingListSuggestions => self.mailing_list_suggestions.len(),
            Screen::MetaContactPeople => self.people_rows().len(),
            Screen::CalendarAccounts => self.calendar_accounts.len(),
            Screen::Calendars => self.calendar_collections.len(),
            Screen::CalendarEvents => self.calendar_events.len(),
            Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi)
                if self.management.preferences.warm_list_mode == WarmListMode::Tasks =>
            {
                self.management.mail_tasks.len()
            }
            Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi)
                if self.management.preferences.warm_list_mode == WarmListMode::People =>
            {
                self.people_rows().len()
            }
            Screen::Queue(_) => self.threads.len(),
            Screen::ContactMessages => self.contact_messages.len(),
            Screen::SearchResults => self.search_results.len(),
            Screen::Folders | Screen::FolderBind => self.folders.len(),
            Screen::FolderMessages
                if self.management.preferences.warm_list_mode == WarmListMode::People =>
            {
                self.people_rows().len()
            }
            Screen::FolderMessages => self.folder_messages.len(),
            Screen::OutgoingDrafts => self.management.drafts.len(),
            Screen::OutgoingOutbox => self.visible_submissions(false).len(),
            Screen::OutgoingSent => self.visible_submissions(true).len(),
            Screen::Tags | Screen::MessageTags => self.management.tags.len(),
            Screen::SavedViews => self.management.saved_views.len(),
            Screen::ContactHistory => self.management.contact_history.len(),
            Screen::ContactMerge => self.contacts.len(),
            Screen::ContactKeys => self.management.contact_certificates.len(),
            Screen::ContactGroups => self.meta_contacts.len(),
            Screen::Rules => match self.management.rule_tab {
                0 => self.management.filter_rules.len(),
                1 => self.management.heuristics.len(),
                _ => self.management.similarity_rules.len(),
            },
            Screen::Settings => 4,
            Screen::StorageSettings => self.accounts.len(),
            Screen::EncryptionSettings => self.management.openpgp_providers.len(),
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
                if let Some(normalized) = lizard_mail_backend::mailbox_identity(&address.address) {
                    self.contact_names
                        .insert(normalized, contact.display_name.clone());
                }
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
        if let Some(task) = self.oauth_account_task.take() {
            task.cancel.cancel();
            task.handle.abort();
        }
        if let Some(task) = self.spam_retention_task.take() {
            task.abort();
        }
        self.cancel_reader_tasks();
        self.clear_reader_html();
    }
}

async fn purge_expired_spam(backend: Backend, cutoff: i64) -> Result<SpamRetentionReport> {
    let expired = backend.messages().spam_retention_candidates(cutoff).await?;
    let mut accounts = HashSet::new();
    let mut deleted_messages = 0u64;
    for message_id in expired {
        let message = backend.messages().get(message_id).await?;
        if message.instances.is_empty() {
            backend.messages().delete_local_only(message_id).await?;
        } else {
            for instance in message.instances {
                backend
                    .imap_mutations()
                    .delete(message_id, instance.folder_id)
                    .await?;
                accounts.insert(instance.account_id);
            }
        }
        deleted_messages = deleted_messages.saturating_add(1);
    }
    Ok(SpamRetentionReport {
        deleted_messages,
        accounts,
    })
}

async fn read_bounded_key_file(value: &str) -> Result<Vec<u8>> {
    const MAX_KEY_FILE_BYTES: u64 = 16 * 1024 * 1024;
    let path = PathBuf::from(value.trim());
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err(BackendError::InvalidInput(
            "OpenPGP key imports require an absolute file path".into(),
        ));
    }
    let metadata = tokio::fs::metadata(&path)
        .await
        .map_err(|source| BackendError::Io {
            path: path.clone(),
            source,
        })?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_KEY_FILE_BYTES {
        return Err(BackendError::InvalidInput(format!(
            "OpenPGP key file must contain 1 to {MAX_KEY_FILE_BYTES} bytes"
        )));
    }
    let bytes = tokio::fs::read(&path)
        .await
        .map_err(|source| BackendError::Io {
            path: path.clone(),
            source,
        })?;
    if bytes.len() as u64 != metadata.len() {
        return Err(BackendError::InvalidInput(
            "OpenPGP key file changed while it was being read".into(),
        ));
    }
    Ok(bytes)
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

fn work_tier(summary: &ThreadSummary) -> u8 {
    u8::from(summary.work_state.status == ThreadWorkStatus::Done)
}

fn priority_tier(priority: MessagePriority) -> u8 {
    match priority {
        MessagePriority::Low => 0,
        MessagePriority::Normal => 1,
        MessagePriority::High => 2,
    }
}

fn format_app_timestamp(timestamp: i64) -> String {
    DateTime::<Utc>::from_timestamp(timestamp, 0)
        .map(|value| {
            value
                .with_timezone(&Local)
                .format("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_else(|| "invalid time".into())
}

fn absolute_transfer_path(value: &str) -> Result<PathBuf> {
    let path = PathBuf::from(value.trim());
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err(BackendError::InvalidInput(
            "Backup, import, and export paths must be absolute".into(),
        ));
    }
    Ok(path)
}

fn format_storage_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let bytes_f = bytes as f64;
    if bytes_f >= GIB {
        format!("{:.1} GiB", bytes_f / GIB)
    } else if bytes_f >= MIB {
        format!("{:.1} MiB", bytes_f / MIB)
    } else if bytes_f >= KIB {
        format!("{:.1} KiB", bytes_f / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn split_rule_parts(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
}

fn cycle_meta_remote_folder(editor: &mut MetaContactEditor, folders: &[Folder]) {
    let candidates = folders
        .iter()
        .filter(|folder| {
            folder.kind == FolderKind::Remote
                && folder
                    .remote_name
                    .as_deref()
                    .is_some_and(|name| !name.eq_ignore_ascii_case("INBOX"))
        })
        .map(|folder| folder.id)
        .collect::<Vec<_>>();
    editor.remote_folder_id = match editor.remote_folder_id {
        None => candidates.first().copied(),
        Some(current) => candidates
            .iter()
            .position(|folder| *folder == current)
            .and_then(|position| candidates.get(position + 1).copied()),
    };
}

fn rule_assignment<'a>(part: &'a str, operator: &str) -> Option<(&'a str, &'a str)> {
    let (left, right) = part.split_once(operator)?;
    Some((left.trim(), right.trim()))
}

fn filter_conditions_from_search(
    source: &str,
    accounts: &[Account],
    folders: &[Folder],
) -> Result<(Vec<FilterCondition>, String)> {
    fn collect(
        expression: QueryExpr,
        accounts: &[Account],
        folders: &[Folder],
        conditions: &mut Vec<FilterCondition>,
        explanations: &mut Vec<String>,
    ) -> Result<()> {
        match expression {
            QueryExpr::And(items) => {
                for item in items {
                    collect(item, accounts, folders, conditions, explanations)?;
                }
            }
            QueryExpr::Or(_) => {
                return Err(BackendError::InvalidInput(
                    "OR searches cannot be represented by one implicit-AND filter; make one rule for each branch"
                        .into(),
                ));
            }
            QueryExpr::Not(_) => {
                return Err(BackendError::InvalidInput(
                    "negative search terms are not in the finite filter vocabulary".into(),
                ));
            }
            QueryExpr::Term(term) => {
                let (condition, explanation) =
                    filter_condition_from_search_term(&term, accounts, folders)?;
                conditions.push(condition);
                explanations.push(explanation);
            }
        }
        Ok(())
    }

    let expression = parse_query(source).map_err(|error| {
        BackendError::InvalidInput(format!("the search query is invalid: {error}"))
    })?;
    let mut conditions = Vec::new();
    let mut explanations = Vec::new();
    collect(
        expression,
        accounts,
        folders,
        &mut conditions,
        &mut explanations,
    )?;
    if conditions.is_empty() {
        return Err(BackendError::InvalidInput(
            "the search contains no translatable checks".into(),
        ));
    }
    Ok((
        conditions,
        format!(
            "This rule matches only when {}.",
            explanations.join(" AND ")
        ),
    ))
}

fn filter_condition_from_search_term(
    term: &QueryTerm,
    accounts: &[Account],
    folders: &[Folder],
) -> Result<(FilterCondition, String)> {
    let value = term.value.trim();
    if value.is_empty() {
        return Err(BackendError::InvalidInput(
            "a search check has an empty value".into(),
        ));
    }
    let quoted = |value: &str| format!("{value:?}");
    match term.field.as_deref() {
        None => Err(BackendError::InvalidInput(
            "Plain terms search both the subject and body. Use subject: or body: to choose one field before creating a rule.".into(),
        )),
        Some("body") => Ok((
            FilterCondition::BodyContains {
                value: value.to_owned(),
            },
            format!("the searchable message body contains {}", quoted(value)),
        )),
        Some("subject") => Ok((
            FilterCondition::SubjectContains {
                value: value.to_owned(),
            },
            format!("the subject contains {}", quoted(value)),
        )),
        Some("from") if looks_like_complete_address(value) => Ok((
            FilterCondition::SenderAddressEquals {
                value: value.to_owned(),
            },
            format!("the sender address is exactly {}", quoted(value)),
        )),
        Some("from") => Err(BackendError::InvalidInput(
            "from: is a contains search; enter a complete email address before converting it into an exact sender rule"
                .into(),
        )),
        Some("list") if !value.chars().any(char::is_whitespace) => {
            let value = value.trim_matches(['<', '>']).to_ascii_lowercase();
            Ok((
                FilterCondition::ListIdEquals {
                    value: value.clone(),
                },
                format!("the normalized List-Id is exactly {}", quoted(&value)),
            ))
        }
        Some("has") if value.eq_ignore_ascii_case("attachment") => Ok((
            FilterCondition::HasAttachment { value: true },
            "the message has an attachment".into(),
        )),
        Some("larger") => {
            let exclusive = parse_search_bytes(value)?;
            let bytes = exclusive.checked_add(1).ok_or_else(|| {
                BackendError::InvalidInput("larger: value is too large".into())
            })?;
            Ok((
                FilterCondition::SizeAtLeast { bytes },
                format!("the message is larger than {exclusive} bytes"),
            ))
        }
        Some("smaller") => {
            let exclusive = parse_search_bytes(value)?;
            let bytes = exclusive.checked_sub(1).ok_or_else(|| {
                BackendError::InvalidInput("smaller:0 can never match a message".into())
            })?;
            Ok((
                FilterCondition::SizeAtMost { bytes },
                format!("the message is smaller than {exclusive} bytes"),
            ))
        }
        Some("size") => {
            let bytes = parse_search_bytes(value)?;
            Err(BackendError::InvalidInput(format!(
                "size:{bytes} is exact, but filters expose minimum/maximum checks; use larger: or smaller:"
            )))
        }
        Some("account") => {
            let id = resolve_account(value, accounts)?;
            let name = accounts
                .iter()
                .find(|account| account.id == id)
                .map(|account| account.name.as_str())
                .unwrap_or(value);
            Ok((
                FilterCondition::Account { id },
                format!("the delivery account is {}", quoted(name)),
            ))
        }
        Some("in" | "label") => {
            let id = resolve_folder(value, folders)?;
            let name = folders
                .iter()
                .find(|folder| folder.id == id)
                .map(|folder| folder.name.as_str())
                .unwrap_or(value);
            Ok((
                FilterCondition::DeliveryFolder { id },
                format!("the delivery folder is {}", quoted(name)),
            ))
        }
        Some(field) => Err(BackendError::InvalidInput(format!(
            "{field}: is meaningful for search but has no equivalent side-effect-free filter check"
        ))),
    }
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

fn parse_filter_conditions(
    source: &str,
    accounts: &[Account],
    folders: &[Folder],
) -> Result<Vec<FilterCondition>> {
    let mut conditions = Vec::new();
    for part in split_rule_parts(source) {
        let condition = if let Some((key, value)) = rule_assignment(part, "~") {
            match key.to_ascii_lowercase().as_str() {
                "subject" => FilterCondition::SubjectContains {
                    value: required_rule_value(key, value)?,
                },
                "body" => FilterCondition::BodyContains {
                    value: required_rule_value(key, value)?,
                },
                _ => return Err(rule_syntax_error(part)),
            }
        } else if let Some((key, value)) = rule_assignment(part, "=") {
            match key.to_ascii_lowercase().as_str() {
                "from" | "sender" => FilterCondition::SenderAddressEquals {
                    value: required_rule_value(key, value)?,
                },
                "domain" => FilterCondition::SenderDomainEquals {
                    value: required_rule_value(key, value)?,
                },
                "list-id" | "list" => FilterCondition::ListIdEquals {
                    value: required_rule_value(key, value)?,
                },
                "attachment" => FilterCondition::HasAttachment {
                    value: parse_rule_bool(value)?,
                },
                "type" => FilterCondition::AttachmentDeclaredType {
                    value: required_rule_value(key, value)?,
                },
                "min" => FilterCondition::SizeAtLeast {
                    bytes: parse_rule_bytes(value)?,
                },
                "max" => FilterCondition::SizeAtMost {
                    bytes: parse_rule_bytes(value)?,
                },
                "to" => FilterCondition::DeliveredTo {
                    address: required_rule_value(key, value)?,
                },
                "account" => FilterCondition::Account {
                    id: resolve_account(value, accounts)?,
                },
                "folder" => FilterCondition::DeliveryFolder {
                    id: resolve_folder(value, folders)?,
                },
                _ => return Err(rule_syntax_error(part)),
            }
        } else {
            return Err(rule_syntax_error(part));
        };
        conditions.push(condition);
    }
    Ok(conditions)
}

fn parse_filter_actions(source: &str, folders: &[Folder]) -> Result<Vec<FilterAction>> {
    let mut actions = Vec::new();
    for part in split_rule_parts(source) {
        if part.eq_ignore_ascii_case("stop") {
            actions.push(FilterAction::Stop);
            continue;
        }
        let Some((key, value)) = rule_assignment(part, "=") else {
            return Err(rule_syntax_error(part));
        };
        let action = match key.to_ascii_lowercase().as_str() {
            "add" => FilterAction::AddToLocalFolder {
                folder_id: resolve_folder(value, folders)?,
            },
            "remove" => FilterAction::RemoveFromLocalFolder {
                folder_id: resolve_folder(value, folders)?,
            },
            "move" => FilterAction::MoveToLocalFolder {
                folder_id: resolve_folder(value, folders)?,
            },
            "move-remote" => {
                let Some((source, destination)) = value.split_once("->") else {
                    return Err(BackendError::InvalidInput(
                        "move-remote requires source -> destination".into(),
                    ));
                };
                FilterAction::MoveToRemoteFolder {
                    source_folder_id: resolve_folder(source.trim(), folders)?,
                    destination_folder_id: resolve_folder(destination.trim(), folders)?,
                }
            }
            "trash" => FilterAction::TrashRemote {
                source_folder_id: resolve_folder(value, folders)?,
            },
            "delete" => FilterAction::DeleteRemote {
                source_folder_id: resolve_folder(value, folders)?,
            },
            _ => return Err(rule_syntax_error(part)),
        };
        actions.push(action);
    }
    Ok(actions)
}

fn required_rule_value(key: &str, value: &str) -> Result<String> {
    if value.is_empty() {
        Err(BackendError::InvalidInput(format!("{key} needs a value")))
    } else {
        Ok(value.to_owned())
    }
}

fn parse_rule_bool(value: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" => Ok(true),
        "false" | "no" | "0" => Ok(false),
        _ => Err(BackendError::InvalidInput(
            "attachment must be true or false".into(),
        )),
    }
}

fn parse_rule_bytes(value: &str) -> Result<u64> {
    let value = value.trim().to_ascii_lowercase();
    let (number, multiplier) = if let Some(number) = value.strip_suffix("gib") {
        (number, 1024_u64 * 1024 * 1024)
    } else if let Some(number) = value.strip_suffix("gb") {
        (number, 1_000_000_000)
    } else if let Some(number) = value.strip_suffix("mib") {
        (number, 1024_u64 * 1024)
    } else if let Some(number) = value.strip_suffix("kib") {
        (number, 1024)
    } else if let Some(number) = value.strip_suffix("mb") {
        (number, 1_000_000)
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
        .ok_or_else(|| BackendError::InvalidInput("invalid or oversized byte count".into()))
}

/// Parse the Gmail-shaped search size syntax with exactly the same binary
/// multipliers used by the Tantivy query compiler. The manual rule editor
/// intentionally also accepts explicit SI/IEC suffixes, so it must not be
/// reused for lossless search-to-rule conversion.
fn parse_search_bytes(value: &str) -> Result<u64> {
    let value = value.trim();
    let split = value
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(value.len());
    let amount = value[..split]
        .parse::<u64>()
        .map_err(|_| BackendError::InvalidInput("invalid search byte count".into()))?;
    let multiplier = match value[split..].to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1024,
        "m" | "mb" => 1024 * 1024,
        "g" | "gb" => 1024 * 1024 * 1024,
        _ => {
            return Err(BackendError::InvalidInput(
                "search byte sizes use b, k/kb, m/mb, or g/gb".into(),
            ))
        }
    };
    amount
        .checked_mul(multiplier)
        .filter(|value| *value <= i64::MAX as u64)
        .ok_or_else(|| BackendError::InvalidInput("invalid or oversized search byte count".into()))
}

fn resolve_account(value: &str, accounts: &[Account]) -> Result<AccountId> {
    if let Ok(id) = value.trim().parse::<AccountId>() {
        if accounts.iter().any(|account| account.id == id) {
            return Ok(id);
        }
    }
    accounts
        .iter()
        .find(|account| account.name.eq_ignore_ascii_case(value.trim()))
        .map(|account| account.id)
        .ok_or_else(|| BackendError::InvalidInput(format!("unknown account {value:?}")))
}

fn resolve_folder(value: &str, folders: &[Folder]) -> Result<FolderId> {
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
        [] => Err(BackendError::InvalidInput(format!(
            "unknown folder {value:?}"
        ))),
        _ => Err(BackendError::InvalidInput(format!(
            "folder name {value:?} is ambiguous; use its UUID"
        ))),
    }
}

fn rule_syntax_error(part: &str) -> BackendError {
    BackendError::InvalidInput(format!(
        "unrecognized rule clause {part:?}; use the examples shown in the editor"
    ))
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

#[cfg(test)]
mod tests {
    use super::*;
    use lizard_mail_backend::{AccountKind, Backend, BackendConfig, ImapSecurity, ImapSettings};

    fn test_contact(name: &str, addresses: &[&str]) -> Contact {
        Contact {
            id: ContactId::new(),
            display_name: name.into(),
            addresses: addresses
                .iter()
                .map(|address| ContactAddress {
                    address: (*address).into(),
                    accepted_name: None,
                })
                .collect(),
            provenance: Default::default(),
            created_at: 1,
            updated_at: 1,
        }
    }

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
    fn spam_retention_defaults_to_manual_deletion() {
        assert_eq!(TuiPreferences::default().spam_retention_days, 0);

        let preferences: TuiPreferences = serde_json::from_value(serde_json::json!({}))
            .expect("preferences missing the retention field should use the safe default");
        assert_eq!(preferences.spam_retention_days, 0);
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
    async fn people_drilldown_returns_to_the_same_selected_contact() {
        let profile = tempfile::tempdir().unwrap();
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let mut app = MailApp::open(backend).await.unwrap();
        let alice = test_contact("Alice", &["alice@example.test"]);
        let bob = test_contact("Bob", &["bob@example.test"]);
        app.contacts = vec![alice.clone(), bob.clone()];
        app.rebuild_contact_names();
        app.warm_people_rows = vec![
            PeopleRow {
                identity: PeopleIdentity::Contact(alice.id),
                display_name: alice.display_name,
                latest_address: "alice@example.test".into(),
                latest_received_at: 200,
                message_count: 1,
                unread_count: 1,
            },
            PeopleRow {
                identity: PeopleIdentity::Contact(bob.id),
                display_name: bob.display_name.clone(),
                latest_address: "bob@example.test".into(),
                latest_received_at: 100,
                message_count: 1,
                unread_count: 0,
            },
        ];
        app.screen = Screen::Queue(WorkflowView::WarmAction);
        app.management.preferences.warm_list_mode = WarmListMode::People;
        app.selected = 1;
        app.warm_people_contact_id = Some(bob.id);
        app.warm_people_list_selected = 1;
        app.contact_messages_return_screen = app.screen;
        app.screen = Screen::ContactMessages;

        // A background arrival may reorder People while the drill-down is
        // open. Esc follows the ContactId rather than restoring a stale row.
        app.warm_people_rows.swap(0, 1);

        app.dispatch(AppCommand::Back).await.unwrap();
        assert_eq!(app.warm_people_contact_id, None);
        assert_eq!(app.selected, 0);
        assert_eq!(
            app.people_rows()[app.selected].identity,
            PeopleIdentity::Contact(bob.id)
        );
    }

    #[test]
    fn search_to_filter_preserves_supported_conjunction_semantics() {
        let (conditions, explanation) = filter_conditions_from_search(
            "from:billing@example.test subject:invoice has:attachment larger:10kb",
            &[],
            &[],
        )
        .unwrap();
        assert!(matches!(
            conditions.as_slice(),
            [
                FilterCondition::SenderAddressEquals { value: sender },
                FilterCondition::SubjectContains { value: subject },
                FilterCondition::HasAttachment { value: true },
                FilterCondition::SizeAtLeast { bytes: 10_241 }
            ] if sender == "billing@example.test" && subject == "invoice"
        ));
        assert!(explanation.contains("sender address is exactly"));
        assert!(explanation.contains("message has an attachment"));
    }

    #[test]
    fn search_to_filter_rejects_semantic_widening() {
        let or_error = filter_conditions_from_search(
            "from:alice@example.test OR from:bob@example.test",
            &[],
            &[],
        )
        .unwrap_err();
        assert!(or_error.to_string().contains("OR searches"));

        let partial_sender =
            filter_conditions_from_search("from:example.test", &[], &[]).unwrap_err();
        assert!(partial_sender
            .to_string()
            .contains("complete email address"));

        assert!(filter_conditions_from_search("invoice", &[], &[]).is_err());
        let (body, _) = filter_conditions_from_search("body:invoice", &[], &[]).unwrap();
        assert!(
            matches!(body.as_slice(), [FilterCondition::BodyContains { value }] if value == "invoice")
        );
    }

    #[test]
    fn list_id_search_becomes_an_exact_normalized_filter() {
        let (conditions, _) =
            filter_conditions_from_search("list:<PROJECT.Example.Test>", &[], &[]).unwrap();
        assert!(matches!(
            conditions.as_slice(),
            [FilterCondition::ListIdEquals { value }] if value == "project.example.test"
        ));
        assert_eq!(
            format_filter_conditions(&conditions),
            "list-id=project.example.test"
        );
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
        let attachment = Attachment {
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
        assert_eq!(media_type_for_path(Path::new("event.ics")), "text/calendar");
    }
}
