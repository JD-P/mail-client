//! Headless, local-first mail storage and search.
//!
//! This crate deliberately owns no renderer. Protocol adapters feed exact RFC
//! 5322 bytes through [`Backend::ingest`] or the bounded
//! [`Backend::ingest_batch`] path, which are also used by fixture importers and
//! future POP3 support. The IMAP account engine owns verified transport,
//! credential-provider authentication, receive synchronization and a durable
//! outbound mutation queue; it still shares the same ingestion path.

mod archive_worker;
mod address_similarity;
pub use address_similarity::{AddressComparison, AddressComparisonColumn, SimilarAddresses};
mod attachment_policy;
mod authentication;
mod automation;
mod backend;
mod account_connection;
mod blob;
mod caldav;
mod caldav_worker;
mod credential;
mod delivery_auth;
mod error;
mod event;
mod heuristic;
pub mod http_api;
mod id;
mod identity;
mod imap;
mod imap_copy_repair;
mod imap_engine;
mod imap_mutation;
mod imap_worker;
mod jmap;
mod lifecycle;
mod meta_contact;
mod mime;
mod mime_api;
mod oauth;
mod onboarding;
mod openpgp;
mod organization;
mod portable_state;
mod preferences;
mod provider_dkim;
mod query;
pub mod remote_images;
mod schema;
mod search_index;
mod security;
pub mod security_explanations;
mod sending;
mod similarity;
mod smtp;
mod spam;
mod storage;
mod tags;
mod tasks;
mod thread;
mod types;
mod worker_path;

pub use archive_worker::ArchiveIsolationConfig;
pub use attachment_policy::{
    attachment_export_decision, attachment_export_decision_for, AttachmentExportBlock,
    AttachmentExportDecision, UninspectableArchiveWarning, ALLOW_EXECUTABLE_ATTACHMENTS_PREFERENCE,
};
pub use automation::{FilterRules, Heuristics};
pub use backend::{Accounts, Backend, Contacts, Events, Folders, Messages, Search, Sync};
pub use caldav::{CalDavCredentialProvider, CalDavEngine, CalendarAccounts, Calendars};
pub use caldav::carddav::{
    CardDav, CardDavAccount, CardDavBook, CardDavCard, CardDavChange, CardDavDirectory,
    CardDavEmail, CardDavId, CardDavMode,
};
pub use caldav_worker::{CalDavIsolationConfig, IsolatedCalDavEngine};
pub use credential::{CredentialStorageKind, Credentials};
pub use error::{BackendError, ErrorCode, Result};
pub use event::{ChangeCursor, EventRecvError, EventSubscription};
pub use heuristic::compile_heuristic;
pub use id::{
    AccountId, AccountIdentityId, CalendarAccountId, CalendarEventId, CalendarId, ContactId,
    DraftAttachmentId, DraftId, FilterRuleId, FindingId, FolderId, HeuristicId,
    ImapMutationConflictId, ImapMutationId, MailTaskId, MessageId, MetaContactId, SavedSearchId,
    SimilarityRuleId, SubmissionId, TagId, ThreadId,
};

/// Canonical comparison key for an RFC 5322 mailbox identity. The local part
/// remains case-sensitive; only the DNS domain is ASCII-case-folded.
pub fn mailbox_identity(value: &str) -> Option<String> {
    identity::normalize_address(value).ok()
}
pub use identity::AccountIdentities;
pub use imap::imap_fetch_message;
pub use imap_engine::{
    CredentialProvider, ImapAccountEngine, ImapAccountEngineConfig, ImapAccountSyncReport,
    ImapAccountSyncState, ImapAccountSyncStatus, ImapCredential, ImapFolderSyncReport,
    ImapMailboxCompleteness, ImapMailboxSyncState, ImapMutationSyncReport, ImapOrganizationSync,
    SecretValue,
};
pub use imap_engine::{InitialImportProgress, InitialImportReport, InitialImportStep};
pub use imap_mutation::ImapMutations;
pub use imap_worker::{ImapSyncIsolationConfig, IsolatedImapAccountEngine};
pub use jmap::{JmapEngine, JmapEngineConfig, JmapSyncReport};
pub use lifecycle::{restore_profile_backup, DataLifecycle};
pub use meta_contact::MetaContacts;
pub use mime_api::{Mime, SandboxedDocumentExtractor};
pub use oauth::{
    OAuthAccountSetup, OAuthAccountStatus, OAuthAuthorization, OAuthConnectedAccount,
    OAuthMailConfig, OAuthMailRegistration, OAuthProvider,
};
pub use onboarding::Onboarding;
pub use openpgp::{OpenPgp, OpenPgpSigningProfile};
pub use organization::SavedSearches;
pub use preferences::Preferences;
pub use provider_dkim::{ProviderDkimGap, ProviderDkimPass};
pub use query::{parse_query, QueryExpr, QueryParseError, QueryTerm};
pub use sending::{Drafts, Outbox, Sending};
pub use similarity::SimilarityRules;
pub use smtp::{SmtpEngine, SmtpEngineConfig};
pub use spam::SpamClassifier;
pub use storage::{
    AccountStorageQuota, IntegrityAuditOptions, IntegrityAuditReport, IntegrityIssue,
    IntegrityIssueKind, IntegritySeverity, Storage, StorageLimits, StorageUsage,
};
pub use tags::Tags;
pub use tasks::{MailTasks, MAX_TASK_DESCRIPTION_BYTES};
pub use thread::Threads;
pub use types::*;

#[doc(hidden)]
pub fn __run_imap_sync_worker() -> std::result::Result<(), String> {
    imap_worker::run_worker_process()
}

#[doc(hidden)]
pub fn __run_caldav_worker() -> std::result::Result<(), String> {
    caldav_worker::run_worker_process()
}

#[doc(hidden)]
pub fn __run_archive_worker() -> std::result::Result<(), String> {
    archive_worker::run_worker_process()
}
