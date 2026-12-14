//! JMAP mail transport. JMAP IDs and state tokens are opaque protocol values.
//! The existing folder, search, quota, and mutation projections remain shared.

mod client;
mod projection;
mod submission;
mod transport;
pub(crate) use transport::{run_worker_process, WORKER_MODE};

use crate::backend::{insert_event, not_found, parse_id};
use crate::{
    Account, AccountId, Backend, BackendError, Folder, FolderId, ImapAccountSyncState,
    ImapAccountSyncStatus, ImapCredential, ImapOrganizationSync, JmapSettings,
    MessageContentAvailability, MessageContentStatus, MessageId, NewJmapAccount, Result,
};
use chrono::Utc;
use client::{Call, Session};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;
use uuid::Uuid;

const MAX_CHANGES_PER_CALL: usize = 256;
const MAX_PAGES_PER_SYNC: usize = 16_384;
const MAX_MAILBOXES: usize = 4096;

#[derive(Clone, Debug)]
pub struct JmapEngineConfig {
    pub worker_path: PathBuf,
    pub request_timeout: Duration,
    pub additional_root_certificates_der: Vec<Vec<u8>>,
    /// Cap the number of policy-selected bodies fetched after a header sync.
    pub offline_body_batch: usize,
}

impl Default for JmapEngineConfig {
    fn default() -> Self {
        Self {
            worker_path: crate::imap_worker::default_worker_path(),
            request_timeout: Duration::from_secs(60),
            additional_root_certificates_der: Vec::new(),
            offline_body_batch: 16,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct JmapSyncReport {
    pub mailboxes: usize,
    pub messages: usize,
    pub removed: usize,
    pub applied_mutations: usize,
    pub downloaded: usize,
    pub download_failures: usize,
    pub can_submit: bool,
    pub incremental: bool,
}

#[derive(Clone)]
pub struct JmapEngine {
    backend: Backend,
    config: JmapEngineConfig,
}

pub(super) fn protocol_error(detail: impl Into<String>) -> BackendError {
    BackendError::Jmap(detail.into())
}

impl Backend {
    pub fn jmap(&self) -> JmapEngine {
        self.jmap_with_config(JmapEngineConfig::default())
    }

    pub fn jmap_with_config(&self, config: JmapEngineConfig) -> JmapEngine {
        JmapEngine {
            backend: self.clone(),
            config,
        }
    }
}

impl JmapEngine {
    pub async fn add_account(
        &self,
        mut account: NewJmapAccount,
        credential: ImapCredential,
    ) -> Result<Account> {
        client::validate_settings(&account.settings)?;
        account.name = account.name.trim().to_owned();
        if account.name.is_empty() {
            return Err(BackendError::InvalidInput(
                "account label cannot be empty".into(),
            ));
        }
        let sender_name = crate::identity::normalize_display_name(account.sender_name)?;
        let (remote_id, can_submit, credential) =
            self.verify_connection(&account.settings, credential).await?;
        let reference = self.backend.credentials().store(credential).await?;
        let saved = self
            .save_account(
                account.name,
                account.settings,
                &reference,
                sender_name.as_deref(),
                &remote_id,
                can_submit,
            )
            .await;
        if saved.is_err() {
            let _ = self.backend.credentials().delete(&reference).await;
        }
        saved
    }

    pub(crate) async fn verify_connection(
        &self,
        settings: &JmapSettings,
        credential: ImapCredential,
    ) -> Result<(String, bool, ImapCredential)> {
        let session = Session::discover(
            settings,
            credential,
            &self.backend.inner.config.profile_dir,
            &self.config,
        )
        .await?;
        Ok(session.into_registration())
    }

    async fn save_account(
        &self,
        label: String,
        settings: JmapSettings,
        reference: &str,
        sender_name: Option<&str>,
        remote_id: &str,
        can_submit: bool,
    ) -> Result<Account> {
        let id = AccountId::new();
        let now = Utc::now().timestamp();
        let settings_json = serde_json::to_string(&settings)?;
        let mut connection = self.backend.inner.connection.lock().await;
        let tx = connection.transaction().await?;
        tx.execute(
            "INSERT INTO accounts(id, name, kind, credential_ref, settings_json, created_at) VALUES (?1, ?2, 'jmap', ?3, ?4, ?5)",
            (id.to_string(), label.as_str(), reference, settings_json, now),
        ).await?;
        tx.execute(
            "INSERT INTO jmap_sync_state(account_id, remote_account_id, can_submit) VALUES (?1, ?2, ?3)",
            (id.to_string(), remote_id, can_submit),
        ).await?;
        crate::identity::ensure_default_identity_on(&tx, id, sender_name, &settings.username, now)
            .await?;
        let event = insert_event(
            &tx,
            now,
            "account_added",
            id.to_string(),
            json!({"account_id": id}),
        )
        .await?;
        tx.commit().await?;
        let _ = self.backend.inner.events.send(event);
        Ok(Account {
            id,
            name: label,
            kind: crate::AccountKind::Jmap,
            credential_ref: Some(reference.to_owned()),
            imap: None,
            jmap: Some(settings),
            trusted_authserv_ids: Vec::new(),
            created_at: now,
        })
    }

    /// Update the label or credential for the same JMAP account. Rebinding an
    /// existing profile to another server or login would invalidate its IDs.
    pub async fn update_account(
        &self,
        id: AccountId,
        name: String,
        credential: Option<ImapCredential>,
    ) -> Result<Account> {
        let _guard = self.backend.lock_mail_connection(id).await;
        let existing = self.backend.accounts().get(id).await?;
        let settings = existing
            .jmap
            .as_ref()
            .ok_or_else(|| not_found("JMAP account", id))?;
        let name = name.trim();
        if name.is_empty() {
            return Err(BackendError::InvalidInput(
                "account label cannot be empty".into(),
            ));
        }
        let new_reference = if let Some(credential) = credential {
            let session = Session::discover(
                settings,
                credential,
                &self.backend.inner.config.profile_dir,
                &self.config,
            )
            .await?;
            self.check_account(id, &session).await?;
            let (_, _, credential) = session.into_registration();
            Some(self.backend.credentials().store(credential).await?)
        } else {
            None
        };
        let reference = new_reference
            .as_deref()
            .or(existing.credential_ref.as_deref());
        let result = async {
            let now = Utc::now().timestamp();
            let mut connection = self.backend.inner.connection.lock().await;
            let tx = connection.transaction().await?;
            if tx.execute(
                "UPDATE accounts SET name = ?1, credential_ref = ?2 WHERE id = ?3 AND kind = 'jmap'",
                (name, reference, id.to_string()),
            ).await? != 1 {
                return Err(not_found("JMAP account", id));
            }
            if let Some(old) = existing.credential_ref.as_deref().filter(|_| new_reference.is_some()) {
                self.backend.queue_managed_credential_cleanup_on(&tx, old, now).await?;
            }
            let event = insert_event(&tx, now, "account_updated", id.to_string(), json!({"account_id": id})).await?;
            tx.commit().await?;
            let _ = self.backend.inner.events.send(event);
            Ok(())
        }.await;
        if let Err(error) = result {
            if let Some(reference) = &new_reference {
                let _ = self.backend.credentials().delete(reference).await;
            }
            return Err(error);
        }
        let _ = self.backend.drain_credential_cleanup(16).await;
        self.backend.accounts().get(id).await
    }

    pub async fn can_submit(&self, id: AccountId) -> Result<bool> {
        let connection = self.backend.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT can_submit FROM jmap_sync_state WHERE account_id = ?1",
                (id.to_string(),),
            )
            .await?;
        Ok(rows
            .next()
            .await?
            .ok_or_else(|| not_found("JMAP account", id))?
            .get(0)?)
    }

    /// Provide the common account panel with the last completed header sync.
    pub async fn state(&self, id: AccountId) -> Result<ImapAccountSyncState> {
        let connection = self.backend.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT synchronized_at FROM jmap_sync_state WHERE account_id = ?1",
                (id.to_string(),),
            )
            .await?;
        let row = rows
            .next()
            .await?
            .ok_or_else(|| not_found("JMAP account", id))?;
        let last_success_at = row.get(0)?;
        Ok(ImapAccountSyncState {
            account_id: id,
            capabilities: Vec::new(),
            status: ImapAccountSyncStatus::Idle,
            last_attempt_at: last_success_at,
            last_success_at,
            next_retry_at: None,
            failure_count: 0,
            last_error: None,
            organization_sync: ImapOrganizationSync::Unknown,
            hydration_completed_messages: 0,
            hydration_total_messages: 0,
        })
    }

    pub async fn owns_message(&self, id: MessageId) -> Result<bool> {
        let connection = self.backend.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT 1 FROM jmap_email WHERE message_id = ?1 LIMIT 1",
                (id.to_string(),),
            )
            .await?;
        Ok(rows.next().await?.is_some())
    }

    async fn session(&self, id: AccountId) -> Result<Session> {
        let account = self.backend.accounts().get(id).await?;
        let settings = account
            .jmap
            .as_ref()
            .ok_or_else(|| not_found("JMAP account", id))?;
        let reference = account.credential_ref.as_deref().ok_or_else(|| {
            BackendError::CredentialStore("JMAP account has no credential".into())
        })?;
        let credential = self.backend.credentials().resolve(reference).await?;
        let session = Session::discover(
            settings,
            credential,
            &self.backend.inner.config.profile_dir,
            &self.config,
        )
        .await?;
        self.check_account(id, &session).await?;
        Ok(session)
    }

    async fn check_account(&self, id: AccountId, session: &Session) -> Result<Option<String>> {
        let connection = self.backend.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT remote_account_id, email_state FROM jmap_sync_state WHERE account_id = ?1",
                (id.to_string(),),
            )
            .await?;
        let row = rows
            .next()
            .await?
            .ok_or_else(|| not_found("JMAP account", id))?;
        if row.get::<String>(0)? != session.account_id {
            return Err(BackendError::Conflict(
                "JMAP primary account changed; add it as a separate account".into(),
            ));
        }
        Ok(row.get(1)?)
    }

    async fn set_state(&self, id: AccountId, session: &Session, state: &str) -> Result<()> {
        if !client::valid_state(state) {
            return Err(protocol_error("invalid Email state"));
        }
        let connection = self.backend.inner.connection.lock().await;
        connection
            .execute(
                "UPDATE jmap_sync_state SET email_state = ?1, can_submit = ?2, synchronized_at = ?3
             WHERE account_id = ?4 AND remote_account_id = ?5",
                (
                    state,
                    session.can_submit,
                    Utc::now().timestamp(),
                    id.to_string(),
                    session.account_id.as_str(),
                ),
            )
            .await?;
        Ok(())
    }

    pub async fn sync_once(&self, id: AccountId) -> Result<JmapSyncReport> {
        let _guard = self.backend.lock_mail_connection(id).await;
        let session = self.session(id).await?;
        let folders = self.refresh_mailboxes(id, &session).await?;
        let mut report = JmapSyncReport {
            mailboxes: folders.len(),
            can_submit: session.can_submit,
            ..Default::default()
        };
        report.applied_mutations = self.apply_mutations(id, &session, &folders).await?;
        // A queued folder operation and portable keywords can target the same
        // email. Drain that operation before staging the keyword mutation.
        if !session.read_only
            && crate::portable_state::materialize_projections(&self.backend, id, 64).await? > 0
        {
            report.applied_mutations += self.apply_mutations(id, &session, &folders).await?;
        }
        if let Some(state) = self.check_account(id, &session).await? {
            report.incremental = self
                .sync_changes(id, &session, &folders, state, &mut report)
                .await?;
        }
        if !report.incremental {
            self.scan_mail(id, &session, &folders, &mut report).await?;
        }
        if self.config.offline_body_batch > 0 {
            let candidates = self
                .backend
                .data_lifecycle()
                .offline_download_candidates(id, self.config.offline_body_batch.min(64))
                .await?;
            for message in candidates {
                match self.fetch_content(message, Some((id, &session))).await {
                    Ok(_) => report.downloaded += 1,
                    Err(error) => {
                        self.backend
                            .store_download_failure(message, 0, &error.to_string())
                            .await?;
                        report.download_failures += 1;
                    }
                }
            }
        }
        self.backend.retry_temporary_dkim_for_account(id).await?;
        self.backend
            .data_lifecycle()
            .apply_retention(id, 32)
            .await?;
        Ok(report)
    }

    async fn refresh_mailboxes(
        &self,
        id: AccountId,
        session: &Session,
    ) -> Result<BTreeMap<String, FolderId>> {
        let result: Get<Mailbox> = session
            .method(
                "Mailbox/get",
                json!({
                    "accountId": session.account_id,
                    "properties": ["id", "name", "role", "parentId", "isSubscribed"]
                }),
            )
            .await?;
        if result.list.len() > MAX_MAILBOXES || !result.not_found.is_empty() {
            return Err(protocol_error("mailbox list is incomplete or too large"));
        }
        self.project_mailboxes(id, result.list).await
    }

    async fn sync_changes(
        &self,
        id: AccountId,
        session: &Session,
        folders: &BTreeMap<String, FolderId>,
        mut state: String,
        report: &mut JmapSyncReport,
    ) -> Result<bool> {
        for _ in 0..MAX_PAGES_PER_SYNC {
            let change = match session.call::<Changes>("Email/changes", json!({
                "accountId": session.account_id, "sinceState": state, "maxChanges": MAX_CHANGES_PER_CALL
            })).await? {
                Call::Result(change) => change,
                Call::Error(kind) if kind == "cannotCalculateChanges" => return Ok(false),
                Call::Error(kind) => return Err(protocol_error(format!("Email/changes returned {kind}"))),
            };
            if change.old_state != state
                || !client::valid_state(&change.new_state)
                || (change.has_more_changes && change.new_state == state)
                || change.created.len() + change.updated.len() + change.destroyed.len()
                    > MAX_CHANGES_PER_CALL
            {
                return Err(protocol_error("invalid JMAP change page"));
            }
            let ids: BTreeSet<String> = change.created.into_iter().chain(change.updated).collect();
            for chunk in ids
                .into_iter()
                .collect::<Vec<_>>()
                .chunks(session.max_objects_in_get)
            {
                self.fetch_and_project(id, session, folders, chunk, None, report)
                    .await?;
            }
            report.removed += self.remove_emails(id, &change.destroyed).await?;
            self.set_state(id, session, &change.new_state).await?;
            state = change.new_state;
            if !change.has_more_changes {
                return Ok(true);
            }
        }
        Err(protocol_error("JMAP change pagination exceeded its limit"))
    }

    async fn scan_mail(
        &self,
        id: AccountId,
        session: &Session,
        folders: &BTreeMap<String, FolderId>,
        report: &mut JmapSyncReport,
    ) -> Result<()> {
        // Get a state before the scan. Changes that occur during enumeration
        // will still be replayed when this state is used for the next sync.
        let base: Get<ValueId> = session
            .method(
                "Email/get",
                json!({
                    "accountId": session.account_id, "ids": [], "properties": ["id"]
                }),
            )
            .await?;
        if !client::valid_state(&base.state) {
            return Err(protocol_error("invalid JMAP scan baseline"));
        }
        let scan = Uuid::new_v4().to_string();
        let mut position = 0usize;
        let mut query_state = None;
        for _ in 0..MAX_PAGES_PER_SYNC {
            let page: Query = session
                .method(
                    "Email/query",
                    json!({
                        "accountId": session.account_id,
                        "sort": [{"property": "receivedAt", "isAscending": false}],
                        "position": position,
                        "limit": session.max_objects_in_get
                    }),
                )
                .await?;
            if page.position != position
                || page.ids.len() > session.max_objects_in_get
                || !client::valid_state(&page.query_state)
                || query_state
                    .as_ref()
                    .is_some_and(|state| state != &page.query_state)
            {
                return Err(protocol_error(
                    "mail changed during JMAP enumeration; retry synchronization",
                ));
            }
            query_state = Some(page.query_state);
            if page.ids.is_empty() {
                report.removed += self.remove_unseen(id, &scan).await?;
                self.set_state(id, session, &base.state).await?;
                return Ok(());
            }
            self.fetch_and_project(id, session, folders, &page.ids, Some(&scan), report)
                .await?;
            position += page.ids.len();
        }
        Err(protocol_error(
            "JMAP mailbox enumeration exceeded its page limit",
        ))
    }

    async fn fetch_and_project(
        &self,
        id: AccountId,
        session: &Session,
        folders: &BTreeMap<String, FolderId>,
        ids: &[String],
        scan: Option<&str>,
        report: &mut JmapSyncReport,
    ) -> Result<()> {
        let requested: BTreeSet<_> = ids.iter().collect();
        if requested.len() != ids.len() || ids.iter().any(|id| !client::valid_id(id)) {
            return Err(protocol_error("invalid or duplicate email ID"));
        }
        let emails: Get<Email> = session.method("Email/get", json!({
            "accountId": session.account_id, "ids": ids,
            "properties": ["id", "threadId", "blobId", "mailboxIds", "keywords", "receivedAt", "size", "hasAttachment", "headers"],
        })).await?;
        let returned: BTreeSet<_> = emails
            .list
            .iter()
            .map(|item| &item.id)
            .chain(emails.not_found.iter())
            .collect();
        if returned != requested || emails.list.len() + emails.not_found.len() != ids.len() {
            return Err(protocol_error(
                "Email/get did not account for every requested ID",
            ));
        }
        let mut new = Vec::new();
        for email in emails.list {
            if let Some(id) = self.project_email(id, folders, email, scan).await? {
                new.push(id);
            }
        }
        self.backend.evaluate_automation(&new).await?;
        report.messages += ids.len() - emails.not_found.len();
        report.removed += self.remove_emails(id, &emails.not_found).await?;
        Ok(())
    }

    pub async fn fetch_message_content(
        &self,
        message_id: MessageId,
    ) -> Result<MessageContentStatus> {
        let status = self.backend.messages().content_status(message_id).await?;
        if status.availability == MessageContentAvailability::Complete {
            return Ok(status);
        }
        let account = {
            let connection = self.backend.inner.connection.lock().await;
            let mut rows = connection.query(
                "SELECT account_id FROM jmap_email WHERE message_id = ?1 LIMIT 1",
                (message_id.to_string(),),
            ).await?;
            let row = rows.next().await?.ok_or_else(|| not_found("JMAP message", message_id))?;
            parse_id(row.get(0)?, "account")?
        };
        let _guard = self.backend.lock_mail_connection(account).await;
        self.fetch_content(message_id, None).await
    }

    async fn fetch_content(
        &self,
        message_id: MessageId,
        established: Option<(AccountId, &Session)>,
    ) -> Result<MessageContentStatus> {
        let lock = self.backend.download_lock(message_id).await;
        let _guard = lock.lock().await;
        let status = self.backend.messages().content_status(message_id).await?;
        if status.availability == MessageContentAvailability::Complete {
            return Ok(status);
        }
        let (account_id, blob_id, size) =
            {
                let connection = self.backend.inner.connection.lock().await;
                let mut rows = connection.query(
                "SELECT account_id, blob_id, size_bytes FROM jmap_email WHERE message_id = ?1",
                (message_id.to_string(),),
            ).await?;
                let row = rows
                    .next()
                    .await?
                    .ok_or_else(|| not_found("JMAP message", message_id))?;
                let id: AccountId = parse_id(row.get(0)?, "account")?;
                let size = usize::try_from(row.get::<i64>(2)?)
                    .map_err(|_| protocol_error("invalid stored blob size"))?;
                crate::storage::ensure_account_capacity_on(&connection, id, size as u64).await?;
                (id, row.get::<String>(1)?, size)
            };
        let limit = self.backend.inner.config.limits.max_message_bytes;
        if size > limit {
            return Err(BackendError::MessageTooLarge {
                actual: size,
                limit,
            });
        }
        let raw = if let Some((expected_account, session)) = established {
            if expected_account != account_id {
                return Err(protocol_error("JMAP message changed accounts"));
            }
            session.download(&blob_id, size).await?
        } else {
            self.session(account_id)
                .await?
                .download(&blob_id, size)
                .await?
        };
        if raw.len() != size {
            return Err(protocol_error(
                "downloaded RFC 5322 blob did not match its advertised size",
            ));
        }
        self.backend.hydrate_message_bytes(message_id, raw).await
    }

    pub async fn create_mailbox(&self, id: AccountId, name: String) -> Result<Folder> {
        let _guard = self.backend.lock_mail_connection(id).await;
        let session = self.session(id).await?;
        let name = mailbox_name(&name)?;
        let result: Set = session.method("Mailbox/set", json!({
            "accountId": session.account_id, "create": {"folder": {"name": name, "isSubscribed": true}}
        })).await?;
        let remote_id = result.created_id("folder")?;
        let folders = self.refresh_mailboxes(id, &session).await?;
        let folder = folders
            .get(&remote_id)
            .ok_or_else(|| protocol_error("created mailbox is missing"))?;
        self.backend.folders().get(*folder).await
    }

    pub async fn rename_mailbox(
        &self,
        id: AccountId,
        folder: FolderId,
        name: String,
    ) -> Result<Folder> {
        self.set_mailbox(id, folder, json!({"name": mailbox_name(&name)?}))
            .await?;
        self.backend.folders().get(folder).await
    }

    pub async fn set_mailbox_subscription(
        &self,
        id: AccountId,
        folder: FolderId,
        subscribed: bool,
    ) -> Result<()> {
        self.set_mailbox(id, folder, json!({"isSubscribed": subscribed}))
            .await
    }

    async fn set_mailbox(
        &self,
        id: AccountId,
        folder: FolderId,
        patch: serde_json::Value,
    ) -> Result<()> {
        let _guard = self.backend.lock_mail_connection(id).await;
        let remote = self.mailbox_remote_id(id, folder).await?;
        let session = self.session(id).await?;
        let result: Set = session
            .method(
                "Mailbox/set",
                json!({
                    "accountId": session.account_id, "update": {remote.clone(): patch}
                }),
            )
            .await?;
        result.updated_id(&remote)?;
        self.refresh_mailboxes(id, &session).await?;
        Ok(())
    }

    pub async fn delete_mailbox(&self, id: AccountId, folder: FolderId) -> Result<()> {
        let _guard = self.backend.lock_mail_connection(id).await;
        let remote = self.mailbox_remote_id(id, folder).await?;
        let session = self.session(id).await?;
        let result: Set = session
            .method(
                "Mailbox/set",
                json!({
                    "accountId": session.account_id, "destroy": [remote]
                }),
            )
            .await?;
        if !result.destroyed.contains(&remote) {
            return Err(protocol_error(
                "server did not delete the mailbox; move its messages first",
            ));
        }
        self.refresh_mailboxes(id, &session).await?;
        self.backend
            .folders()
            .remove_local_state(
                folder,
                "folder_removed",
                crate::FolderDeleteDisposition::KeepInInbox,
            )
            .await
    }
}

fn mailbox_name(name: &str) -> Result<&str> {
    let name = name.trim();
    if name.is_empty() || name.len() > 255 || name.chars().any(char::is_control) {
        return Err(BackendError::InvalidInput(
            "enter a valid mailbox name".into(),
        ));
    }
    Ok(name)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Get<T> {
    state: String,
    list: Vec<T>,
    not_found: Vec<String>,
}

#[derive(Deserialize)]
struct ValueId {
    #[serde(rename = "id")]
    _id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Query {
    position: usize,
    query_state: String,
    ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Changes {
    old_state: String,
    new_state: String,
    has_more_changes: bool,
    created: Vec<String>,
    updated: Vec<String>,
    destroyed: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Mailbox {
    id: String,
    name: String,
    role: Option<String>,
    parent_id: Option<String>,
    is_subscribed: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Email {
    id: String,
    thread_id: String,
    blob_id: String,
    mailbox_ids: BTreeMap<String, bool>,
    keywords: BTreeMap<String, bool>,
    received_at: String,
    size: u32,
    has_attachment: bool,
    headers: Vec<Header>,
}

#[derive(Deserialize)]
struct Header {
    name: String,
    value: String,
}

#[derive(Deserialize)]
struct Set {
    #[serde(default, deserialize_with = "null_default")]
    created: BTreeMap<String, Created>,
    #[serde(default, deserialize_with = "null_default")]
    not_created: BTreeMap<String, Value>,
    #[serde(default, deserialize_with = "null_default")]
    updated: BTreeMap<String, serde_json::Value>,
    #[serde(default, deserialize_with = "null_default")]
    destroyed: Vec<String>,
}

#[derive(Deserialize)]
struct Created {
    id: String,
}

fn null_default<'de, D: serde::Deserializer<'de>, T: Deserialize<'de> + Default>(
    deserializer: D,
) -> std::result::Result<T, D::Error> {
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

impl Set {
    fn created_id(&self, key: &str) -> Result<String> {
        self.created
            .get(key)
            .filter(|created| client::valid_id(&created.id))
            .map(|created| created.id.clone())
            .ok_or_else(|| protocol_error("server rejected JMAP creation"))
    }

    fn updated_id(&self, id: &str) -> Result<()> {
        if !self.updated.contains_key(id) {
            return Err(protocol_error("server rejected JMAP update"));
        }
        Ok(())
    }
}
