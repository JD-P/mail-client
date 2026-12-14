use super::{client, protocol_error, Email, Get, JmapEngine, Mailbox, Session, Set, MAX_MAILBOXES};
use crate::backend::{
    canonical_flags, enqueue_search_on, insert_event, not_found, parse_id,
    refresh_jmap_junk_mailbox_evidence_in_transaction,
    refresh_provider_spam_evidence_in_transaction,
};
use crate::{
    AccountId, FolderId, ImapFetchedHeaders, ImapMailboxCompleteness, ImapMailboxSyncState,
    ImapMutation, ImapMutationConflictKind, ImapMutationOperation, ImapMutationStatus, MessageId,
    RemoteMessageIdentity, Result,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

// Existing placement keys are (folder, UIDVALIDITY, UID). Zero is reserved
// for a local database key and can never identify a UID on an IMAP server.
// Every actual JMAP operation uses the opaque, account-scoped Email ID.
const JMAP_PLACEMENT: u32 = 0;

impl JmapEngine {
    /// Project the transport-independent fields used by the existing folder views.
    pub async fn mailbox_states(&self, account: AccountId) -> Result<Vec<ImapMailboxSyncState>> {
        let connection = self.backend.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT f.id, f.name, j.role, j.subscribed, j.present
             FROM folders f JOIN jmap_mailboxes j ON j.folder_id = f.id
             WHERE f.account_id = ?1 ORDER BY f.name, f.id",
                (account.to_string(),),
            )
            .await?;
        let mut result = Vec::new();
        while let Some(row) = rows.next().await? {
            result.push(ImapMailboxSyncState {
                folder_id: parse_id(row.get(0)?, "folder")?,
                remote_name: row.get(1)?,
                delimiter: None,
                attributes: row
                    .get::<Option<String>>(2)?
                    .map(|role| format!("\\{role}"))
                    .into_iter()
                    .collect(),
                permanent_flags: Vec::new(),
                custom_keywords_supported: Some(true),
                subscribed: row.get(3)?,
                selectable: row.get(4)?,
                remote_present: row.get(4)?,
                uid_validity: None,
                uid_next: None,
                highest_mod_sequence: None,
                exists_count: None,
                completeness: ImapMailboxCompleteness::Partial,
                last_attempt_at: None,
                last_success_at: None,
                last_error: None,
            });
        }
        Ok(result)
    }

    pub(super) async fn project_mailboxes(
        &self,
        id: AccountId,
        mailboxes: Vec<Mailbox>,
    ) -> Result<BTreeMap<String, FolderId>> {
        let mut by_id = BTreeMap::new();
        for mailbox in mailboxes {
            if !client::valid_id(&mailbox.id)
                || mailbox.name.is_empty()
                || mailbox.name.len() > 1024
                || mailbox.name.chars().any(char::is_control)
                || mailbox
                    .role
                    .as_ref()
                    .is_some_and(|role| !client::valid_id(role))
                || by_id.insert(mailbox.id.clone(), mailbox).is_some()
            {
                return Err(protocol_error("invalid or duplicate JMAP mailbox"));
            }
        }
        let now = Utc::now().timestamp();
        let _search = self.backend.inner.search_sync.write().await;
        let mut connection = self.backend.inner.connection.lock().await;
        let tx = connection.transaction().await?;
        let mut rows = tx
            .query(
                "SELECT f.remote_name, f.id, f.name, j.role, j.present
                 FROM folders f JOIN jmap_mailboxes j ON j.folder_id = f.id
                 WHERE f.account_id = ?1 AND f.remote_name IS NOT NULL",
                (id.to_string(),),
            )
            .await?;
        let mut existing = BTreeMap::new();
        while let Some(row) = rows.next().await? {
            existing.insert(
                row.get::<String>(0)?,
                (
                    parse_id::<FolderId>(row.get(1)?, "folder")?,
                    row.get::<String>(2)?,
                    row.get::<Option<String>>(3)?,
                    row.get::<bool>(4)?,
                ),
            );
        }
        drop(rows);
        tx.execute(
            "UPDATE jmap_mailboxes SET present = 0 WHERE folder_id IN (SELECT id FROM folders WHERE account_id = ?1)",
            (id.to_string(),),
        ).await?;
        let mut events = Vec::new();
        let mut result = BTreeMap::new();
        let mut evidence_changed = false;
        for (remote_id, mailbox) in &by_id {
            let path = mailbox_path(mailbox, &by_id)?;
            let prior = existing.get(remote_id);
            let folder = if let Some((folder, old_name, _, _)) = prior {
                let folder = *folder;
                if old_name != &path {
                    tx.execute(
                        "UPDATE folders SET name = ?1 WHERE id = ?2",
                        (path.as_str(), folder.to_string()),
                    )
                    .await?;
                    tx.execute(
                        "INSERT INTO search_index_queue(message_id, revision)
                         SELECT message_id, 1 FROM message_instances WHERE folder_id = ?1
                         ON CONFLICT(message_id) DO UPDATE SET revision = search_index_queue.revision + 1",
                        (folder.to_string(),),
                    ).await?;
                    events.push(
                        insert_event(
                            &tx,
                            now,
                            "folder_updated",
                            folder.to_string(),
                            json!({"folder_id": folder}),
                        )
                        .await?,
                    );
                }
                folder
            } else {
                let folder = FolderId::new();
                tx.execute(
                    "INSERT INTO folders(id, account_id, name, kind, remote_name, created_at) VALUES (?1, ?2, ?3, 'remote', ?4, ?5)",
                    (folder.to_string(), id.to_string(), path.as_str(), remote_id.as_str(), now),
                ).await?;
                events.push(
                    insert_event(
                        &tx,
                        now,
                        "folder_added",
                        folder.to_string(),
                        json!({"folder_id": folder}),
                    )
                    .await?,
                );
                folder
            };
            tx.execute(
                "INSERT INTO jmap_mailboxes(folder_id, role, subscribed, present) VALUES (?1, ?2, ?3, 1)
                 ON CONFLICT(folder_id) DO UPDATE SET role = excluded.role, subscribed = excluded.subscribed, present = 1",
                (folder.to_string(), mailbox.role.as_deref(), mailbox.is_subscribed),
            ).await?;
            let old_junk = prior.is_some_and(|(_, _, role, present)| {
                *present && role.as_deref().is_some_and(is_junk_role)
            });
            let new_junk = mailbox.role.as_deref().is_some_and(is_junk_role);
            if old_junk != new_junk {
                evidence_changed = true;
                for message_id in
                    refresh_jmap_junk_mailbox_evidence_in_transaction(&tx, folder, new_junk, now)
                        .await?
                {
                    events.push(
                        insert_event(
                            &tx,
                            now,
                            "provider_spam_evidence_changed",
                            message_id.to_string(),
                            json!({
                                "message_id": message_id,
                                "folder_id": folder,
                                "source": "jmap_junk_mailbox",
                                "present": new_junk,
                            }),
                        )
                        .await?,
                    );
                }
            }
            result.insert(remote_id.clone(), folder);
        }
        for (remote_id, (folder, _, role, present)) in &existing {
            if *present
                && role.as_deref().is_some_and(is_junk_role)
                && !by_id.contains_key(remote_id)
            {
                evidence_changed = true;
                for message_id in
                    refresh_jmap_junk_mailbox_evidence_in_transaction(&tx, *folder, false, now)
                        .await?
                {
                    events.push(
                        insert_event(
                            &tx,
                            now,
                            "provider_spam_evidence_changed",
                            message_id.to_string(),
                            json!({
                                "message_id": message_id,
                                "folder_id": folder,
                                "source": "jmap_junk_mailbox",
                                "present": false,
                            }),
                        )
                        .await?,
                    );
                }
            }
        }
        tx.commit().await?;
        drop(connection);
        if evidence_changed {
            self.backend.flush_search_projection().await?;
        }
        for event in events {
            let _ = self.backend.inner.events.send(event);
        }
        Ok(result)
    }

    pub(super) async fn mailbox_remote_id(
        &self,
        id: AccountId,
        folder: FolderId,
    ) -> Result<String> {
        let connection = self.backend.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT f.remote_name FROM folders f JOIN jmap_mailboxes j ON j.folder_id = f.id
             WHERE f.account_id = ?1 AND f.id = ?2 AND j.present = 1",
                (id.to_string(), folder.to_string()),
            )
            .await?;
        Ok(rows
            .next()
            .await?
            .ok_or_else(|| not_found("JMAP mailbox", folder))?
            .get(0)?)
    }

    pub(super) async fn project_email(
        &self,
        account: AccountId,
        folders: &BTreeMap<String, FolderId>,
        email: Email,
        scan: Option<&str>,
    ) -> Result<Option<MessageId>> {
        if !client::valid_id(&email.id)
            || !client::valid_id(&email.blob_id)
            || !client::valid_id(&email.thread_id)
            || email.mailbox_ids.is_empty()
            || email.mailbox_ids.len() > MAX_MAILBOXES
            || email.keywords.len() > 512
        {
            return Err(protocol_error("invalid JMAP email metadata"));
        }
        let destinations = email
            .mailbox_ids
            .iter()
            .map(|(mailbox, present)| {
                folders
                    .get(mailbox)
                    .filter(|_| *present)
                    .copied()
                    .ok_or_else(|| {
                        protocol_error(
                            "email belongs to an unlisted JMAP mailbox; retry synchronization",
                        )
                    })
            })
            .collect::<Result<BTreeSet<_>>>()?;
        let received = DateTime::parse_from_rfc3339(&email.received_at)
            .map_err(|_| protocol_error("invalid JMAP receipt date"))?
            .timestamp();
        let (key, known) = self.email_key(account, &email, scan).await?;
        let flags = keywords_as_flags(&email.keywords)?;
        let new = known.is_none();
        let message_id = if let Some(known) = known {
            known
        } else {
            let folder = *destinations.first().expect("nonempty mailbox set");
            let headers = header_bytes(&email, self.backend.inner.config.limits.max_header_bytes)?;
            let fetched = ImapFetchedHeaders {
                uid: key,
                mod_sequence: None,
                flags: flags.clone(),
                internal_date: Some(received),
                size_bytes: email.size,
                has_attachment: email.has_attachment,
                headers,
            };
            self.backend
                .sync()
                .ingest_jmap_headers(account, folder, vec![(fetched, Some(email.id.clone()))])
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| protocol_error("JMAP header projection was empty"))?
        };
        self.project_memberships(account, &email.id, key, message_id, &flags, &destinations)
            .await?;
        Ok(new.then_some(message_id))
    }

    async fn email_key(
        &self,
        account: AccountId,
        email: &Email,
        scan: Option<&str>,
    ) -> Result<(u32, Option<MessageId>)> {
        let connection = self.backend.inner.connection.lock().await;
        connection.execute(
            "INSERT INTO jmap_email(account_id, email_id, blob_id, thread_id, size_bytes, scan_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(account_id, email_id) DO UPDATE SET
                 thread_id = excluded.thread_id, scan_id = COALESCE(excluded.scan_id, jmap_email.scan_id)",
            (account.to_string(), email.id.as_str(), email.blob_id.as_str(), email.thread_id.as_str(), i64::from(email.size), scan),
        ).await?;
        let mut rows = connection.query(
            "SELECT e.placement_key, e.blob_id, e.size_bytes,
               COALESCE(e.message_id, (SELECT mi.message_id FROM message_instances mi
                   WHERE mi.account_id = e.account_id AND mi.uid_validity = 0 AND mi.imap_uid = e.placement_key LIMIT 1))
             FROM jmap_email e WHERE e.account_id = ?1 AND e.email_id = ?2",
            (account.to_string(), email.id.as_str()),
        ).await?;
        let row = rows
            .next()
            .await?
            .ok_or_else(|| protocol_error("JMAP identity was not saved"))?;
        if row.get::<String>(1)? != email.blob_id || row.get::<i64>(2)? != i64::from(email.size) {
            return Err(protocol_error(
                "server changed an immutable JMAP blob or size",
            ));
        }
        let key = u32::try_from(row.get::<i64>(0)?)
            .map_err(|_| protocol_error("local JMAP placement key range exhausted"))?;
        let known = row
            .get::<Option<String>>(3)?
            .map(|raw| parse_id(raw, "message"))
            .transpose()?;
        Ok((key, known))
    }

    async fn project_memberships(
        &self,
        account: AccountId,
        email_id: &str,
        key: u32,
        message: MessageId,
        flags: &[String],
        desired: &BTreeSet<FolderId>,
    ) -> Result<()> {
        let _search = self.backend.inner.search_sync.write().await;
        let now = Utc::now().timestamp();
        let mut connection = self.backend.inner.connection.lock().await;
        let tx = connection.transaction().await?;
        let mut rows = tx.query(
            "SELECT folder_id FROM message_instances WHERE account_id = ?1 AND uid_validity = 0 AND imap_uid = ?2",
            (account.to_string(), i64::from(key)),
        ).await?;
        let mut previous = BTreeSet::new();
        while let Some(row) = rows.next().await? {
            previous.insert(parse_id(row.get(0)?, "folder")?);
        }
        drop(rows);
        let flags = canonical_flags(flags);
        let flags_json = serde_json::to_string(&flags)?;
        let mut events = Vec::new();
        for folder in desired.difference(&previous) {
            tx.execute(
                "INSERT INTO message_instances(message_id, account_id, folder_id, uid_validity, imap_uid, flags_json, server_object_id)
                 VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6)",
                (message.to_string(), account.to_string(), folder.to_string(), i64::from(key), flags_json.as_str(), email_id),
            ).await?;
        }
        for folder in previous.difference(desired) {
            tx.execute(
                "DELETE FROM message_instances WHERE folder_id = ?1 AND uid_validity = 0 AND imap_uid = ?2",
                (folder.to_string(), i64::from(key)),
            ).await?;
        }
        tx.execute(
            "UPDATE jmap_email SET message_id = ?1 WHERE account_id = ?2 AND email_id = ?3",
            (message.to_string(), account.to_string(), email_id),
        )
        .await?;
        // JMAP stores one keyword set on the email. Update all remaining
        // memberships before importing portable state from that snapshot.
        let changed_flags = tx
            .execute(
                "UPDATE message_instances SET flags_json = ?1
             WHERE account_id = ?2 AND uid_validity = 0 AND imap_uid = ?3 AND flags_json <> ?1",
                (flags_json.as_str(), account.to_string(), i64::from(key)),
            )
            .await?
            != 0;
        let placement_changed = previous != *desired;
        if placement_changed || changed_flags {
            let folder = *desired.first().expect("nonempty JMAP mailbox set");
            let is_read = flags.iter().any(|flag| flag.eq_ignore_ascii_case("\\Seen"));
            let is_starred = flags
                .iter()
                .any(|flag| flag.eq_ignore_ascii_case("\\Flagged"));
            tx.execute(
                "UPDATE messages SET is_read = ?1, is_starred = ?2 WHERE id = ?3",
                (is_read, is_starred, message.to_string()),
            )
            .await?;
            for folder in desired {
                let remote = RemoteMessageIdentity {
                    account_id: account,
                    folder_id: *folder,
                    uid_validity: JMAP_PLACEMENT,
                    uid: key,
                    mod_sequence: None,
                    flags: flags.clone(),
                };
                refresh_provider_spam_evidence_in_transaction(&tx, message, &remote).await?;
            }
            if let Some(event) =
                crate::portable_state::reconcile_ingested_on(&tx, message, folder, now).await?
            {
                events.push(event);
            }
            enqueue_search_on(&tx, message).await?;
            let kind = if placement_changed {
                "message_placement_changed"
            } else {
                "message_remote_state_changed"
            };
            events.push(
                insert_event(
                    &tx,
                    now,
                    kind,
                    message.to_string(),
                    json!({"message_id": message}),
                )
                .await?,
            );
        }
        for folder in previous.difference(desired) {
            tx.execute(
                "DELETE FROM portable_keyword_projection WHERE folder_id = ?1 AND uid_validity = 0 AND imap_uid = ?2",
                (folder.to_string(), i64::from(key)),
            ).await?;
        }
        tx.commit().await?;
        drop(connection);
        for event in events {
            let _ = self.backend.inner.events.send(event);
        }
        self.backend.flush_search_projection().await?;
        Ok(())
    }

    pub(super) async fn remove_unseen(&self, account: AccountId, scan: &str) -> Result<usize> {
        let mut total = 0;
        loop {
            let ids = {
                let connection = self.backend.inner.connection.lock().await;
                let mut rows = connection.query(
                    "SELECT email_id FROM jmap_email WHERE account_id = ?1 AND scan_id IS NOT ?2 LIMIT 64",
                    (account.to_string(), scan),
                ).await?;
                let mut ids = Vec::new();
                while let Some(row) = rows.next().await? {
                    ids.push(row.get(0)?);
                }
                ids
            };
            if ids.is_empty() {
                return Ok(total);
            }
            total += self.remove_emails(account, &ids).await?;
        }
    }

    pub(super) async fn remove_emails(&self, account: AccountId, ids: &[String]) -> Result<usize> {
        if ids.iter().any(|id| !client::valid_id(id)) {
            return Err(protocol_error("invalid destroyed email ID"));
        }
        let now = Utc::now().timestamp();
        let _search = self.backend.inner.search_sync.write().await;
        let mut connection = self.backend.inner.connection.lock().await;
        let tx = connection.transaction().await?;
        let mut events = Vec::new();
        let mut count = 0;
        for id in ids {
            let mut rows = tx.query(
                "SELECT e.placement_key, m.id, m.thread_id FROM jmap_email e
                 LEFT JOIN messages m ON m.id = COALESCE(e.message_id, (
                    SELECT mi.message_id FROM message_instances mi WHERE mi.account_id = e.account_id
                    AND mi.uid_validity = 0 AND mi.imap_uid = e.placement_key LIMIT 1
                 )) WHERE e.account_id = ?1 AND e.email_id = ?2",
                (account.to_string(), id.as_str()),
            ).await?;
            let Some(row) = rows.next().await? else {
                continue;
            };
            let key = row.get::<i64>(0)?;
            let message = row.get::<Option<String>>(1)?;
            let thread = row.get::<Option<String>>(2)?;
            drop(rows);
            tx.execute(
                "DELETE FROM message_instances WHERE account_id = ?1 AND uid_validity = 0 AND imap_uid = ?2",
                (account.to_string(), key),
            ).await?;
            tx.execute("DELETE FROM jmap_email WHERE placement_key = ?1", (key,))
                .await?;
            tx.execute(
                "DELETE FROM portable_keyword_projection WHERE uid_validity = 0 AND imap_uid = ?1",
                (key,),
            )
            .await?;
            count += 1;
            if let Some(message) = message {
                let message_id = parse_id::<MessageId>(message.clone(), "message")?;
                let deleted = tx
                    .execute(
                        "DELETE FROM messages WHERE id = ?1 AND
                       NOT EXISTS (SELECT 1 FROM message_instances WHERE message_id = ?1) AND
                       NOT EXISTS (SELECT 1 FROM local_folder_memberships WHERE message_id = ?1) AND
                       NOT EXISTS (SELECT 1 FROM sent_reconciliation WHERE message_id = ?1)",
                        (message.as_str(),),
                    )
                    .await?;
                if deleted == 0 {
                    enqueue_search_on(&tx, message_id).await?;
                } else {
                    tx.execute(
                        "INSERT OR IGNORE INTO search_index_delete_queue(message_id) VALUES (?1)",
                        (message.as_str(),),
                    )
                    .await?;
                    if let Some(thread) = thread {
                        tx.execute(
                            "UPDATE threads SET updated_at = (SELECT MAX(received_at) FROM messages WHERE thread_id = ?1)
                             WHERE id = ?1 AND EXISTS (SELECT 1 FROM messages WHERE thread_id = ?1)",
                            (thread.as_str(),),
                        ).await?;
                        tx.execute(
                            "DELETE FROM threads WHERE id = ?1 AND NOT EXISTS (SELECT 1 FROM messages WHERE thread_id = ?1)",
                            (thread,),
                        ).await?;
                    }
                }
                events.push(
                    insert_event(
                        &tx,
                        now,
                        "message_placement_changed",
                        message,
                        json!({"message_id": message_id}),
                    )
                    .await?,
                );
            }
        }
        tx.commit().await?;
        drop(connection);
        for event in events {
            let _ = self.backend.inner.events.send(event);
        }
        if count != 0 {
            self.backend.flush_search_projection().await?;
        }
        Ok(count)
    }

    pub(super) async fn apply_mutations(
        &self,
        account: AccountId,
        session: &Session,
        folders: &BTreeMap<String, FolderId>,
    ) -> Result<usize> {
        if session.read_only {
            return Ok(0);
        }
        let mutations = self.backend.imap_mutations();
        let mut applied = 0;
        for candidate in mutations.due(account, 64).await? {
            if candidate.source.uid_validity != JMAP_PLACEMENT {
                continue;
            }
            let mutation = if candidate.status == ImapMutationStatus::Pending {
                mutations.begin(candidate.id).await?
            } else {
                mutations.resume_attempt(candidate.id).await?
            };
            match self.apply_mutation(session, folders, &mutation).await {
                Ok(true) => {
                    mutations.applied(&mutation, None, None).await?;
                    applied += 1;
                }
                Ok(false) => {
                    mutations
                        .conflict(
                            &mutation,
                            ImapMutationConflictKind::SourceMissing,
                            json!({"source_folder_id": mutation.source.folder_id}),
                            Value::Null,
                            "The JMAP message or mailbox is gone",
                        )
                        .await?;
                }
                Err(error) => {
                    mutations
                        .note_in_flight_error(&mutation, &error.to_string())
                        .await?;
                    return Err(error);
                }
            }
        }
        Ok(applied)
    }

    async fn apply_mutation(
        &self,
        session: &Session,
        folders: &BTreeMap<String, FolderId>,
        mutation: &ImapMutation,
    ) -> Result<bool> {
        let Some(email_id) = self.email_id_for_mutation(mutation).await? else {
            return Ok(matches!(mutation.operation, ImapMutationOperation::Delete));
        };
        let remote_for = |folder_id| {
            folders
                .iter()
                .find(|(_, local)| **local == folder_id)
                .map(|(id, _)| id.as_str())
        };
        let Some(source) = remote_for(mutation.source.folder_id) else {
            return Ok(false);
        };
        let fetched: Get<Placement> = session.method("Email/get", json!({
            "accountId": session.account_id, "ids": [&email_id], "properties": ["id", "mailboxIds"]
        })).await?;
        let mut messages = fetched.list.into_iter();
        let Some(current) = messages.next() else {
            return if fetched.not_found == [email_id] {
                Ok(matches!(mutation.operation, ImapMutationOperation::Delete))
            } else {
                Err(protocol_error(
                    "mutation Email/get omitted its requested ID",
                ))
            };
        };
        if current.id != email_id
            || messages.next().is_some()
            || !client::valid_state(&fetched.state)
        {
            return Err(protocol_error(
                "mutation Email/get returned an unexpected result",
            ));
        }
        let mut patch = Map::new();
        let mut destroy = false;
        match &mutation.operation {
            ImapMutationOperation::SetFlags { flags } => {
                let old: BTreeSet<_> = mutation
                    .source
                    .flags
                    .iter()
                    .filter_map(|flag| as_keyword(flag))
                    .map(str::to_ascii_lowercase)
                    .collect();
                let new: BTreeSet<_> = flags
                    .iter()
                    .filter_map(|flag| as_keyword(flag))
                    .map(str::to_ascii_lowercase)
                    .collect();
                for keyword in old.difference(&new) {
                    patch.insert(
                        format!("keywords/{}", pointer_segment(keyword)),
                        Value::Null,
                    );
                }
                for keyword in new.difference(&old) {
                    patch.insert(
                        format!("keywords/{}", pointer_segment(keyword)),
                        Value::Bool(true),
                    );
                }
            }
            ImapMutationOperation::Copy {
                destination_folder_id,
            }
            | ImapMutationOperation::Move {
                destination_folder_id,
            } => {
                let Some(destination) = remote_for(*destination_folder_id) else {
                    return Ok(false);
                };
                if !current.mailbox_ids.contains_key(source)
                    && !current.mailbox_ids.contains_key(destination)
                {
                    return Ok(false);
                }
                patch.insert(format!("mailboxIds/{destination}"), Value::Bool(true));
                if matches!(mutation.operation, ImapMutationOperation::Move { .. }) {
                    patch.insert(format!("mailboxIds/{source}"), Value::Null);
                }
            }
            ImapMutationOperation::Delete => {
                if current.mailbox_ids.get(source) != Some(&true) {
                    return Ok(true);
                }
                if current
                    .mailbox_ids
                    .values()
                    .filter(|present| **present)
                    .count()
                    == 1
                {
                    destroy = true;
                } else {
                    patch.insert(format!("mailboxIds/{source}"), Value::Null);
                }
            }
        }
        if patch.is_empty() && !destroy {
            return Ok(true);
        }
        let arguments = if destroy {
            json!({"accountId": session.account_id, "ifInState": fetched.state, "destroy": [&email_id]})
        } else {
            json!({"accountId": session.account_id, "ifInState": fetched.state, "update": {email_id.clone(): patch}})
        };
        let result: Set = session.method("Email/set", arguments).await?;
        if destroy {
            if !result.destroyed.contains(&email_id) {
                return Err(protocol_error("server rejected the JMAP deletion"));
            }
        } else {
            result.updated_id(&email_id)?;
        }
        Ok(true)
    }

    async fn email_id_for_mutation(&self, mutation: &ImapMutation) -> Result<Option<String>> {
        let connection = self.backend.inner.connection.lock().await;
        let mut rows = connection.query(
            "SELECT email_id FROM jmap_email WHERE account_id = ?1 AND message_id = ?2 AND placement_key = ?3",
            (mutation.account_id.to_string(), mutation.message_id.to_string(), i64::from(mutation.source.uid)),
        ).await?;
        rows.next()
            .await?
            .map(|row| row.get(0))
            .transpose()
            .map_err(Into::into)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Placement {
    id: String,
    mailbox_ids: BTreeMap<String, bool>,
}

fn mailbox_path(mailbox: &Mailbox, by_id: &BTreeMap<String, Mailbox>) -> Result<String> {
    let mut parts = vec![mailbox.name.as_str()];
    let mut parent = mailbox.parent_id.as_deref();
    while let Some(id) = parent {
        let owner = by_id
            .get(id)
            .ok_or_else(|| protocol_error("JMAP mailbox parent was missing"))?;
        if parts.len() >= 64 {
            return Err(protocol_error("JMAP mailbox nesting exceeded its limit"));
        }
        parts.push(owner.name.as_str());
        parent = owner.parent_id.as_deref();
    }
    parts.reverse();
    Ok(parts.join("/"))
}

fn is_junk_role(role: &str) -> bool {
    role.eq_ignore_ascii_case("junk")
}

fn header_bytes(email: &Email, limit: usize) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    for header in &email.headers {
        if header.name.is_empty()
            || header.name.len() > 256
            || !header
                .name
                .bytes()
                .all(|byte| (33..=126).contains(&byte) && byte != b':')
            || header.value.len() + header.name.len() + 6 > limit.saturating_sub(output.len())
        {
            return Err(protocol_error(
                "invalid or oversized JMAP header projection",
            ));
        }
        output.extend_from_slice(header.name.as_bytes());
        output.push(b':');
        // The asRaw header value may contain folding. Treat each continuation
        // as part of this field and never construct an extra header from it.
        for (index, line) in header.value.split('\n').enumerate() {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.contains(['\0', '\r']) || (index != 0 && !line.starts_with([' ', '\t'])) {
                return Err(protocol_error("invalid folded JMAP header"));
            }
            output.extend_from_slice(line.as_bytes());
            output.extend_from_slice(b"\r\n");
        }
        if output.len() + 2 > limit {
            return Err(protocol_error(
                "JMAP header projection exceeds its byte limit",
            ));
        }
    }
    output.extend_from_slice(b"\r\n");
    Ok(output)
}

fn keywords_as_flags(keywords: &BTreeMap<String, bool>) -> Result<Vec<String>> {
    let mut flags = Vec::new();
    for (keyword, active) in keywords {
        if !valid_keyword(keyword) {
            return Err(protocol_error("invalid JMAP keyword"));
        }
        if !active {
            continue;
        }
        let flag = match keyword.as_str() {
            "$seen" => "\\Seen",
            "$flagged" => "\\Flagged",
            "$answered" => "\\Answered",
            "$draft" => "\\Draft",
            other => other,
        };
        flags.push(flag.to_owned());
    }
    Ok(flags)
}

fn as_keyword(flag: &str) -> Option<&str> {
    match flag {
        "\\Seen" => Some("$seen"),
        "\\Flagged" => Some("$flagged"),
        "\\Answered" => Some("$answered"),
        "\\Draft" => Some("$draft"),
        spelling if valid_keyword(spelling) => Some(spelling),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ContactAddress, InboxClass, IngestMessage, NewContact, ProviderSpamEvidenceSource,
        ProviderSpamVerdict, UserClassification,
    };

    fn mailbox(id: &str, name: &str, role: Option<&str>) -> Mailbox {
        Mailbox {
            id: id.into(),
            name: name.into(),
            role: role.map(str::to_owned),
            parent_id: None,
            is_subscribed: true,
        }
    }

    async fn jmap_account(backend: &crate::Backend) -> AccountId {
        let account = AccountId::new();
        let connection = backend.inner.connection.lock().await;
        connection
            .execute(
                "INSERT INTO accounts(id, name, kind, created_at) VALUES (?1, 'JMAP test', 'jmap', 1)",
                (account.to_string(),),
            )
            .await
            .unwrap();
        account
    }

    async fn ingest(
        backend: &crate::Backend,
        account: AccountId,
        folder: FolderId,
        uid: u32,
        flags: Vec<String>,
    ) -> MessageId {
        let message = backend
            .messages()
            .ingest(IngestMessage {
                raw: format!(
                    "From: Saved Sender <saved@example.test>\r\nSubject: JMAP junk role {uid}\r\nMessage-ID: <jmap-junk-{uid}@example.test>\r\n\r\nordinary message\r\n"
                )
                .into_bytes(),
                remote: Some(RemoteMessageIdentity {
                    account_id: account,
                    folder_id: folder,
                    uid_validity: JMAP_PLACEMENT,
                    uid,
                    mod_sequence: None,
                    flags,
                }),
                received_at: Some(1_800_000_000 + i64::from(uid)),
                user_classification: None,
            })
            .await
            .unwrap();
        // This test isolates provider evidence from the independent local
        // Bayesian classifier.
        let connection = backend.inner.connection.lock().await;
        connection
            .execute(
                "DELETE FROM local_spam_assessments WHERE message_id = ?1",
                (message.to_string(),),
            )
            .await
            .unwrap();
        message
    }

    async fn add_saved_sender(backend: &crate::Backend) {
        backend
            .contacts()
            .add(NewContact {
                display_name: "Saved Sender".into(),
                addresses: vec![ContactAddress {
                    address: "saved@example.test".into(),
                    accepted_name: None,
                }],
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn jmap_junk_role_changes_reclassify_existing_mail_and_respect_user_override() {
        let profile = tempfile::tempdir().unwrap();
        let backend = crate::Backend::open(crate::BackendConfig::new(profile.path()))
            .await
            .unwrap();
        add_saved_sender(&backend).await;
        let account = jmap_account(&backend).await;
        let engine = backend.jmap();
        let folders = engine
            .project_mailboxes(account, vec![mailbox("box", "Review", None)])
            .await
            .unwrap();
        let folder = folders["box"];
        let message = ingest(&backend, account, folder, 1, Vec::new()).await;
        assert_eq!(
            backend
                .messages()
                .get(message)
                .await
                .unwrap()
                .summary
                .inbox_class,
            InboxClass::Warm
        );

        engine
            .project_mailboxes(account, vec![mailbox("box", "Review", Some("junk"))])
            .await
            .unwrap();
        let classified = backend.messages().get(message).await.unwrap();
        assert_eq!(classified.summary.inbox_class, InboxClass::Spam);
        assert_eq!(classified.provider_spam.verdict, ProviderSpamVerdict::Spam);
        assert_eq!(classified.provider_spam.evidence.len(), 1);
        assert_eq!(
            classified.provider_spam.evidence[0].source,
            ProviderSpamEvidenceSource::JmapJunkMailbox
        );

        backend
            .messages()
            .classify(message, Some(UserClassification::NotSpam))
            .await
            .unwrap();
        assert_eq!(
            backend
                .messages()
                .get(message)
                .await
                .unwrap()
                .summary
                .inbox_class,
            InboxClass::Warm,
            "an explicit user correction still wins over provider evidence"
        );

        engine
            .project_mailboxes(account, vec![mailbox("box", "Review", None)])
            .await
            .unwrap();
        let unmarked = backend.messages().get(message).await.unwrap();
        assert_eq!(unmarked.provider_spam.verdict, ProviderSpamVerdict::Unknown);
        assert!(unmarked.provider_spam.evidence.is_empty());
    }

    #[tokio::test]
    async fn every_jmap_placement_contributes_evidence_and_not_junk_keeps_precedence() {
        let profile = tempfile::tempdir().unwrap();
        let backend = crate::Backend::open(crate::BackendConfig::new(profile.path()))
            .await
            .unwrap();
        add_saved_sender(&backend).await;
        let account = jmap_account(&backend).await;
        let engine = backend.jmap();
        let folders = engine
            .project_mailboxes(
                account,
                vec![
                    mailbox("inbox", "Inbox", Some("inbox")),
                    mailbox("junk", "Junk", Some("junk")),
                ],
            )
            .await
            .unwrap();

        let message = ingest(&backend, account, folders["inbox"], 2, Vec::new()).await;
        engine
            .project_memberships(
                account,
                "email-2",
                2,
                message,
                &[],
                &[folders["inbox"], folders["junk"]].into_iter().collect(),
            )
            .await
            .unwrap();
        let multi = backend.messages().get(message).await.unwrap();
        assert_eq!(multi.summary.inbox_class, InboxClass::Spam);
        assert!(multi
            .provider_spam
            .evidence
            .iter()
            .any(|item| item.source == ProviderSpamEvidenceSource::JmapJunkMailbox));

        let not_junk = ingest(
            &backend,
            account,
            folders["junk"],
            3,
            vec!["$NotJunk".into()],
        )
        .await;
        let corrected = backend.messages().get(not_junk).await.unwrap();
        assert_eq!(corrected.summary.inbox_class, InboxClass::Warm);
        assert_eq!(
            corrected.provider_spam.verdict,
            ProviderSpamVerdict::Conflicting
        );
    }
}

fn valid_keyword(keyword: &str) -> bool {
    !keyword.is_empty()
        && keyword.len() <= 255
        && keyword
            .bytes()
            .all(|byte| (33..=126).contains(&byte) && !b"(){ %*\"\\]".contains(&byte))
}

fn pointer_segment(keyword: &str) -> String {
    keyword.replace('~', "~0").replace('/', "~1")
}
