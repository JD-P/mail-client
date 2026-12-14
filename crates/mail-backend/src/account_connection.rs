use crate::backend::{account_kind_text, insert_event, validate_imap_settings};
use crate::{
    Account, AccountId, AccountKind, Backend, BackendError, ImapCredential, MailConnectionChange,
    MailConnectionSettings, Result,
};
use chrono::Utc;
use serde_json::json;
use turso::Connection;

pub(crate) async fn change(
    backend: &Backend,
    id: AccountId,
    mut change: MailConnectionChange,
    credential: ImapCredential,
) -> Result<Account> {
    change.name = change.name.trim().to_owned();
    let kind = change.settings.kind();
    if change.name.is_empty()
        || change.expected_kind == AccountKind::Local
        || change.expected_kind == kind
    {
        return Err(BackendError::InvalidInput(
            "choose a different mail protocol and enter an account name".into(),
        ));
    }
    change.trusted_authserv_ids =
        crate::delivery_auth::normalize_trusted_authserv_ids(change.trusted_authserv_ids)?;
    if let Some(smtp) = &change.smtp {
        crate::sending::validate_smtp_settings(smtp)?;
    }
    let lock = backend.lock_mail_connection(id).await;
    let previous = backend.accounts().get(id).await?;
    if previous.kind != change.expected_kind {
        return Err(BackendError::Conflict(
            "this account connection changed while you were editing it".into(),
        ));
    }
    let (jmap_state, credential) = match &change.settings {
        MailConnectionSettings::Imap(settings) => {
            validate_imap_settings(settings)?;
            backend
                .managed_imap_account_engine(Default::default())?
                .check_connection(id, settings, &credential)
                .await?;
            (None, credential)
        }
        MailConnectionSettings::Jmap(settings) => {
            let (account_id, can_submit, credential) = backend
                .jmap()
                .verify_connection(settings, credential)
                .await?;
            (Some((account_id, can_submit)), credential)
        }
    };

    // Once a replacement credential is stored, finish committing its profile
    // reference or cleaning it up even if the caller disconnects.
    let backend = backend.clone();
    tokio::spawn(async move {
        let _lock = lock;
        let reference = backend.credentials().store(credential).await?;
        let result = commit(&backend, previous, change, &reference, jmap_state).await;
        if result.is_err() {
            let _ = backend.credentials().delete(&reference).await;
        }
        result
    })
    .await
    .map_err(|_| BackendError::Conflict("saving the new mail connection stopped".into()))?
}

async fn commit(
    backend: &Backend,
    mut account: Account,
    change: MailConnectionChange,
    reference: &str,
    jmap_state: Option<(String, bool)>,
) -> Result<Account> {
    let now = Utc::now().timestamp();
    let id = account.id.to_string();
    let settings_json = match &change.settings {
        MailConnectionSettings::Imap(settings) => serde_json::to_string(settings)?,
        MailConnectionSettings::Jmap(settings) => serde_json::to_string(settings)?,
    };
    let _search = backend.inner.search_sync.write().await;
    let mut connection = backend.inner.connection.lock().await;
    let tx = connection.transaction().await?;
    let changed = tx
        .execute(
            "UPDATE accounts SET name = ?1, kind = ?2, credential_ref = ?3,
             settings_json = ?4, trusted_authserv_ids_json = ?5
         WHERE id = ?6 AND kind = ?7 AND credential_ref IS ?8",
            turso::params![
                change.name.as_str(),
                account_kind_text(change.settings.kind()),
                reference,
                settings_json,
                serde_json::to_string(&change.trusted_authserv_ids)?,
                id.as_str(),
                account_kind_text(account.kind),
                account.credential_ref.clone(),
            ],
        )
        .await?;
    if changed == 0 {
        return Err(BackendError::Conflict(
            "this account connection changed while you were editing it".into(),
        ));
    }
    let saved_folders = archive_connection(&tx, &account, now).await?;
    if let Some((remote, can_submit)) = jmap_state {
        tx.execute(
            "INSERT INTO jmap_sync_state(account_id, remote_account_id, can_submit) VALUES (?1, ?2, ?3)",
            (id.as_str(), remote, can_submit),
        ).await?;
    }
    if let Some(settings) = &change.smtp {
        let previous = crate::sending::load_smtp_account_on(&tx, account.id).await;
        let previous_reference = match previous {
            Ok(smtp) => Some(smtp.credential_ref),
            Err(BackendError::NotFound { .. }) => None,
            Err(error) => return Err(error),
        };
        crate::sending::store_smtp_settings_on(&tx, account.id, settings, reference, now).await?;
        if let Some(old) = previous_reference {
            backend
                .queue_managed_credential_cleanup_on(&tx, &old, now)
                .await?;
        }
    }
    let username = match &change.settings {
        MailConnectionSettings::Imap(settings) => &settings.username,
        MailConnectionSettings::Jmap(settings) => &settings.username,
    };
    crate::identity::ensure_default_identity_on(&tx, account.id, None, username, now).await?;
    if let Some(old) = account.credential_ref.as_deref() {
        backend
            .queue_managed_credential_cleanup_on(&tx, old, now)
            .await?;
    }
    // A reconnect can make queued mail deliverable again. Ambiguous sends
    // and definite failures still require the existing explicit handling.
    tx.execute(
        "UPDATE submissions SET next_attempt_at = ?1, last_error = NULL, updated_at = ?1
         WHERE account_id = ?2 AND status IN ('pending', 'retry_scheduled') AND next_attempt_at IS NULL",
        (now, id.as_str()),
    ).await?;
    crate::spam::queue_receiving_policy_update_on(&tx, account.id, now).await?;
    let event = insert_event(
        &tx,
        now,
        "account_updated",
        id,
        json!({"account_id": account.id, "archived_folders": saved_folders}),
    )
    .await?;
    tx.commit().await?;
    drop(connection);
    let _ = backend.inner.events.send(event);
    let _ = backend.flush_search_projection().await;
    let _ = backend.drain_credential_cleanup(16).await;
    backend.schedule_heuristic_reevaluation();
    backend.schedule_spam_reclassification();

    account.name = change.name;
    account.trusted_authserv_ids = change.trusted_authserv_ids;
    account.credential_ref = Some(reference.to_owned());
    account.kind = change.settings.kind();
    (account.imap, account.jmap) = match change.settings {
        MailConnectionSettings::Imap(settings) => (Some(settings), None),
        MailConnectionSettings::Jmap(settings) => (None, Some(settings)),
    };
    Ok(account)
}

async fn archive_connection(connection: &Connection, account: &Account, now: i64) -> Result<u64> {
    let id = account.id.to_string();
    connection
        .execute(
            "INSERT OR IGNORE INTO local_folder_memberships(message_id, folder_id, created_at)
         SELECT message_id, folder_id, ?1 FROM message_instances WHERE account_id = ?2",
            (now, id.as_str()),
        )
        .await?;
    connection
        .execute(
            "INSERT INTO search_index_queue(message_id, revision)
         SELECT DISTINCT message_id, 1 FROM message_instances WHERE account_id = ?1
         ON CONFLICT(message_id) DO UPDATE SET revision = search_index_queue.revision + 1",
            (id.as_str(),),
        )
        .await?;
    crate::imap_mutation::retire_connection_mutations_on(connection, account.id, now).await?;
    for sql in [
        "DELETE FROM portable_keyword_projection WHERE folder_id IN (
            SELECT id FROM folders WHERE account_id = ?1 AND kind = 'remote')",
        "DELETE FROM imap_mailbox_state WHERE folder_id IN (SELECT id FROM folders WHERE account_id = ?1)",
        "DELETE FROM jmap_mailboxes WHERE folder_id IN (SELECT id FROM folders WHERE account_id = ?1)",
        "DELETE FROM jmap_email WHERE account_id = ?1",
        "DELETE FROM jmap_sync_state WHERE account_id = ?1",
        "DELETE FROM imap_account_state WHERE account_id = ?1",
        "DELETE FROM imap_import_pending WHERE account_id = ?1",
        "DELETE FROM message_instances WHERE account_id = ?1",
    ] {
        connection.execute(sql, (id.as_str(),)).await?;
    }
    let protocol = match account.kind {
        AccountKind::Imap => "Previous IMAP / ",
        AccountKind::Jmap => "Previous JMAP / ",
        AccountKind::Local => unreachable!("only remote accounts change protocol"),
    };
    let folders = connection
        .execute(
            "UPDATE folders SET name = ?1 || name, kind = 'local', remote_name = NULL,
             uid_validity = NULL, uid_next = NULL
         WHERE account_id = ?2 AND kind = 'remote'",
            (protocol, id.as_str()),
        )
        .await?;
    connection
        .execute(
            "DELETE FROM client_preferences WHERE key = ?1",
            (format!("gui.imap.import.{id}"),),
        )
        .await?;
    Ok(folders)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BackendConfig, CredentialStoragePolicy, DraftContent, FolderKind, ImapMutationStatus,
        ImapSecurity, ImapSettings, IngestMessage, JmapSettings, MessageFilter, NewAccount,
        NewFolder, RemoteMessageIdentity, SecretValue, SendingLimits, SmtpAuthMethod, SmtpSecurity,
        SmtpSettings, SubmissionStatus, ThreadId,
    };

    #[tokio::test]
    async fn changing_protocol_keeps_cached_mail_and_the_outbox_on_the_same_account() {
        let profile = tempfile::tempdir().unwrap();
        let mut config = BackendConfig::new(profile.path());
        config.credential_storage = CredentialStoragePolicy::ProfileOnly;
        let backend = Backend::open(config).await.unwrap();
        let previous = backend
            .accounts()
            .add_with_credential(
                NewAccount {
                    name: "Mail".into(),
                    kind: AccountKind::Imap,
                    credential_ref: None,
                    imap: Some(ImapSettings {
                        host: "imap.example.test".into(),
                        port: 993,
                        username: "reader@example.test".into(),
                        security: ImapSecurity::ImplicitTls,
                    }),
                },
                ImapCredential::Password(SecretValue::new("original")),
            )
            .await
            .unwrap();
        let smtp = backend
            .sending()
            .configure_smtp(
                previous.id,
                SmtpSettings {
                    host: "smtp.example.test".into(),
                    port: 465,
                    username: "reader@example.test".into(),
                    security: SmtpSecurity::ImplicitTls,
                    auth: SmtpAuthMethod::Password,
                },
                previous.credential_ref.clone().unwrap(),
            )
            .await
            .unwrap();
        let inbox = backend
            .folders()
            .add(NewFolder {
                account_id: Some(previous.id),
                name: "Inbox".into(),
                kind: FolderKind::Remote,
                remote_name: Some("INBOX".into()),
            })
            .await
            .unwrap();
        let raw = b"From: sender@example.test\r\nTo: reader@example.test\r\nSubject: Cached copy\r\n\r\nBody\r\n";
        let message = backend
            .messages()
            .ingest(IngestMessage {
                raw: raw.to_vec(),
                remote: Some(RemoteMessageIdentity {
                    account_id: previous.id,
                    folder_id: inbox.id,
                    uid_validity: 72,
                    uid: 1,
                    mod_sequence: None,
                    flags: Vec::new(),
                }),
                received_at: None,
                user_classification: None,
            })
            .await
            .unwrap();
        let pending_change = backend
            .imap_mutations()
            .set_read(message, inbox.id, true)
            .await
            .unwrap();
        let draft = backend
            .drafts()
            .create(DraftContent {
                account_id: previous.id,
                identity_id: None,
                thread_id: ThreadId::new(),
                parent_message_id: Some(message),
                to_addresses: vec!["sender@example.test".into()],
                cc_addresses: Vec::new(),
                bcc_addresses: Vec::new(),
                subject: "Re: Cached copy".into(),
                body_text: "A reply in the outbox".into(),
                body_html: None,
                in_reply_to: None,
                references: Vec::new(),
            })
            .await
            .unwrap();
        let submission = backend
            .outbox()
            .enqueue(draft.id, draft.revision, SendingLimits::default())
            .await
            .unwrap();

        let rejected = MailConnectionChange {
            expected_kind: AccountKind::Imap,
            name: previous.name.clone(),
            settings: MailConnectionSettings::Jmap(JmapSettings {
                session_url: "http://example.test/jmap".into(),
                username: "reader@example.test".into(),
            }),
            trusted_authserv_ids: Vec::new(),
            smtp: None,
        };
        assert!(backend
            .accounts()
            .change_connection(
                previous.id,
                rejected,
                ImapCredential::Password(SecretValue::new("bad replacement")),
            )
            .await
            .is_err());
        assert_eq!(backend.accounts().get(previous.id).await.unwrap(), previous);
        assert_eq!(
            backend.folders().get(inbox.id).await.unwrap().kind,
            FolderKind::Remote
        );
        assert_eq!(
            backend
                .imap_mutations()
                .get(pending_change.id)
                .await
                .unwrap()
                .status,
            ImapMutationStatus::Pending
        );

        // The normal entry point verifies the endpoint before calling commit.
        // Pass a verified connection here to exercise both directions offline.
        let reference = backend
            .credentials()
            .store(ImapCredential::Password(SecretValue::new("jmap")))
            .await
            .unwrap();
        let change = MailConnectionChange {
            expected_kind: AccountKind::Imap,
            name: previous.name.clone(),
            settings: MailConnectionSettings::Jmap(JmapSettings {
                session_url: "https://example.test/jmap".into(),
                username: "reader@example.test".into(),
            }),
            trusted_authserv_ids: Vec::new(),
            smtp: None,
        };
        let jmap = commit(
            &backend,
            previous.clone(),
            change,
            &reference,
            Some(("mail".into(), true)),
        )
        .await
        .unwrap();
        assert_eq!(jmap.id, previous.id);
        assert!(backend.jmap().can_submit(jmap.id).await.unwrap());
        assert_eq!(backend.accounts().list().await.unwrap(), vec![jmap.clone()]);
        let archived = backend.folders().get(inbox.id).await.unwrap();
        assert_eq!(archived.kind, FolderKind::Local);
        assert_eq!(archived.name, "Previous IMAP / Inbox");
        assert_eq!(backend.messages().raw(message).await.unwrap(), raw);
        assert!(backend
            .messages()
            .get(message)
            .await
            .unwrap()
            .instances
            .is_empty());
        let archived_messages = backend
            .messages()
            .list(MessageFilter {
                folder_id: Some(inbox.id),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(archived_messages.items[0].id, message);
        assert_eq!(
            backend
                .imap_mutations()
                .get(pending_change.id)
                .await
                .unwrap()
                .status,
            ImapMutationStatus::Cancelled
        );
        assert_eq!(
            backend.outbox().get(submission.id).await.unwrap().status,
            SubmissionStatus::Pending
        );
        assert_eq!(
            backend
                .drafts()
                .get(draft.id)
                .await
                .unwrap()
                .content
                .parent_message_id,
            Some(message)
        );
        assert_eq!(backend.sending().smtp_account(jmap.id).await.unwrap(), smtp);

        let reference = backend
            .credentials()
            .store(ImapCredential::Password(SecretValue::new("imap again")))
            .await
            .unwrap();
        let change = MailConnectionChange {
            expected_kind: AccountKind::Jmap,
            name: jmap.name.clone(),
            settings: MailConnectionSettings::Imap(previous.imap.unwrap()),
            trusted_authserv_ids: Vec::new(),
            smtp: None,
        };
        let restored = commit(&backend, jmap, change, &reference, None)
            .await
            .unwrap();
        assert_eq!(restored.id, previous.id);
        assert_eq!(restored.kind, AccountKind::Imap);
        assert!(backend.jmap().can_submit(restored.id).await.is_err());
        assert_eq!(backend.messages().raw(message).await.unwrap(), raw);
        assert_eq!(
            backend.outbox().get(submission.id).await.unwrap().status,
            SubmissionStatus::Pending
        );
    }
}
