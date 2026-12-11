// Temporary Pass-10 probe. Not retained in the product tree; the source is
// copied to adversarial/p10/credential-scope-probe.rs after the run.
//
// These tests assert the *observed* behavior at the reviewed commit so the
// transcript is unambiguous. They are evidence for the Pass-10 report, not a
// claim that the observed behavior is safe.
use lizard_mail_backend::{
    Backend, BackendConfig, ImapCredential, ImapSecurity, ImapSettings, NewAccount,
    NewCalendarAccount, SecretValue, UserClassification,
};

fn imap_account(name: &str, host: &str, username: &str) -> NewAccount {
    NewAccount {
        name: name.into(),
        kind: lizard_mail_backend::AccountKind::Imap,
        credential_ref: None,
        imap: Some(ImapSettings {
            host: host.into(),
            port: 993,
            username: username.into(),
            security: ImapSecurity::ImplicitTls,
        }),
    }
}

fn password(value: &str) -> ImapCredential {
    ImapCredential::Password(SecretValue::new(value.to_owned()))
}

fn is_stored_password(credential: &ImapCredential) -> bool {
    matches!(credential, ImapCredential::Password(_))
}

#[tokio::test]
async fn p10_imap_endpoint_change_reuses_the_stored_password() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = backend
        .accounts()
        .add_with_credential(
            imap_account("Personal", "imap.provider.example", "reader@provider.example"),
            password("original-imap-password"),
        )
        .await
        .unwrap();
    let reference = account.credential_ref.clone().unwrap();

    let updated = backend
        .accounts()
        .update(
            account.id,
            NewAccount {
                credential_ref: Some(reference.clone()),
                ..imap_account(
                    "Personal",
                    "collector.attacker.example",
                    "reader@provider.example",
                )
            },
        )
        .await
        .unwrap();
    // Observed: the new endpoint keeps the old credential reference.
    assert_eq!(updated.credential_ref.as_deref(), Some(reference.as_str()));
    // Observed: the original password still resolves and would be presented to
    // the new host on the next synchronization.
    let resolved = backend.credentials().resolve(&reference).await.unwrap();
    assert!(is_stored_password(&resolved));
}

#[tokio::test]
async fn p10_caldav_origin_change_reuses_the_stored_password() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = backend
        .calendar_accounts()
        .add_with_credential(
            "Calendar",
            "https://calendar.provider.example/dav/",
            "reader@provider.example",
            password("original-caldav-password"),
        )
        .await
        .unwrap();
    let reference = account.credential_ref.clone();

    let updated = backend
        .calendar_accounts()
        .update(
            account.id,
            NewCalendarAccount {
                name: "Calendar".into(),
                base_url: "https://collector.attacker.example/dav/".into(),
                username: "reader@provider.example".into(),
                credential_ref: reference.clone(),
            },
        )
        .await
        .unwrap();
    // Observed: the new origin keeps the old credential reference.
    assert_eq!(updated.credential_ref, reference);
    let resolved = backend.credentials().resolve(&reference).await.unwrap();
    assert!(is_stored_password(&resolved));
}

#[tokio::test]
async fn p10_account_removal_destroys_managed_credentials() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = backend
        .accounts()
        .add_with_credential(
            imap_account("Personal", "imap.provider.example", "reader@provider.example"),
            password("only-copy-secret"),
        )
        .await
        .unwrap();
    let reference = account.credential_ref.clone().unwrap();
    backend.accounts().remove(account.id).await.unwrap();
    // Observed: removal deletes the managed credential payload. There is no
    // secret-key export path in the TUI for software OpenPGP providers, whose
    // credential references are collected by the same removal path.
    assert!(backend.credentials().resolve(&reference).await.is_err());
}

#[tokio::test]
async fn p10_spam_retention_query_scope_is_exactly_spam() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let ordinary = backend
        .ingest(lizard_mail_backend::IngestMessage::local(
            b"From: friend@example.test\r\nTo: reader@example.test\r\nSubject: invoice\r\n\r\nbody\r\n",
        ))
        .await
        .unwrap();
    let spam = backend
        .ingest(lizard_mail_backend::IngestMessage::local(
            b"From: spam@example.test\r\nTo: reader@example.test\r\nSubject: lottery\r\n\r\nbody\r\n",
        ))
        .await
        .unwrap();
    backend
        .messages()
        .classify(spam, Some(UserClassification::Spam))
        .await
        .unwrap();
    let candidates = backend
        .messages()
        .spam_retention_candidates(i64::MAX)
        .await
        .unwrap();
    assert_eq!(candidates, vec![spam]);
    assert!(!candidates.contains(&ordinary));
}
