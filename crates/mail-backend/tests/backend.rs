use lizard_mail_backend::{
    AccountId, AccountKind, Backend, BackendConfig, ChangeCursor, ContactAddress,
    ContactMessageGroupFilter, DkimAuthenticationStatus, DkimSignatureStatus, FilterAction,
    FilterCondition, FolderId, FolderKind, ImapFetchedMessage, ImapSecurity, ImapSettings,
    InboxClass, IngestMessage, MailTaskStatus, MessageDirection, MessageFilter, MessageSort,
    MetaContactKind, MetaContactMessageGroupFilter, NewAccount, NewContact, NewFolder, NewMailTask,
    NewMetaContact, ProviderSpamEvidenceSource, ProviderSpamVerdict, RemoteMessageIdentity,
    SearchPage, SearchRequest, SpamEvidenceVerdict, ThreadFilter, UserClassification, WarmRoute,
    WorkflowView,
};

async fn search_after_projection(backend: &Backend, query: &str) -> SearchPage {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let page = backend
                .search()
                .search(SearchRequest {
                    query: query.into(),
                    page_size: 20,
                    cursor: None,
                })
                .await
                .unwrap();
            if page.index_results_complete {
                break page;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("background search projection should finish")
}

fn message(subject: &str, body: &str) -> Vec<u8> {
    format!(
        concat!(
            "From: Abigail Marie <example.friend@example.com>\r\n",
            "To: Reader <reader@example.net>\r\n",
            "Cc: Collaborator <collaborator@example.org>\r\n",
            "Bcc: Hidden <hidden@example.org>\r\n",
            "Delivered-To: archive@example.net\r\n",
            "List-ID: Project List <projects.example.org>\r\n",
            "Date: Sun, 15 Nov 2026 12:30:00 +0000\r\n",
            "Message-ID: <quarterly-17@example.com>\r\n",
            "Subject: {}\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=boundary42\r\n",
            "\r\n",
            "--boundary42\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "{}\r\n",
            "--boundary42\r\n",
            "Content-Type: application/pdf; name=roadmap.pdf\r\n",
            "Content-Disposition: attachment; filename=roadmap.pdf\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "JVBERi0xLjQK\r\n",
            "--boundary42--\r\n"
        ),
        subject, body
    )
    .into_bytes()
}

#[tokio::test]
async fn contact_message_groups_use_only_incoming_from_addresses() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Personal".into(),
            kind: AccountKind::Imap,
            credential_ref: Some("test:personal".into()),
            imap: Some(ImapSettings {
                host: "imap.example.test".into(),
                port: 993,
                username: "reader@example.test".into(),
                security: ImapSecurity::ImplicitTls,
            }),
        })
        .await
        .unwrap();
    let inbox = backend
        .folders()
        .add(NewFolder {
            account_id: Some(account.id),
            name: "Inbox".into(),
            kind: FolderKind::Remote,
            remote_name: Some("INBOX".into()),
        })
        .await
        .unwrap();
    let alice = backend
        .contacts()
        .add(NewContact {
            display_name: "Alice".into(),
            addresses: vec![
                ContactAddress {
                    address: "alice@example.test".into(),
                    accepted_name: None,
                },
                ContactAddress {
                    address: "alice@work.test".into(),
                    accepted_name: None,
                },
            ],
        })
        .await
        .unwrap();
    let bob = backend
        .contacts()
        .add(NewContact {
            display_name: "Bob".into(),
            addresses: vec![ContactAddress {
                address: "bob@example.test".into(),
                accepted_name: None,
            }],
        })
        .await
        .unwrap();
    backend
        .contacts()
        .add(NewContact {
            display_name: "Me".into(),
            addresses: vec![ContactAddress {
                address: "reader@example.test".into(),
                accepted_name: None,
            }],
        })
        .await
        .unwrap();

    for (uid, from, to, received_at, seen) in [
        (1, "alice@example.test", "reader@example.test", 100, false),
        (2, "bob@example.test", "reader@example.test", 200, false),
        (3, "alice@work.test", "reader@example.test", 300, true),
        // A sent copy must not become a People row even if the user's own
        // address was also added to contacts.
        (4, "reader@example.test", "alice@example.test", 400, true),
        // Mentioning Alice as a recipient cannot make this unknown sender
        // appear under Alice.
        (5, "intruder@evil.test", "alice@example.test", 500, false),
    ] {
        backend
            .ingest(IngestMessage {
                raw: format!(
                    "From: {from}\r\nTo: {to}\r\nMessage-ID: <people-{uid}@example.test>\r\nSubject: Message {uid}\r\n\r\nBody {uid}\r\n"
                )
                .into_bytes(),
                remote: Some(RemoteMessageIdentity {
                    account_id: account.id,
                    folder_id: inbox.id,
                    uid_validity: 1,
                    uid,
                    mod_sequence: None,
                    flags: if seen { vec!["\\Seen".into()] } else { Vec::new() },
                }),
                received_at: Some(received_at),
                user_classification: None,
            })
            .await
            .unwrap();
    }

    let groups = backend
        .messages()
        .contact_message_groups(ContactMessageGroupFilter {
            folder_id: Some(inbox.id),
            inbox_class: Some(InboxClass::Warm),
            ..ContactMessageGroupFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].contact_id, alice.id);
    assert_eq!(groups[0].latest_from_address, "alice@work.test");
    assert_eq!(groups[0].latest_received_at, 300);
    assert_eq!(groups[0].message_count, 2);
    assert_eq!(groups[0].unread_count, 1);
    assert_eq!(groups[1].contact_id, bob.id);
    assert_eq!(groups[1].message_count, 1);
    assert_eq!(groups[1].unread_count, 1);

    let alice_messages = backend
        .messages()
        .list(MessageFilter {
            folder_id: Some(inbox.id),
            inbox_class: Some(InboxClass::Warm),
            from_addresses: alice
                .addresses
                .iter()
                .map(|address| address.address.clone())
                .collect(),
            direction: Some(MessageDirection::Incoming),
            page_size: 20,
            ..MessageFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(alice_messages.items.len(), 2);
    assert_eq!(
        alice_messages.items[0].from_address.as_deref(),
        Some("alice@work.test")
    );
    assert!(alice_messages.items.iter().all(|message| {
        matches!(
            message.from_address.as_deref(),
            Some("alice@example.test" | "alice@work.test")
        )
    }));
}

#[tokio::test]
async fn complete_local_backend_flow() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let mut live_events = backend.events().subscribe();

    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Personal".into(),
            kind: AccountKind::Imap,
            credential_ref: Some("keyring:personal".into()),
            imap: Some(ImapSettings {
                host: "imap.example.com".into(),
                port: 993,
                username: "reader@example.net".into(),
                security: ImapSecurity::ImplicitTls,
            }),
        })
        .await
        .unwrap();
    assert_eq!(live_events.recv().await.unwrap().kind, "account_added");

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

    let raw = message("Quarterly roadmap", "The cobalt launch is on schedule.");
    let request = IngestMessage {
        raw: raw.clone(),
        remote: Some(RemoteMessageIdentity {
            account_id: account.id,
            folder_id: folder.id,
            uid_validity: 17,
            uid: 42,
            mod_sequence: Some(9),
            flags: vec!["\\Seen".into(), "\\Flagged".into()],
        }),
        received_at: Some(1_800_000_000),
        user_classification: None,
    };
    let id = backend.messages().ingest(request.clone()).await.unwrap();
    assert_eq!(backend.messages().ingest(request).await.unwrap(), id);
    let repeated = backend
        .sync()
        .ingest_imap_batch(
            account.id,
            folder.id,
            17,
            vec![ImapFetchedMessage {
                uid: 42,
                mod_sequence: Some(9),
                flags: vec!["\\Seen".into()],
                internal_date: Some(1_800_000_000),
                raw: raw.clone(),
            }],
        )
        .await
        .unwrap();
    assert_eq!(repeated.message_ids, vec![id]);
    assert_eq!(backend.messages().raw(id).await.unwrap(), raw);

    let stored = backend.messages().get(id).await.unwrap();
    assert_eq!(stored.summary.subject.as_deref(), Some("Quarterly roadmap"));
    assert_eq!(stored.summary.inbox_class, InboxClass::Cold);
    assert!(stored.summary.is_read);
    assert!(!stored.summary.is_starred);
    assert_eq!(stored.attachments[0].name.as_deref(), Some("roadmap.pdf"));
    assert_eq!(stored.instances[0].folder_id, folder.id);
    assert_eq!(stored.instances[0].flags, vec!["\\Seen"]);
    assert_eq!(stored.delivered_to_addresses, vec!["archive@example.net"]);
    assert_eq!(stored.list_id.as_deref(), Some("projects.example.org"));
    assert_eq!(stored.body_html, None);

    let cold = backend
        .messages()
        .list(MessageFilter {
            inbox_class: Some(InboxClass::Cold),
            ..MessageFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(cold.items.len(), 1);

    let contact = backend
        .contacts()
        .add(NewContact {
            display_name: "Abigail Marie".into(),
            addresses: vec![ContactAddress {
                address: "EXAMPLE.FRIEND@example.com".into(),
                accepted_name: Some("Abigail Marie".into()),
            }],
        })
        .await
        .unwrap();
    assert_eq!(backend.contacts().get(contact.id).await.unwrap(), contact);
    assert_eq!(
        backend.contacts().list().await.unwrap(),
        vec![contact.clone()]
    );
    assert_eq!(
        backend
            .messages()
            .get(id)
            .await
            .unwrap()
            .summary
            .inbox_class,
        InboxClass::Warm
    );

    let project_folder = backend
        .folders()
        .add(NewFolder {
            account_id: None,
            name: "Projects".into(),
            kind: FolderKind::Local,
            remote_name: None,
        })
        .await
        .unwrap();
    backend
        .messages()
        .add_to_local_folder(id, project_folder.id)
        .await
        .unwrap();
    assert_eq!(
        backend.messages().get(id).await.unwrap().local_folder_ids,
        vec![project_folder.id]
    );
    assert_eq!(
        backend
            .messages()
            .list(MessageFilter {
                folder_id: Some(project_folder.id),
                ..MessageFilter::default()
            })
            .await
            .unwrap()
            .items
            .len(),
        1
    );

    for query in [
        "cobalt",
        "subject:Quarterly",
        "from:example.friend@example.com",
        "from:example.com",
        "to:reader@example.net",
        "to:example.net",
        "cc:collaborator@example.org",
        "bcc:hidden@example.org",
        "deliveredto:archive@example.net",
        "list:projects.example.org",
        "has:attachment",
        "filename:roadmap.pdf",
        "message-id:quarterly-17@example.com",
        "is:read",
        "-is:starred",
        "larger:1",
        "smaller:1m",
        "after:2026-01-01",
        "before:2030-01-01",
        "in:Inbox",
        "in:Projects",
        "account:Personal",
        "is:warm",
        "-subject:missing",
        "-is:spam",
        "is:warm AND cobalt",
        "is:spam OR subject:Quarterly",
        "cobalt AND (subject:Quarterly OR subject:missing)",
    ] {
        let results = backend
            .search()
            .search(SearchRequest {
                query: query.into(),
                page_size: 20,
                cursor: None,
            })
            .await
            .unwrap_or_else(|error| panic!("query {query:?} failed: {error}"));
        assert_eq!(results.items.len(), 1, "query {query:?}");
    }

    backend.contacts().remove(contact.id).await.unwrap();
    assert_eq!(
        backend
            .messages()
            .get(id)
            .await
            .unwrap()
            .summary
            .inbox_class,
        InboxClass::Cold
    );
    let formerly_warm = backend
        .search()
        .search(SearchRequest {
            query: "is:warm".into(),
            page_size: 20,
            cursor: None,
        })
        .await
        .unwrap();
    assert!(formerly_warm.items.is_empty());
    let newly_cold = backend
        .search()
        .search(SearchRequest {
            query: "is:cold".into(),
            page_size: 20,
            cursor: None,
        })
        .await
        .unwrap();
    assert_eq!(newly_cold.items.len(), 1);
    assert_eq!(newly_cold.items[0].id, id);

    backend
        .messages()
        .classify(id, Some(UserClassification::Spam))
        .await
        .unwrap();
    assert_eq!(
        backend
            .messages()
            .get(id)
            .await
            .unwrap()
            .summary
            .inbox_class,
        InboxClass::Spam
    );
    let spam = backend
        .search()
        .search(SearchRequest {
            query: "is:spam".into(),
            page_size: 20,
            cursor: None,
        })
        .await
        .unwrap();
    assert_eq!(spam.items.len(), 1);
    assert_eq!(spam.items[0].id, id);

    // Provider observations remain distinct from explicit user corrections.
    backend.messages().classify(id, None).await.unwrap();
    backend
        .sync()
        .ingest_imap_batch(
            account.id,
            folder.id,
            17,
            vec![ImapFetchedMessage {
                uid: 42,
                mod_sequence: Some(10),
                flags: vec!["$Junk".into()],
                internal_date: Some(1_800_000_000),
                raw: raw.clone(),
            }],
        )
        .await
        .unwrap();
    let provider_spam = backend.messages().get(id).await.unwrap();
    assert_eq!(provider_spam.summary.inbox_class, InboxClass::Spam);
    assert_eq!(provider_spam.user_classification, None);
    assert_eq!(
        provider_spam.provider_spam.verdict,
        ProviderSpamVerdict::Spam
    );
    assert_eq!(provider_spam.provider_spam.evidence.len(), 1);
    assert_eq!(
        provider_spam.provider_spam.evidence[0].source,
        ProviderSpamEvidenceSource::ImapJunkKeyword
    );
    assert_eq!(
        provider_spam.provider_spam.evidence[0].verdict,
        SpamEvidenceVerdict::Spam
    );
    let indexed_provider_spam = backend
        .search()
        .search(SearchRequest {
            query: "is:spam".into(),
            page_size: 20,
            cursor: None,
        })
        .await
        .unwrap();
    assert_eq!(indexed_provider_spam.items.len(), 1);
    assert_eq!(indexed_provider_spam.items[0].id, id);

    backend
        .messages()
        .classify(id, Some(UserClassification::NotSpam))
        .await
        .unwrap();
    let corrected = backend.messages().get(id).await.unwrap();
    assert_eq!(corrected.summary.inbox_class, InboxClass::Cold);
    assert_eq!(
        corrected.provider_spam.verdict,
        ProviderSpamVerdict::Spam,
        "user correction must not erase the provider observation"
    );

    backend.messages().classify(id, None).await.unwrap();
    backend
        .sync()
        .ingest_imap_batch(
            account.id,
            folder.id,
            17,
            vec![ImapFetchedMessage {
                uid: 42,
                mod_sequence: Some(11),
                flags: vec!["$NotJunk".into()],
                internal_date: Some(1_800_000_000),
                raw: raw.clone(),
            }],
        )
        .await
        .unwrap();
    let provider_ham = backend.messages().get(id).await.unwrap();
    assert_eq!(provider_ham.summary.inbox_class, InboxClass::Cold);
    assert_eq!(
        provider_ham.provider_spam.verdict,
        ProviderSpamVerdict::NotSpam
    );
    assert!(backend
        .search()
        .search(SearchRequest {
            query: "is:spam".into(),
            page_size: 20,
            cursor: None,
        })
        .await
        .unwrap()
        .items
        .is_empty());

    let changes = backend
        .events()
        .changes_since(ChangeCursor(0), 100)
        .await
        .unwrap();
    assert!(changes
        .windows(2)
        .all(|pair| pair[0].sequence < pair[1].sequence));
    assert!(changes.iter().any(|event| event.kind == "message_ingested"));
    assert!(changes
        .iter()
        .any(|event| event.kind == "message_remote_state_changed"));
}

#[tokio::test]
async fn keyset_pagination_is_stable() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    for (index, received_at) in [30, 20, 10].into_iter().enumerate() {
        let mut request = IngestMessage::local(message(&format!("Message {index}"), "body"));
        request.received_at = Some(received_at);
        backend.ingest(request).await.unwrap();
    }
    let first = backend
        .messages()
        .list(MessageFilter {
            page_size: 2,
            ..MessageFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(first.items.len(), 2);
    let second = backend
        .messages()
        .list(MessageFilter {
            page_size: 2,
            cursor: first.next_cursor,
            ..MessageFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(second.items.len(), 1);
    assert!(second.next_cursor.is_none());

    let oldest = backend
        .messages()
        .list(MessageFilter {
            sort: MessageSort::ReceivedOldest,
            page_size: 2,
            ..MessageFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(
        oldest
            .items
            .iter()
            .map(|message| message.received_at)
            .collect::<Vec<_>>(),
        vec![10, 20]
    );
}

#[tokio::test]
async fn full_text_search_checks_subjects_and_bodies() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    for (id, subject, body, received_at) in [
        ("title", "Quarterly budget", "The details are ready.", 1000),
        ("body", "Update", "Quarterly budget", 900),
        ("split", "Quarterly", "Budget", 800),
    ] {
        let mut request = IngestMessage::local(format!(
            "From: example@example.test\r\nMessage-ID: <{id}@example.test>\r\nSubject: {subject}\r\n\r\n{body}\r\n"
        ).into_bytes());
        request.received_at = Some(received_at);
        backend.ingest(request).await.unwrap();
    }

    for (query, expected) in [
        ("budget", &[1000, 900, 800][..]),
        ("quarterly budget", &[1000, 900, 800][..]),
        (r#""quarterly budget""#, &[1000, 900][..]),
        (r#"subject:"quarterly budget""#, &[1000][..]),
        (r#"body:"quarterly budget""#, &[900][..]),
        ("subject:quarterly -budget", &[][..]),
        ("quarter", &[][..]),
    ] {
        let page = search_after_projection(&backend, query).await;
        let received = page
            .items
            .iter()
            .map(|item| item.received_at)
            .collect::<Vec<_>>();
        assert_eq!(received, expected, "query {query:?}");
    }
}

#[tokio::test]
async fn full_text_search_is_exact_across_sparse_history_and_pages() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    for (index, received_at) in [600, 800, 950, 1_000].into_iter().enumerate() {
        let body = if received_at == 600 {
            "common-term old-needle"
        } else {
            "common-term"
        };
        let mut request = IngestMessage::local(message(&format!("Window {index}"), body));
        request.received_at = Some(received_at);
        backend.ingest(request).await.unwrap();
    }

    let first = backend
        .search()
        .search(SearchRequest {
            query: "common-term".into(),
            page_size: 2,
            cursor: None,
        })
        .await
        .unwrap();
    assert_eq!(
        first
            .items
            .iter()
            .map(|message| message.received_at)
            .collect::<Vec<_>>(),
        vec![1_000, 950]
    );
    assert!(first.next_cursor.is_some());

    let second = backend
        .search()
        .search(SearchRequest {
            query: "common-term".into(),
            page_size: 2,
            cursor: first.next_cursor,
        })
        .await
        .unwrap();
    assert_eq!(
        second
            .items
            .iter()
            .map(|message| message.received_at)
            .collect::<Vec<_>>(),
        vec![800, 600]
    );
    assert!(second.next_cursor.is_none());

    let old = backend
        .search()
        .search(SearchRequest {
            query: "old-needle".into(),
            page_size: 20,
            cursor: None,
        })
        .await
        .unwrap();
    assert_eq!(old.items.len(), 1);
    assert_eq!(old.items[0].received_at, 600);

    let timestamp_is_not_user_text = backend
        .search()
        .search(SearchRequest {
            query: "1000".into(),
            page_size: 20,
            cursor: None,
        })
        .await
        .unwrap();
    assert!(timestamp_is_not_user_text.items.is_empty());
}

#[tokio::test]
async fn batch_ingest_preserves_order_and_publishes_search_atomically() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let requests = (0..48)
        .map(|index| {
            let mut request = IngestMessage::local(message(
                &format!("Batch message {index}"),
                "batchneedle shared body",
            ));
            request.received_at = Some(10_000 + index);
            request
        })
        .collect();
    let ids = backend.messages().ingest_batch(requests).await.unwrap();
    assert_eq!(ids.len(), 48);

    let results = backend
        .search()
        .search(SearchRequest {
            query: "batchneedle".into(),
            page_size: 100,
            cursor: None,
        })
        .await
        .unwrap();
    assert_eq!(results.items.len(), 48);
    assert_eq!(results.items.first().unwrap().id, ids[47]);
    assert_eq!(results.items.last().unwrap().id, ids[0]);
    assert!(results
        .items
        .windows(2)
        .all(|pair| pair[0].received_at > pair[1].received_at));
}

#[tokio::test]
async fn batch_ingest_rolls_back_every_database_row_on_member_failure() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let local = IngestMessage::local(message("Local", "rollbackneedle"));
    let invalid_remote = IngestMessage {
        raw: message("Invalid remote", "rollbackneedle"),
        remote: Some(RemoteMessageIdentity {
            account_id: AccountId::new(),
            folder_id: FolderId::new(),
            uid_validity: 1,
            uid: 1,
            mod_sequence: None,
            flags: Vec::new(),
        }),
        received_at: Some(20_000),
        user_classification: None,
    };
    backend
        .messages()
        .ingest_batch(vec![local, invalid_remote])
        .await
        .unwrap_err();

    let messages = backend
        .messages()
        .list(MessageFilter::default())
        .await
        .unwrap();
    assert!(messages.items.is_empty());
    let search = backend
        .search()
        .search(SearchRequest {
            query: "rollbackneedle".into(),
            page_size: 20,
            cursor: None,
        })
        .await
        .unwrap();
    assert!(search.items.is_empty());
}

#[tokio::test]
async fn profile_reopens_without_losing_raw_or_indexed_state() {
    let profile = tempfile::tempdir().unwrap();
    let raw = message("Persistent message", "durable searchable phrase");
    let id = {
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        backend
            .ingest(IngestMessage::local(raw.clone()))
            .await
            .unwrap()
    };

    let reopened = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    assert_eq!(reopened.messages().raw(id).await.unwrap(), raw);
    let results = reopened
        .search()
        .search(SearchRequest {
            query: "durable".into(),
            page_size: 10,
            cursor: None,
        })
        .await
        .unwrap();
    assert_eq!(results.items[0].id, id);
}

#[tokio::test]
async fn rebuilds_a_missing_native_search_index_from_turso() {
    let profile = tempfile::tempdir().unwrap();
    let id = {
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        backend
            .ingest(IngestMessage::local(message(
                "Rebuild me",
                "rebuildable projection needle",
            )))
            .await
            .unwrap()
    };
    std::fs::remove_dir_all(profile.path().join("search-index")).unwrap();
    std::fs::remove_file(profile.path().join("search-index.json")).unwrap();

    let reopened = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let initial = reopened
        .search()
        .search(SearchRequest {
            query: "rebuildable".into(),
            page_size: 20,
            cursor: None,
        })
        .await
        .unwrap();
    assert!(!initial.index_results_complete);
    let results = search_after_projection(&reopened, "rebuildable").await;
    assert_eq!(results.items.len(), 1);
    assert_eq!(results.items[0].id, id);
}

#[tokio::test]
async fn replays_the_search_outbox_idempotently_after_restart() {
    let profile = tempfile::tempdir().unwrap();
    let id = {
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        backend
            .ingest(IngestMessage::local(message(
                "Queued",
                "outbox replay needle",
            )))
            .await
            .unwrap()
    };
    {
        let path = profile.path().join("mail.db");
        let database = turso::Builder::new_local(path.to_str().unwrap())
            .experimental_index_method(true)
            .build()
            .await
            .unwrap();
        let connection = database.connect().unwrap();
        connection
            .execute(
                "UPDATE messages SET user_classification = 'spam' WHERE id = ?1",
                (id.to_string(),),
            )
            .await
            .unwrap();
        connection
            .execute(
                "INSERT INTO search_index_queue(message_id, revision) VALUES (?1, 1)",
                (id.to_string(),),
            )
            .await
            .unwrap();
    }

    let reopened = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let results = search_after_projection(&reopened, "is:spam AND outbox").await;
    assert_eq!(results.items.len(), 1);
    assert_eq!(results.items[0].id, id);
}

#[tokio::test]
async fn search_cursor_breaks_equal_timestamps_by_message_id() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    for index in 0..3 {
        let mut request =
            IngestMessage::local(message(&format!("Equal timestamp {index}"), "equalstamp"));
        request.received_at = Some(42);
        backend.ingest(request).await.unwrap();
    }
    let first = backend
        .search()
        .search(SearchRequest {
            query: "equalstamp".into(),
            page_size: 2,
            cursor: None,
        })
        .await
        .unwrap();
    let second = backend
        .search()
        .search(SearchRequest {
            query: "equalstamp".into(),
            page_size: 2,
            cursor: first.next_cursor.clone(),
        })
        .await
        .unwrap();
    assert_eq!(first.items.len(), 2);
    assert_eq!(second.items.len(), 1);
    assert!(second.next_cursor.is_none());
    let ids = first
        .items
        .iter()
        .chain(&second.items)
        .map(|message| message.id)
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(ids.len(), 3);
}

#[tokio::test]
async fn dkim_evidence_is_persisted_for_unsigned_and_malformed_messages() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();

    let unsigned_id = backend
        .ingest(IngestMessage::local(message("Unsigned", "plain body")))
        .await
        .unwrap();
    let unsigned = backend.messages().get(unsigned_id).await.unwrap();
    assert_eq!(unsigned.dkim.status, DkimAuthenticationStatus::Unsigned);
    assert!(unsigned.dkim.signatures.is_empty());

    let malformed = concat!(
        "DKIM-Signature: a=rsa-sha256; v=1; d=example.test; s=mail; ",
        "h=From; bh=YWJj; b=YWJj\r\n",
        "From: Example <sender@example.test>\r\n",
        "Subject: malformed DKIM\r\n\r\n",
        "body\r\n"
    );
    let malformed_id = backend
        .ingest(IngestMessage::local(malformed.as_bytes().to_vec()))
        .await
        .unwrap();
    let malformed = backend.messages().get(malformed_id).await.unwrap();
    assert_eq!(malformed.dkim.status, DkimAuthenticationStatus::Failed);
    assert_eq!(malformed.dkim.signatures.len(), 1);
    assert_eq!(
        malformed.dkim.signatures[0].status,
        DkimSignatureStatus::Neutral
    );
    assert_eq!(
        malformed.dkim.signatures[0].reason_code.as_deref(),
        Some("version_not_first")
    );
    drop(backend);

    let reopened = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    assert_eq!(
        reopened.messages().get(malformed_id).await.unwrap().dkim,
        malformed.dkim
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_backend_waits_for_a_concurrent_wal_writer() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();

    // Model the isolated synchronization worker with a second Turso handle.
    // Holding a short write transaction here used to make the live backend
    // immediately surface `database is locked` to the user.
    let database_path = profile.path().join("mail.db");
    let database = turso::Builder::new_local(database_path.to_str().unwrap())
        .experimental_index_method(true)
        .experimental_multiprocess_wal(true)
        .build()
        .await
        .unwrap();
    let mut competing = database.connect().unwrap();
    let transaction = competing.transaction().await.unwrap();
    transaction
        .execute("UPDATE schema_meta SET version = version", ())
        .await
        .unwrap();

    let writer = tokio::spawn({
        let backend = backend.clone();
        async move {
            backend
                .accounts()
                .add(NewAccount {
                    name: "Waited writer".into(),
                    kind: AccountKind::Local,
                    credential_ref: None,
                    imap: None,
                })
                .await
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        !writer.is_finished(),
        "the second writer should wait for routine WAL contention"
    );
    transaction.commit().await.unwrap();

    let account = tokio::time::timeout(std::time::Duration::from_secs(2), writer)
        .await
        .expect("the waiting write should resume promptly")
        .unwrap()
        .unwrap();
    assert_eq!(account.name, "Waited writer");
}

fn list_message(from: &str, list_id: &str, sequence: u32) -> Vec<u8> {
    format!(
        concat!(
            "From: {from}\r\n",
            "To: Reader <reader@example.test>\r\n",
            "List-Id: Project discussion <{list_id}>\r\n",
            "Message-ID: <list-{sequence}@example.test>\r\n",
            "Subject: List message {sequence}\r\n",
            "\r\n",
            "Body {sequence}\r\n"
        ),
        from = from,
        list_id = list_id,
        sequence = sequence
    )
    .into_bytes()
}

#[tokio::test]
async fn mailing_list_meta_contacts_preserve_sender_trust_and_offer_safe_suggestions() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let mut contacts = Vec::new();
    for (name, address) in [
        ("Alice", "alice@example.test"),
        ("Bob", "bob@example.test"),
        ("Carol", "carol@example.test"),
    ] {
        contacts.push(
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
                .unwrap(),
        );
    }

    let list_id = "project.example.test";
    for (sequence, from) in [
        "alice@example.test",
        "bob@example.test",
        "carol@example.test",
        "unknown@outside.test",
    ]
    .into_iter()
    .enumerate()
    {
        let mut request = IngestMessage::local(list_message(from, list_id, sequence as u32));
        request.received_at = Some(100 + sequence as i64);
        backend.ingest(request).await.unwrap();
    }

    let suggestions = backend
        .meta_contacts()
        .mailing_list_suggestions(3, 20)
        .await
        .unwrap();
    assert_eq!(suggestions.len(), 1);
    assert_eq!(suggestions[0].list_id, list_id);
    assert_eq!(suggestions[0].known_sender_addresses, 3);
    assert_eq!(suggestions[0].message_count, 3);
    assert_eq!(suggestions[0].known_contact_ids.len(), 3);

    let meta = backend
        .meta_contacts()
        .add(NewMetaContact {
            name: "Project discussion".into(),
            kind: MetaContactKind::MailingList,
            list_id: Some(format!(" <{list_id}> ")),
            warm_route: WarmRoute::Fyi,
            show_in_main: false,
            remote_folder_id: None,
            member_contact_ids: contacts.iter().map(|contact| contact.id).collect(),
        })
        .await
        .unwrap();
    assert_eq!(meta.list_id.as_deref(), Some(list_id));
    assert!(backend
        .meta_contacts()
        .mailing_list_suggestions(3, 20)
        .await
        .unwrap()
        .is_empty());

    // Known list posters disappear from the ordinary Action/FYI queues when
    // the list is configured as contact-view-only. The unknown poster remains
    // Cold: a List-Id never grants sender trust.
    for workflow in [WorkflowView::WarmAction, WorkflowView::WarmFyi] {
        assert!(backend
            .messages()
            .list(MessageFilter {
                workflow: Some(workflow),
                page_size: 20,
                ..MessageFilter::default()
            })
            .await
            .unwrap()
            .items
            .is_empty());
        assert!(backend
            .threads()
            .list(ThreadFilter {
                workflow: Some(workflow),
                page_size: 20,
                ..ThreadFilter::default()
            })
            .await
            .unwrap()
            .items
            .is_empty());
    }
    let cold = backend
        .messages()
        .list(MessageFilter {
            inbox_class: Some(InboxClass::Cold),
            page_size: 20,
            ..MessageFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(cold.items.len(), 1);
    assert_eq!(
        cold.items[0].from_address.as_deref(),
        Some("unknown@outside.test")
    );

    let visible_meta = backend
        .meta_contacts()
        .update(
            meta.id,
            NewMetaContact {
                name: meta.name.clone(),
                kind: meta.kind,
                list_id: meta.list_id.clone(),
                warm_route: WarmRoute::Fyi,
                show_in_main: true,
                remote_folder_id: None,
                member_contact_ids: meta.member_contact_ids.clone(),
            },
        )
        .await
        .unwrap();
    assert!(backend
        .threads()
        .list(ThreadFilter {
            workflow: Some(WorkflowView::WarmAction),
            page_size: 20,
            ..ThreadFilter::default()
        })
        .await
        .unwrap()
        .items
        .is_empty());
    assert_eq!(
        backend
            .threads()
            .list(ThreadFilter {
                workflow: Some(WorkflowView::WarmFyi),
                page_size: 20,
                ..ThreadFilter::default()
            })
            .await
            .unwrap()
            .items
            .len(),
        3
    );

    let ordinary_people = backend
        .messages()
        .contact_message_groups(ContactMessageGroupFilter::default())
        .await
        .unwrap();
    assert!(ordinary_people.is_empty());
    let list_groups = backend
        .messages()
        .meta_contact_message_groups(MetaContactMessageGroupFilter {
            workflow: Some(WorkflowView::WarmFyi),
            ..MetaContactMessageGroupFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(list_groups.len(), 1);
    assert_eq!(list_groups[0].meta_contact_id, visible_meta.id);
    assert_eq!(list_groups[0].message_count, 4);

    let list_messages = backend
        .messages()
        .list(MessageFilter {
            list_ids: vec![list_id.into()],
            direction: Some(MessageDirection::Incoming),
            page_size: 20,
            ..MessageFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(list_messages.items.len(), 4);
}

#[tokio::test]
async fn contact_groups_overlap_until_server_projection_needs_unique_ownership() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Personal".into(),
            kind: AccountKind::Imap,
            credential_ref: Some("test:personal".into()),
            imap: Some(ImapSettings {
                host: "imap.example.test".into(),
                port: 993,
                username: "reader@example.test".into(),
                security: ImapSecurity::ImplicitTls,
            }),
        })
        .await
        .unwrap();
    backend
        .folders()
        .add(NewFolder {
            account_id: Some(account.id),
            name: "Inbox".into(),
            kind: FolderKind::Remote,
            remote_name: Some("INBOX".into()),
        })
        .await
        .unwrap();
    let projected = backend
        .folders()
        .add(NewFolder {
            account_id: Some(account.id),
            name: "Family".into(),
            kind: FolderKind::Remote,
            remote_name: Some("Family".into()),
        })
        .await
        .unwrap();
    let other_projected = backend
        .folders()
        .add(NewFolder {
            account_id: Some(account.id),
            name: "Travel".into(),
            kind: FolderKind::Remote,
            remote_name: Some("Travel".into()),
        })
        .await
        .unwrap();
    let alice = backend
        .contacts()
        .add(NewContact {
            display_name: "Alice".into(),
            addresses: vec![ContactAddress {
                address: "alice@example.test".into(),
                accepted_name: None,
            }],
        })
        .await
        .unwrap();

    let family = backend
        .meta_contacts()
        .add(NewMetaContact {
            name: "Family".into(),
            kind: MetaContactKind::ContactGroup,
            list_id: None,
            warm_route: WarmRoute::Action,
            show_in_main: true,
            remote_folder_id: None,
            member_contact_ids: vec![alice.id],
        })
        .await
        .unwrap();
    let travel = backend
        .meta_contacts()
        .add(NewMetaContact {
            name: "Travel".into(),
            kind: MetaContactKind::ContactGroup,
            list_id: None,
            warm_route: WarmRoute::Action,
            show_in_main: true,
            remote_folder_id: None,
            member_contact_ids: vec![alice.id],
        })
        .await
        .unwrap();
    assert_eq!(backend.meta_contacts().list().await.unwrap().len(), 2);

    backend
        .meta_contacts()
        .update(
            family.id,
            NewMetaContact {
                name: family.name,
                kind: family.kind,
                list_id: None,
                warm_route: family.warm_route,
                show_in_main: family.show_in_main,
                remote_folder_id: Some(projected.id),
                member_contact_ids: vec![alice.id],
            },
        )
        .await
        .unwrap();
    let rules = backend.filter_rules().list().await.unwrap();
    assert_eq!(rules.len(), 1);
    assert!(matches!(
        rules[0].conditions.as_slice(),
        [
            FilterCondition::DeliveryFolder { .. },
            FilterCondition::SenderAddressEquals { value }
        ] if value == "alice@example.test"
    ));
    assert!(matches!(
        rules[0].actions.as_slice(),
        [FilterAction::MoveToRemoteFolder {
            destination_folder_id,
            ..
        }] if *destination_folder_id == projected.id
    ));

    let conflict = backend
        .meta_contacts()
        .update(
            travel.id,
            NewMetaContact {
                name: travel.name,
                kind: travel.kind,
                list_id: None,
                warm_route: travel.warm_route,
                show_in_main: travel.show_in_main,
                remote_folder_id: Some(other_projected.id),
                member_contact_ids: vec![alice.id],
            },
        )
        .await
        .unwrap_err();
    assert!(conflict.to_string().contains("already projected"));

    backend
        .contacts()
        .update(
            alice.id,
            NewContact {
                display_name: "Alice".into(),
                addresses: vec![ContactAddress {
                    address: "alice.new@example.test".into(),
                    accepted_name: None,
                }],
            },
        )
        .await
        .unwrap();
    let rules = backend.filter_rules().list().await.unwrap();
    assert_eq!(rules.len(), 1);
    assert!(matches!(
        rules[0].conditions.as_slice(),
        [
            FilterCondition::DeliveryFolder { .. },
            FilterCondition::SenderAddressEquals { value }
        ] if value == "alice.new@example.test"
    ));

    backend.contacts().remove(alice.id).await.unwrap();
    assert!(backend.filter_rules().list().await.unwrap().is_empty());
    assert!(backend
        .meta_contacts()
        .get(family.id)
        .await
        .unwrap()
        .member_contact_ids
        .is_empty());
}

#[tokio::test]
async fn contact_merge_preserves_virtual_group_membership() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let target = backend
        .contacts()
        .add(NewContact {
            display_name: "Alice".into(),
            addresses: vec![ContactAddress {
                address: "alice@example.test".into(),
                accepted_name: None,
            }],
        })
        .await
        .unwrap();
    let source = backend
        .contacts()
        .add(NewContact {
            display_name: "Alice Work".into(),
            addresses: vec![ContactAddress {
                address: "alice@work.example".into(),
                accepted_name: None,
            }],
        })
        .await
        .unwrap();
    let group = backend
        .meta_contacts()
        .add(NewMetaContact {
            name: "Coworkers".into(),
            kind: MetaContactKind::ContactGroup,
            list_id: None,
            warm_route: WarmRoute::Action,
            show_in_main: true,
            remote_folder_id: None,
            member_contact_ids: vec![source.id],
        })
        .await
        .unwrap();

    let merged = backend
        .contacts()
        .merge(target.id, source.id)
        .await
        .unwrap();
    assert!(merged
        .addresses
        .iter()
        .any(|address| address.address == "alice@work.example"));
    assert_eq!(
        backend
            .meta_contacts()
            .get(group.id)
            .await
            .unwrap()
            .member_contact_ids,
        [target.id]
    );
}

#[tokio::test]
async fn explicit_mail_tasks_are_one_line_message_anchors_not_workflow_mutations() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let message_id = backend
        .ingest(IngestMessage::local(
            b"From: sender@example.test\r\nSubject: Follow up\r\n\r\nPlease reply\r\n".to_vec(),
        ))
        .await
        .unwrap();

    let task = backend
        .mail_tasks()
        .upsert(NewMailTask {
            message_id,
            description: "Send the revised estimate".into(),
        })
        .await
        .unwrap();
    assert_eq!(task.status, MailTaskStatus::Open);
    assert_eq!(task.message_id, message_id);
    assert_eq!(
        backend
            .mail_tasks()
            .list(Some(MailTaskStatus::Open), 20)
            .await
            .unwrap()
            .len(),
        1
    );

    let done = backend
        .mail_tasks()
        .set_status(task.id, MailTaskStatus::Done)
        .await
        .unwrap();
    assert!(done.completed_at.is_some());
    assert!(backend
        .mail_tasks()
        .list(Some(MailTaskStatus::Open), 20)
        .await
        .unwrap()
        .is_empty());

    let reopened = backend
        .mail_tasks()
        .upsert(NewMailTask {
            message_id,
            description: "Send estimate and confirm delivery".into(),
        })
        .await
        .unwrap();
    assert_eq!(reopened.id, task.id);
    assert_eq!(reopened.status, MailTaskStatus::Open);
    assert!(reopened.completed_at.is_none());
    assert!(backend
        .mail_tasks()
        .upsert(NewMailTask {
            message_id,
            description: "two\nlines".into(),
        })
        .await
        .is_err());
}
