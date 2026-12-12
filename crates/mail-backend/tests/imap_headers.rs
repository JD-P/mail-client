use lizard_mail_backend::{
    AccountKind, Backend, BackendConfig, BackendError, DkimAuthenticationStatus, FolderKind,
    ImapFetchedHeaders, ImapSecurity, ImapSettings, MessageContentAvailability, MessageFilter,
    NewAccount, NewFolder, SearchRequest,
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Debug)]
struct StallingImap {
    input: Vec<u8>,
    offset: usize,
}

impl AsyncRead for StallingImap {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset == self.input.len() {
            return Poll::Pending;
        }
        let count = output.remaining().min(self.input.len() - self.offset);
        output.put_slice(&self.input[self.offset..self.offset + count]);
        self.offset += count;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for StallingImap {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn projected_headers() -> Vec<u8> {
    concat!(
        "From: Reports <reports@example.test>\r\n",
        "To: Reader <reader@example.test>\r\n",
        "Date: Mon, 16 Nov 2026 10:01:00 +0000\r\n",
        "Message-ID: <header-first@example.test>\r\n",
        "Subject: Header-first report\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=not-downloaded\r\n",
        "\r\n",
    )
    .as_bytes()
    .to_vec()
}

#[tokio::test]
async fn header_projection_is_searchable_but_never_claims_to_be_complete() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Header-only fixture".into(),
            kind: AccountKind::Imap,
            credential_ref: Some("test-only:headers".into()),
            imap: Some(ImapSettings {
                host: "mail.example.test".into(),
                port: 993,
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
    let result = backend
        .sync()
        .ingest_imap_header_batch(
            account.id,
            folder.id,
            42,
            vec![ImapFetchedHeaders {
                uid: 7,
                mod_sequence: Some(9),
                flags: Vec::new(),
                internal_date: Some(1_795_000_000),
                size_bytes: 2_000_000,
                has_attachment: true,
                headers: projected_headers(),
            }],
        )
        .await
        .unwrap();
    let message_id = result.message_ids[0];

    let page = backend
        .messages()
        .list(MessageFilter::default())
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(
        page.items[0].subject.as_deref(),
        Some("Header-first report")
    );
    assert!(page.items[0].has_attachment);
    assert_eq!(page.items[0].size_bytes, 2_000_000);
    assert_eq!(
        page.items[0].content_availability,
        MessageContentAvailability::HeadersOnly
    );

    let status = backend.messages().content_status(message_id).await.unwrap();
    assert_eq!(status.availability, MessageContentAvailability::HeadersOnly);
    assert_eq!(status.expected_bytes, 2_000_000);
    assert_eq!(status.downloaded_bytes, 0);
    assert!(status.last_error.is_none());

    let message = backend.messages().get(message_id).await.unwrap();
    assert!(message.body_text.is_empty());
    assert!(message.attachments.is_empty());
    assert_eq!(message.dkim.status, DkimAuthenticationStatus::NotEvaluated);
    assert!(matches!(
        backend.messages().raw(message_id).await,
        Err(BackendError::ContentUnavailable { .. })
    ));
    assert!(matches!(
        backend.mime().structure(message_id).await,
        Err(BackendError::ContentUnavailable { .. })
    ));
    let mut sink = tokio::io::sink();
    assert!(matches!(
        backend
            .mime()
            .stream_attachment(message_id, "attachment:0", &mut sink, 1024)
            .await,
        Err(BackendError::ContentUnavailable { .. })
    ));
    assert!(matches!(
        backend
            .mime()
            .stream_content_id(message_id, "cid:missing", &mut sink, 1024)
            .await,
        Err(BackendError::ContentUnavailable { .. })
    ));

    let search = backend
        .search()
        .search(SearchRequest {
            query: "subject:report".into(),
            page_size: 10,
            cursor: None,
        })
        .await
        .unwrap();
    assert_eq!(search.items.len(), 1);
    assert!(search.content_results_complete);
    let body_search = backend
        .search()
        .search(SearchRequest {
            query: "not-downloaded-body".into(),
            page_size: 10,
            cursor: None,
        })
        .await
        .unwrap();
    assert!(body_search.items.is_empty());
    assert!(!body_search.content_results_complete);
}

#[tokio::test]
async fn oversized_imap_headers_are_retained_as_a_bounded_projection() {
    let profile = tempfile::tempdir().unwrap();
    let mut config = BackendConfig::new(profile.path());
    config.limits.max_header_bytes = 1_024;
    let backend = Backend::open(config).await.unwrap();
    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Oversized header fixture".into(),
            kind: AccountKind::Imap,
            credential_ref: Some("test-only:oversized-header".into()),
            imap: Some(ImapSettings {
                host: "mail.example.test".into(),
                port: 993,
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
    let mut headers = b"From: sender@example.test\r\nSubject: bounded".to_vec();
    while headers.len() <= 2_048 {
        headers.extend_from_slice(b"\r\n folded subject content");
    }
    headers.extend_from_slice(b"\r\n\r\n");

    let result = backend
        .sync()
        .ingest_imap_header_batch(
            account.id,
            folder.id,
            42,
            vec![ImapFetchedHeaders {
                uid: 99,
                mod_sequence: None,
                flags: Vec::new(),
                internal_date: Some(1_795_000_000),
                size_bytes: 4_096,
                has_attachment: false,
                headers,
            }],
        )
        .await
        .unwrap();
    let message = backend.messages().get(result.message_ids[0]).await.unwrap();
    assert_eq!(
        message.summary.content_availability,
        MessageContentAvailability::HeadersOnly
    );
    assert!(message.summary.subject.is_none());
    assert!(message.summary.from_address.is_none());
    assert!(message.delivery_authentication.observations[0].limited);
}

#[tokio::test]
async fn reopening_turns_an_interrupted_download_into_resumable_failure_state() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Interrupted fixture".into(),
            kind: AccountKind::Imap,
            credential_ref: Some("test-only:interrupted".into()),
            imap: Some(ImapSettings {
                host: "mail.example.test".into(),
                port: 993,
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
    let message_id = backend
        .sync()
        .ingest_imap_header_batch(
            account.id,
            folder.id,
            42,
            vec![ImapFetchedHeaders {
                uid: 9,
                mod_sequence: None,
                flags: Vec::new(),
                internal_date: None,
                size_bytes: 1_000,
                has_attachment: false,
                headers: projected_headers(),
            }],
        )
        .await
        .unwrap()
        .message_ids[0];
    drop(backend);

    let database_path = profile.path().join("mail.db");
    let database = turso::Builder::new_local(database_path.to_str().unwrap())
        .experimental_index_method(true)
        .build()
        .await
        .unwrap();
    let connection = database.connect().unwrap();
    connection
        .execute(
            "UPDATE messages SET content_availability = 'downloading', downloaded_bytes = ?1 WHERE id = ?2",
            (b"durable-prefix".len() as i64, message_id.to_string()),
        )
        .await
        .unwrap();
    drop(connection);
    drop(database);
    tokio::fs::write(
        profile
            .path()
            .join("downloads")
            .join(format!("{message_id}.part")),
        b"durable-prefix",
    )
    .await
    .unwrap();

    let reopened = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let status = reopened
        .messages()
        .content_status(message_id)
        .await
        .unwrap();
    assert_eq!(status.availability, MessageContentAvailability::Failed);
    assert_eq!(status.downloaded_bytes, b"durable-prefix".len() as u64);
    assert!(status
        .last_error
        .as_deref()
        .unwrap()
        .contains("retry will resume"));
}

#[tokio::test]
async fn dropping_an_inflight_download_marks_it_resumable() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Cancellation fixture".into(),
            kind: AccountKind::Imap,
            credential_ref: Some("test-only:cancel".into()),
            imap: Some(ImapSettings {
                host: "mail.example.test".into(),
                port: 993,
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
    let message_id = backend
        .sync()
        .ingest_imap_header_batch(
            account.id,
            folder.id,
            42,
            vec![ImapFetchedHeaders {
                uid: 9,
                mod_sequence: None,
                flags: Vec::new(),
                internal_date: None,
                size_bytes: 1_000,
                has_attachment: false,
                headers: projected_headers(),
            }],
        )
        .await
        .unwrap()
        .message_ids[0];

    let responses = concat!(
        "A0001 OK authenticated\r\n",
        "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n",
        "* 1 EXISTS\r\n",
        "* OK [UIDVALIDITY 42] UIDs valid\r\n",
        "A0002 OK [READ-ONLY] selected\r\n",
        "* 1 FETCH (UID 9 RFC822.SIZE 1000)\r\n",
        "A0003 OK size\r\n",
    )
    .as_bytes()
    .to_vec();
    let client = async_imap::Client::new(StallingImap {
        input: responses,
        offset: 0,
    });
    let session = client.login("reader", "password").await.unwrap();
    let task = tokio::spawn({
        let backend = backend.clone();
        async move {
            let mut session = session;
            backend
                .sync()
                .fetch_imap_message_content(&mut session, account.id, message_id)
                .await
        }
    });

    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if backend
                .messages()
                .content_status(message_id)
                .await
                .unwrap()
                .availability
                == MessageContentAvailability::Downloading
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    task.abort();
    let _ = task.await;

    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let status = backend.messages().content_status(message_id).await.unwrap();
            if status.availability == MessageContentAvailability::Failed {
                assert!(status.last_error.as_deref().unwrap().contains("cancelled"));
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

async fn object_id_account(backend: &Backend, name: &str) -> lizard_mail_backend::AccountId {
    backend
        .accounts()
        .add(NewAccount {
            name: name.into(),
            kind: AccountKind::Imap,
            credential_ref: Some(format!("test:{name}")),
            imap: Some(ImapSettings {
                host: "mail.example.test".into(),
                port: 993,
                username: format!("{name}@example.test"),
                security: ImapSecurity::ImplicitTls,
            }),
        })
        .await
        .unwrap()
        .id
}

async fn object_id_folder(
    backend: &Backend,
    account: lizard_mail_backend::AccountId,
    name: &str,
) -> lizard_mail_backend::FolderId {
    backend
        .folders()
        .add(NewFolder {
            account_id: Some(account),
            name: name.into(),
            kind: FolderKind::Remote,
            remote_name: Some(name.into()),
        })
        .await
        .unwrap()
        .id
}

#[tokio::test]
async fn only_fresh_unread_inbox_deliveries_to_notifying_contacts_are_eligible() {
    use lizard_mail_backend::{ContactAddress, NewContact};

    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = object_id_account(&backend, "notification-test").await;
    let inbox = object_id_folder(&backend, account, "INBOX").await;
    let sent = object_id_folder(&backend, account, "Sent Items").await;
    let contacts = backend.contacts();
    let mut contact_ids = Vec::new();
    for (name, address) in [
        ("Frank", "frank@example.test"),
        ("Maya", "maya@example.test"),
    ] {
        contact_ids.push(
            contacts
                .add(NewContact {
                    display_name: name.into(),
                    addresses: vec![ContactAddress {
                        address: address.into(),
                        accepted_name: None,
                    }],
                })
                .await
                .unwrap()
                .id,
        );
    }
    let mut maya = contacts.relationship(contact_ids[1]).await.unwrap();
    maya.notify = false;
    contacts
        .set_relationship(maya.contact_id, maya)
        .await
        .unwrap();

    let now = chrono::Utc::now().timestamp();
    let header = |uid, from, received_at, seen| {
        ImapFetchedHeaders {
        uid,
        mod_sequence: None,
        flags: if seen { vec!["\\Seen".into()] } else { vec![] },
        internal_date: Some(received_at),
        size_bytes: 320,
        has_attachment: false,
        headers: format!(
            "From: {from}\r\nTo: reader@example.test\r\nMessage-ID: <notice-{uid}@example.test>\r\nSubject: Lunch on Tuesday {uid}\r\n\r\n"
        ).into_bytes(),
    }
    };
    let frank = "frank@example.test";
    let mut spam = header(6, frank, now, false);
    spam.flags.push("$Junk".into());
    let arrivals = backend
        .sync()
        .ingest_imap_header_batch(
            account,
            inbox,
            9,
            vec![
                header(1, frank, now, false),
                header(2, "maya@example.test", now, false),
                header(3, "unknown@example.test", now, false),
                header(4, frank, now - 3_600, false),
                header(5, frank, now, true),
                spam,
                header(7, frank, now, false),
                header(9, frank, now, false),
            ],
        )
        .await
        .unwrap()
        .message_ids;
    let sent_copy = backend
        .sync()
        .ingest_imap_header_batch(account, sent, 11, vec![header(8, frank, now, false)])
        .await
        .unwrap()
        .message_ids[0];
    backend
        .messages()
        .set_muted(arrivals[6], true)
        .await
        .unwrap();
    backend
        .messages()
        .set_snoozed_until(arrivals[7], Some(now + 300))
        .await
        .unwrap();
    let mut requested = arrivals.clone();
    requested.push(sent_copy);
    requested.push(arrivals[0]);
    let eligible = backend
        .messages()
        .eligible_desktop_notifications(requested, now - 10)
        .await
        .unwrap();
    assert_eq!(
        eligible,
        [arrivals[0]],
        "the notifying contact's newest message: {:?}",
        backend.messages().get(arrivals[0]).await.unwrap().summary
    );
    assert_eq!(
        backend.messages().list_sent(10, None).await.unwrap().items[0].id,
        sent_copy
    );
}

#[tokio::test]
async fn server_object_ids_link_cross_folder_headers_and_preserve_uid_and_flags() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    for (capability, attribute, object_ids) in [
        ("X-GM-EXT-1", "X-GM-MSGID", ["18446744073709551614", "2"]),
        ("OBJECTID", "EMAILID", ["(opaque-A)", "(opaque-B)"]),
    ] {
        let profile = tempfile::tempdir().unwrap();
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let account = object_id_account(&backend, "reader").await;
        let mut folders = Vec::new();
        for name in ["INBOX", "All Mail", "Other"] {
            folders.push(object_id_folder(&backend, account, name).await);
        }
        let (client, server) = tokio::io::duplex(8192);
        let server = tokio::spawn(async move {
            let mut server = BufReader::new(server);
            let mut examined = 0;
            let headers = "From: Report <report@example.test>\r\nTo: reader@example.test\r\nSubject: Team update\r\n\r\n";
            loop {
                let mut line = String::new();
                if server.read_line(&mut line).await.unwrap() == 0 {
                    return;
                }
                let (tag, command) = line.trim_end().split_once(' ').unwrap();
                let mut response = match command {
                    "CAPABILITY" => format!("* CAPABILITY IMAP4rev1 {capability}\r\n"),
                    value if value.starts_with("LOGIN ") => String::new(),
                    value if value.starts_with("EXAMINE ") => {
                        examined += 1;
                        "* FLAGS (\\Seen \\Flagged)\r\n* 1 EXISTS\r\n* OK [UIDVALIDITY 42] Valid\r\n".into()
                    }
                    value if value.starts_with("UID SEARCH ") => {
                        format!("* SEARCH {examined}\r\n")
                    }
                    value if value.starts_with("UID FETCH ") => {
                        assert!(value.contains(&format!(" {attribute} ")), "{value}");
                        let identity = object_ids[usize::from(examined == 3)];
                        let flags = if examined == 2 { "\\Flagged" } else { "" };
                        format!(
                            "* 1 FETCH (UID {examined} FLAGS ({flags}) RFC822.SIZE 256 {attribute} {identity} BODYSTRUCTURE (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 16 1) BODY[HEADER.FIELDS (SUBJECT)] {{{}}}\r\n{headers})\r\n",
                            headers.len()
                        )
                    }
                    "LOGOUT" => "* BYE Closing\r\n".into(),
                    _ => panic!("unexpected command {command}"),
                };
                response.push_str(&format!("{tag} OK done\r\n"));
                server.write_all(response.as_bytes()).await.unwrap();
                if command == "LOGOUT" {
                    return;
                }
            }
        });
        let mut session = async_imap::Client::new(client)
            .login("reader", "password")
            .await
            .unwrap();
        let mut ids = Vec::new();
        for &folder in &folders {
            let report = backend
                .sync()
                .pull_imap_folder(&mut session, account, folder)
                .await
                .unwrap();
            ids.push(report.message_ids[0]);
        }
        session.logout().await.unwrap();
        server.await.unwrap();
        assert_eq!(ids[0], ids[1]);
        assert_ne!(ids[0], ids[2], "distinct object IDs can share header bytes");
        let message = backend.messages().get(ids[0]).await.unwrap();
        assert_eq!(message.instances.len(), 2);
        assert!(message
            .instances
            .iter()
            .any(|copy| copy.folder_id == folders[0] && copy.uid == 1));
        assert!(message.instances.iter().any(|copy| {
            copy.folder_id == folders[1] && copy.uid == 2 && copy.flags == ["\\Flagged"]
        }));
    }
}

#[tokio::test]
async fn blue_groups_existing_exact_copies_across_folders_and_before_pagination() {
    use lizard_mail_backend::{
        IngestMessage, RemoteMessageIdentity, ThreadWorkStatus, WorkflowView,
    };

    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let primary = object_id_account(&backend, "primary").await;
    let separate = object_id_account(&backend, "separate").await;
    let mut folders = Vec::new();
    let mut ids = Vec::new();
    for (position, (account, name)) in [
        (primary, "INBOX"),
        (primary, "Archive"),
        (separate, "INBOX"),
    ]
    .into_iter()
    .enumerate()
    {
        let folder_id = object_id_folder(&backend, account, name).await;
        folders.push(folder_id);
        ids.push(backend.ingest(IngestMessage {
            raw: b"From: alias@example.test\r\nDate: Sun, 15 Nov 2026 12:30:00 +0000\r\nMessage-ID: <neighborhood@example.test>\r\nSubject: Neighborhood meeting\r\n\r\nSee you on Sunday.\r\n".to_vec(),
            remote: Some(RemoteMessageIdentity {
                account_id: account,
                folder_id,
                uid_validity: 42,
                uid: 1,
                mod_sequence: None,
                flags: Vec::new(),
            }),
            received_at: Some(1_795_000_000 + position as i64),
            user_classification: None,
        }).await.unwrap());
    }
    let messages = backend.messages();
    let (page, count) = messages
        .workflow_page(WorkflowView::ColdReview, 1)
        .await
        .unwrap();
    assert_eq!(count, 3, "counting stored messages requires no deduplication");
    assert_eq!(page.items[0].id, ids[2]);
    let page = messages
        .list(MessageFilter {
            workflow: Some(WorkflowView::ColdReview),
            cursor: page.next_cursor,
            page_size: 1,
            ..MessageFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(page.items[0].id, ids[1]);
    assert!(page.next_cursor.is_none());
    let addresses = messages.cold_address_groups().await.unwrap();
    assert_eq!(addresses[0].message_count, 3);
    let (spam, spam_count) = messages.workflow_page(WorkflowView::SpamQuarantine, 1).await.unwrap();
    assert!(spam.items.is_empty());
    assert_eq!(spam_count, 0);
    let training = backend.spam_classifier().status().await.unwrap();
    assert_eq!(training.user_spam_messages, 0);
    assert_eq!(training.user_ham_messages, 0);
    let thread = messages.get(ids[1]).await.unwrap().summary.thread_id;
    assert_eq!(
        messages.get(ids[0]).await.unwrap().summary.thread_id,
        thread
    );
    backend
        .threads()
        .set_work_state(thread, ThreadWorkStatus::Done, None)
        .await
        .unwrap();
    assert!(messages
        .list(MessageFilter {
            workflow: Some(WorkflowView::ColdReview),
            account_id: Some(primary),
            ..MessageFilter::default()
        })
        .await
        .unwrap()
        .items
        .is_empty());
    for (folder, id) in folders.into_iter().zip(ids) {
        let page = messages
            .list(MessageFilter {
                folder_id: Some(folder),
                ..MessageFilter::default()
            })
            .await
            .unwrap();
        assert_eq!(page.items[0].id, id);
    }
}

#[tokio::test]
async fn startup_repair_consolidates_legacy_folder_copies_without_remote_deletion() {
    use lizard_mail_backend::{IngestMessage, NewMailTask, RemoteMessageIdentity};

    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = object_id_account(&backend, "legacy-reader").await;
    let raw = b"From: Bluesky <jay@bsky.app>\r\nDate: Mon, 12 Mar 2023 12:30:00 +0000\r\nMessage-ID: <newsletter@bsky.app>\r\nSubject: Bluesky Invite Code\r\n\r\nYour invite code.\r\n";
    let mut folders = Vec::new();
    let mut ids = Vec::new();
    for (position, name) in ["INBOX", "All Mail", "Important", "Newsletters"]
        .into_iter()
        .enumerate()
    {
        let folder = object_id_folder(&backend, account, name).await;
        folders.push(folder);
        ids.push(
            backend
                .ingest(IngestMessage {
                    raw: raw.to_vec(),
                    remote: Some(RemoteMessageIdentity {
                        account_id: account,
                        folder_id: folder,
                        uid_validity: 42,
                        uid: position as u32 + 1,
                        mod_sequence: None,
                        flags: Vec::new(),
                    }),
                    received_at: Some(1_678_624_200 + position as i64),
                    user_classification: None,
                })
                .await
                .unwrap(),
        );
    }
    let task = backend
        .mail_tasks()
        .upsert(NewMailTask {
            message_id: ids[3],
            description: "Redeem the invite".into(),
        })
        .await
        .unwrap();
    assert_eq!(
        backend.messages().cold_address_groups().await.unwrap()[0].message_count,
        4
    );
    drop(backend);

    let database_path = profile.path().join("mail.db");
    let database = turso::Builder::new_local(database_path.to_str().unwrap())
        .experimental_index_method(true)
        .build()
        .await
        .unwrap();
    let connection = database.connect().unwrap();
    connection
        .execute("UPDATE schema_meta SET version = 33", ())
        .await
        .unwrap();
    drop(connection);
    drop(database);

    let reopened = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let groups = reopened.messages().cold_address_groups().await.unwrap();
    assert_eq!(groups[0].message_count, 1);
    let survivor_id = reopened
        .messages()
        .list(MessageFilter {
            folder_id: Some(folders[0]),
            ..MessageFilter::default()
        })
        .await
        .unwrap()
        .items[0]
        .id;
    let survivor = reopened.messages().get(survivor_id).await.unwrap();
    assert_eq!(survivor.instances.len(), 4);
    assert_eq!(
        reopened
            .mail_tasks()
            .for_message(survivor_id)
            .await
            .unwrap()
            .unwrap()
            .id,
        task.id
    );
    assert!(reopened
        .imap_mutations()
        .list(Some(account))
        .await
        .unwrap()
        .is_empty());
    for folder in folders {
        let page = reopened
            .messages()
            .list(MessageFilter {
                folder_id: Some(folder),
                ..MessageFilter::default()
            })
            .await
            .unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].id, survivor_id);
    }
}

#[tokio::test]
async fn repairs_legacy_copies_locally_without_redownloading_headers() {
    use lizard_mail_backend::{NewMailTask, ThreadWorkStatus, WorkflowView};

    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = object_id_account(&backend, "reader").await;
    let folders = [
        object_id_folder(&backend, account, "INBOX").await,
        object_id_folder(&backend, account, "Archive").await,
    ];
    let headers = [
        "From: report@example.test\r\nMessage-ID: <meeting@example.test>\r\nSubject: Neighborhood meeting\r\n\r\n",
        "From: report@example.test\r\nMessage-ID: <meeting@example.test>\r\nSubject: Neighborhood meeting\r\nX-Projection: archive\r\n\r\n",
    ];
    let mut original = Vec::new();
    for (&folder, headers) in folders.iter().zip(headers) {
        let responses = format!(
            "A0001 OK authenticated\r\n\
             * CAPABILITY IMAP4rev1\r\nA0002 OK capabilities\r\n\
             * 1 EXISTS\r\n* OK [UIDVALIDITY 42] Stable\r\nA0003 OK examined\r\n\
             * SEARCH 1\r\nA0004 OK found\r\n\
             * 1 FETCH (UID 1 FLAGS () RFC822.SIZE 256 BODYSTRUCTURE (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 16 1) BODY[HEADER.FIELDS (SUBJECT)] {{{}}}\r\n{headers})\r\nA0005 OK fetched\r\n",
            headers.len()
        );
        let mut session = async_imap::Client::new(StallingImap {
            input: responses.into_bytes(),
            offset: 0,
        })
        .login("reader", "password")
        .await
        .unwrap();
        let report = backend
            .sync()
            .pull_imap_folder(&mut session, account, folder)
            .await
            .unwrap();
        original.extend(report.message_ids);
    }
    let messages = backend.messages();
    assert_eq!(
        messages
            .workflow_page(WorkflowView::ColdReview, 20)
            .await
            .unwrap()
            .1,
        2
    );
    assert_eq!(original.len(), 2);
    let thread = messages.get(original[0]).await.unwrap().summary.thread_id;
    assert_eq!(
        messages.get(original[1]).await.unwrap().summary.thread_id,
        thread
    );
    let task = backend
        .mail_tasks()
        .upsert(NewMailTask {
            message_id: original[1],
            description: "Bring the meeting notes".into(),
        })
        .await
        .unwrap();
    backend
        .threads()
        .set_work_state(thread, ThreadWorkStatus::Done, None)
        .await
        .unwrap();
    let pending_before = backend.imap_mutations().list(Some(account)).await.unwrap();

    for folder in folders {
        let responses = concat!(
            "A0001 OK authenticated\r\n",
            "* CAPABILITY IMAP4rev1 X-GM-EXT-1\r\nA0002 OK capabilities\r\n",
            "* 1 EXISTS\r\n* OK [UIDVALIDITY 42] Stable\r\nA0003 OK examined\r\n",
            "* 1 FETCH (UID 1 X-GM-MSGID 1234)\r\nA0004 OK identity\r\n",
            "* SEARCH\r\nA0005 OK current\r\n",
        );
        let mut session = async_imap::Client::new(StallingImap {
            input: responses.as_bytes().to_vec(),
            offset: 0,
        })
        .login("reader", "password")
        .await
        .unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            backend
                .sync()
                .pull_imap_folder(&mut session, account, folder),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(result.message_ids.is_empty());
    }
    let (page, count) = messages
        .workflow_page(WorkflowView::Done, 20)
        .await
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(page.items.len(), 1);
    assert_eq!(
        page.items[0].content_availability,
        MessageContentAvailability::HeadersOnly
    );
    let merged = messages.get(page.items[0].id).await.unwrap();
    assert_eq!(merged.summary.thread_id, thread);
    let surviving = merged
        .instances
        .iter()
        .map(|instance| instance.folder_id)
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(surviving, std::collections::HashSet::from(folders));
    assert!(merged.instances.iter().all(|instance| instance.uid == 1));
    assert_eq!(
        backend
            .mail_tasks()
            .for_message(merged.summary.id)
            .await
            .unwrap()
            .unwrap()
            .id,
        task.id
    );
    assert_eq!(
        backend.imap_mutations().list(Some(account)).await.unwrap(),
        pending_before
    );
}
