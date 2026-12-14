use chrono::Utc;
use lizard_mail_backend::{
    AccountKind, Backend, BackendConfig, ContactAddress, FolderKind, ImapSecurity, ImapSettings,
    IngestMessage, NewAccount, NewContact, NewFolder, RemoteMessageIdentity, SmtpAuthMethod,
    SmtpSecurity, SmtpSettings, ThreadWorkStatus, WarmRoute, WorkflowView,
};
use lizard_mail_tui::app::{
    AccountField, AppCommand, CalendarAccountField, ComposeMode, MailApp, Screen, WarmListMode,
};
use lizard_mail_tui::{HtmlRenderIsolationConfig, IsolatedHtmlRenderer, Limits};
use ratatui::backend::TestBackend;
use ratatui::style::Color;
use ratatui::Terminal;
use std::{path::PathBuf, time::Duration};
use zeroize::Zeroizing;

async fn wait_for_reader_metadata(app: &mut MailApp) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while app.current_thread.is_none() {
            app.poll_background_tasks().await.unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reader metadata should load without blocking the UI");
}

#[tokio::test]
async fn warm_people_view_groups_contacts_and_round_trips_the_selected_person() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    backend
        .accounts()
        .add(NewAccount {
            name: "Local".into(),
            kind: AccountKind::Local,
            credential_ref: None,
            imap: None,
        })
        .await
        .unwrap();
    backend
        .contacts()
        .add(NewContact {
            display_name: "Alice".into(),
            addresses: vec![
                ContactAddress {
                    address: "alice@example.test".into(),
                    accepted_name: Some("Alice".into()),
                },
                ContactAddress {
                    address: "alice@work.test".into(),
                    accepted_name: Some("Alice at work".into()),
                },
            ],
        })
        .await
        .unwrap();
    backend
        .contacts()
        .add(NewContact {
            display_name: "Bob".into(),
            addresses: vec![ContactAddress {
                address: "bob@example.test".into(),
                accepted_name: Some("Bob".into()),
            }],
        })
        .await
        .unwrap();
    for (address, subject, received_at) in [
        ("alice@example.test", "Alice older", 100),
        ("bob@example.test", "Bob update", 200),
        ("alice@work.test", "Alice newest", 300),
    ] {
        let mut request = IngestMessage::local(
            format!(
                "From: {address}\r\nTo: reader@example.test\r\nMessage-ID: <{received_at}@people.test>\r\nSubject: {subject}\r\n\r\nBody for {subject}\r\n"
            )
            .into_bytes(),
        );
        request.received_at = Some(received_at);
        backend.ingest(request).await.unwrap();
    }

    let mut app = MailApp::open(backend).await.unwrap();
    assert_eq!(app.screen, Screen::Queue(WorkflowView::WarmAction));
    app.dispatch(AppCommand::ToggleWarmListMode).await.unwrap();
    assert_eq!(app.warm_list_mode(), WarmListMode::People);
    let people = app.people_rows();
    assert_eq!(people.len(), 2);
    assert_eq!(people[0].display_name, "Alice");
    assert_eq!(people[0].message_count, 2);
    assert_eq!(people[0].unread_count, 2);
    assert_eq!(people[0].latest_address, "alice@work.test");
    assert_eq!(people[1].display_name, "Bob");

    let terminal_backend = TestBackend::new(120, 32);
    let mut terminal = Terminal::new(terminal_backend).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let screen = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(screen.contains("WARM / ACTION / PEOPLE"));
    assert!(screen.contains("(2) Alice [alice@work.test]"));
    assert!(screen.contains("2 messages"));

    app.dispatch(AppCommand::Open).await.unwrap();
    assert_eq!(app.screen, Screen::ContactMessages);
    assert_eq!(app.people_contact().unwrap().display_name, "Alice");
    assert_eq!(app.contact_messages.len(), 2);
    assert!(app.contact_messages.iter().all(|message| message
        .from_address
        .as_deref()
        .is_some_and(|address| { matches!(address, "alice@example.test" | "alice@work.test") })));
    app.dispatch(AppCommand::Open).await.unwrap();
    wait_for_reader_metadata(&mut app).await;
    assert_eq!(app.screen, Screen::Reader);
    assert_eq!(
        app.current_thread
            .as_ref()
            .and_then(|thread| thread.messages.last())
            .and_then(|message| message.summary.from_address.as_deref()),
        Some("alice@work.test")
    );
    app.dispatch(AppCommand::ReaderNext).await.unwrap();
    wait_for_reader_metadata(&mut app).await;
    assert_eq!(
        app.current_thread
            .as_ref()
            .and_then(|thread| thread.messages.last())
            .and_then(|message| message.summary.from_address.as_deref()),
        Some("alice@example.test")
    );
    app.dispatch(AppCommand::Back).await.unwrap();
    assert_eq!(app.screen, Screen::ContactMessages);
    app.dispatch(AppCommand::Folders).await.unwrap();
    assert_eq!(app.screen, Screen::Folders);
    app.dispatch(AppCommand::Back).await.unwrap();
    assert_eq!(app.screen, Screen::ContactMessages);
    assert_eq!(app.people_contact().unwrap().display_name, "Alice");
    assert_eq!(app.contact_messages.len(), 2);
    app.dispatch(AppCommand::Back).await.unwrap();
    assert!(app.people_contact().is_none());
    assert_eq!(app.selected, 0);

    app.dispatch(AppCommand::WarmFyi).await.unwrap();
    assert_eq!(app.warm_list_mode(), WarmListMode::People);
}

#[tokio::test]
async fn folder_people_view_is_an_explicit_warm_only_projection() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    backend
        .accounts()
        .add(NewAccount {
            name: "Local".into(),
            kind: AccountKind::Local,
            credential_ref: None,
            imap: None,
        })
        .await
        .unwrap();
    backend
        .contacts()
        .add(NewContact {
            display_name: "Alice".into(),
            addresses: vec![ContactAddress {
                address: "alice@example.test".into(),
                accepted_name: Some("Alice".into()),
            }],
        })
        .await
        .unwrap();
    let folder = backend
        .folders()
        .add(NewFolder {
            account_id: None,
            name: "Mixed project".into(),
            kind: FolderKind::Local,
            remote_name: None,
        })
        .await
        .unwrap();
    let warm = backend
        .ingest(IngestMessage::local(
            b"From: Alice <alice@example.test>\r\nTo: reader@example.test\r\nMessage-ID: <warm-folder@example.test>\r\nSubject: Known update\r\n\r\nHello\r\n",
        ))
        .await
        .unwrap();
    let cold = backend
        .ingest(IngestMessage::local(
            b"From: Unknown <unknown@example.test>\r\nTo: reader@example.test\r\nMessage-ID: <cold-folder@example.test>\r\nSubject: Unknown update\r\n\r\nHello\r\n",
        ))
        .await
        .unwrap();
    backend
        .messages()
        .add_to_local_folder(warm, folder.id)
        .await
        .unwrap();
    backend
        .messages()
        .add_to_local_folder(cold, folder.id)
        .await
        .unwrap();

    let mut app = MailApp::open(backend).await.unwrap();
    app.dispatch(AppCommand::Folders).await.unwrap();
    app.selected = app
        .folders
        .iter()
        .position(|candidate| candidate.id == folder.id)
        .unwrap();
    app.dispatch(AppCommand::Open).await.unwrap();
    assert_eq!(app.screen, Screen::FolderMessages);
    assert_eq!(app.folder_messages.len(), 2);

    app.dispatch(AppCommand::ToggleWarmListMode).await.unwrap();
    assert_eq!(app.folder_messages.len(), 1);
    assert_eq!(
        app.folder_messages[0].inbox_class,
        lizard_mail_backend::InboxClass::Warm
    );
    assert_eq!(app.people_rows()[0].display_name, "Alice");

    let terminal_backend = TestBackend::new(120, 28);
    let mut terminal = Terminal::new(terminal_backend).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let screen = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(screen.contains("People groups Warm mail only"));
    assert!(screen.contains("Cold and Spam always remain visible in Mail"));

    app.dispatch(AppCommand::ToggleWarmListMode).await.unwrap();
    assert_eq!(app.folder_messages.len(), 2);
}

#[tokio::test]
async fn cold_triage_can_add_a_sender_and_report_malicious_mail() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    backend
        .accounts()
        .add(NewAccount {
            name: "Local".into(),
            kind: AccountKind::Local,
            credential_ref: None,
            imap: None,
        })
        .await
        .unwrap();
    let message_id = backend
        .ingest(IngestMessage::local(
            b"From: Claimed Person <new.person@example.test>\r\nTo: reader@example.test\r\nMessage-ID: <cold-contact@example.test>\r\nSubject: Hello\r\n\r\nHello\r\n",
        ))
        .await
        .unwrap();
    let mut app = MailApp::open(backend.clone()).await.unwrap();
    app.dispatch(AppCommand::Cold).await.unwrap();
    assert_eq!(app.threads.len(), 1);

    app.dispatch(AppCommand::ContactAddSender).await.unwrap();
    assert_eq!(app.screen, Screen::ContactEdit);
    let editor = app.contact_editor.as_ref().unwrap();
    assert!(editor.contact_id.is_none());
    assert_eq!(editor.addresses, "new.person@example.test");
    assert_eq!(editor.display_name, "Claimed Person");
    app.dispatch(AppCommand::ContactSave).await.unwrap();
    assert_eq!(app.screen, Screen::Queue(WorkflowView::ColdReview));
    assert!(app.threads.is_empty());
    assert_eq!(backend.contacts().list().await.unwrap().len(), 1);

    backend
        .contacts()
        .remove(backend.contacts().list().await.unwrap()[0].id)
        .await
        .unwrap();
    app.dispatch(AppCommand::Cold).await.unwrap();
    assert_eq!(app.threads.len(), 1);
    app.dispatch(AppCommand::ReportMalicious).await.unwrap();
    assert!(app.threads.is_empty());
    assert_eq!(
        backend
            .messages()
            .get(message_id)
            .await
            .unwrap()
            .user_classification,
        Some(lizard_mail_backend::UserClassification::Spam)
    );
}

#[tokio::test]
async fn spam_explanation_rescue_and_local_folder_move_are_wired() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    backend
        .accounts()
        .add(NewAccount {
            name: "Local".into(),
            kind: AccountKind::Local,
            credential_ref: None,
            imap: None,
        })
        .await
        .unwrap();
    let projects = backend
        .folders()
        .add(NewFolder {
            account_id: None,
            name: "Projects".into(),
            kind: FolderKind::Local,
            remote_name: None,
        })
        .await
        .unwrap();
    let mut request = IngestMessage::local(
        b"From: sender@example.test\r\nTo: reader@example.test\r\nMessage-ID: <spam-rescue@example.test>\r\nSubject: Rescue me\r\n\r\nLegitimate body\r\n",
    );
    request.user_classification = Some(lizard_mail_backend::UserClassification::Spam);
    let message_id = backend.ingest(request).await.unwrap();
    let mut app = MailApp::open(backend.clone()).await.unwrap();
    app.dispatch(AppCommand::Spam).await.unwrap();
    assert_eq!(app.threads.len(), 1);

    app.dispatch(AppCommand::ExplainSpam).await.unwrap();
    assert_eq!(app.screen, Screen::SpamExplanation);
    assert_eq!(
        app.spam_explanation.as_ref().unwrap().summary.id,
        message_id
    );
    app.dispatch(AppCommand::Back).await.unwrap();
    app.dispatch(AppCommand::RescueSpam).await.unwrap();
    assert!(app.threads.is_empty());

    app.dispatch(AppCommand::Cold).await.unwrap();
    assert_eq!(app.threads.len(), 1);
    app.dispatch(AppCommand::MessageMoveStart).await.unwrap();
    assert_eq!(app.screen, Screen::MessageMove);
    assert_eq!(
        app.message_move_editor.as_ref().unwrap().destinations[0]
            .folder
            .id,
        projects.id
    );
    app.dispatch(AppCommand::MessageMoveConfirm).await.unwrap();
    assert_eq!(app.screen, Screen::Queue(WorkflowView::ColdReview));
    assert!(backend
        .messages()
        .get(message_id)
        .await
        .unwrap()
        .local_folder_ids
        .contains(&projects.id));
}

#[tokio::test]
async fn empty_profile_opens_account_connection_onboarding() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let mut app = MailApp::open(backend).await.unwrap();
    assert_eq!(app.screen, Screen::AccountEdit);
    assert!(app.account_editor.as_ref().unwrap().account_id.is_none());

    let backend = TestBackend::new(100, 28);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let rendered = terminal.backend().buffer().content().to_vec();
    let text = rendered
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(text.contains("ACCOUNT / MAIL CONNECTIONS"));
    assert!(text.contains("Connect an IMAP account"));
    assert!(text.contains("Email / username"));
    assert!(text.contains("TLS from connection start"));

    app.dispatch(AppCommand::EditPaste(Zeroizing::new(
        "reader@example.test".into(),
    )))
    .await
    .unwrap();
    app.dispatch(AppCommand::EditNextField).await.unwrap();
    app.dispatch(AppCommand::EditPaste(Zeroizing::new("127.0.0.1".into())))
        .await
        .unwrap();
    for _ in 0..4 {
        app.dispatch(AppCommand::EditNextField).await.unwrap();
    }
    app.dispatch(AppCommand::EditPaste(Zeroizing::new(
        "test-app-password".into(),
    )))
    .await
    .unwrap();
    app.dispatch(AppCommand::AccountSave).await.unwrap();

    assert_eq!(app.screen, Screen::Accounts);
    assert_eq!(app.accounts.len(), 1);
    assert_eq!(app.accounts[0].name, "Personal");
    assert_eq!(app.accounts[0].imap.as_ref().unwrap().host, "127.0.0.1");
    assert!(app.accounts[0]
        .credential_ref
        .as_deref()
        .unwrap()
        .starts_with("lizard-credential:v1:"));
}

#[tokio::test]
async fn reader_creates_and_saves_a_threaded_reply_with_visible_recipients() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = backend
        .accounts()
        .add_with_credential(
            NewAccount {
                name: "Personal".into(),
                kind: AccountKind::Imap,
                credential_ref: None,
                imap: Some(ImapSettings {
                    host: "imap.example.test".into(),
                    port: 993,
                    username: "reader@example.test".into(),
                    security: ImapSecurity::ImplicitTls,
                }),
            },
            lizard_mail_backend::ImapCredential::Password(lizard_mail_backend::SecretValue::new(
                "password",
            )),
        )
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
    backend
        .sending()
        .configure_smtp(
            account.id,
            SmtpSettings {
                host: "127.0.0.1".into(),
                port: 9,
                username: "reader@example.test".into(),
                security: SmtpSecurity::ImplicitTls,
                auth: SmtpAuthMethod::Password,
            },
            account.credential_ref.clone().unwrap(),
        )
        .await
        .unwrap();
    backend
        .contacts()
        .add(NewContact {
            display_name: "Friendly Name".into(),
            addresses: vec![ContactAddress {
                address: "friend@example.test".into(),
                accepted_name: Some("Friendly Name".into()),
            }],
        })
        .await
        .unwrap();
    let mut message = IngestMessage::local(
        concat!(
            "From: Friendly Name <friend@example.test>\r\n",
            "To: reader@example.test\r\n",
            "Cc: colleague@example.test\r\n",
            "Message-ID: <reply-source@example.test>\r\n",
            "Subject: Project update\r\n\r\n",
            "Can you review this?\r\n"
        )
        .as_bytes(),
    );
    message.remote = Some(RemoteMessageIdentity {
        account_id: account.id,
        folder_id: folder.id,
        uid_validity: 1,
        uid: 1,
        mod_sequence: None,
        flags: Vec::new(),
    });
    backend.ingest(message).await.unwrap();

    let mut app = MailApp::open(backend.clone()).await.unwrap();
    app.dispatch(AppCommand::Open).await.unwrap();
    wait_for_reader_metadata(&mut app).await;
    if app.reader_is_blocked() {
        app.dispatch(AppCommand::RestrictedOpen).await.unwrap();
    }
    app.dispatch(AppCommand::Forward).await.unwrap();
    assert_eq!(app.screen, Screen::Compose);
    assert_eq!(
        app.compose_editor.as_ref().unwrap().mode,
        ComposeMode::Forward
    );
    assert_eq!(
        app.compose_editor.as_ref().unwrap().draft.attachments.len(),
        1
    );
    assert_eq!(
        app.compose_editor.as_ref().unwrap().draft.attachments[0].media_type,
        "message/rfc822"
    );
    app.dispatch(AppCommand::Back).await.unwrap();
    assert_eq!(app.screen, Screen::Reader);
    app.dispatch(AppCommand::ReplyAll).await.unwrap();
    assert_eq!(app.screen, Screen::Compose);
    let editor = app.compose_editor.as_mut().unwrap();
    assert_eq!(editor.to, "friend@example.test");
    assert_eq!(editor.cc, "colleague@example.test");
    assert_eq!(editor.subject, "Re: Project update");
    editor.body = "Yes — I will review it today.\n".into();
    let draft_id = editor.draft.id;
    app.dispatch(AppCommand::ComposeSave).await.unwrap();

    let draft = backend.drafts().get(draft_id).await.unwrap();
    assert_eq!(draft.content.to_addresses, ["friend@example.test"]);
    assert_eq!(draft.content.cc_addresses, ["colleague@example.test"]);
    assert_eq!(draft.content.body_text, "Yes — I will review it today.\n");
    assert_eq!(
        draft.content.in_reply_to.as_deref(),
        Some("reply-source@example.test")
    );
    app.dispatch(AppCommand::Back).await.unwrap();
    assert_eq!(app.screen, Screen::Reader);
    app.dispatch(AppCommand::Reply).await.unwrap();
    assert_eq!(app.screen, Screen::Compose);
    assert_eq!(app.compose_editor.as_ref().unwrap().draft.id, draft_id);
    assert_eq!(
        app.compose_editor.as_ref().unwrap().body,
        "Yes — I will review it today.\n"
    );

    let terminal_backend = TestBackend::new(120, 32);
    let mut terminal = Terminal::new(terminal_backend).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let text = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(text.contains("COMPOSE / REPLY"));
    assert!(text.contains("verify this address before sending"));
    assert!(text.contains("friend@example.test"));
    assert!(text.contains("Ctrl-D review"));

    app.dispatch(AppCommand::ComposeSend).await.unwrap();
    assert_eq!(app.screen, Screen::ComposeReview);
    app.dispatch(AppCommand::ComposeConfirmSend).await.unwrap();
    assert_eq!(app.screen, Screen::Reader);
    assert_eq!(backend.outbox().list().await.unwrap().len(), 1);
}

#[tokio::test]
async fn attachment_inspector_exports_decoded_files_and_exact_raw_mail() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    backend
        .accounts()
        .add(NewAccount {
            name: "Local".into(),
            kind: AccountKind::Local,
            credential_ref: None,
            imap: None,
        })
        .await
        .unwrap();
    let raw = concat!(
        "From: Files <files@example.test>\r\n",
        "To: reader@example.test\r\n",
        "Message-ID: <attachment-inspector@example.test>\r\n",
        "Subject: Attached notes\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=boundary42\r\n\r\n",
        "--boundary42\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n\r\n",
        "Please read the attachment.\r\n",
        "--boundary42\r\n",
        "Content-Type: text/plain; name=notes.txt\r\n",
        "Content-Disposition: attachment; filename=notes.txt\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "SGVsbG8gZnJvbSBMaXphcmQhCg==\r\n",
        "--boundary42--\r\n"
    )
    .as_bytes()
    .to_vec();
    let message_id = backend
        .ingest(IngestMessage::local(raw.clone()))
        .await
        .unwrap();
    let message = backend.messages().get(message_id).await.unwrap();
    backend
        .threads()
        .set_actionable_once(message.summary.thread_id, true)
        .await
        .unwrap();

    let mut app = MailApp::open(backend).await.unwrap();
    app.dispatch(AppCommand::Open).await.unwrap();
    wait_for_reader_metadata(&mut app).await;
    app.dispatch(AppCommand::ShowAttachments).await.unwrap();
    assert_eq!(app.screen, Screen::MessageAttachments);
    let view = app.message_attachment_view.as_ref().unwrap();
    assert_eq!(view.attachments.len(), 1);
    assert_eq!(view.attachments[0].name.as_deref(), Some("notes.txt"));
    assert_eq!(view.mime_structure.parts.len(), 3);

    app.dispatch(AppCommand::PreviewSelectedAttachment)
        .await
        .unwrap();
    assert!(app
        .message_attachment_view
        .as_ref()
        .unwrap()
        .text_preview
        .as_deref()
        .unwrap()
        .contains("Hello from Lizard!"));
    let terminal_backend = TestBackend::new(100, 28);
    let mut terminal = Terminal::new(terminal_backend).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let attachment_screen = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(attachment_screen.contains("Selected attachment structure"));
    assert!(attachment_screen.contains("Bounded inert text preview"));

    app.dispatch(AppCommand::ExportSelectedAttachment)
        .await
        .unwrap();
    let attachment_path = profile.path().join("exported-notes.txt");
    app.file_export_editor.as_mut().unwrap().destination =
        attachment_path.to_string_lossy().into_owned();
    app.dispatch(AppCommand::ConfirmFileExport).await.unwrap();
    assert_eq!(app.screen, Screen::MessageAttachments);
    assert_eq!(
        std::fs::read(&attachment_path).unwrap(),
        b"Hello from Lizard!\n"
    );

    app.dispatch(AppCommand::ShowRawMessage).await.unwrap();
    assert_eq!(app.screen, Screen::RawMessage);
    assert!(app
        .raw_message_view
        .as_ref()
        .unwrap()
        .text
        .contains("Content-Transfer-Encoding: base64"));
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let raw_screen = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(raw_screen.contains("Display-only view"));
    app.dispatch(AppCommand::ExportRawMessage).await.unwrap();
    let eml_path = profile.path().join("exact.eml");
    app.file_export_editor.as_mut().unwrap().destination = eml_path.to_string_lossy().into_owned();
    app.dispatch(AppCommand::ConfirmFileExport).await.unwrap();
    assert_eq!(std::fs::read(eml_path).unwrap(), raw);
}

#[tokio::test]
async fn new_message_supports_bcc_attachments_and_send_review() {
    let profile = tempfile::tempdir().unwrap();
    let attachment_path = profile.path().join("proposal.txt");
    std::fs::write(&attachment_path, b"proposal body\n").unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = backend
        .accounts()
        .add_with_credential(
            NewAccount {
                name: "Personal".into(),
                kind: AccountKind::Imap,
                credential_ref: None,
                imap: Some(ImapSettings {
                    host: "imap.example.test".into(),
                    port: 993,
                    username: "reader@example.test".into(),
                    security: ImapSecurity::ImplicitTls,
                }),
            },
            lizard_mail_backend::ImapCredential::Password(lizard_mail_backend::SecretValue::new(
                "password",
            )),
        )
        .await
        .unwrap();
    backend
        .sending()
        .configure_smtp(
            account.id,
            SmtpSettings {
                host: "127.0.0.1".into(),
                port: 9,
                username: "reader@example.test".into(),
                security: SmtpSecurity::ImplicitTls,
                auth: SmtpAuthMethod::Password,
            },
            account.credential_ref.clone().unwrap(),
        )
        .await
        .unwrap();
    let mut app = MailApp::open(backend.clone()).await.unwrap();

    app.dispatch(AppCommand::ComposeNew).await.unwrap();
    assert_eq!(app.screen, Screen::Compose);
    let editor = app.compose_editor.as_mut().unwrap();
    assert_eq!(editor.mode, ComposeMode::New);
    editor.to = "recipient@example.test".into();
    editor.bcc = "audit@example.test".into();
    editor.subject = "A proposal".into();
    editor.body = "Please review the attached proposal.".into();

    app.dispatch(AppCommand::ComposeAttachments).await.unwrap();
    app.dispatch(AppCommand::ComposeAttachmentAdd)
        .await
        .unwrap();
    app.compose_attachment_path = Some(attachment_path.to_string_lossy().into_owned());
    app.dispatch(AppCommand::ComposeAttachmentConfirm)
        .await
        .unwrap();
    assert_eq!(app.screen, Screen::ComposeAttachments);
    assert_eq!(
        app.compose_editor.as_ref().unwrap().draft.attachments.len(),
        1
    );
    app.dispatch(AppCommand::Back).await.unwrap();
    app.dispatch(AppCommand::ComposeSend).await.unwrap();
    assert_eq!(app.screen, Screen::ComposeReview);
    assert!(backend.outbox().list().await.unwrap().is_empty());
    let terminal_backend = TestBackend::new(100, 24);
    let mut terminal = Terminal::new(terminal_backend).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let review = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(review.contains("Review before sending"));
    assert!(review.contains("audit@example.test"));
    app.dispatch(AppCommand::ComposeConfirmSend).await.unwrap();
    assert_eq!(app.screen, Screen::Queue(WorkflowView::WarmAction));

    let submissions = backend.outbox().list().await.unwrap();
    assert_eq!(submissions.len(), 1);
    let draft = backend.drafts().get(submissions[0].draft_id).await.unwrap();
    assert_eq!(draft.content.bcc_addresses, ["audit@example.test"]);
    assert_eq!(draft.attachments[0].name, "proposal.txt");
    assert_eq!(draft.attachments[0].media_type, "text/plain");
}

#[tokio::test]
async fn calendar_account_screen_stores_credentials_and_requires_discovery() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    backend
        .accounts()
        .add(NewAccount {
            name: "Local".into(),
            kind: AccountKind::Local,
            credential_ref: None,
            imap: None,
        })
        .await
        .unwrap();
    let mut app = MailApp::open(backend.clone()).await.unwrap();
    app.dispatch(AppCommand::Calendars).await.unwrap();
    assert_eq!(app.screen, Screen::CalendarAccounts);
    app.dispatch(AppCommand::CalendarAccountNew).await.unwrap();
    {
        let editor = app.calendar_account_editor.as_mut().unwrap();
        editor.name = "Work calendar".into();
        editor.base_url = "https://calendar.example.test/dav/".into();
        editor.username = "reader@example.test".into();
        editor.selected_field = CalendarAccountField::Secret;
    }
    app.dispatch(AppCommand::EditPaste(Zeroizing::new("app-password".into())))
        .await
        .unwrap();
    app.dispatch(AppCommand::CalendarAccountSave).await.unwrap();
    assert_eq!(app.screen, Screen::CalendarAccounts);
    assert_eq!(app.calendar_accounts.len(), 1);
    assert!(app.calendar_accounts[0]
        .credential_ref
        .starts_with("lizard-credential:v1:"));
    let terminal_backend = TestBackend::new(100, 24);
    let mut terminal = Terminal::new(terminal_backend).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let calendar_screen = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(calendar_screen.contains("Work calendar"));
    assert!(calendar_screen.contains("not yet discovered"));

    app.dispatch(AppCommand::CalendarOpenAccount).await.unwrap();
    assert_eq!(app.screen, Screen::Calendars);
    assert!(app.calendar_collections.is_empty());
    assert!(app.status.as_deref().unwrap().contains("press S"));
    app.dispatch(AppCommand::Back).await.unwrap();
    app.dispatch(AppCommand::CalendarAccountEdit).await.unwrap();
    assert_eq!(
        app.calendar_account_editor.as_ref().unwrap().secret_label(),
        "unchanged"
    );
}

#[tokio::test]
async fn slash_search_opens_the_exact_matching_message_in_a_conversation() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    backend
        .accounts()
        .add(NewAccount {
            name: "Local".into(),
            kind: AccountKind::Local,
            credential_ref: None,
            imap: None,
        })
        .await
        .unwrap();
    backend
        .contacts()
        .add(NewContact {
            display_name: "Friendly Name".into(),
            addresses: vec![ContactAddress {
                address: "friend@example.test".into(),
                accepted_name: Some("Friendly Name".into()),
            }],
        })
        .await
        .unwrap();
    let matched = backend
        .ingest(IngestMessage::local(
            concat!(
                "From: Friendly Name <friend@example.test>\r\n",
                "To: reader@example.test\r\n",
                "Message-ID: <search-old@example.test>\r\n",
                "Subject: Cobalt migration details\r\n\r\n",
                "The unique needleword appears only in this older message.\r\n"
            )
            .as_bytes(),
        ))
        .await
        .unwrap();
    backend
        .ingest(IngestMessage::local(
            concat!(
                "From: Friendly Name <friend@example.test>\r\n",
                "To: reader@example.test\r\n",
                "Message-ID: <search-new@example.test>\r\n",
                "In-Reply-To: <search-old@example.test>\r\n",
                "References: <search-old@example.test>\r\n",
                "Subject: Re: Cobalt migration details\r\n\r\n",
                "This newest reply deliberately omits the unique term.\r\n"
            )
            .as_bytes(),
        ))
        .await
        .unwrap();

    let mut app = MailApp::open(backend).await.unwrap();
    app.dispatch(AppCommand::SearchStart).await.unwrap();
    assert_eq!(app.screen, Screen::SearchInput);
    let terminal_backend = TestBackend::new(120, 36);
    let mut terminal = Terminal::new(terminal_backend).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let help = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(help.contains("has:attachment"));
    assert!(help.contains("newer_than:/older_than:"));
    assert!(help.contains("message-id: or rfc822msgid:"));
    app.dispatch(AppCommand::EditPaste(Zeroizing::new("needleword".into())))
        .await
        .unwrap();
    app.dispatch(AppCommand::SearchSubmit).await.unwrap();
    assert_eq!(app.screen, Screen::SearchResults);
    assert_eq!(app.search_results.len(), 1);
    assert_eq!(app.search_results[0].id, matched);
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let result_row = terminal
        .backend()
        .buffer()
        .content()
        .chunks(120)
        .find(|row| {
            row.iter()
                .map(|cell| cell.symbol())
                .collect::<String>()
                .contains("[WARM] Cobalt migration details")
        })
        .expect("search result should retain an explicit Warm identity");
    assert!(result_row
        .iter()
        .any(|cell| cell.fg == Color::Rgb(198, 48, 67)));

    app.dispatch(AppCommand::Open).await.unwrap();
    wait_for_reader_metadata(&mut app).await;
    assert_eq!(
        app.current_thread
            .as_ref()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .summary
            .id,
        matched,
        "opening search must show the matching message, not merely the newest message in its thread"
    );
    app.dispatch(AppCommand::Back).await.unwrap();
    assert_eq!(app.screen, Screen::SearchResults);
}

#[tokio::test]
async fn reader_tabs_through_browser_links_but_never_in_restricted_view() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    backend
        .accounts()
        .add(NewAccount {
            name: "Local".into(),
            kind: AccountKind::Local,
            credential_ref: None,
            imap: None,
        })
        .await
        .unwrap();
    backend
        .ingest(IngestMessage::local(
            concat!(
                "From: Links <links@example.test>\r\n",
                "To: reader@example.test\r\n",
                "Message-ID: <link-focus@example.test>\r\n",
                "Subject: Useful links\r\n",
                "MIME-Version: 1.0\r\n",
                "Content-Type: text/html; charset=utf-8\r\n\r\n",
                "<a href=\"https://first.example/path\">First</a>",
                "<a href=\"mailto:person@example.test\">Mail</a>",
                "<a href=\"https://second.example/next\">Second</a>\r\n"
            )
            .as_bytes(),
        ))
        .await
        .unwrap();

    let mut app = MailApp::open(backend).await.unwrap();
    app.dispatch(AppCommand::Cold).await.unwrap();
    app.dispatch(AppCommand::Open).await.unwrap();
    wait_for_reader_metadata(&mut app).await;
    app.current_thread
        .as_mut()
        .unwrap()
        .messages
        .last_mut()
        .unwrap()
        .findings
        .clear();

    app.dispatch(AppCommand::ReaderNextLink).await.unwrap();
    assert_eq!(app.reader_selected_link(), Some(0));
    app.dispatch(AppCommand::ReaderOpenLink).await.unwrap();
    assert_eq!(
        app.take_external_url_request().as_deref(),
        Some("https://first.example/path")
    );
    app.dispatch(AppCommand::ReaderNextLink).await.unwrap();
    assert_eq!(app.reader_selected_link(), Some(1));
    app.dispatch(AppCommand::ReaderOpenLink).await.unwrap();
    assert_eq!(
        app.take_external_url_request().as_deref(),
        Some("https://second.example/next")
    );
    app.dispatch(AppCommand::ReaderPreviousLink).await.unwrap();
    assert_eq!(app.reader_selected_link(), Some(0));

    let terminal_backend = TestBackend::new(120, 36);
    let mut terminal = Terminal::new(terminal_backend).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    assert!(terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .any(|cell| cell.fg == Color::Black && cell.bg == Color::Cyan));

    app.dispatch(AppCommand::RestrictedOpen).await.unwrap();
    assert_eq!(app.reader_selected_link(), None);
    app.dispatch(AppCommand::ReaderNextLink).await.unwrap();
    app.dispatch(AppCommand::ReaderOpenLink).await.unwrap();
    assert_eq!(app.reader_selected_link(), None);
    assert!(app.take_external_url_request().is_none());
}

#[tokio::test]
async fn accounts_menu_edits_syncs_and_confirms_destructive_removal() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    backend
        .accounts()
        .add_with_credential(
            NewAccount {
                name: "Personal".into(),
                kind: AccountKind::Imap,
                credential_ref: None,
                imap: Some(ImapSettings {
                    host: "127.0.0.1".into(),
                    port: 993,
                    username: "reader@example.test".into(),
                    security: ImapSecurity::ImplicitTls,
                }),
            },
            lizard_mail_backend::ImapCredential::Password(lizard_mail_backend::SecretValue::new(
                "password",
            )),
        )
        .await
        .unwrap();

    let mut app = MailApp::open(backend.clone()).await.unwrap();
    app.dispatch(AppCommand::Accounts).await.unwrap();
    assert_eq!(app.screen, Screen::Accounts);
    assert_eq!(app.accounts.len(), 1);

    app.dispatch(AppCommand::AccountEdit).await.unwrap();
    assert_eq!(app.screen, Screen::AccountEdit);
    assert_eq!(
        app.account_editor.as_ref().unwrap().secret_label(),
        "unchanged"
    );
    app.dispatch(AppCommand::Back).await.unwrap();

    app.dispatch(AppCommand::AccountDelete).await.unwrap();
    assert_eq!(app.screen, Screen::AccountDeleteConfirm);
    app.dispatch(AppCommand::AccountCancelDelete).await.unwrap();
    assert_eq!(app.screen, Screen::Accounts);
    assert_eq!(backend.accounts().list().await.unwrap().len(), 1);

    app.dispatch(AppCommand::AccountDelete).await.unwrap();
    app.dispatch(AppCommand::AccountConfirmDelete)
        .await
        .unwrap();
    assert_eq!(app.screen, Screen::AccountEdit);
    assert!(backend.accounts().list().await.unwrap().is_empty());
}

#[tokio::test]
async fn editing_a_saved_account_can_switch_protocol_without_overwriting_it_on_failure() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Personal".into(),
            kind: AccountKind::Imap,
            credential_ref: None,
            imap: Some(ImapSettings {
                host: "imap.example.test".into(),
                port: 993,
                username: "reader@example.test".into(),
                security: ImapSecurity::ImplicitTls,
            }),
        })
        .await
        .unwrap();
    let mut app = MailApp::open(backend.clone()).await.unwrap();
    app.dispatch(AppCommand::Accounts).await.unwrap();
    app.dispatch(AppCommand::AccountEdit).await.unwrap();
    app.dispatch(AppCommand::EditPreviousField).await.unwrap();
    assert_eq!(
        app.account_editor.as_ref().unwrap().selected_field,
        AccountField::Protocol
    );
    app.dispatch(AppCommand::EditToggleChoice).await.unwrap();
    let editor = app.account_editor.as_mut().unwrap();
    assert!(editor.jmap);
    assert_eq!(editor.secret_label(), "required");
    editor.jmap_url = "http://example.test/jmap".into();
    editor.selected_field = AccountField::Secret;
    app.dispatch(AppCommand::EditCharacter('x')).await.unwrap();
    app.dispatch(AppCommand::AccountSave).await.unwrap();
    assert_eq!(app.screen, Screen::AccountEdit);
    assert!(app.status.as_deref().unwrap().contains("HTTPS"));
    assert_eq!(backend.accounts().get(account.id).await.unwrap(), account);
    assert_eq!(backend.accounts().list().await.unwrap().len(), 1);
}

#[tokio::test]
async fn account_editor_configures_encrypted_smtp_for_replies() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = backend
        .accounts()
        .add_with_credential(
            NewAccount {
                name: "Personal".into(),
                kind: AccountKind::Imap,
                credential_ref: None,
                imap: Some(ImapSettings {
                    host: "127.0.0.1".into(),
                    port: 993,
                    username: "reader@example.test".into(),
                    security: ImapSecurity::ImplicitTls,
                }),
            },
            lizard_mail_backend::ImapCredential::Password(lizard_mail_backend::SecretValue::new(
                "password",
            )),
        )
        .await
        .unwrap();
    let mut app = MailApp::open(backend.clone()).await.unwrap();
    app.dispatch(AppCommand::Accounts).await.unwrap();
    app.dispatch(AppCommand::AccountEdit).await.unwrap();
    let editor = app.account_editor.as_mut().unwrap();
    editor.smtp_host = "smtp.example.test".into();
    editor.smtp_port = "587".into();
    editor.smtp_security = SmtpSecurity::StartTls;
    app.dispatch(AppCommand::AccountSave).await.unwrap();

    let smtp = backend.sending().smtp_account(account.id).await.unwrap();
    assert_eq!(smtp.settings.host, "smtp.example.test");
    assert_eq!(smtp.settings.port, 587);
    assert_eq!(smtp.settings.security, SmtpSecurity::StartTls);
    assert_eq!(smtp.settings.username, "reader@example.test");
    assert_eq!(smtp.credential_ref, account.credential_ref.unwrap());
}

#[tokio::test]
async fn contacts_list_edits_identity_addresses_and_obligation_policy() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    backend
        .accounts()
        .add(NewAccount {
            name: "Local".into(),
            kind: AccountKind::Local,
            credential_ref: None,
            imap: None,
        })
        .await
        .unwrap();
    let contact = backend
        .contacts()
        .add(NewContact {
            display_name: "Northwind".into(),
            addresses: vec![ContactAddress {
                address: "hello@northwind.example".into(),
                accepted_name: Some("Northwind".into()),
            }],
        })
        .await
        .unwrap();
    let mut app = MailApp::open(backend.clone()).await.unwrap();
    app.dispatch(AppCommand::Contacts).await.unwrap();
    app.dispatch(AppCommand::ContactEdit).await.unwrap();
    assert_eq!(app.screen, Screen::ContactEdit);
    let editor = app.contact_editor.as_mut().unwrap();
    editor.display_name = "Northwind Studio".into();
    editor.addresses = "hello@northwind.example, billing@northwind.example".into();
    app.dispatch(AppCommand::EditNextField).await.unwrap();
    app.dispatch(AppCommand::EditNextField).await.unwrap();
    app.dispatch(AppCommand::EditNextField).await.unwrap();
    app.dispatch(AppCommand::EditToggleChoice).await.unwrap();
    app.dispatch(AppCommand::ContactSave).await.unwrap();

    let saved = backend.contacts().get(contact.id).await.unwrap();
    assert_eq!(saved.display_name, "Northwind Studio");
    assert_eq!(saved.addresses.len(), 2);
    let relationship = backend.contacts().relationship(contact.id).await.unwrap();
    assert_eq!(relationship.warm_route, WarmRoute::Fyi);
    assert!(!relationship.may_create_obligations);
    assert_eq!(app.screen, Screen::Contacts);

    let terminal_backend = TestBackend::new(120, 28);
    let mut terminal = Terminal::new(terminal_backend).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let text = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(text.contains("Northwind Studio"));
    assert!(text.contains("FYI · does not create obligations"));
}

#[tokio::test]
async fn done_and_manual_routing_advance_without_leaving_the_source_inbox() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    backend
        .accounts()
        .add(NewAccount {
            name: "Local".into(),
            kind: AccountKind::Local,
            credential_ref: None,
            imap: None,
        })
        .await
        .unwrap();
    backend
        .contacts()
        .add(NewContact {
            display_name: "Northwind".into(),
            addresses: vec![ContactAddress {
                address: "hello@northwind.example".into(),
                accepted_name: Some("Northwind".into()),
            }],
        })
        .await
        .unwrap();
    for index in 0..3 {
        let mut message = IngestMessage::local(
            format!(
                "From: Northwind <hello@northwind.example>\r\nTo: reader@example.test\r\nMessage-ID: <workflow-{index}@example.test>\r\nSubject: Separate task {index}\r\n\r\nTask number {index}.\r\n"
            )
            .into_bytes(),
        );
        message.received_at = Some(1_700_000_000 + index);
        backend.ingest(message).await.unwrap();
    }

    let mut app = MailApp::open(backend.clone()).await.unwrap();
    assert_eq!(app.screen, Screen::Queue(WorkflowView::WarmAction));
    assert_eq!(app.threads.len(), 3);
    let original = app
        .threads
        .iter()
        .map(|thread| thread.id)
        .collect::<Vec<_>>();

    app.dispatch(AppCommand::MoveToAction).await.unwrap();
    assert_eq!(
        backend
            .threads()
            .work_state(original[0])
            .await
            .unwrap()
            .route_override,
        None,
        "moving Action mail to Action must be a no-op"
    );

    app.dispatch(AppCommand::Open).await.unwrap();
    wait_for_reader_metadata(&mut app).await;
    assert_eq!(app.current_thread.as_ref().unwrap().summary.id, original[0]);

    app.dispatch(AppCommand::MarkDone).await.unwrap();
    assert_eq!(app.screen, Screen::Reader);
    assert_eq!(app.previous_screen, Screen::Queue(WorkflowView::WarmAction));
    wait_for_reader_metadata(&mut app).await;
    assert_eq!(app.current_thread.as_ref().unwrap().summary.id, original[1]);
    assert_eq!(
        backend
            .threads()
            .work_state(original[0])
            .await
            .unwrap()
            .status,
        ThreadWorkStatus::Done
    );

    app.dispatch(AppCommand::MoveToFyi).await.unwrap();
    assert_eq!(app.screen, Screen::Reader);
    assert_eq!(app.previous_screen, Screen::Queue(WorkflowView::WarmAction));
    wait_for_reader_metadata(&mut app).await;
    assert_eq!(app.current_thread.as_ref().unwrap().summary.id, original[2]);
    assert_eq!(
        backend
            .threads()
            .work_state(original[1])
            .await
            .unwrap()
            .route_override,
        Some(WarmRoute::Fyi)
    );

    app.dispatch(AppCommand::MoveToFyi).await.unwrap();
    assert_eq!(app.screen, Screen::Queue(WorkflowView::WarmAction));
    assert_eq!(app.threads.len(), 1);
    assert_eq!(app.threads[0].id, original[0]);
    assert_eq!(app.threads[0].work_state.status, ThreadWorkStatus::Done);

    app.dispatch(AppCommand::WarmFyi).await.unwrap();
    assert_eq!(app.threads.len(), 2);
    let fyi_id = app.threads[0].id;
    app.dispatch(AppCommand::MoveToFyi).await.unwrap();
    assert_eq!(
        backend
            .threads()
            .work_state(fyi_id)
            .await
            .unwrap()
            .route_override,
        Some(WarmRoute::Fyi),
        "moving FYI mail to FYI must be a no-op"
    );
    app.dispatch(AppCommand::MoveToAction).await.unwrap();
    assert_eq!(app.screen, Screen::Queue(WorkflowView::WarmFyi));
    assert_eq!(app.threads.len(), 1);

    app.dispatch(AppCommand::WarmAction).await.unwrap();
    app.selected = app
        .threads
        .iter()
        .position(|thread| thread.id == original[0])
        .unwrap();
    assert_eq!(
        app.threads[app.selected].work_state.status,
        ThreadWorkStatus::Done
    );
    app.dispatch(AppCommand::Reopen).await.unwrap();
    assert_eq!(
        backend
            .threads()
            .work_state(original[0])
            .await
            .unwrap()
            .status,
        ThreadWorkStatus::Active
    );
}

#[tokio::test]
async fn cold_reader_keeps_identity_context_and_persistent_explanations() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    backend
        .ingest(IngestMessage::local(
            concat!(
                "From: Chase Support <support@chase.com.evil.wtf>\r\n",
                "Reply-To: payments@different.example\r\n",
                "To: reader@example.test\r\n",
                "Message-ID: <cold-identity@example.test>\r\n",
                "Date: Tue, 14 Nov 2023 22:13:20 +0000\r\n",
                "Subject: Account notice\r\n\r\n",
                "Do not trust this message.\r\n"
            )
            .as_bytes(),
        ))
        .await
        .unwrap();

    let mut app = MailApp::open(backend).await.unwrap();
    app.dispatch(AppCommand::Cold).await.unwrap();
    app.dispatch(AppCommand::Open).await.unwrap();
    assert_eq!(app.screen, Screen::Reader);
    assert!(app.current_thread.is_none());
    assert_eq!(app.reader_load_status(), Some("Opening conversation…"));
    wait_for_reader_metadata(&mut app).await;
    assert!(app.reader_is_blocked());
    app.dispatch(AppCommand::ReaderNextLink).await.unwrap();
    app.dispatch(AppCommand::ReaderOpenLink).await.unwrap();
    assert_eq!(app.reader_selected_link(), None);
    assert!(app.take_external_url_request().is_none());

    let compact_backend = TestBackend::new(100, 12);
    let mut compact_terminal = Terminal::new(compact_backend).unwrap();
    compact_terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let compact_text = compact_terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(compact_text.contains("O] Read restricted"));
    assert!(compact_text.contains("Choose how to continue"));

    app.dispatch(AppCommand::RestrictedOpen).await.unwrap();

    let backend = TestBackend::new(120, 40);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let text = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();

    assert!(text.contains("COLD / CONVERSATION"));
    assert!(text.contains("support@chase.com.evil.wtf"));
    assert!(text.contains("controlled by evil.wtf, not chase.com"));
    assert!(text.contains("Visible From: support@chase.com.evil.wtf"));
    assert!(text.contains("Replies go to: payments@different.example"));
    assert!(text.contains("Received:"));
    assert!(text.contains("Message claims sent:"));
    assert!(text.contains("RESTRICTED VIEW"));
    assert!(text.contains('╱'));
    let caution_cells = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .filter(|cell| {
            matches!(
                (cell.fg, cell.bg),
                (Color::Black, Color::Yellow) | (Color::Yellow, Color::Black)
            )
        })
        .count();
    assert!(
        caution_cells >= 120,
        "restricted mode should have a conspicuous yellow/black perimeter"
    );
}

#[tokio::test]
async fn first_account_opens_address_first_contact_onboarding() {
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
    let mut message = IngestMessage::local(
        b"From: Friendly Name <friend@example.test>\r\nTo: reader@example.test\r\nMessage-ID: <friend-one@example.test>\r\nSubject: Hello\r\n\r\nHello.\r\n"
            .to_vec(),
    );
    message.received_at = Some(Utc::now().timestamp());
    message.remote = Some(RemoteMessageIdentity {
        account_id: account.id,
        folder_id: folder.id,
        uid_validity: 1,
        uid: 1,
        mod_sequence: None,
        flags: Vec::new(),
    });
    backend.ingest(message).await.unwrap();

    let mut app = MailApp::open(backend).await.unwrap();
    assert_eq!(app.screen, Screen::Onboarding);
    assert_eq!(app.suggestions.len(), 1);

    let backend = TestBackend::new(120, 28);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let text = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(text.contains("friend@example.test claims to be Friendly Name"));

    app.dispatch(AppCommand::OnboardingAccept).await.unwrap();
    assert_eq!(app.screen, Screen::OnboardingReview);
    app.dispatch(AppCommand::OnboardingFinish).await.unwrap();
    assert_eq!(app.screen, Screen::Queue(WorkflowView::WarmAction));
    assert_eq!(app.threads.len(), 1);
}

#[tokio::test]
async fn similar_fyi_rule_requires_a_visible_preview_before_moving_mail() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    backend
        .accounts()
        .add(NewAccount {
            name: "Local".into(),
            kind: AccountKind::Local,
            credential_ref: None,
            imap: None,
        })
        .await
        .unwrap();
    backend
        .contacts()
        .add(NewContact {
            display_name: "Northwind News".into(),
            addresses: vec![ContactAddress {
                address: "news@northwind.example".into(),
                accepted_name: Some("Northwind News".into()),
            }],
        })
        .await
        .unwrap();
    let seed = backend
        .ingest(IngestMessage::local(
            b"From: Northwind News <news@northwind.example>\r\nTo: reader@example.test\r\nMessage-ID: <news-one@example.test>\r\nSubject: January blue widget offers\r\n\r\nWeekly product newsletter. Save twenty percent on blue widgets. Browse featured products and seasonal offers.\r\n"
                .to_vec(),
        ))
        .await
        .unwrap();
    backend
        .ingest(IngestMessage::local(
            b"From: Northwind News <news@northwind.example>\r\nTo: reader@example.test\r\nMessage-ID: <news-two@example.test>\r\nSubject: January blue widget offers\r\n\r\nWeekly product newsletter. Save twenty percent on blue widgets. Browse featured products and seasonal offers.\r\n"
                .to_vec(),
        ))
        .await
        .unwrap();
    let seed_thread = backend
        .messages()
        .get(seed)
        .await
        .unwrap()
        .summary
        .thread_id;
    let mut app = MailApp::open(backend.clone()).await.unwrap();
    assert_eq!(app.screen, Screen::Queue(WorkflowView::WarmAction));

    app.dispatch(AppCommand::PreviewSimilarFyi).await.unwrap();
    assert_eq!(app.screen, Screen::SimilarityPreview);
    assert!(app
        .similarity_preview
        .as_ref()
        .is_some_and(|preview| preview.matches.len() >= 2));
    assert_eq!(
        backend
            .threads()
            .work_state(seed_thread)
            .await
            .unwrap()
            .route_override,
        None,
        "opening the preview must not move mail"
    );

    let terminal_backend = TestBackend::new(120, 34);
    let mut terminal = Terminal::new(terminal_backend).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let text = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(text.contains("Confirm sender-scoped similar-mail rule"));
    assert!(text.contains("January blue widget offers"));
    assert!(text.contains("Weekly product newsletter"));

    app.dispatch(AppCommand::SimilarityConfirm).await.unwrap();
    assert_eq!(app.screen, Screen::Queue(WorkflowView::WarmFyi));
    assert_eq!(backend.similarity_rules().list().await.unwrap().len(), 1);
    assert_eq!(
        backend
            .threads()
            .work_state(seed_thread)
            .await
            .unwrap()
            .route_override,
        Some(WarmRoute::Fyi)
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn html_worker_failure_uses_safe_plain_text_in_the_reader() {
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
    let mut message = IngestMessage::local(
        b"From: Friendly Name <friend@example.test>\r\nTo: reader@example.test\r\nMessage-ID: <html-one@example.test>\r\nSubject: HTML mail\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=part\r\n\r\n--part\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSAFE PLAIN FALLBACK\r\n--part\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<h1>UNTRUSTED HTML VIEW</h1>\r\n--part--\r\n"
            .to_vec(),
    );
    message.received_at = Some(Utc::now().timestamp());
    message.remote = Some(RemoteMessageIdentity {
        account_id: account.id,
        folder_id: folder.id,
        uid_validity: 1,
        uid: 1,
        mod_sequence: None,
        flags: Vec::new(),
    });
    backend.ingest(message).await.unwrap();

    let mut app = MailApp::open(backend).await.unwrap();
    app.dispatch(AppCommand::OnboardingAccept).await.unwrap();
    app.dispatch(AppCommand::OnboardingFinish).await.unwrap();
    app.dispatch(AppCommand::Open).await.unwrap();
    assert_eq!(app.screen, Screen::Reader);
    wait_for_reader_metadata(&mut app).await;
    if app.reader_is_blocked() {
        app.dispatch(AppCommand::RestrictedOpen).await.unwrap();
    }
    app.set_html_renderer(IsolatedHtmlRenderer::new(
        Limits::default(),
        HtmlRenderIsolationConfig {
            worker_path: PathBuf::from("/bin/false"),
            wall_timeout: Duration::from_secs(1),
        },
    ));
    app.prepare_reader_html(118).await;
    assert!(app.reader_html().is_none());
    assert!(app.reader_html_error().is_none());
    tokio::time::timeout(Duration::from_secs(2), async {
        while app.reader_html_error().is_none() {
            app.prepare_reader_html(118).await;
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("HTML worker failure should be collected in the background");

    let backend = TestBackend::new(120, 28);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let text = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(text.contains("safe plain-text fallback"));
    assert!(text.contains("SAFE PLAIN FALLBACK"));
    assert!(!text.contains("UNTRUSTED HTML VIEW"));
}

#[tokio::test]
async fn automatic_sync_ignores_local_only_profiles() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = backend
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
    app.enable_auto_sync();
    app.poll_background_tasks().await.unwrap();
    assert!(app.queued_sync_accounts().is_empty());
    assert!(!app.account_syncing(account.id));
}

#[tokio::test]
async fn folder_screen_supports_navigation_binding_rename_and_exact_delete_confirmation() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let folder = backend
        .folders()
        .add(NewFolder {
            account_id: None,
            name: "Receipts and statements".into(),
            kind: FolderKind::Local,
            remote_name: None,
        })
        .await
        .unwrap();
    let message_id = backend
        .ingest(IngestMessage::local(
            b"From: billing@example.test\r\nTo: reader@example.test\r\nMessage-ID: <folder-test@example.test>\r\nSubject: November receipt\r\n\r\nPaid.\r\n"
                .to_vec(),
        ))
        .await
        .unwrap();
    backend
        .messages()
        .add_to_local_folder(message_id, folder.id)
        .await
        .unwrap();

    let mut app = MailApp::open(backend.clone()).await.unwrap();
    app.dispatch(AppCommand::Folders).await.unwrap();
    assert_eq!(app.screen, Screen::Folders);
    assert_eq!(app.folders[app.selected].id, folder.id);

    app.dispatch(AppCommand::FolderBeginBind).await.unwrap();
    assert_eq!(app.screen, Screen::FolderBind);
    app.dispatch(AppCommand::FolderBind(0)).await.unwrap();
    assert_eq!(app.folder_shortcuts.get(&0), Some(&folder.id));

    app.dispatch(AppCommand::Open).await.unwrap();
    assert_eq!(app.screen, Screen::FolderMessages);
    assert_eq!(app.folder_messages.len(), 1);
    app.dispatch(AppCommand::Open).await.unwrap();
    assert_eq!(app.screen, Screen::Reader);
    wait_for_reader_metadata(&mut app).await;
    app.dispatch(AppCommand::Back).await.unwrap();
    assert_eq!(app.screen, Screen::FolderMessages);
    app.dispatch(AppCommand::Back).await.unwrap();
    assert_eq!(app.screen, Screen::Folders);

    app.dispatch(AppCommand::FolderRename).await.unwrap();
    app.folder_editor.as_mut().unwrap().name = "Receipts".into();
    app.dispatch(AppCommand::FolderSave).await.unwrap();
    assert_eq!(
        backend.folders().get(folder.id).await.unwrap().name,
        "Receipts"
    );

    app.dispatch(AppCommand::FolderDelete).await.unwrap();
    app.folder_delete_editor.as_mut().unwrap().typed_name = "receipts".into();
    app.dispatch(AppCommand::FolderConfirmDelete).await.unwrap();
    assert_eq!(app.screen, Screen::FolderDeleteConfirm);
    assert!(backend.folders().get(folder.id).await.is_ok());
    app.folder_delete_editor.as_mut().unwrap().typed_name = "Receipts".into();
    app.dispatch(AppCommand::FolderConfirmDelete).await.unwrap();
    assert_eq!(app.screen, Screen::Folders);
    assert!(backend.folders().get(folder.id).await.is_err());
    assert!(!app.folder_shortcuts.values().any(|id| *id == folder.id));
}
