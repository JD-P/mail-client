use lizard_mail_backend::{
    attachment_export_decision, AccountKind, AttachmentExportBlock, AttachmentExportDecision,
    Backend, BackendConfig, ContactAddress, FilterAction, FilterCondition, FolderKind,
    ImapSecurity, ImapSettings, InboxClass, IngestMessage, NewAccount, NewContact,
    NewContactRelationship, NewFilterRule, NewFolder, RemoteContentPolicy, RemoteMessageIdentity,
    UserClassification,
};

struct RemoteFixture {
    backend: Backend,
    account: lizard_mail_backend::Account,
    folder: lizard_mail_backend::Folder,
    next_uid: u32,
}

impl RemoteFixture {
    async fn open(profile: &std::path::Path) -> Self {
        let backend = Backend::open(BackendConfig::new(profile)).await.unwrap();
        let account = backend
            .accounts()
            .add(NewAccount {
                name: "Identity composition fixture".into(),
                kind: AccountKind::Imap,
                credential_ref: Some("test-only:identity-composition".into()),
                imap: Some(ImapSettings {
                    host: "mail.example.test".into(),
                    port: 993,
                    username: "reader@example.test".into(),
                    security: ImapSecurity::ImplicitTls,
                }),
            })
            .await
            .unwrap();
        let account = backend
            .accounts()
            .set_trusted_authserv_ids(account.id, vec!["mx.provider.example".into()])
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
        Self {
            backend,
            account,
            folder,
            next_uid: 1,
        }
    }

    async fn ingest(&mut self, raw: Vec<u8>) -> lizard_mail_backend::Message {
        let uid = self.next_uid;
        self.next_uid += 1;
        let id = self
            .backend
            .messages()
            .ingest(IngestMessage {
                raw,
                remote: Some(RemoteMessageIdentity {
                    account_id: self.account.id,
                    folder_id: self.folder.id,
                    uid_validity: 1,
                    uid,
                    mod_sequence: None,
                    flags: Vec::new(),
                }),
                received_at: Some(1_795_000_000 + i64::from(uid)),
                user_classification: Some(UserClassification::NotSpam),
            })
            .await
            .unwrap();
        self.backend.messages().get(id).await.unwrap()
    }
}

fn provider_unsigned_message(
    message_id: &str,
    from: &str,
    authentication_results: &str,
) -> Vec<u8> {
    format!(
        concat!(
            "From: Claimed Sender <{}>\r\n",
            "To: Reader <reader@example.test>\r\n",
            "Date: Mon, 16 Nov 2026 10:01:00 +0000\r\n",
            "Message-ID: <{}>\r\n",
            "Subject: Identity composition\r\n",
            "Authentication-Results: mx.provider.example; {}\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=outer\r\n",
            "\r\n",
            "--outer\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "\r\n",
            "<p><a href=\"https://example.test/action\">Act</a>",
            "<img src=\"https://example.test/pixel.png\"></p>\r\n",
            "--outer\r\n",
            "Content-Type: application/pdf\r\n",
            "Content-Disposition: attachment; filename=notice.pdf\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "JVBERi0xLjQK\r\n",
            "--outer--\r\n",
        ),
        from, message_id, authentication_results,
    )
    .into_bytes()
}

fn has_finding(message: &lizard_mail_backend::Message, code: &str) -> bool {
    message.findings.iter().any(|finding| finding.code == code)
}

fn simple_message(message_id: &str, headers: &str) -> Vec<u8> {
    format!(
        "{headers}To: Reader <reader@example.test>\r\nMessage-ID: <{message_id}>\r\nSubject: Identity mutation\r\n\r\nBody\r\n"
    )
    .into_bytes()
}

#[tokio::test]
async fn identity_header_mutation_matrix_keeps_trust_on_the_unambiguous_from_mailbox() {
    let profile = tempfile::tempdir().unwrap();
    let mut fixture = RemoteFixture::open(profile.path()).await;
    fixture
        .backend
        .contacts()
        .add(NewContact {
            display_name: "Known Person".into(),
            addresses: vec![
                ContactAddress {
                    address: "known@example.com".into(),
                    accepted_name: Some("Known Person".into()),
                },
                ContactAddress {
                    address: "known+explicit@example.com".into(),
                    accepted_name: None,
                },
            ],
        })
        .await
        .unwrap();
    fixture
        .backend
        .contacts()
        .add(NewContact {
            display_name: "IDN Contact".into(),
            addresses: vec![ContactAddress {
                address: "alice@xn--bcher-kva.example".into(),
                accepted_name: None,
            }],
        })
        .await
        .unwrap();

    let exact = fixture
        .ingest(simple_message(
            "exact@example.com",
            "From: Known Person <known@example.com>\r\n",
        ))
        .await;
    assert_eq!(exact.summary.inbox_class, InboxClass::Warm);

    let encoded = fixture
        .ingest(simple_message(
            "encoded@example.com",
            "From: =?UTF-8?Q?Known_=E2=99=A5?= <known@example.com>\r\n",
        ))
        .await;
    assert_eq!(encoded.summary.inbox_class, InboxClass::Warm);
    assert_eq!(encoded.summary.from_name.as_deref(), Some("Known ♥"));

    let alias = fixture
        .ingest(simple_message(
            "alias@example.com",
            "From: Known Person <known+explicit@example.com>\r\n",
        ))
        .await;
    assert_eq!(alias.summary.inbox_class, InboxClass::Warm);

    let sender = fixture
        .ingest(simple_message(
            "sender-mismatch@example.com",
            concat!(
                "From: Known Person <known@example.com>\r\n",
                "Sender: operator@outside.example\r\n"
            ),
        ))
        .await;
    assert_eq!(sender.summary.inbox_class, InboxClass::Warm);
    assert!(has_finding(&sender, "sender_from_mismatch"));

    let reply_to = fixture
        .ingest(simple_message(
            "reply-mismatch@example.com",
            concat!(
                "From: Known Person <known@example.com>\r\n",
                "Reply-To: operator@outside.example\r\n"
            ),
        ))
        .await;
    assert_eq!(reply_to.summary.inbox_class, InboxClass::Warm);
    assert!(has_finding(&reply_to, "reply_to_mismatch"));

    for (message_id, headers) in [
        (
            "duplicate-from@example.com",
            "From: Known Person <known@example.com>\r\nFrom: Attacker <attacker@outside.example>\r\n",
        ),
        (
            "multiple-from@example.com",
            "From: Known Person <known@example.com>, Attacker <attacker@outside.example>\r\n",
        ),
        (
            "group-from@example.com",
            "From: Team: known@example.com;\r\n",
        ),
    ] {
        let message = fixture
            .ingest(simple_message(message_id, headers))
            .await;
        assert_eq!(message.summary.inbox_class, InboxClass::Cold, "{message_id}");
        assert!(has_finding(&message, "ambiguous_sender_header"));
    }

    let idn_spelling = fixture
        .ingest(simple_message(
            "idn-spelling@example.com",
            "From: Alice <alice@bücher.example>\r\n",
        ))
        .await;
    assert_eq!(idn_spelling.summary.inbox_class, InboxClass::Cold);

    let list_known = fixture
        .ingest(simple_message(
            "list-known@example.com",
            "From: Known Person <known@example.com>\r\nList-Id: Project <project.example>\r\n",
        ))
        .await;
    assert_eq!(list_known.summary.inbox_class, InboxClass::Warm);
    let list_unknown = fixture
        .ingest(simple_message(
            "list-unknown@example.com",
            "From: Unknown <unknown@outside.example>\r\nList-Id: Project <project.example>\r\n",
        ))
        .await;
    assert_eq!(list_unknown.summary.inbox_class, InboxClass::Cold);

    for (message_id, headers) in [
        (
            "untrusted-ar@example.com",
            concat!(
                "From: notices@example.com\r\n",
                "Authentication-Results: attacker.invalid; dmarc=pass header.from=example.com; spf=pass smtp.mailfrom=example.com\r\n"
            ),
        ),
        (
            "arc-only@example.com",
            concat!(
                "From: notices@example.com\r\n",
                "ARC-Authentication-Results: i=1; mx.provider.example; dmarc=pass header.from=example.com; spf=pass smtp.mailfrom=example.com\r\n"
            ),
        ),
        (
            "duplicate-trusted-ar@example.com",
            concat!(
                "From: notices@example.com\r\n",
                "Authentication-Results: mx.provider.example; dmarc=fail header.from=example.com\r\n",
                "Authentication-Results: mx.provider.example; dmarc=pass header.from=example.com; spf=pass smtp.mailfrom=example.com\r\n"
            ),
        ),
    ] {
        let message = fixture
            .ingest(simple_message(message_id, headers))
            .await;
        assert!(has_finding(&message, "missing_aligned_dkim"), "{message_id}");
        assert!(!has_finding(
            &message,
            "unsigned_dkim_provider_verified"
        ));
    }
}

#[tokio::test]
async fn local_part_case_variants_never_inherit_contact_privileges() {
    let profile = tempfile::tempdir().unwrap();
    let mut fixture = RemoteFixture::open(profile.path()).await;
    fixture
        .backend
        .contacts()
        .add_with_relationship(
            NewContact {
                display_name: "Trusted Administrator".into(),
                addresses: vec![ContactAddress {
                    address: "Admin@case.test".into(),
                    accepted_name: None,
                }],
            },
            NewContactRelationship {
                remote_content: RemoteContentPolicy::Allow,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let message = fixture
        .ingest(provider_unsigned_message(
            "case-variant@case.test",
            "admin@case.test",
            concat!(
                "dmarc=pass header.from=case.test; ",
                "spf=pass smtp.mailfrom=return@case.test"
            ),
        ))
        .await;

    assert_eq!(message.summary.inbox_class, InboxClass::Cold);
    assert_eq!(
        fixture
            .backend
            .remote_image_preference(message.summary.id)
            .await
            .unwrap()
            .policy,
        RemoteContentPolicy::Ask,
    );
    assert_eq!(message.attachments.len(), 1);
    assert_eq!(
        attachment_export_decision(&message, &message.attachments[0], false, false),
        AttachmentExportDecision::Block(AttachmentExportBlock::SenderNeedsTrust),
    );
}

#[tokio::test]
async fn domain_case_variants_still_resolve_to_the_same_contact() {
    let profile = tempfile::tempdir().unwrap();
    let mut fixture = RemoteFixture::open(profile.path()).await;
    fixture
        .backend
        .contacts()
        .add(NewContact {
            display_name: "Trusted Administrator".into(),
            addresses: vec![ContactAddress {
                address: "Admin@Example.COM".into(),
                accepted_name: None,
            }],
        })
        .await
        .unwrap();

    let message = fixture
        .ingest(provider_unsigned_message(
            "domain-case@example.com",
            "Admin@eXaMpLe.CoM",
            concat!(
                "dmarc=pass header.from=example.com; ",
                "spf=pass smtp.mailfrom=return@example.com"
            ),
        ))
        .await;
    assert_eq!(message.summary.inbox_class, InboxClass::Warm);
}

#[tokio::test]
async fn sender_address_filters_preserve_local_part_case() {
    let profile = tempfile::tempdir().unwrap();
    let mut fixture = RemoteFixture::open(profile.path()).await;
    fixture
        .ingest(simple_message(
            "filter-local-case@example.com",
            "From: Lower <admin@case.test>\r\n",
        ))
        .await;
    fixture
        .ingest(simple_message(
            "filter-domain-case@example.com",
            "From: Exact <Admin@CASE.TEST>\r\n",
        ))
        .await;
    let preview = fixture
        .backend
        .filter_rules()
        .preview(&NewFilterRule {
            name: "Exact mailbox identity".into(),
            priority: 1,
            enabled: true,
            conditions: vec![FilterCondition::SenderAddressEquals {
                value: "Admin@case.test".into(),
            }],
            actions: vec![FilterAction::Stop],
        })
        .await
        .unwrap();
    assert_eq!(preview.matching_messages, 1);
}

#[tokio::test]
async fn provider_dmarc_evidence_must_bind_unambiguously_to_the_visible_from_domain() {
    let profile = tempfile::tempdir().unwrap();
    let mut fixture = RemoteFixture::open(profile.path()).await;
    let cases = [
        (
            "different-header-from@example.com",
            concat!(
                "dmarc=pass header.from=other.example; ",
                "spf=pass smtp.mailfrom=return@example.com"
            ),
        ),
        (
            "missing-header-from@example.com",
            concat!("dmarc=pass; ", "spf=pass smtp.mailfrom=return@example.com"),
        ),
        (
            "contradictory-dmarc@example.com",
            concat!(
                "dmarc=pass header.from=example.com; ",
                "dmarc=fail header.from=example.com; ",
                "spf=pass smtp.mailfrom=return@example.com"
            ),
        ),
        (
            "contradictory-spf@example.com",
            concat!(
                "dmarc=pass header.from=example.com; ",
                "spf=pass smtp.mailfrom=return@example.com; ",
                "spf=fail smtp.mailfrom=return@example.com"
            ),
        ),
    ];

    for (message_id, evidence) in cases {
        let message = fixture
            .ingest(provider_unsigned_message(
                message_id,
                "notices@example.com",
                evidence,
            ))
            .await;
        assert!(
            has_finding(&message, "missing_aligned_dkim"),
            "{message_id} incorrectly suppressed the authentication interstitial"
        );
        assert!(
            !has_finding(&message, "unsigned_dkim_provider_verified"),
            "{message_id} incorrectly gained provider-verified status"
        );
    }

    let valid = fixture
        .ingest(provider_unsigned_message(
            "valid-provider-evidence@example.com",
            "notices@example.com",
            concat!(
                "dmarc=pass header.from=example.com; ",
                "spf=pass smtp.mailfrom=return@example.com"
            ),
        ))
        .await;
    assert!(has_finding(&valid, "unsigned_dkim_provider_verified"));
    assert!(!has_finding(&valid, "missing_aligned_dkim"));
    assert!(!valid.dkim_blocks_opening());
    assert_eq!(valid.summary.inbox_class, InboxClass::Cold);
    assert_eq!(valid.links.len(), 1);
    assert_eq!(
        valid
            .findings
            .iter()
            .filter(|finding| finding.target_kind == lizard_mail_backend::FindingTargetKind::Link)
            .count(),
        0
    );
    assert_eq!(
        fixture
            .backend
            .remote_image_preference(valid.summary.id)
            .await
            .unwrap()
            .policy,
        RemoteContentPolicy::Ask
    );
    assert_eq!(
        attachment_export_decision(&valid, &valid.attachments[0], false, false),
        AttachmentExportDecision::Block(AttachmentExportBlock::SenderNeedsTrust)
    );
}
