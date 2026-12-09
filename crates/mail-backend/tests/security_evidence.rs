use base64::Engine;
use lizard_mail_backend::{
    security_explanations::finding_summary, ArchiveInspectionState, ArchiveIsolationConfig,
    ArchiveLimits, Backend, BackendConfig, ContactAddress, FindingSeverity, IngestMessage,
    NewContact,
};
use std::collections::BTreeSet;
use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;
use zip::write::SimpleFileOptions;

fn archive_isolation() -> ArchiveIsolationConfig {
    ArchiveIsolationConfig {
        worker_path: PathBuf::from(env!("CARGO_BIN_EXE_lizard-mail-archive-worker")),
        wall_timeout: Duration::from_secs(10),
    }
}

fn archive_sandbox_available() -> bool {
    Command::new(env!("CARGO_BIN_EXE_lizard-mail-archive-worker"))
        .arg("--sandbox-self-test")
        .output()
        .is_ok_and(|output| output.status.success())
}

fn message(
    from: &str,
    subject: &str,
    extra_headers: &str,
    content_type: &str,
    body: &str,
) -> Vec<u8> {
    format!(
        concat!(
            "From: {from}\r\n",
            "To: Reader <reader@example.test>\r\n",
            "Date: Mon, 16 Nov 2026 12:00:00 +0000\r\n",
            "Message-ID: <{message_id}@fixture.test>\r\n",
            "Subject: {subject}\r\n",
            "{extra_headers}",
            "MIME-Version: 1.0\r\n",
            "Content-Type: {content_type}\r\n",
            "\r\n",
            "{body}\r\n"
        ),
        from = from,
        message_id = uuid::Uuid::new_v4(),
        subject = subject,
        extra_headers = extra_headers,
        content_type = content_type,
        body = body,
    )
    .into_bytes()
}

fn codes(message: &lizard_mail_backend::Message) -> BTreeSet<&str> {
    message
        .findings
        .iter()
        .map(|finding| finding.code.as_str())
        .collect()
}

fn assert_codes(message: &lizard_mail_backend::Message, expected: &[&str]) {
    let actual = codes(message);
    for expected in expected {
        assert!(
            actual.contains(expected),
            "missing {expected:?}; actual findings were {actual:?}"
        );
    }
}

fn zip(entries: &[(&str, &[u8])], method: zip::CompressionMethod) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(method);
    for (name, bytes) in entries {
        writer.start_file(*name, options).unwrap();
        writer.write_all(bytes).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn attachment_part(boundary: &str, name: &str, media_type: &str, bytes: &[u8]) -> String {
    format!(
        concat!(
            "--{boundary}\r\n",
            "Content-Type: {media_type}; name=\"{name}\"\r\n",
            "Content-Disposition: attachment; filename=\"{name}\"\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "{encoded}\r\n"
        ),
        boundary = boundary,
        media_type = media_type,
        name = name,
        encoded = base64::engine::general_purpose::STANDARD.encode(bytes),
    )
}

#[tokio::test]
async fn native_identity_evidence_uses_contacts_and_separates_sender_fields() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    backend
        .contacts()
        .add(NewContact {
            display_name: "Frank".into(),
            addresses: vec![ContactAddress {
                address: "frank@example.test".into(),
                accepted_name: Some("Franklin".into()),
            }],
        })
        .await
        .unwrap();

    let known_id = backend
        .messages()
        .ingest(IngestMessage::local(message(
            "Chase Bank <frank@example.test>",
            "Account notice",
            concat!(
                "Sender: dispatcher@third-party.example\r\n",
                "Reply-To: Payments <payments@unrelated.example>\r\n"
            ),
            "text/plain; charset=utf-8",
            "Please read this notice.",
        )))
        .await
        .unwrap();
    let known = backend.messages().get(known_id).await.unwrap();
    assert_eq!(
        known.sender_addresses,
        vec!["dispatcher@third-party.example"]
    );
    assert_codes(
        &known,
        &[
            "warm_sender_name_mismatch",
            "sender_from_mismatch",
            "reply_to_mismatch",
        ],
    );

    let cold_id = backend
        .messages()
        .ingest(IngestMessage::local(message(
            "Frank <stranger@unrelated.example>",
            "Hello",
            "",
            "text/plain; charset=utf-8",
            "Hello from Frank.",
        )))
        .await
        .unwrap();
    assert_codes(
        &backend.messages().get(cold_id).await.unwrap(),
        &["cold_contact_name_collision"],
    );

    let root_id = backend
        .messages()
        .ingest(IngestMessage::local(
            concat!(
                "From: Frank <frank@example.test>\r\n",
                "To: Reader <reader@example.test>\r\n",
                "Date: Mon, 16 Nov 2026 12:01:00 +0000\r\n",
                "Message-ID: <established-thread@example.test>\r\n",
                "Subject: Private conversation\r\n\r\n",
                "The established message.\r\n"
            )
            .as_bytes(),
        ))
        .await
        .unwrap();
    assert!(backend.messages().get(root_id).await.is_ok());
    let injection_id = backend
        .messages()
        .ingest(IngestMessage::local(message(
            "Attacker <attacker@unrelated.example>",
            "Re: Private conversation",
            concat!(
                "In-Reply-To: <established-thread@example.test>\r\n",
                "References: <established-thread@example.test>\r\n"
            ),
            "text/plain; charset=utf-8",
            "I claim to belong in the trusted conversation.",
        )))
        .await
        .unwrap();
    assert_codes(
        &backend.messages().get(injection_id).await.unwrap(),
        &["conversation_injection"],
    );

    let builtin = backend
        .heuristics()
        .list()
        .await
        .unwrap()
        .into_iter()
        .find(|heuristic| heuristic.source == "native:security-evidence")
        .unwrap();
    assert!(builtin.enabled);
    assert!(backend.heuristics().remove(builtin.id).await.is_err());
}

#[tokio::test]
async fn warm_name_evidence_uses_claim_history_and_keeps_the_contact_label_independent() {
    const MISMATCH: &str = "warm_sender_name_mismatch";
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let address = ContactAddress {
        address: "notices@registrar.example".into(),
        accepted_name: None,
    };
    let contact = backend
        .contacts()
        .add(NewContact {
            display_name: "Domains".into(),
            addresses: vec![address.clone()],
        })
        .await
        .unwrap();
    let ingest = |name, day: i64| {
        let mut request = IngestMessage::local(message(
            &format!("{name} <notices@registrar.example>"),
            "Account notice",
            "",
            "text/plain",
            "A note from your registrar.",
        ));
        request.received_at = Some(1_780_000_000 + day * 86_400);
        let backend = &backend;
        async move {
            let id = backend.messages().ingest(request).await.unwrap();
            backend.messages().get(id).await.unwrap()
        }
    };

    assert!(!codes(&ingest("Registrar Alerts", 0).await).contains(MISMATCH));
    backend
        .contacts()
        .update(
            contact.id,
            NewContact {
                display_name: "Domain renewals".into(),
                addresses: vec![address],
            },
        )
        .await
        .unwrap();
    assert!(!codes(&ingest("REGISTRAR ALERTS", 1).await).contains(MISMATCH));

    let recent = ingest("Support Desk", 3).await;
    let finding = recent
        .findings
        .iter()
        .find(|finding| finding.code == MISMATCH)
        .unwrap();
    assert_eq!(finding.evidence["comparison"], "previous_30_days");
    assert_eq!(finding.evidence["previous_name"], "REGISTRAR ALERTS");
    assert!(finding_summary(finding).contains("30 days before this message"));
    assert!(!codes(&ingest("Registrar Alerts", 4).await).contains(MISMATCH));

    let sparse = ingest("Registration Help", 40).await;
    let finding = sparse
        .findings
        .iter()
        .find(|finding| finding.code == MISMATCH)
        .unwrap();
    assert_eq!(finding.evidence["comparison"], "last_ten_messages");
    assert!(finding_summary(finding).contains("last 10 messages"));
    let mut stable = sparse;
    for day in 41..=50 {
        stable = ingest("Registration Help", day).await;
    }
    assert!(!codes(&stable).contains(MISMATCH));

    let mut repeated = ingest("Registrar Billing", 51).await;
    for day in 52..=61 {
        repeated = ingest("Registrar Billing", day).await;
    }
    let finding = repeated
        .findings
        .iter()
        .find(|finding| finding.code == MISMATCH)
        .unwrap();
    assert_eq!(finding.evidence["comparison"], "previous_30_days");
    assert_eq!(finding.evidence["previous_name"], "Registration Help");
}

#[tokio::test]
async fn sender_identity_rejects_ambiguous_from_and_embedded_popular_domains() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();

    let ambiguous_id = backend
        .messages()
        .ingest(IngestMessage::local(message(
            "Friend <friend@example.test>, Attacker <attacker@evil.test>",
            "Two authors",
            "Reply-To: chase.com@evil.test\r\n",
            "text/plain; charset=utf-8",
            "A parser must not silently choose the first identity.",
        )))
        .await
        .unwrap();
    let ambiguous = backend.messages().get(ambiguous_id).await.unwrap();
    assert_eq!(ambiguous.summary.from_address, None);
    assert_eq!(ambiguous.summary.from_name, None);
    assert_eq!(
        ambiguous.summary.inbox_class,
        lizard_mail_backend::InboxClass::Cold
    );
    assert_codes(&ambiguous, &["ambiguous_sender_header"]);

    let embedded_id = backend
        .messages()
        .ingest(IngestMessage::local(message(
            "Chase Support <support@chase.com.evil.wtf>",
            "Security notice",
            "Reply-To: billing@zendesk.com.company\r\n",
            "text/html; charset=utf-8",
            "The actual registrable domain is evil.wtf. <a href=\"https://chase.com.evil.wtf/login\">Review</a>",
        )))
        .await
        .unwrap();
    let embedded = backend.messages().get(embedded_id).await.unwrap();
    assert_codes(
        &embedded,
        &[
            "embedded_popular_sender_domain",
            "embedded_popular_reply_domain",
            "embedded_popular_link_domain",
        ],
    );
    let finding = embedded
        .findings
        .iter()
        .find(|finding| finding.code == "embedded_popular_sender_domain")
        .unwrap();
    assert_eq!(finding.evidence["embedded_popular_domain"], "chase.com");
    assert_eq!(finding.evidence["actual_registrable_domain"], "evil.wtf");

    let ordinary_subdomain_id = backend
        .messages()
        .ingest(IngestMessage::local(message(
            "Zendesk <notices@company.zendesk.com>",
            "Ordinary service subdomain",
            "",
            "text/plain; charset=utf-8",
            "This hostname is controlled by zendesk.com.",
        )))
        .await
        .unwrap();
    let ordinary = backend.messages().get(ordinary_subdomain_id).await.unwrap();
    assert!(!codes(&ordinary).contains("embedded_popular_sender_domain"));

    let misleading_suffix_id = backend
        .messages()
        .ingest(IngestMessage::local(message(
            "Zendesk <notices@zendesk.com.company>",
            "Misleading DNS order",
            "",
            "text/plain; charset=utf-8",
            "This hostname is not controlled by zendesk.com.",
        )))
        .await
        .unwrap();
    assert_codes(
        &backend.messages().get(misleading_suffix_id).await.unwrap(),
        &["embedded_popular_sender_domain"],
    );

    let confusable_id = backend
        .messages()
        .ingest(IngestMessage::local(message(
            "PayPal <alerts@paypaI.com>",
            "ASCII lookalike",
            "Reply-To: help@paypaI.com\r\n",
            "text/html; charset=utf-8",
            "<a href=\"https://paypaI.com/login\">Review your account</a>",
        )))
        .await
        .unwrap();
    let confusable = backend.messages().get(confusable_id).await.unwrap();
    assert_eq!(
        confusable.summary.from_address.as_deref(),
        Some("alerts@paypaI.com"),
        "the stored display identity must retain attacker-controlled case"
    );
    assert_codes(
        &confusable,
        &[
            "confusable_popular_sender_domain",
            "confusable_popular_reply_domain",
            "confusable_popular_link_domain",
        ],
    );
}

#[tokio::test]
async fn sentence_punctuation_is_not_mistaken_for_a_displayed_domain() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let body = concat!(
        "<a href=\"https://www.paypal.com/settings\">",
        "Accessing your data and privacy settings. Thank you for being a PayPal customer.",
        "</a>",
        "<a href=\"https://evil.example/login\">paypal.com</a>"
    );
    let id = backend
        .messages()
        .ingest(IngestMessage::local(message(
            "Notices <notices@example.com>",
            "Your privacy settings",
            "",
            "text/html; charset=utf-8",
            body,
        )))
        .await
        .unwrap();
    let stored = backend.messages().get(id).await.unwrap();
    let misleading = stored
        .findings
        .iter()
        .filter(|finding| finding.code == "misleading_link_text")
        .collect::<Vec<_>>();

    assert_eq!(misleading.len(), 1);
    assert_eq!(
        misleading[0].evidence["destination"],
        "https://evil.example/login"
    );
    assert_eq!(misleading[0].evidence["displayed_host"], "paypal.com");
}

#[tokio::test]
async fn link_host_comparison_distinguishes_ancestors_from_sibling_tenants() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let body = concat!(
        "<a href=\"https://stripe-images.s3.amazonaws.com/logo.png\">amazonaws.com</a>",
        "<a href=\"https://business2.zendesk.com/ticket/7\">business1.zendesk.com</a>"
    );
    let id = backend
        .messages()
        .ingest(IngestMessage::local(message(
            "Notices <notices@example.com>",
            "Service links",
            "",
            "text/html; charset=utf-8",
            body,
        )))
        .await
        .unwrap();
    let stored = backend.messages().get(id).await.unwrap();
    let misleading = stored
        .findings
        .iter()
        .filter(|finding| finding.code == "misleading_link_text")
        .collect::<Vec<_>>();

    assert_eq!(misleading.len(), 1);
    assert_eq!(
        misleading[0].evidence["displayed_host"],
        "business1.zendesk.com"
    );
    assert_eq!(
        misleading[0].evidence["destination_host"],
        "business2.zendesk.com"
    );
    assert!(!codes(&stored).contains("embedded_popular_link_domain"));
}

#[tokio::test]
async fn native_navigation_evidence_parses_html_without_loading_or_executing_it() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let body = concat!(
        "<style>body{background:url(https://tracker.example/open-css)}</style>",
        "<a href=\"https://accounts.example.com@evil.example:8443/login?next=https%3A%2F%2Faccounts.example.com\">accounts.example.com</a>",
        "<a href=\"http://192.0.2.10/login\">Sign in</a>",
        "<a href=\"javascript:document.location='https://evil.example'\">Continue</a>",
        "<a href=\"https://раypal.com/login\">paypal.com</a>",
        "<a href=\"https://paypaI.com/login\">paypal.com</a>",
        "<a href=\"https://paypal.com\u{202e}.evil.example/login\">paypal.com</a>",
        "<form action=\"https://evil.example/collect\"><input name=password type=password></form>",
        "<img src=\"https://tracker.example/open.gif?recipient=reader\">"
    );
    let id = backend
        .messages()
        .ingest(IngestMessage::local(message(
            "Accounts <accounts@example.com>",
            "Reset your account password",
            "",
            "text/html; charset=utf-8",
            body,
        )))
        .await
        .unwrap();
    let stored = backend.messages().get(id).await.unwrap();
    assert_codes(
        &stored,
        &[
            "misleading_link_text",
            "misleading_userinfo",
            "raw_ip_destination",
            "unusual_port",
            "dangerous_scheme",
            "nested_redirect",
            "unicode_confusable_domain",
            "ascii_confusable_domain",
            "invisible_or_bidi_domain",
            "cross_domain_account_action",
            "remote_tracking_resource",
            "interactive_credential_form",
        ],
    );
    let cross_domain = stored
        .findings
        .iter()
        .find(|finding| finding.code == "cross_domain_account_action")
        .unwrap();
    assert_eq!(cross_domain.severity, FindingSeverity::Warning);
    let form = stored
        .findings
        .iter()
        .find(|finding| finding.code == "interactive_credential_form")
        .unwrap();
    assert_eq!(form.evidence["forms"][0]["password_input"], true);
    let resources = stored
        .findings
        .iter()
        .find(|finding| finding.code == "remote_tracking_resource")
        .unwrap();
    assert_eq!(resources.evidence["resources"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn account_action_links_exempt_only_the_sender_host_and_its_parents() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    for (sender, destination, cross_domain) in [
        ("notify.example.com", "https://example.com/terms", false),
        (
            "notify.example.com",
            "https://notify.example.com/login",
            false,
        ),
        (
            "notify.example.com",
            "https://accounts.example.com/login",
            true,
        ),
        ("example.com", "https://accounts.example.com/login", true),
        ("notify.example.CO.UK", "https://example.co.uk/login", false),
        (
            "notifications.first.github.io",
            "https://first.github.io/login",
            false,
        ),
        ("first.github.io", "https://github.io/login", true),
        ("first.github.io", "https://second.github.io/login", true),
        (
            "notify.example.com",
            "https://example.com.unrelated.net/login",
            true,
        ),
        (
            "notify.example.com",
            "https://example.com/login?next=https%3A%2F%2Funrelated.net",
            false,
        ),
    ] {
        let id = backend
            .messages()
            .ingest(IngestMessage::local(message(
                &format!("Notices <notices@{sender}>"),
                "Please reset your password",
                "",
                "text/html",
                &format!(r#"<a href="{destination}">Review account</a>"#),
            )))
            .await
            .unwrap();
        let stored = backend.messages().get(id).await.unwrap();
        let findings = codes(&stored);
        assert_eq!(
            findings.contains("cross_domain_account_action"),
            cross_domain,
            "{sender} → {destination}: {findings:?}"
        );
        if destination.contains("?next=") {
            assert!(findings.contains("nested_redirect"));
        }
        if cross_domain {
            let host = url::Url::parse(destination)
                .unwrap()
                .host_str()
                .unwrap()
                .to_owned();
            let finding = stored
                .findings
                .iter()
                .find(|finding| finding.code == "cross_domain_account_action")
                .unwrap();
            assert_eq!(finding.evidence["destination_host"], host);
            assert!(finding_summary(finding).contains(&format!("it opens {host}")));
        }
    }
}

#[tokio::test]
async fn archive_security_reads_directory_metadata_but_never_inflates_entries() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let executable_zip = zip(
        &[("documents/invoice.pdf.exe", b"not actually executed")],
        zip::CompressionMethod::Stored,
    );
    let zeros = vec![0; 2 * 1024 * 1024];
    let bomb_zip = zip(
        &[("large-document.txt", zeros.as_slice())],
        zip::CompressionMethod::Deflated,
    );
    let malformed_zip = b"PK\x03\x04deliberately truncated central directory";
    let boundary = "security-attachment-boundary";
    let mut body = format!(
        "--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSee attachments.\r\n"
    );
    body.push_str(&attachment_part(
        boundary,
        "invoice.pdf",
        "application/pdf",
        b"MZ\0\0a harmless test marker",
    ));
    body.push_str(&attachment_part(
        boundary,
        "contains-program.zip",
        "application/zip",
        &executable_zip,
    ));
    body.push_str(&attachment_part(
        boundary,
        "high-ratio.zip",
        "application/zip",
        &bomb_zip,
    ));
    body.push_str(&attachment_part(
        boundary,
        "malformed.zip",
        "application/zip",
        malformed_zip,
    ));
    body.push_str(&format!("--{boundary}--\r\n"));
    let id = backend
        .messages()
        .ingest(IngestMessage::local(message(
            "Archive <archive@example.com>",
            "Attachment evidence",
            "",
            &format!("multipart/mixed; boundary={boundary}"),
            &body,
        )))
        .await
        .unwrap();
    let stored = backend.messages().get(id).await.unwrap();
    let mut expected = vec![
        "attachment_type_mismatch",
        "executable_attachment",
        "uninspectable_archive",
    ];
    if archive_sandbox_available() {
        expected.push("executable_in_archive");
    }
    assert_codes(&stored, &expected);
    for finding in stored
        .findings
        .iter()
        .filter(|finding| finding.code == "uninspectable_archive")
    {
        assert_eq!(finding.severity, FindingSeverity::Danger);
        assert_eq!(
            finding.evidence["inspection"],
            "zip_directory_metadata_only"
        );
        assert_eq!(finding.evidence["entries_decompressed"], 0);
    }

    let high_ratio = stored
        .attachments
        .iter()
        .find(|attachment| attachment.name.as_deref() == Some("high-ratio.zip"))
        .unwrap();
    let limits = ArchiveLimits {
        max_archive_bytes: 8 * 1024 * 1024,
        max_entries: 256,
        max_entry_bytes: 32 * 1024 * 1024,
        max_total_uncompressed_bytes: 64 * 1024 * 1024,
        max_compression_ratio: 100,
    };
    if archive_sandbox_available() {
        let inspection = backend
            .mime()
            .inspect_archive_with_isolation(id, &high_ratio.id, limits.clone(), archive_isolation())
            .await
            .unwrap();
        assert_eq!(inspection.state, ArchiveInspectionState::Limited);
        assert_eq!(inspection.entries[0].uncompressed_size, zeros.len() as u64);
        assert!(backend
            .mime()
            .read_archive_entry_with_isolation(id, &high_ratio.id, 0, limits, archive_isolation(),)
            .await
            .is_err());
    } else {
        assert!(backend
            .mime()
            .inspect_archive_with_isolation(id, &high_ratio.id, limits, archive_isolation(),)
            .await
            .is_err());
    }
}
