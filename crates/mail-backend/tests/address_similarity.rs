use lizard_mail_backend::*;

async fn ingest(backend: &Backend, address: &str, n: usize) -> MessageId {
    let mut message = IngestMessage::local(
        format!("From: Sender <{address}>\r\nMessage-ID: <{n}@fixture.test>\r\nSubject: Comparison {n}\r\n\r\nHello").into_bytes()
    );
    message.user_classification = Some(UserClassification::NotSpam);
    backend.messages().ingest(message).await.unwrap()
}

async fn contact(backend: &Backend, address: &str) {
    backend
        .contacts()
        .add(NewContact {
            display_name: "A saved contact".into(),
            addresses: vec![ContactAddress {
                address: address.into(),
                accepted_name: None,
            }],
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn unknown_near_senders_warn_and_contact_changes_refresh_old_evidence() {
    let directory = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(directory.path()))
        .await
        .unwrap();
    let id = ingest(&backend, "aIice@example.test", 1).await;
    assert!(!backend
        .messages()
        .get(id)
        .await
        .unwrap()
        .findings
        .iter()
        .any(|f| f.code == "near_contact_address"));
    contact(&backend, "alice@example.test").await;
    backend.heuristics().reevaluate_stale(100).await.unwrap();
    let message = backend.messages().get(id).await.unwrap();
    let finding = message
        .findings
        .iter()
        .find(|f| f.code == "near_contact_address")
        .unwrap();
    assert_eq!(finding.severity, FindingSeverity::Warning);
    assert_eq!(finding.evidence["similar_addresses"][0]["edits"], 1);
    assert!(security_explanations::finding_summary(finding).contains("alice@example.test"));
    for (n, address, warn) in [
        (2, "alice@EXAMPLE.test", false),
        (3, "al1ce@examp1e.test", true),
        (4, "unrelated@elsewhere.test", false),
    ] {
        let id = ingest(&backend, address, n).await;
        assert_eq!(
            backend
                .messages()
                .get(id)
                .await
                .unwrap()
                .findings
                .iter()
                .any(|f| f.code == "near_contact_address"),
            warn,
            "{address}"
        );
    }
}

#[tokio::test]
async fn comparisons_use_distinct_active_blue_addresses_and_only_read_state() {
    let directory = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(directory.path()))
        .await
        .unwrap();
    for address in [
        "alice@example.test",
        "al1ce@example.test",
        "Alice@example.test",
        "alicer@example.test",
        "a1ice@example.test",
        "alce@example.test",
    ] {
        contact(&backend, address).await;
    }
    for n in 0..20 {
        ingest(&backend, &format!("alice{n}@blue.test"), n + 100).await;
    }
    for n in 200..210 {
        ingest(&backend, "alice0@blue.test", n).await;
    }
    let spam = ingest(&backend, "alice@blue.test", 300).await;
    backend
        .messages()
        .classify(spam, Some(UserClassification::Spam))
        .await
        .unwrap();
    let done = ingest(&backend, "alice@bluf.test", 301).await;
    let message = backend.messages().get(done).await.unwrap();
    backend
        .threads()
        .set_work_state(message.summary.thread_id, ThreadWorkStatus::Done, None)
        .await
        .unwrap();
    let before = backend.contacts().list().await.unwrap();
    let all_blue = backend.messages().cold_address_groups().await.unwrap();
    assert!(all_blue.len() >= 5, "{all_blue:?}");
    let result = backend
        .contacts()
        .similar_addresses("alice@blue.test".into())
        .await
        .unwrap();
    assert_eq!(result.contacts.len(), 5);
    assert_eq!(result.blue.len(), 5, "{all_blue:?}");
    assert!(result
        .blue
        .iter()
        .all(|r| r.address.contains("@blue.test") && r.address != "alice@blue.test"));
    assert_eq!(
        result
            .blue
            .iter()
            .map(|r| &r.address)
            .collect::<std::collections::HashSet<_>>()
            .len(),
        5
    );
    assert_eq!(backend.contacts().list().await.unwrap(), before);
    for value in result.contacts.iter().chain(&result.blue) {
        assert_eq!(
            value
                .alignment
                .iter()
                .filter_map(|c| c.entered)
                .collect::<String>(),
            result.entered
        );
        assert_eq!(
            value
                .alignment
                .iter()
                .filter_map(|c| c.existing)
                .collect::<String>(),
            value.address
        );
    }
    assert!(backend
        .contacts()
        .similar_addresses("invalid".into())
        .await
        .is_err());
}
