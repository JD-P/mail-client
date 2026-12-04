use lizard_mail_backend::{
    remote_images::RemoteImagePromptAnswer, Backend, BackendConfig, ContactAddress,
    CredentialStoragePolicy, IngestMessage, MessageId, NewContact, RemoteContentPolicy,
};

async fn seed_mail(backend: &Backend, sender: &str, count: i64) -> Vec<MessageId> {
    backend.messages().ingest_batch(
        (0..count).map(|index| IngestMessage {
            raw: format!(
                "From: {sender}\r\nTo: reader@example.test\r\nSubject: Picture {index}\r\nMessage-ID: <{index}.{sender}>\r\n\r\nHello"
            ).into_bytes(),
            remote: None,
            received_at: Some(1_790_000_000 + index),
            user_classification: None,
        }).collect()
    ).await.unwrap()
}

#[tokio::test]
async fn manual_remote_image_history_uses_the_latest_thirty_and_remembers_prompt_answers() {
    let profile = tempfile::tempdir().unwrap();
    let mut config = BackendConfig::new(profile.path());
    config.credential_storage = CredentialStoragePolicy::ProfileOnly;
    let backend = Backend::open(config.clone()).await.unwrap();
    let sender = "scan-sender@example.test";
    let other = "other-sender@example.test";
    let known = backend
        .contacts()
        .add(NewContact {
            display_name: "Scan sender".into(),
            addresses: vec![ContactAddress {
                address: sender.into(),
                accepted_name: None,
            }],
        })
        .await
        .unwrap();
    let other_contact = backend
        .contacts()
        .add(NewContact {
            display_name: "Other sender".into(),
            addresses: vec![ContactAddress {
                address: other.into(),
                accepted_name: None,
            }],
        })
        .await
        .unwrap();
    let ids = seed_mail(&backend, sender, 34).await;
    let other_ids = seed_mail(&backend, other, 6).await;
    for id in ids[..5].iter().chain(ids[30..33].iter()) {
        assert!(backend
            .enable_remote_images_once(*id)
            .await
            .unwrap()
            .is_none());
    }
    assert!(
        backend
            .remote_image_preference(ids[0])
            .await
            .unwrap()
            .manual_override
    );
    let prompt = backend
        .enable_remote_images_once(ids[33])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            prompt.contact_id,
            prompt.sender.as_str(),
            prompt.enabled,
            prompt.recent
        ),
        (known.id, sender, 5, 30)
    );
    assert!(backend
        .enable_remote_images_once(ids[33])
        .await
        .unwrap()
        .is_none());

    // Closing the first prompt leaves Ask in effect. A different message
    // offers the prompt again until the user explicitly suppresses it.
    assert_eq!(
        backend
            .contacts()
            .relationship(known.id)
            .await
            .unwrap()
            .remote_content,
        RemoteContentPolicy::Ask
    );
    let prompt = backend
        .enable_remote_images_once(ids[29])
        .await
        .unwrap()
        .unwrap();
    backend
        .answer_remote_image_prompt(&prompt, RemoteImagePromptAnswer::NeverAskAgain)
        .await
        .unwrap();
    drop(backend);
    let backend = Backend::open(config).await.unwrap();
    assert!(backend
        .enable_remote_images_once(ids[28])
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        backend
            .contacts()
            .relationship(known.id)
            .await
            .unwrap()
            .remote_content,
        RemoteContentPolicy::Ask
    );

    for id in &other_ids[..4] {
        assert!(backend
            .enable_remote_images_once(*id)
            .await
            .unwrap()
            .is_none());
    }
    let prompt = backend
        .enable_remote_images_once(other_ids[4])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (prompt.contact_id, prompt.enabled, prompt.recent),
        (other_contact.id, 5, 6)
    );
    backend
        .answer_remote_image_prompt(&prompt, RemoteImagePromptAnswer::Always)
        .await
        .unwrap();
    let preference = backend.remote_image_preference(other_ids[5]).await.unwrap();
    assert_eq!(preference.policy, RemoteContentPolicy::Allow);
    assert!(!preference.manual_override);

    let mut relationship = backend
        .contacts()
        .relationship(other_contact.id)
        .await
        .unwrap();
    relationship.remote_content = RemoteContentPolicy::Block;
    backend
        .contacts()
        .set_relationship(other_contact.id, relationship)
        .await
        .unwrap();
    backend
        .answer_remote_image_prompt(&prompt, RemoteImagePromptAnswer::Always)
        .await
        .unwrap();
    assert!(backend
        .enable_remote_images_once(other_ids[5])
        .await
        .is_err());
    assert_eq!(
        backend
            .remote_image_preference(other_ids[5])
            .await
            .unwrap()
            .policy,
        RemoteContentPolicy::Block
    );
}
