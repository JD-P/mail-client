use lizard_mail_backend::{
    Backend, BackendConfig, CredentialStoragePolicy, DraftContent, ImapCredential,
    ImapMutationStatus, JmapEngineConfig, JmapSettings, MessageContentAvailability, MessageFilter,
    NewJmapAccount, SearchRequest, SecretValue, SendingLimits, SmtpEngineConfig, SubmissionStatus,
    ThreadWorkStatus,
};
use reqwest::{Client, Url};
use serde_json::{json, Value};
use std::env;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const CORE: &str = "urn:ietf:params:jmap:core";
const MAIL: &str = "urn:ietf:params:jmap:mail";

struct Fixture {
    client: Client,
    username: String,
    password: String,
    api: Url,
    upload: Url,
    account_id: String,
    session_url: String,
}

impl Fixture {
    async fn connect(ca: &[u8]) -> Self {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .add_root_certificate(reqwest::Certificate::from_der(ca).unwrap())
            .build()
            .unwrap();
        let session_url = env::var("LIZARD_JMAP_SESSION_URL").unwrap();
        let username = env::var("LIZARD_JMAP_USER").unwrap();
        let password = env::var("LIZARD_JMAP_PASSWORD").unwrap();
        let response = client
            .get(&session_url)
            .basic_auth(&username, Some(&password))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let base = response.url().clone();
        let session: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        let account_id = session["primaryAccounts"][MAIL]
            .as_str()
            .unwrap()
            .to_owned();
        let upload = session["uploadUrl"]
            .as_str()
            .unwrap()
            .replace("{accountId}", &account_id);
        Self {
            api: base.join(session["apiUrl"].as_str().unwrap()).unwrap(),
            upload: base.join(&upload).unwrap(),
            client,
            username,
            password,
            account_id,
            session_url,
        }
    }

    async fn method_using(&self, using: &[&str], method: &str, args: Value) -> Value {
        let response = self
            .client
            .post(self.api.clone())
            .basic_auth(&self.username, Some(&self.password))
            .header("Content-Type", "application/json")
            .body(json!({"using": using, "methodCalls": [[method, args, "fixture"]]}).to_string())
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let document: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        let response = &document["methodResponses"][0];
        assert_eq!(response[0], method, "{response}");
        response[1].clone()
    }

    async fn method(&self, method: &str, args: Value) -> Value {
        self.method_using(&[CORE, MAIL], method, args).await
    }

    async fn import(&self, mailbox: &str, message: &[u8]) -> String {
        let upload = self
            .client
            .post(self.upload.clone())
            .basic_auth(&self.username, Some(&self.password))
            .header("Content-Type", "message/rfc822")
            .body(message.to_vec())
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let upload: Value = serde_json::from_slice(&upload.bytes().await.unwrap()).unwrap();
        let imported = self.method("Email/import", json!({
            "accountId": self.account_id,
            "emails": {"message": {"blobId": upload["blobId"], "mailboxIds": {mailbox: true}}}
        })).await;
        imported["created"]["message"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("fixture import failed: {imported}"))
            .into()
    }
}

#[tokio::test]
#[ignore = "launch the pinned JMAP servers with tools/jmap_integration.py"]
async fn jmap_interoperates_with_a_real_mail_server() {
    let fixture_name = env::var("LIZARD_JMAP_FIXTURE").unwrap();
    let ca = std::fs::read(env::var_os("LIZARD_JMAP_CA").unwrap()).unwrap();
    let fixture = Fixture::connect(&ca).await;
    let mailboxes = fixture
        .method("Mailbox/get", json!({"accountId": fixture.account_id}))
        .await;
    let inbox = mailboxes["list"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["role"] == "inbox")
        .expect("server inbox")["id"]
        .as_str()
        .unwrap();
    let raw = concat!(
        "From: Fixture Sender <sender@example.test>\r\n",
        "To: Local User <recipient@example.test>\r\n",
        "Subject: JMAP transport fixture\r\n",
        "Message-ID: <lizard-jmap-fixture@example.test>\r\n",
        "Date: Tue, 03 Feb 2026 12:00:00 +0000\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "\r\n",
        "Projection preserves these exact bytes.\r\n",
    )
    .as_bytes();
    let remote_id = fixture.import(inbox, raw).await;

    let profile = tempfile::tempdir().unwrap();
    let mut config = BackendConfig::new(profile.path());
    config.credential_storage = CredentialStoragePolicy::ProfileOnly;
    let backend = Backend::open(config).await.unwrap();
    let engine = backend.jmap_with_config(JmapEngineConfig {
        worker_path: env!("CARGO_BIN_EXE_lizard-mail-sync-worker").into(),
        additional_root_certificates_der: vec![ca.clone()],
        offline_body_batch: 0,
        ..Default::default()
    });
    let account = engine
        .add_account(
            NewJmapAccount {
                name: format!("{fixture_name} test mailbox"),
                settings: JmapSettings {
                    session_url: fixture.session_url.clone(),
                    username: fixture.username.clone(),
                },
                sender_name: Some("Fixture Sender".into()),
            },
            ImapCredential::Password(SecretValue::new(fixture.password.clone())),
        )
        .await
        .unwrap();
    let first = engine.sync_once(account.id).await.unwrap();
    assert!(!first.incremental);
    assert_eq!(first.messages, 1);
    println!("{fixture_name} synchronized the initial mailbox and message");

    let filter = MessageFilter {
        account_id: Some(account.id),
        ..Default::default()
    };
    let page = backend.messages().list(filter.clone()).await.unwrap();
    assert_eq!(page.items.len(), 1);
    let summary = &page.items[0];
    assert_eq!(summary.subject.as_deref(), Some("JMAP transport fixture"));
    assert_eq!(
        summary.content_availability,
        MessageContentAvailability::HeadersOnly
    );
    let local_id = summary.id;
    let thread_id = summary.thread_id;
    let row = backend.messages().get(local_id).await.unwrap();
    assert_eq!(row.instances.len(), 1);
    let inbox_id = row.instances[0].folder_id;

    engine.fetch_message_content(local_id).await.unwrap();
    assert_eq!(backend.messages().raw(local_id).await.unwrap(), raw);
    let search = backend
        .search()
        .search(SearchRequest {
            query: "preserves".into(),
            page_size: 20,
            cursor: None,
        })
        .await
        .unwrap();
    assert!(search.items.iter().any(|item| item.id == local_id));

    let seen = backend
        .imap_mutations()
        .set_read(local_id, inbox_id, true)
        .await
        .unwrap();
    let pass = engine.sync_once(account.id).await.unwrap();
    assert!(pass.incremental);
    assert_eq!(pass.applied_mutations, 1);
    assert_eq!(
        backend.imap_mutations().get(seen.id).await.unwrap().status,
        ImapMutationStatus::Applied
    );
    let remote = fixture.method("Email/get", json!({
        "accountId": fixture.account_id, "ids": [remote_id], "properties": ["id", "keywords"],
    })).await;
    assert_eq!(remote["list"][0]["keywords"]["$seen"], true);

    let extra = engine
        .create_mailbox(account.id, "JMAP organization fixture".into())
        .await
        .unwrap();
    let renamed = engine
        .rename_mailbox(account.id, extra.id, "JMAP renamed fixture".into())
        .await
        .unwrap();
    assert_eq!(extra.id, renamed.id);
    engine
        .set_mailbox_subscription(account.id, extra.id, false)
        .await
        .unwrap();
    let states = engine.mailbox_states(account.id).await.unwrap();
    assert_eq!(
        states
            .iter()
            .find(|state| state.folder_id == extra.id)
            .unwrap()
            .subscribed,
        Some(false)
    );
    backend
        .threads()
        .set_work_state(thread_id, ThreadWorkStatus::Done, None)
        .await
        .unwrap();
    let copied = backend
        .imap_mutations()
        .copy(local_id, inbox_id, extra.id)
        .await
        .unwrap();
    engine.sync_once(account.id).await.unwrap();
    assert_eq!(
        backend
            .imap_mutations()
            .get(copied.id)
            .await
            .unwrap()
            .status,
        ImapMutationStatus::Applied
    );
    assert_eq!(
        backend
            .messages()
            .get(local_id)
            .await
            .unwrap()
            .instances
            .len(),
        2
    );
    let remote = fixture.method("Email/get", json!({
        "accountId": fixture.account_id, "ids": [remote_id], "properties": ["id", "keywords"],
    })).await;
    let (done, _) = remote["list"][0]["keywords"]
        .as_object()
        .unwrap()
        .iter()
        .find(|(key, present)| {
            key.eq_ignore_ascii_case("$LizardV1Done") && present.as_bool() == Some(true)
        })
        .expect("server stored the portable Done keyword");
    let remote_update = fixture.method("Email/set", json!({
        "accountId": fixture.account_id,
        "update": {remote_id.clone(): {(format!("keywords/{done}")): null, "keywords/$lizardv1waiting": true}}
    })).await;
    assert!(remote_update["updated"]
        .as_object()
        .unwrap()
        .contains_key(&remote_id));
    let moved = backend
        .imap_mutations()
        .move_to(local_id, inbox_id, extra.id)
        .await
        .unwrap();
    let pass = engine.sync_once(account.id).await.unwrap();
    assert!(pass.incremental);
    assert_eq!(
        backend.imap_mutations().get(moved.id).await.unwrap().status,
        ImapMutationStatus::Applied
    );
    assert_eq!(
        backend
            .threads()
            .work_state(thread_id)
            .await
            .unwrap()
            .status,
        ThreadWorkStatus::Waiting
    );
    let all = backend.messages().list(filter).await.unwrap();
    assert_eq!(
        all.items.len(),
        1,
        "moves must preserve the email's local identity"
    );
    assert_eq!(all.items[0].id, local_id);
    let moved_message = backend.messages().get(local_id).await.unwrap();
    assert_eq!(moved_message.instances.len(), 1);
    assert_eq!(moved_message.instances[0].folder_id, extra.id);

    let deleted = backend
        .imap_mutations()
        .delete(local_id, extra.id)
        .await
        .unwrap();
    engine.sync_once(account.id).await.unwrap();
    assert_eq!(
        backend
            .imap_mutations()
            .get(deleted.id)
            .await
            .unwrap()
            .status,
        ImapMutationStatus::Applied
    );
    assert!(backend.messages().get(local_id).await.is_err());
    assert!(backend.threads().work_state(thread_id).await.is_err());
    engine.delete_mailbox(account.id, extra.id).await.unwrap();

    assert!(
        first.can_submit,
        "{fixture_name} must advertise native submission for this fixture"
    );
    {
        let identities = fixture
            .method_using(
                &[CORE, MAIL, "urn:ietf:params:jmap:submission"],
                "Identity/get",
                json!({"accountId": fixture.account_id}),
            )
            .await;
        let address = identities["list"][0]["email"]
            .as_str()
            .expect("advertised submission identity");
        assert!(
            !address.is_empty(),
            "{fixture_name} has no configured sending address"
        );
        let identities = backend.account_identities().list(account.id).await.unwrap();
        let identity = identities
            .iter()
            .find(|identity| identity.email_address == address)
            .expect("onboarding created the account's sending identity");
        let draft = backend
            .drafts()
            .create(DraftContent {
                account_id: account.id,
                identity_id: Some(identity.id),
                thread_id: lizard_mail_backend::ThreadId::new(),
                parent_message_id: None,
                to_addresses: vec![address.into()],
                cc_addresses: Vec::new(),
                bcc_addresses: Vec::new(),
                subject: "JMAP submission fixture".into(),
                body_text: "Lizard submitted this message over JMAP.".into(),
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
        let sender = backend
            .managed_smtp_engine(SmtpEngineConfig {
                additional_root_certificates_der: vec![ca],
                ..Default::default()
            })
            .await
            .unwrap();
        sender.send_due(&CancellationToken::new()).await.unwrap();
        let delivered = backend.outbox().get(submission.id).await.unwrap();
        assert_eq!(
            delivered.status,
            SubmissionStatus::Sent,
            "{:?}",
            delivered.last_error
        );
        engine.sync_once(account.id).await.unwrap();
        let sent = backend.messages().list_sent(30, None).await.unwrap();
        assert_eq!(
            sent.items
                .iter()
                .filter(|s| s.subject.as_deref() == Some("JMAP submission fixture"))
                .count(),
            1
        );
        println!("{fixture_name} accepted native EmailSubmission and reconciled Sent");
    }
}
