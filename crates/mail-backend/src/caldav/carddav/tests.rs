use super::*;
use crate::{BackendConfig, CredentialStoragePolicy, RemoteContentPolicy, SecretValue, WarmRoute};
use std::sync::Mutex;

const CONTACT:&str="BEGIN:VCARD\nVERSION:4.0\nUID:42\nFN:Alice\nTEL:123\nEMAIL;TYPE=home:Alice@EXAMPLE.test\nEMAIL:alice@example.test\nX-LIZARD-ACCEPTED-NAME:bad\nEND:VCARD\n";
const BOOK: &str = "https://example.test/books/main/";

struct Transport {
    replies: Mutex<std::collections::VecDeque<(u16, String)>>,
    requests: Mutex<Vec<CalDavHttpRequest>>,
}
impl Transport {
    fn push(&self, status: u16, body: impl Into<String>) {
        self.replies
            .lock()
            .unwrap()
            .push_back((status, body.into()));
    }
    fn xml(&self, body: &str) {
        self.push(207,format!(r#"<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav">{body}</d:multistatus>"#))
    }
    fn discover(&self) {
        self.xml(&row(
            "/dav/",
            "<d:current-user-principal><d:href>/me/</d:href></d:current-user-principal>",
        ));
        self.xml(&row(
            "/me/",
            "<c:addressbook-home-set><d:href>/books/</d:href></c:addressbook-home-set>",
        ));
        self.xml(&row(
            "/books/main/",
            "<d:resourcetype><c:addressbook/></d:resourcetype><d:displayname>Team</d:displayname>",
        ));
    }
    fn card(&self, tag: &str, token: &str, contact: &str) {
        self.xml(&format!(
            "{}<d:sync-token>{token}</d:sync-token>",
            row(
                "/books/main/a.vcf",
                &format!("<d:getetag>\"{tag}\"</d:getetag>")
            )
        ));
        self.xml(&row(
            "/books/main/a.vcf",
            &format!("<d:getetag>\"{tag}\"</d:getetag><c:address-data>{contact}</c:address-data>"),
        ));
    }
    fn initial(&self) {
        self.discover();
        self.xml(&format!(
            "{}{}",
            row("/books/main/", "<d:sync-token>one</d:sync-token>"),
            row("/books/main/a.vcf", "<d:getetag>\"a\"</d:getetag>")
        ));
        self.xml(&row(
            "/books/main/a.vcf",
            &format!("<d:getetag>\"a\"</d:getetag><c:address-data>{CONTACT}</c:address-data>"),
        ));
    }
}
fn row(url: &str, body: &str) -> String {
    format!("<d:response><d:href>{url}</d:href><d:propstat><d:prop>{body}</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>")
}
impl CalDavTransport for Transport {
    fn execute<'a>(
        &'a self,
        request: CalDavHttpRequest,
        _: &'a str,
        _: &'a ImapCredential,
        _: Duration,
    ) -> BoxFuture<'a, Result<CalDavHttpResponse>> {
        Box::pin(async move {
            let url = request.url.clone();
            self.requests.lock().unwrap().push(request);
            let (status, body) = self
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected DAV request");
            Ok(CalDavHttpResponse {
                status: StatusCode::from_u16(status).unwrap(),
                final_url: url,
                headers: HashMap::new(),
                body: body.into_bytes(),
            })
        })
    }
}

async fn setup() -> (
    tempfile::TempDir,
    CalDavEngine,
    Arc<Transport>,
    CalendarAccount,
) {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = BackendConfig::new(tmp.path());
    cfg.credential_storage = CredentialStoragePolicy::ProfileOnly;
    let backend = Backend::open(cfg).await.unwrap();
    let id = backend
        .carddav()
        .add_account(
            "test".into(),
            "https://example.test/dav/".into(),
            "me".into(),
            ImapCredential::Password(SecretValue::new("fake")),
        )
        .await
        .unwrap();
    let account = backend.carddav().endpoint(id).await.unwrap();
    assert!(backend.calendar_accounts().list().await.unwrap().is_empty());
    let transport = Arc::new(Transport {
        replies: Mutex::new(Default::default()),
        requests: Mutex::new(vec![]),
    });
    let engine = CalDavEngine::with_transport(
        backend.clone(),
        Arc::new(backend.credentials()),
        Default::default(),
        transport.clone(),
    )
    .unwrap();
    transport.initial();
    engine.run_carddav(account.clone(), None).await.unwrap();
    (tmp, engine, transport, account)
}

#[test]
fn unusable_provider_fields_survive_an_edit_without_becoming_recipients() {
    let raw = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Exam\r\n ple\r\nEMAIL:unknown\r\nEMAIL:reader@example.test\r\nEMAIL:alias@\u{202e}example.test\r\nEND:VCARD";
    let parsed = vcard::parse(raw.into()).unwrap();
    assert_eq!(parsed.name, "Example");
    assert_eq!(parsed.emails, vec!["reader@example.test"]);
    let edited = vcard::render(Some(&parsed.raw), "Updated".into(), vec![]).unwrap();
    assert!(edited.contains("EMAIL:unknown\r\n"));
    assert!(!edited.contains("reader@"));
    assert!(vcard::parse(edited).unwrap().emails.is_empty());
    assert!(vcard::render(None, "New".into(), vec!["unknown".into()]).is_err());
}

#[tokio::test]
async fn review_is_per_mailbox_and_directory_never_implies_trust() {
    let (_tmp, engine, _transport, account) = setup().await;
    let api = engine.backend.carddav();
    let contacts = engine.backend.contacts();
    let d = api.directory().await.unwrap();
    let card = &d.cards[0];
    assert_eq!(d.books[0].mode, CardDavMode::Review);
    assert_eq!(d.books[0].url, BOOK);
    assert_eq!(d.suggestions("x@example.test, Ali").len(), 2);
    assert!(contacts.list().await.unwrap().is_empty());
    api.set_mode(card.book_id, CardDavMode::Directory)
        .await
        .unwrap();
    assert!(api
        .review(card.id, "Alice@example.test".into(), true)
        .await
        .is_err());
    assert_eq!(api.directory().await.unwrap().suggestions("alice").len(), 2);
    api.set_mode(card.book_id, CardDavMode::Review)
        .await
        .unwrap();
    api.review(card.id, "Alice@example.test".into(), true)
        .await
        .unwrap();
    assert!(api
        .review(card.id, "Alice@example.test".into(), false)
        .await
        .is_err());
    api.review(card.id, "alice@example.test".into(), false)
        .await
        .unwrap();
    api.set_mode(card.book_id, CardDavMode::Automatic)
        .await
        .unwrap();
    let list = contacts.list().await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].addresses.len(), 1);
    assert_eq!(list[0].addresses[0].accepted_name, None);
    let relationship = contacts.relationship(list[0].id).await.unwrap();
    assert_eq!(relationship.warm_route, WarmRoute::Fyi);
    assert!(!relationship.may_create_obligations && !relationship.notify);
    assert_eq!(relationship.remote_content, RemoteContentPolicy::Ask);
    api.remove_account(account.id.as_uuid()).await.unwrap();
    assert!(api.directory().await.unwrap().cards.is_empty());
    assert_eq!(contacts.list().await.unwrap().len(), 1);
}

#[tokio::test]
async fn existing_mail_follows_book_trust_and_personal_settings_survive_disconnect() {
    use crate::{InboxClass, IngestMessage, NewContact, NewContactRelationship};

    let (_tmp, engine, _, account) = setup().await;
    let backend = &engine.backend;
    let books = backend.carddav();
    let book = books.directory().await.unwrap().books[0].id;
    let contacts = backend.contacts();
    let local = contacts
        .add_with_relationship(
            NewContact {
                display_name: "My own label".into(),
                addresses: vec![ContactAddress {
                    address: "alice@example.test".into(),
                    accepted_name: Some("Local alias".into()),
                }],
            },
            NewContactRelationship {
                remote_content: RemoteContentPolicy::Allow,
                notify: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let messages = backend.messages();
    let id = messages
        .ingest(IngestMessage::local(
            b"From: Alice <Alice@example.test>\r\nSubject: How are you?\r\n\r\nHello".to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(
        messages.get(id).await.unwrap().summary.inbox_class,
        InboxClass::Cold
    );
    books.set_mode(book, CardDavMode::Automatic).await.unwrap();
    assert_eq!(
        messages.get(id).await.unwrap().summary.inbox_class,
        InboxClass::Warm
    );
    assert_eq!(
        backend.remote_image_preference(id).await.unwrap().policy,
        RemoteContentPolicy::Ask
    );
    books.remove_account(account.id.as_uuid()).await.unwrap();
    assert_eq!(
        messages.get(id).await.unwrap().summary.inbox_class,
        InboxClass::Cold
    );
    let saved = contacts.get(local.id).await.unwrap();
    assert_eq!(saved.display_name, "My own label");
    assert_eq!(
        saved.addresses[0].accepted_name.as_deref(),
        Some("Local alias")
    );
    let permissions = contacts.relationship(local.id).await.unwrap();
    assert!(permissions.notify);
    assert_eq!(permissions.remote_content, RemoteContentPolicy::Allow);
}

#[tokio::test]
async fn automatic_trust_lasts_until_the_last_trusted_book_disconnects() {
    let (_tmp, engine, transport, account) = setup().await;
    let api = engine.backend.carddav();
    let second = api
        .add_account(
            "Another account".into(),
            account.base_url.clone(),
            "reader2".into(),
            ImapCredential::Password(SecretValue::new("fake")),
        )
        .await
        .unwrap();
    transport.initial();
    engine
        .run_carddav(api.endpoint(second).await.unwrap(), None)
        .await
        .unwrap();
    let directory = api.directory().await.unwrap();
    assert_eq!(directory.books.len(), 2);
    for book in directory.books {
        api.set_mode(book.id, CardDavMode::Automatic).await.unwrap();
    }
    let contacts = engine.backend.contacts();
    assert_eq!(contacts.list().await.unwrap().len(), 2);
    api.remove_account(second).await.unwrap();
    assert_eq!(contacts.list().await.unwrap().len(), 2);
    api.remove_account(account.id.as_uuid()).await.unwrap();
    assert!(contacts.list().await.unwrap().is_empty());
    assert!(api.directory().await.unwrap().cards.is_empty());
}

#[tokio::test]
async fn automatic_trust_follows_current_membership_but_local_removals_win() {
    let (_tmp, engine, t, account) = setup().await;
    let api = engine.backend.carddav();
    let book = api.directory().await.unwrap().books[0].id;
    api.set_mode(book, CardDavMode::Automatic).await.unwrap();
    let contacts = engine.backend.contacts();
    let list = contacts.list().await.unwrap();
    assert_eq!(list.len(), 2);
    contacts.remove(list[0].id).await.unwrap();
    t.discover();
    t.xml("<d:sync-token>two</d:sync-token>");
    assert!(!engine.run_carddav(account.clone(), None).await.unwrap());
    assert_eq!(contacts.list().await.unwrap().len(), 1);
    t.discover();
    t.xml("<d:response><d:href>/books/main/a.vcf</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response><d:sync-token>three</d:sync-token>");
    assert!(engine.run_carddav(account, None).await.unwrap());
    assert!(contacts.list().await.unwrap().is_empty());
    assert!(api.directory().await.unwrap().cards.is_empty());
}

#[tokio::test]
async fn invalid_delta_preserves_cache_and_token_then_recovers() {
    let (_tmp, engine, t, account) = setup().await;
    t.discover();
    t.xml(&format!(
        "{}<d:sync-token>bad</d:sync-token>",
        row("https://other.test/a.vcf", "<d:getetag>\"bad\"</d:getetag>")
    ));
    assert!(engine.run_carddav(account.clone(), None).await.is_err());
    t.discover();
    t.push(403, "");
    t.xml(&format!(
        "{}{}",
        row(BOOK, "<d:sync-token>two</d:sync-token>"),
        row("/books/main/a.vcf", "<d:getetag>\"a\"</d:getetag>")
    ));
    engine.run_carddav(account, None).await.unwrap();
    assert_eq!(
        engine
            .backend
            .carddav()
            .directory()
            .await
            .unwrap()
            .cards
            .len(),
        1
    );
    let requests = t.requests.lock().unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(
                |r| String::from_utf8_lossy(r.body.as_ref().unwrap()).contains("<d:sync-token>one")
            )
            .count(),
        2
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.host_str() != Some("example.test"))
            .count(),
        0
    );
}

#[tokio::test]
async fn writes_preserve_fields_and_require_current_etag() {
    let (_tmp, engine, t, account) = setup().await;
    let api = engine.backend.carddav();
    let card = api.directory().await.unwrap().cards.remove(0);
    let edit = CardDavChange::Edit {
        card: card.id,
        etag: card.etag.clone(),
        name: "Alicia".into(),
        emails: vec!["Alice@example.test".into()],
    };
    t.push(412, "");
    assert!(matches!(
        engine
            .run_carddav(account.clone(), Some(edit.clone()))
            .await,
        Err(BackendError::Conflict(_))
    ));
    t.push(204, "");
    t.card("b", "two", &CONTACT.replace("FN:Alice", "FN:Alicia"));
    engine
        .run_carddav(account.clone(), Some(edit.clone()))
        .await
        .unwrap();
    assert!(engine
        .run_carddav(account.clone(), Some(edit))
        .await
        .is_err());
    let updated = api.directory().await.unwrap().cards.remove(0);
    assert_eq!(updated.name, "Alicia");
    t.push(204, "");
    t.xml("<d:response><d:href>/books/main/a.vcf</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response><d:sync-token>three</d:sync-token>");
    engine
        .run_carddav(
            account.clone(),
            Some(CardDavChange::Delete {
                card: updated.id,
                etag: updated.etag,
            }),
        )
        .await
        .unwrap();
    assert!(api.directory().await.unwrap().cards.is_empty());
    t.push(201, "");
    t.card("c", "four", CONTACT);
    engine
        .run_carddav(
            account,
            Some(CardDavChange::Create {
                book: card.book_id,
                name: "Alice".into(),
                emails: vec!["a@example.test".into()],
            }),
        )
        .await
        .unwrap();
    let requests = t.requests.lock().unwrap();
    let writes: Vec<_> = requests
        .iter()
        .filter(|r| matches!(r.method, Method::PUT | Method::DELETE))
        .collect();
    let raw = String::from_utf8_lossy(writes[1].body.as_ref().unwrap());
    assert!(
        raw.contains("TEL:123") && raw.contains("UID:42") && raw.contains("EMAIL;TYPE=home:Alice@")
    );
    assert_eq!(writes[2].if_match.as_deref(), Some("\"b\""));
    assert_eq!(writes[3].if_match.as_deref(), Some("*"));
}
