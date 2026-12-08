#![cfg(any(target_os = "macos", windows))]

use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{Datelike, Days, Months, NaiveDate, Utc};
use futures_util::future::BoxFuture;
use lizard_mail_backend::{
    AccountKind, Backend, BackendConfig, CredentialProvider, CredentialStoragePolicy,
    ImapAccountEngineConfig, ImapCredential, ImapSecurity, ImapSettings, ImapSyncIsolationConfig,
    InitialImportStep, MessageFilter, NewAccount, SecretValue,
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use tokio_rustls::{
    rustls::{
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
        ServerConfig,
    },
    TlsAcceptor,
};

fn profile_prefix() -> &'static str {
    if cfg!(windows) {
        "Lizard IMAP "
    } else {
        "Lizard \"IMAP\" "
    }
}

const USER: &str = "reader@example.test";
const HEADERS: &str = concat!(
    "From: Sender <sender@example.test>\r\n",
    "To: Reader <reader@example.test>\r\n",
    "Subject: Native IMAP fixture\r\n",
    "Message-ID: <native-imap@example.test>\r\n",
    "Date: Mon, 16 Nov 2026 10:00:00 +0000\r\n",
    "Content-Type: text/plain; charset=utf-8\r\n\r\n"
);
const BODY: &str = "Downloaded over TLS by the isolated worker.\r\n";

struct OAuthCredential;

impl CredentialProvider for OAuthCredential {
    fn resolve<'a>(
        &'a self,
        reference: &'a str,
    ) -> BoxFuture<'a, lizard_mail_backend::Result<ImapCredential>> {
        Box::pin(async move {
            assert_eq!(reference, "test-only:desktop-imap");
            Ok(ImapCredential::OAuth2 {
                access_token: SecretValue::new("synthetic-oauth-token"),
            })
        })
    }
}

#[tokio::test]
async fn bundled_worker_syncs_a_message_over_tls_with_xoauth2() {
    let worker = std::env::var_os("LIZARD_TEST_IMAP_WORKER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_lizard-mail-sync-worker")));
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let root_der = certificate.cert.der().to_vec();
    let tls = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certificate.signing_key.serialize_der(),
        )),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(serve_mail(listener, TlsAcceptor::from(Arc::new(tls))));
    // A path with spaces exercises native profile handling while the parent
    // and worker share the database. macOS also checks Seatbelt quote escaping.
    let profile = tempfile::Builder::new()
        .prefix(profile_prefix())
        .tempdir()
        .unwrap();
    let mut config = BackendConfig::new(profile.path());
    config.credential_storage = CredentialStoragePolicy::ProfileOnly;
    let backend = Backend::open(config).await.unwrap();
    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Native TLS fixture".into(),
            kind: AccountKind::Imap,
            credential_ref: Some("test-only:desktop-imap".into()),
            imap: Some(ImapSettings {
                host: "localhost".into(),
                port,
                username: USER.into(),
                security: ImapSecurity::ImplicitTls,
            }),
        })
        .await
        .unwrap();
    let engine = backend
        .isolated_imap_account_engine(
            Arc::new(OAuthCredential),
            ImapAccountEngineConfig {
                use_webpki_roots: false,
                additional_root_certificates_der: vec![root_der],
                ..ImapAccountEngineConfig::default()
            },
            ImapSyncIsolationConfig {
                worker_path: worker,
                operation_timeout: Duration::from_secs(30),
                ..ImapSyncIsolationConfig::default()
            },
        )
        .unwrap();

    let report = engine
        .sync_once(account.id)
        .await
        .expect("synchronize using the native sandbox");
    let messages = backend
        .messages()
        .list(MessageFilter::default())
        .await
        .unwrap();
    assert_eq!(messages.items.len(), 1, "sync report: {report:?}");
    let content = backend
        .messages()
        .content_status(messages.items[0].id)
        .await
        .unwrap();
    assert_eq!(
        report.offline_downloaded_messages, 1,
        "sync report: {report:?}, content: {content:?}"
    );
    assert!(report.offline_copy_complete, "sync report: {report:?}");
    let message = backend.messages().get(messages.items[0].id).await.unwrap();
    assert!(message.body_text.contains(BODY.trim()));
    server.await.unwrap();
}

async fn serve_mail(listener: TcpListener, tls: TlsAcceptor) {
    let (stream, _) = listener.accept().await.unwrap();
    let stream = tls.accept(stream).await.unwrap();
    let mut stream = BufReader::new(stream);
    stream
        .write_all(b"* OK Lizard test IMAP server\r\n")
        .await
        .unwrap();
    let size = HEADERS.len() + BODY.len();
    loop {
        let mut line = String::new();
        assert_ne!(
            stream.read_line(&mut line).await.unwrap(),
            0,
            "IMAP worker closed before logout"
        );
        let (tag, request) = line.trim_end().split_once(' ').unwrap();
        eprintln!("fixture IMAP command: {request}");
        let response = match request {
            "CAPABILITY" => "* CAPABILITY IMAP4rev1 AUTH=XOAUTH2\r\n".into(),
            "AUTHENTICATE XOAUTH2" => {
                stream.write_all(b"+ \r\n").await.unwrap();
                let mut token = String::new();
                stream.read_line(&mut token).await.unwrap();
                let expected = format!("user={USER}\x01auth=Bearer synthetic-oauth-token\x01\x01");
                assert_eq!(STANDARD.decode(token.trim_end()).unwrap(), expected.as_bytes());
                String::new()
            }
            value if value.starts_with("LIST ") => "* LIST () \"/\" \"INBOX\"\r\n".into(),
            value if value.starts_with("LSUB ") => "* LSUB () \"/\" \"INBOX\"\r\n".into(),
            value if value.starts_with("EXAMINE ") => concat!(
                "* FLAGS (\\Seen)\r\n",
                "* 1 EXISTS\r\n",
                "* OK [UIDVALIDITY 1] Stable UIDs\r\n",
                "* OK [UIDNEXT 2] Next UID\r\n",
            ).into(),
            value if value.starts_with("UID SEARCH ") => "* SEARCH 1\r\n".into(),
            value if value.starts_with("UID FETCH ") && value.contains("HEADER.FIELDS") => format!(
                "* 1 FETCH (UID 1 FLAGS () RFC822.SIZE {size} BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" {} 1) BODY[HEADER.FIELDS (SUBJECT)] {{{}}}\r\n{HEADERS})\r\n",
                BODY.len(), HEADERS.len(),
            ),
            value if value.starts_with("UID FETCH ") && value.contains("BODY.PEEK[]") => {
                assert!(value.contains(&format!("<0.{size}>")));
                format!("* 1 FETCH (UID 1 BODY[]<0> {{{size}}}\r\n{HEADERS}{BODY})\r\n")
            }
            value if value.starts_with("UID FETCH ") && value.contains("RFC822.SIZE") => {
                format!("* 1 FETCH (UID 1 RFC822.SIZE {size})\r\n")
            }
            "LOGOUT" => "* BYE Closing fixture session\r\n".into(),
            other => panic!("unexpected IMAP command: {other}"),
        };
        stream
            .write_all(format!("{response}{tag} OK complete\r\n").as_bytes())
            .await
            .unwrap();
        if request == "LOGOUT" {
            return;
        }
    }
}

#[tokio::test]
async fn first_import_publishes_recent_mail_before_six_month_history_groups() {
    let worker = std::env::var_os("LIZARD_TEST_IMAP_WORKER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_lizard-mail-sync-worker")));
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let root = cert.cert.der().to_vec();
    let tls = TlsAcceptor::from(Arc::new(
        ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
        )
        .unwrap(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let since = (Utc::now().date_naive() - Days::new(30))
        .with_day(1)
        .unwrap();
    let next = since - Months::new(6);
    let days = [
        since + Days::new(10),
        since - Days::new(10),
        next - Days::new(10),
    ];
    let server = tokio::spawn(async move {
        for _ in 0..4 {
            let (stream, _) = listener.accept().await.unwrap();
            stream.set_nodelay(true).unwrap();
            let stream = tls.accept(stream).await.unwrap();
            serve_history_fixture(BufReader::new(stream), &days).await;
        }
    });
    let profile = tempfile::tempdir().unwrap();
    let mut config = BackendConfig::new(profile.path());
    config.credential_storage = CredentialStoragePolicy::ProfileOnly;
    let backend = Backend::open(config).await.unwrap();
    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Staged import fixture".into(),
            kind: AccountKind::Imap,
            credential_ref: Some("test-only:desktop-imap".into()),
            imap: Some(ImapSettings {
                host: "localhost".into(),
                port,
                username: USER.into(),
                security: ImapSecurity::ImplicitTls,
            }),
        })
        .await
        .unwrap();
    let engine = backend
        .isolated_imap_account_engine(
            Arc::new(OAuthCredential),
            ImapAccountEngineConfig {
                use_webpki_roots: false,
                additional_root_certificates_der: vec![root],
                ..ImapAccountEngineConfig::default()
            },
            ImapSyncIsolationConfig {
                worker_path: worker,
                operation_timeout: Duration::from_secs(30),
                ..ImapSyncIsolationConfig::default()
            },
        )
        .unwrap();
    let headers = engine
        .initial_import(account.id, InitialImportStep::RecentHeaders { since })
        .await
        .unwrap();
    assert_eq!(
        (headers.headers, headers.bodies, headers.history_before),
        (1, 0, Some(since))
    );
    assert!(backend
        .messages()
        .list(MessageFilter::default())
        .await
        .unwrap()
        .items
        .is_empty());
    let suggestions = backend
        .onboarding()
        .contact_suggestions(
            account.id,
            (Utc::now() - chrono::Duration::days(183)).timestamp(),
            20,
        )
        .await
        .unwrap();
    assert_eq!(suggestions.len(), 1);
    assert_eq!(suggestions[0].address, "history-1@example.test");

    let bodies = engine
        .initial_import(account.id, InitialImportStep::RecentBodies)
        .await
        .unwrap();
    assert_eq!((bodies.bodies, bodies.body_failures), (1, 0));
    assert_eq!(
        backend
            .messages()
            .list(MessageFilter::default())
            .await
            .unwrap()
            .items
            .len(),
        1
    );

    let step = InitialImportStep::History { before: since };
    let first_history = engine.initial_import(account.id, step).await.unwrap();
    assert_eq!(
        (
            first_history.headers,
            first_history.bodies,
            first_history.history_before
        ),
        (1, 1, Some(next))
    );
    assert_eq!(
        backend
            .messages()
            .list(MessageFilter::default())
            .await
            .unwrap()
            .items
            .len(),
        2
    );
    let replay = engine.initial_import(account.id, step).await.unwrap();
    assert_eq!(replay.history_before, Some(next));

    let tail = engine
        .initial_import(account.id, InitialImportStep::History { before: next })
        .await
        .unwrap();
    assert_eq!(
        (tail.headers, tail.bodies, tail.history_before),
        (1, 1, None)
    );
    assert_eq!(
        backend
            .messages()
            .list(MessageFilter::default())
            .await
            .unwrap()
            .items
            .len(),
        3
    );
    server.await.unwrap();
}

async fn serve_history_fixture<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: BufReader<T>,
    days: &[NaiveDate],
) {
    use std::fmt::Write;
    let headers = days.iter().enumerate().map(|(index, _)| {
        let uid = index + 1;
        format!("From: History {uid} <history-{uid}@example.test>\r\nTo: {USER}\r\nSubject: History {uid}\r\nMessage-ID: <history-{uid}@example.test>\r\nContent-Type: text/plain\r\n\r\n")
    }).collect::<Vec<_>>();
    stream
        .write_all(b"* OK Lizard history fixture\r\n")
        .await
        .unwrap();
    loop {
        let mut line = String::new();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
        let (tag, request) = line.trim_end().split_once(' ').unwrap();
        let mut response = String::new();
        match request {
            "CAPABILITY" => response.push_str("* CAPABILITY IMAP4rev1 AUTH=XOAUTH2\r\n"),
            "AUTHENTICATE XOAUTH2" => {
                stream.write_all(b"+ \r\n").await.unwrap();
                let mut token = String::new();
                stream.read_line(&mut token).await.unwrap();
                assert_eq!(STANDARD.decode(token.trim_end()).unwrap(), format!("user={USER}\x01auth=Bearer synthetic-oauth-token\x01\x01").as_bytes());
            }
            value if value.starts_with("LIST ") => response.push_str("* LIST () \"/\" \"INBOX\"\r\n"),
            value if value.starts_with("LSUB ") => response.push_str("* LSUB () \"/\" \"INBOX\"\r\n"),
            value if value.starts_with("EXAMINE ") => response.push_str("* FLAGS (\\Seen)\r\n* 3 EXISTS\r\n* OK [UIDVALIDITY 1] Stable UIDs\r\n* OK [UIDNEXT 4] Next UID\r\n"),
            value if value.starts_with("UID SEARCH ") => {
                let terms = value.split_whitespace().collect::<Vec<_>>();
                let date = |value| chrono::NaiveDate::parse_from_str(value, "%d-%b-%Y").unwrap();
                response.push_str("* SEARCH");
                for (index, day) in days.iter().enumerate() {
                    let inside = terms[2..].chunks_exact(2).all(|pair| match pair[0] {
                        "SINCE" => *day >= date(pair[1]),
                        "BEFORE" => *day < date(pair[1]),
                        _ => panic!("unexpected search options: {value}"),
                    });
                    if inside { write!(response, " {}", index + 1).unwrap(); }
                }
                response.push_str("\r\n");
            }
            value if value.starts_with("UID FETCH ") => {
                let (uids, fields) = value.strip_prefix("UID FETCH ").unwrap().split_once(' ').unwrap();
                for uid in uids.split(',').map(|uid| uid.parse::<usize>().unwrap()) {
                    let header = &headers[uid - 1];
                    let size = header.len() + BODY.len();
                    let date = days[uid - 1].format("%d-%b-%Y");
                    if fields.contains("HEADER.FIELDS") {
                        write!(response, "* {uid} FETCH (UID {uid} FLAGS () RFC822.SIZE {size} INTERNALDATE \"{date} 12:00:00 +0000\" BODYSTRUCTURE (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" {} 1) BODY[HEADER.FIELDS (SUBJECT)] {{{}}}\r\n{header})\r\n", BODY.len(), header.len()).unwrap();
                    } else if fields.contains("BODY.PEEK[]") {
                        assert!(fields.contains(&format!("<0.{size}>")));
                        write!(response, "* {uid} FETCH (UID {uid} BODY[]<0> {{{size}}}\r\n{header}{BODY})\r\n").unwrap();
                    } else {
                        assert!(fields.contains("RFC822.SIZE"));
                        write!(response, "* {uid} FETCH (UID {uid} RFC822.SIZE {size})\r\n").unwrap();
                    }
                }
            }
            "LOGOUT" => response.push_str("* BYE Closing history fixture\r\n"),
            other => panic!("unexpected IMAP command: {other}"),
        }
        write!(response, "{tag} OK complete\r\n").unwrap();
        stream.write_all(response.as_bytes()).await.unwrap();
        if request == "LOGOUT" {
            break;
        }
    }
}
