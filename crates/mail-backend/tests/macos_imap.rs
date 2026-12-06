#![cfg(target_os = "macos")]

use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::future::BoxFuture;
use lizard_mail_backend::{
    AccountKind, Backend, BackendConfig, CredentialProvider, CredentialStoragePolicy,
    ImapAccountEngineConfig, ImapCredential, ImapSecurity, ImapSettings, ImapSyncIsolationConfig,
    MessageFilter, NewAccount, SecretValue,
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

const USER: &str = "reader@example.test";
const HEADERS: &str = concat!(
    "From: Sender <sender@example.test>\r\n",
    "To: Reader <reader@example.test>\r\n",
    "Subject: macOS IMAP fixture\r\n",
    "Message-ID: <macos-imap@example.test>\r\n",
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
            assert_eq!(reference, "test-only:macos");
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
    // A quoted path exercises the same Seatbelt literal escaping needed by
    // real profile paths while the parent and worker share the database.
    let profile = tempfile::Builder::new()
        .prefix("Lizard \"IMAP\" ")
        .tempdir()
        .unwrap();
    let mut config = BackendConfig::new(profile.path());
    config.credential_storage = CredentialStoragePolicy::ProfileOnly;
    let backend = Backend::open(config).await.unwrap();
    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Mac TLS fixture".into(),
            kind: AccountKind::Imap,
            credential_ref: Some("test-only:macos".into()),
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
        .expect("synchronize using the macOS sandbox");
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
