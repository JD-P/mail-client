use lizard_mail_backend::http_api::{Access, Devices, HttpClient, PairResponse, Token};
use lizard_mail_backend::{
    AccountKind, Backend, BackendConfig, FolderKind, ImapSecurity, ImapSettings, IngestMessage,
    Message, MessageId, NewAccount, NewFolder, RemoteMessageIdentity,
};
use reqwest::{Body, Client, Response, StatusCode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};

const STRICT_REJECTIONS: &[(&str, &[u8])] = &[
    (
        "leading empty line",
        b"\r\nGET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    ),
    (
        "duplicate content length",
        b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    ),
    (
        "content length and transfer encoding",
        b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
    ),
    (
        "duplicate transfer encoding",
        b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
    ),
    (
        "bare LF",
        b"GET / HTTP/1.1\nHost: localhost\nConnection: close\n\n",
    ),
    (
        "proxy connection",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nProxy-Connection: close\r\n\r\n",
    ),
    (
        "duplicate connection",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n",
    ),
    (
        "unknown connection nomination",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: x-hop, close\r\nX-Hop: value\r\n\r\n",
    ),
    (
        "unnominated TE trailers",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nTE: trailers\r\nConnection: close\r\n\r\n",
    ),
    (
        "unsupported expectation",
        b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nExpect: other\r\nConnection: close\r\n\r\n{}",
    ),
    (
        "duplicate host",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nHost: example.test\r\nConnection: close\r\n\r\n",
    ),
    (
        "missing HTTP/1.1 host",
        b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
    ),
    (
        "fragment in target",
        b"GET /path#fragment HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    ),
];

fn command(profile: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_lizard-mail-server"));
    command
        .arg("--profile")
        .arg(profile)
        .arg("--allow-unreserved-loopback")
        .kill_on_drop(true);
    command
}

fn http() -> Client {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

async fn request(
    client: &Client,
    origin: &str,
    route: &str,
    token: Option<&str>,
    args: Value,
) -> Response {
    let mut request = client
        .post(format!("{origin}/v1/{route}"))
        .header("content-type", "application/json")
        .body(args.to_string());
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    request.send().await.unwrap()
}

async fn wait_line(reader: impl tokio::io::AsyncRead + Unpin) -> String {
    let mut line = String::new();
    tokio::time::timeout(
        Duration::from_secs(25),
        BufReader::new(reader).read_line(&mut line),
    )
    .await
    .expect("server startup deadline")
    .unwrap();
    line
}

async fn remote(profile: &Path) -> (Child, String) {
    let mut child = command(profile)
        .arg("--port")
        .arg("0")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let line = wait_line(child.stderr.take().unwrap()).await;
    let address = line
        .trim_end()
        .strip_prefix("Parr Mail server listening on ")
        .expect(&line);
    (child, format!("http://{address}"))
}

async fn pair_device(
    devices: &Devices,
    client: &Client,
    origin: &str,
    access: Access,
    label: &str,
) -> PairResponse {
    let code = devices.invite(access).await.unwrap();
    let response = request(
        client,
        origin,
        "pairing/redeem",
        None,
        json!({"code": code, "label": label}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    body(response).await
}

#[derive(Clone, Copy, Debug)]
enum RoutePermission {
    Read,
    Write,
    Local,
    Admin,
    LocalOrAdmin,
}

impl RoutePermission {
    fn remote_allows(self, access: Access) -> bool {
        match self {
            Self::Read => true,
            Self::Write => access != Access::ReadOnly,
            Self::Local => false,
            Self::Admin | Self::LocalOrAdmin => access == Access::Admin,
        }
    }

    fn local_allows(self) -> bool {
        true
    }
}

fn catalog_routes() -> Vec<(String, RoutePermission)> {
    let mut service = None;
    let mut routes = Vec::new();
    for line in include_str!("../src/http_api/catalog.rs").lines() {
        let line = line.trim();
        let words = line.split_whitespace().collect::<Vec<_>>();
        if words.len() == 3
            && words[2] == "{"
            && words[0].chars().all(|character| {
                character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
            })
        {
            service = Some(words[0]);
            continue;
        }
        let permission = [
            ("Read ", RoutePermission::Read),
            ("Write ", RoutePermission::Write),
            ("Local ", RoutePermission::Local),
            ("Admin ", RoutePermission::Admin),
        ]
        .into_iter()
        .find_map(|(prefix, permission)| line.strip_prefix(prefix).map(|line| (line, permission)));
        let Some((signature, permission)) = permission else {
            continue;
        };
        let method = signature.split_once('(').unwrap().0;
        routes.push((format!("{}/{}", service.unwrap(), method), permission));
    }
    assert_eq!(routes.len(), 205, "catalog parser must cover every RPC");
    routes
}

fn all_rpc_routes() -> Vec<(String, RoutePermission)> {
    let mut routes = catalog_routes();
    routes.extend(
        [
            ("events/cursor", RoutePermission::Read),
            ("oauth/begin", RoutePermission::Admin),
            ("oauth/begin_with_sender_name", RoutePermission::Admin),
            ("oauth/finish", RoutePermission::Admin),
            ("oauth/cancel", RoutePermission::Admin),
            ("oauth/status", RoutePermission::Admin),
            ("events/changes_since", RoutePermission::Read),
            ("reader/load", RoutePermission::Read),
            ("reader/metadata", RoutePermission::Read),
            ("reader/remote_image_preference", RoutePermission::Read),
            ("mime/read_attachment", RoutePermission::Read),
            ("reader/enable_remote_images_once", RoutePermission::Write),
            ("reader/answer_remote_image_prompt", RoutePermission::Write),
            ("drafts/add_attachment", RoutePermission::Write),
            ("preferences/get", RoutePermission::Local),
            ("preferences/set", RoutePermission::Local),
            ("preferences/remove", RoutePermission::Local),
            ("local/import_secret_key", RoutePermission::Local),
            ("local/export_secret_key", RoutePermission::Local),
            ("local/backup_profile", RoutePermission::Local),
            ("local/import_mail", RoutePermission::Local),
            ("local/export_mail", RoutePermission::Local),
            ("local/credential_kind", RoutePermission::LocalOrAdmin),
            ("local/add_account", RoutePermission::LocalOrAdmin),
            (
                "accounts/add_with_credential_and_sender_name",
                RoutePermission::LocalOrAdmin,
            ),
            (
                "local/set_account_credential",
                RoutePermission::LocalOrAdmin,
            ),
            ("local/configure_smtp", RoutePermission::LocalOrAdmin),
            ("local/add_carddav_account", RoutePermission::LocalOrAdmin),
            ("local/add_calendar_account", RoutePermission::LocalOrAdmin),
            (
                "local/set_calendar_credential",
                RoutePermission::LocalOrAdmin,
            ),
            ("imap/state", RoutePermission::Read),
            ("imap/mailbox_states", RoutePermission::Read),
            ("imap/sync_once", RoutePermission::Write),
            ("imap/create_mailbox", RoutePermission::Write),
            ("imap/rename_mailbox", RoutePermission::Write),
            ("imap/delete_mailbox", RoutePermission::Write),
            (
                "imap/delete_mailbox_with_disposition",
                RoutePermission::Write,
            ),
            ("imap/set_mailbox_subscription", RoutePermission::Write),
            ("imap/fetch_message_content", RoutePermission::Write),
            ("imap/initial_import", RoutePermission::Write),
            ("jmap/add_account", RoutePermission::Admin),
            ("accounts/change_connection", RoutePermission::Admin),
            ("jmap/update_account", RoutePermission::Admin),
            ("caldav/discover", RoutePermission::Write),
            ("caldav/sync_calendar", RoutePermission::Write),
            ("caldav/create_event", RoutePermission::Write),
            ("caldav/update_event", RoutePermission::Write),
            ("caldav/delete_event", RoutePermission::Write),
        ]
        .into_iter()
        .map(|(route, permission)| (route.to_owned(), permission)),
    );
    assert_eq!(routes.len(), 253, "manual RPC inventory changed");
    routes
}

fn direct_dispatch_routes(source: &str) -> BTreeSet<String> {
    source
        .lines()
        .filter_map(|line| {
            line.trim_start()
                .split_once(" if ")
                .or_else(|| line.trim_start().split_once("=>"))
                .map(|(pattern, _)| pattern)
        })
        .flat_map(|pattern| pattern.split('|'))
        .filter_map(|route| route.trim().strip_prefix('"')?.strip_suffix('"'))
        .filter(|route| route.contains('/'))
        .map(str::to_owned)
        .collect()
}

fn engine_dispatch_routes() -> BTreeSet<String> {
    let mut prefix = None;
    let mut routes = BTreeSet::new();
    for line in include_str!("../src/http_api/engines.rs").lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix('"') {
            if let Some((candidate, suffix)) = rest.split_once('"') {
                if suffix.contains(" managed_") && matches!(candidate, "imap" | "caldav") {
                    prefix = Some(candidate);
                    continue;
                }
            }
        }
        let Some(current_prefix) = prefix else {
            continue;
        };
        if line == "}" {
            prefix = None;
            continue;
        }
        if line.ends_with(';') && line.contains(" -> ") {
            let method = line.split_once('(').unwrap().0.trim();
            routes.insert(format!("{current_prefix}/{method}"));
        }
    }
    routes.insert("imap/initial_import".into());
    routes
}

#[test]
fn authorization_inventory_covers_manual_dispatch_sources() {
    let catalog = catalog_routes()
        .into_iter()
        .map(|(route, _)| route)
        .collect::<BTreeSet<_>>();
    let all = all_rpc_routes()
        .into_iter()
        .map(|(route, _)| route)
        .collect::<BTreeSet<_>>();
    let expected_engines = all
        .iter()
        .filter(|route| route.starts_with("imap/") || route.starts_with("caldav/"))
        .cloned()
        .collect::<BTreeSet<_>>();
    let expected_special = all
        .difference(&catalog)
        .filter(|route| !expected_engines.contains(*route))
        .cloned()
        .collect::<BTreeSet<_>>();
    assert_eq!(
        direct_dispatch_routes(include_str!("../src/http_api/special.rs")),
        expected_special,
        "special dispatcher changed without an authorization-matrix entry"
    );
    assert_eq!(
        engine_dispatch_routes(),
        expected_engines,
        "engine dispatcher changed without an authorization-matrix entry"
    );
}

fn profile_snapshot(root: &Path) -> Vec<(String, [u8; 32])> {
    fn walk(root: &Path, directory: &Path, files: &mut Vec<(String, [u8; 32])>) {
        let mut entries = fs::read_dir(directory)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                walk(root, &path, files);
            } else if kind.is_file() {
                let relative = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                // Turso rewrites WAL/shared-memory bookkeeping while opening
                // and reading an otherwise unchanged database. The durable
                // database plus every blob, credential and index file remain
                // in this snapshot; the change cursor below covers logical
                // database mutation.
                if matches!(relative.as_str(), "mail.db-wal" | "mail.db-tshm") {
                    continue;
                }
                files.push((relative, Sha256::digest(fs::read(path).unwrap()).into()));
            }
        }
    }
    let mut files = Vec::new();
    walk(root, root, &mut files);
    files
}

async fn change_cursor(client: &Client, origin: &str, token: &str) -> Value {
    let response = request(
        client,
        origin,
        "rpc/events/cursor",
        Some(token),
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    body(response).await
}

async fn body<T: serde::de::DeserializeOwned>(response: Response) -> T {
    serde_json::from_slice(&response.bytes().await.unwrap()).unwrap()
}

async fn raw_request(origin: &str, request: &[u8]) -> Vec<u8> {
    let address = origin.strip_prefix("http://").unwrap();
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .expect("strict rejection deadline")
        .unwrap();
    response
}

#[tokio::test]
async fn live_server_rejects_every_frozen_hyper_differential() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    drop(backend);
    let (mut server, origin) = remote(profile.path()).await;
    for (name, raw) in STRICT_REJECTIONS {
        let response = raw_request(&origin, raw).await;
        assert!(
            response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
            "live server did not reject {name}: {}",
            String::from_utf8_lossy(&response)
        );
    }
    server.kill().await.unwrap();
}

#[tokio::test]
async fn remote_mode_fails_closed_without_a_reserved_listener() {
    let profile = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_lizard-mail-server"));
    let rejected = command
        .arg("--profile")
        .arg(profile.path())
        .arg("--remote")
        .arg("--port")
        .arg("0")
        .output()
        .await
        .unwrap();
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    assert!(String::from_utf8_lossy(&rejected.stderr)
        .contains("requires a service-manager-reserved loopback listener"));
    assert!(!profile.path().join("mail.db").exists());
}

#[tokio::test]
async fn local_mode_requires_the_startup_token_and_reads_mail() {
    let profile = tempfile::tempdir().unwrap();
    let mut rejected_command = Command::new(env!("CARGO_BIN_EXE_lizard-mail-server"));
    let rejected = rejected_command
        .arg("--profile")
        .arg(profile.path())
        .arg("--local")
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("32-byte startup token"));
    assert!(!profile.path().join("mail.db").exists());

    let token = Token::generate().unwrap();
    let mut child_command = Command::new(env!("CARGO_BIN_EXE_lizard-mail-server"));
    let mut child = child_command
        .arg("--profile")
        .arg(profile.path())
        .arg("--local")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = child.stdin.take().unwrap();
    pipe.write_all(token.bytes()).await.unwrap();
    drop(pipe);
    let port = wait_line(child.stdout.take().unwrap())
        .await
        .trim()
        .parse::<u16>()
        .unwrap();
    let origin = format!("http://127.0.0.1:{port}");
    let http = http();
    let response = http
        .post(format!("{origin}/v1/rpc/accounts/list"))
        .header("user-agent", "LIZARD-MAIL-CLIENT")
        .header("forwarded", "for=127.0.0.1")
        .body("null")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let short = request(
        &http,
        &origin,
        "rpc/accounts/list",
        Some("AAAAAA"),
        Value::Null,
    )
    .await;
    assert_eq!(short.status(), StatusCode::UNAUTHORIZED);
    let reused = HttpClient::local(Path::new("no-second-backend-to-launch"), profile.path())
        .await
        .unwrap();
    let build = lizard_mail_backend::http_api::MailClient::Http(reused.clone())
        .build_identity()
        .await
        .unwrap();
    assert_eq!(build.version, env!("CARGO_PKG_VERSION"));
    assert!(!build.commit.is_empty());
    let accounts: Vec<lizard_mail_backend::Account> =
        reused.call("accounts/list", &()).await.unwrap();
    assert!(accounts.is_empty());
    let client = lizard_mail_backend::http_api::MailClient::Http(reused.clone());
    let books = client.carddav();
    let id = books
        .add_account(
            "Directory fixture".into(),
            "https://directory.example.test/dav/".into(),
            "reader".into(),
            lizard_mail_backend::ImapCredential::Password(lizard_mail_backend::SecretValue::new(
                "carddav-test-password",
            )),
        )
        .await
        .unwrap();
    let snapshot = books.directory().await.unwrap();
    assert_eq!(snapshot.accounts.len(), 1);
    assert_eq!(snapshot.accounts[0].id, id);
    assert!(snapshot.cards.is_empty());
    let wire: Value = reused.call("carddav/directory", &()).await.unwrap();
    let wire = wire.to_string();
    assert!(!wire.contains("carddav-test-password"));
    assert!(!wire.contains("credential_ref"));
    books.remove_account(id).await.unwrap();
    assert!(books.directory().await.unwrap().accounts.is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let record = profile.path().join("http-runtime/local.json");
        assert_eq!(
            std::fs::metadata(record).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let encoded = token.encode();
    let message = IngestMessage::local(
        b"From: sender@example.test\r\nSubject: Transport fixture\r\n\r\nHello over HTTP".to_vec(),
    );
    let id: MessageId = body(
        request(
            &http,
            &origin,
            "rpc/messages/ingest",
            Some(&encoded),
            json!([message]),
        )
        .await,
    )
    .await;
    let message: Message = body(
        request(
            &http,
            &origin,
            "rpc/messages/get",
            Some(&encoded),
            json!([id]),
        )
        .await,
    )
    .await;
    assert_eq!(
        message.summary.subject.as_deref(),
        Some("Transport fixture")
    );
    let comparisons = client.contacts().similar_addresses("sender2@example.test".into()).await.unwrap();
    assert!(comparisons.contacts.is_empty());
    assert_eq!(comparisons.blue[0].address, "sender@example.test");
    child.kill().await.unwrap();
}

#[tokio::test]
async fn default_server_requires_pairing_and_keeps_device_credentials_across_restart() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    drop(backend);
    let (mut server, origin) = remote(profile.path()).await;
    let http = http();
    assert_eq!(
        request(&http, &origin, "rpc/accounts/list", None, Value::Null)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let devices = Devices::open(profile.path()).await.unwrap();
    let code = devices.invite(Access::ReadOnly).await.unwrap();
    assert_eq!(code.split('-').map(str::len).collect::<Vec<_>>(), [4, 4, 5]);
    let args = json!({"code": code, "label": "External client"});
    let (first, second) = tokio::join!(
        request(&http, &origin, "pairing/redeem", None, args.clone()),
        request(&http, &origin, "pairing/redeem", None, args.clone()),
    );
    assert_ne!(
        first.status() == StatusCode::OK,
        second.status() == StatusCode::OK
    );
    let paired = if first.status() == StatusCode::OK {
        first
    } else {
        second
    };
    assert_eq!(paired.status(), StatusCode::OK);
    let pair: PairResponse = body(paired).await;
    assert_eq!(pair.token.len(), 43);
    assert_eq!(
        request(&http, &origin, "pairing/redeem", None, args)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            &http,
            &origin,
            "rpc/accounts/list",
            Some(&pair.token),
            Value::Null
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        request(
            &http,
            &origin,
            "rpc/threads/set_work_state",
            Some(&pair.token),
            Value::Null
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert!(devices
        .list()
        .await
        .unwrap()
        .iter()
        .any(|device| device.id == pair.device.id));
    server.kill().await.unwrap();
    let (mut server, origin) = remote(profile.path()).await;
    assert_eq!(
        request(
            &http,
            &origin,
            "rpc/accounts/list",
            Some(&pair.token),
            Value::Null
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert!(devices.revoke(&pair.device.id).await.unwrap());
    assert_eq!(
        request(
            &http,
            &origin,
            "rpc/accounts/list",
            Some(&pair.token),
            Value::Null
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    server.kill().await.unwrap();
}

#[tokio::test]
async fn every_rpc_has_the_expected_remote_credential_class() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    drop(backend);
    let (mut server, origin) = remote(profile.path()).await;
    let http = http();
    let devices = Devices::open(profile.path()).await.unwrap();
    let readers = [
        (
            Access::ReadOnly,
            pair_device(
                &devices,
                &http,
                &origin,
                Access::ReadOnly,
                "authorization matrix read only",
            )
            .await,
        ),
        (
            Access::ReadWrite,
            pair_device(
                &devices,
                &http,
                &origin,
                Access::ReadWrite,
                "authorization matrix read write",
            )
            .await,
        ),
        (
            Access::Admin,
            pair_device(
                &devices,
                &http,
                &origin,
                Access::Admin,
                "authorization matrix admin",
            )
            .await,
        ),
    ];
    let before = change_cursor(&http, &origin, &readers[2].1.token).await;

    server.kill().await.unwrap();
    let files_before = profile_snapshot(profile.path());
    let (new_server, new_origin) = remote(profile.path()).await;
    server = new_server;
    let origin = new_origin;

    for (route, permission) in all_rpc_routes() {
        let unauthenticated =
            request(&http, &origin, &format!("rpc/{route}"), None, json!({})).await;
        assert_eq!(
            unauthenticated.status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated {route}"
        );
        for (access, paired) in &readers {
            let response = request(
                &http,
                &origin,
                &format!("rpc/{route}"),
                Some(&paired.token),
                json!({}),
            )
            .await;
            if permission.remote_allows(*access) {
                assert!(
                    !matches!(
                        response.status(),
                        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
                    ),
                    "{access:?} should reach {route}, got {}",
                    response.status()
                );
            } else {
                assert_eq!(
                    response.status(),
                    StatusCode::FORBIDDEN,
                    "{access:?} should not reach {route}"
                );
            }
        }
    }

    for route in ["devices/invite", "devices/list", "devices/revoke"] {
        assert_eq!(
            request(&http, &origin, &format!("rpc/{route}"), None, json!({}),)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        for (access, paired) in &readers {
            let status = request(
                &http,
                &origin,
                &format!("rpc/{route}"),
                Some(&paired.token),
                json!({}),
            )
            .await
            .status();
            if *access == Access::Admin {
                assert!(
                    !matches!(
                        status,
                        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
                    ),
                    "admin should reach {route}, got {status}"
                );
            } else {
                assert_eq!(status, StatusCode::FORBIDDEN, "{access:?} reached {route}");
            }
        }
    }
    assert_eq!(
        request(
            &http,
            &origin,
            "rpc/not/a/real/operation",
            Some(&readers[2].1.token),
            json!({}),
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        change_cursor(&http, &origin, &readers[2].1.token).await,
        before,
        "authorization probes changed backend state"
    );
    server.kill().await.unwrap();
    assert_eq!(
        profile_snapshot(profile.path()),
        files_before,
        "authorization probes changed profile files"
    );
}

#[tokio::test]
async fn local_startup_credential_reaches_local_operations_only() {
    let profile = tempfile::tempdir().unwrap();
    let token = Token::generate().unwrap();
    let mut child_command = Command::new(env!("CARGO_BIN_EXE_lizard-mail-server"));
    let mut child = child_command
        .arg("--profile")
        .arg(profile.path())
        .arg("--local")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(token.bytes())
        .await
        .unwrap();
    let port = wait_line(child.stdout.take().unwrap())
        .await
        .trim()
        .parse::<u16>()
        .unwrap();
    let origin = format!("http://127.0.0.1:{port}");
    let http = http();
    let token = token.encode();
    let before = change_cursor(&http, &origin, &token).await;

    for (route, permission) in all_rpc_routes() {
        assert!(permission.local_allows());
        let response = request(
            &http,
            &origin,
            &format!("rpc/{route}"),
            Some(&token),
            json!({}),
        )
        .await;
        assert!(
            !matches!(
                response.status(),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
            ),
            "local startup credential should reach {route}, got {}",
            response.status()
        );
    }
    for route in ["devices/invite", "devices/list", "devices/revoke"] {
        assert_eq!(
            request(
                &http,
                &origin,
                &format!("rpc/{route}"),
                Some(&token),
                json!({}),
            )
            .await
            .status(),
            StatusCode::NOT_FOUND,
            "local mode exposed {route}"
        );
    }
    assert_eq!(
        change_cursor(&http, &origin, &token).await,
        before,
        "local authorization probes changed backend state"
    );
    child.kill().await.unwrap();
}

#[tokio::test]
async fn revocation_invalidates_a_request_whose_body_is_still_arriving() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    drop(backend);
    let (mut server, origin) = remote(profile.path()).await;
    let http = http();
    let devices = Devices::open(profile.path()).await.unwrap();
    let writer = pair_device(
        &devices,
        &http,
        &origin,
        Access::ReadWrite,
        "device revoked mid-request",
    )
    .await;
    let auditor = pair_device(
        &devices,
        &http,
        &origin,
        Access::Admin,
        "revocation test auditor",
    )
    .await;
    let before: Value = body(
        request(
            &http,
            &origin,
            "rpc/events/cursor",
            Some(&auditor.token),
            Value::Null,
        )
        .await,
    )
    .await;

    let contact = lizard_mail_backend::NewContact {
        display_name: "Must not arrive".into(),
        addresses: vec![lizard_mail_backend::ContactAddress {
            address: "revoked@example.test".into(),
            accepted_name: None,
        }],
    };
    let encoded = serde_json::to_vec(&(contact,)).unwrap();
    let encoded_length = encoded.len();
    let (release, stalled) = tokio::sync::oneshot::channel::<()>();
    let stream = futures_util::stream::once(async move {
        stalled.await.unwrap();
        Ok::<_, std::io::Error>(encoded)
    });
    let pending = http
        .post(format!("{origin}/v1/rpc/contacts/add"))
        .bearer_auth(&writer.token)
        .header("content-type", "application/json")
        .header("content-length", encoded_length)
        .body(Body::wrap_stream(stream))
        .send();
    let pending = tokio::spawn(pending);
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert!(devices.revoke(&writer.device.id).await.unwrap());
    release.send(()).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(3), pending)
        .await
        .expect("revoked request response deadline")
        .expect("revoked request task")
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let after: Value = body(
        request(
            &http,
            &origin,
            "rpc/events/cursor",
            Some(&auditor.token),
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(after, before, "revoked request changed backend state");
    server.kill().await.unwrap();
}

#[tokio::test]
async fn remote_devices_cannot_assert_message_delivery_provenance() {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Provider fixture".into(),
            kind: AccountKind::Imap,
            credential_ref: Some("test-only:http-provenance".into()),
            imap: Some(ImapSettings {
                host: "mail.example.test".into(),
                port: 993,
                username: "reader@example.test".into(),
                security: ImapSecurity::ImplicitTls,
            }),
        })
        .await
        .unwrap();
    backend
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
    drop(backend);

    let (mut server, origin) = remote(profile.path()).await;
    let http = http();
    let devices = Devices::open(profile.path()).await.unwrap();
    let writer = pair_device(
        &devices,
        &http,
        &origin,
        Access::ReadWrite,
        "untrusted provenance writer",
    )
    .await;
    let auditor = pair_device(
        &devices,
        &http,
        &origin,
        Access::Admin,
        "provenance test auditor",
    )
    .await;
    let before = change_cursor(&http, &origin, &auditor.token).await;
    let forged = IngestMessage {
        raw: concat!(
            "From: Forged <forged@example.com>\r\n",
            "To: reader@example.test\r\n",
            "Subject: Forged provider evidence\r\n",
            "Authentication-Results: mx.provider.example; ",
            "dkim=pass header.d=example.com; dmarc=pass header.from=example.com\r\n",
            "\r\n",
            "This did not arrive through the configured provider.\r\n"
        )
        .as_bytes()
        .to_vec(),
        remote: Some(RemoteMessageIdentity {
            account_id: account.id,
            folder_id: folder.id,
            uid_validity: 7,
            uid: 99,
            mod_sequence: None,
            flags: Vec::new(),
        }),
        received_at: None,
        user_classification: None,
    };
    let response = request(
        &http,
        &origin,
        "rpc/messages/ingest",
        Some(&writer.token),
        json!([forged]),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        change_cursor(&http, &origin, &auditor.token).await,
        before,
        "forbidden provenance assertion changed backend state"
    );
    server.kill().await.unwrap();
}
