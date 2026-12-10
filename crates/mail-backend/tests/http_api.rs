use lizard_mail_backend::http_api::{Access, Devices, HttpClient, PairResponse, Token};
use lizard_mail_backend::{Backend, BackendConfig, IngestMessage, Message, MessageId};
use reqwest::{Client, Response, StatusCode};
use serde_json::{json, Value};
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
    command.arg("--profile").arg(profile).kill_on_drop(true);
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
        .strip_prefix("Lizard Mail server listening on ")
        .expect(&line);
    (child, format!("http://{address}"))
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
async fn local_mode_requires_the_startup_token_and_reads_mail() {
    let profile = tempfile::tempdir().unwrap();
    let rejected = command(profile.path())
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
    let mut child = command(profile.path())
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
    let accounts: Vec<lizard_mail_backend::Account> =
        reused.call("accounts/list", &()).await.unwrap();
    assert!(accounts.is_empty());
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
