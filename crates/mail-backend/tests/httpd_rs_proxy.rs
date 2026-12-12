#![cfg(target_os = "linux")]

use lizard_mail_backend::http_api::{Access, Devices, PairResponse};
use lizard_mail_backend::{Backend, BackendConfig};
use reqwest::{RequestBuilder, StatusCode};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener as StdTcpListener};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::process::{Child, Command};

fn free_port() -> u16 {
    StdTcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn wait_for_port(port: u16, child: &mut Child, name: &str) {
    for _ in 0..200 {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok()
        {
            return;
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("{name} exited during startup with {status}");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{name} did not listen on 127.0.0.1:{port}");
}

fn httpd_config(root: &Path, public_port: u16, backend_port: u16) -> String {
    let metadata = fs::metadata(root).unwrap();
    format!(
        "ServerRoot {root}\n\
         Listen 127.0.0.1:{public_port}\n\
         ServerName localhost\n\
         User {uid}\n\
         Group {gid}\n\
         PidFile {root}/httpd-rs.pid\n\
         ErrorLog {root}/error.log\n\
         DocumentRoot {root}/www\n\
         <Directory {root}/www>\n\
         Require all denied\n\
         </Directory>\n\
         ProxyPass / http://127.0.0.1:{backend_port}/\n\
         ProxyPassReverse / http://127.0.0.1:{backend_port}/\n",
        root = root.display(),
        uid = metadata.uid(),
        gid = metadata.gid(),
    )
}

fn httpd_binary() -> PathBuf {
    std::env::var_os("LIZARD_HTTPD_RS_BIN")
        .map(PathBuf::from)
        .expect("set LIZARD_HTTPD_RS_BIN to a pinned httpd-rs binary")
}

fn json_request(request: RequestBuilder, value: &impl Serialize) -> RequestBuilder {
    request
        .header("content-type", "application/json")
        .body(serde_json::to_vec(value).unwrap())
}

async fn response_json<T: DeserializeOwned>(response: reqwest::Response) -> T {
    serde_json::from_slice(&response.bytes().await.unwrap()).unwrap()
}

#[tokio::test]
#[ignore = "requires a pinned httpd-rs binary; exercised by httpd-rs-proxy.yml"]
async fn pairing_and_authenticated_rpc_survive_the_httpd_rs_proxy() {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let temporary = tempfile::tempdir().unwrap();
    let profile = temporary.path().join("profile");
    let proxy_root = temporary.path().join("httpd");
    fs::create_dir_all(proxy_root.join("www")).unwrap();

    let backend = Backend::open(BackendConfig::new(&profile)).await.unwrap();
    drop(backend);
    let devices = Devices::open(&profile).await.unwrap();
    let invitation = devices.invite(Access::ReadOnly).await.unwrap();

    let backend_port = free_port();
    let public_port = free_port();
    let mut backend = Command::new(env!("CARGO_BIN_EXE_lizard-mail-server"))
        .arg("--remote")
        .arg("--profile")
        .arg(&profile)
        .arg("--port")
        .arg(backend_port.to_string())
        .arg("--allow-unreserved-loopback")
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    wait_for_port(backend_port, &mut backend, "Lizard backend").await;

    let config = proxy_root.join("httpd.conf");
    fs::write(
        &config,
        httpd_config(&proxy_root, public_port, backend_port),
    )
    .unwrap();
    let mut proxy = Command::new(httpd_binary())
        .arg("-X")
        .arg("-d")
        .arg(&proxy_root)
        .arg("-f")
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    wait_for_port(public_port, &mut proxy, "httpd-rs proxy").await;

    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let origin = format!("http://127.0.0.1:{public_port}");
    let unauthenticated = json_request(
        http.post(format!("{origin}/v1/rpc/accounts/list")),
        &Value::Null,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        unauthenticated.headers().get("cache-control").unwrap(),
        "no-store"
    );

    let paired = json_request(
        http.post(format!("{origin}/v1/pairing/redeem")),
        &json!({"code": invitation, "label": "httpd-rs integration"}),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(paired.status(), StatusCode::OK);
    let paired: PairResponse = response_json(paired).await;

    let accounts = json_request(
        http.post(format!("{origin}/v1/rpc/accounts/list"))
            .bearer_auth(&paired.token),
        &Value::Null,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(accounts.status(), StatusCode::OK);
    assert_eq!(response_json::<Value>(accounts).await, json!([]));

    proxy.kill().await.unwrap();
    backend.kill().await.unwrap();
}
