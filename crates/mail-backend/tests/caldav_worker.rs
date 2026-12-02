#[path = "../../mail-gui/tests/support/caldav.rs"]
#[allow(dead_code)]
mod caldav_fixture;

use caldav_fixture::CalDavServer;
use futures_util::future::BoxFuture;
use lizard_mail_backend::{
    Backend, BackendConfig, CalDavCredentialProvider, CalDavEngineConfig, CalDavIsolationConfig,
    CredentialStoragePolicy, ImapCredential, NewCalendarAccount, SecretValue,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

struct FixedCredentials;

impl CalDavCredentialProvider for FixedCredentials {
    fn resolve<'a>(
        &'a self,
        reference: &'a str,
    ) -> BoxFuture<'a, lizard_mail_backend::Result<ImapCredential>> {
        Box::pin(async move {
            assert_eq!(reference, "test-only:caldav-worker");
            Ok(ImapCredential::OAuth2 {
                access_token: SecretValue::new("calendar-oauth-token"),
            })
        })
    }
}

fn worker_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_lizard-mail-caldav-worker"))
}

#[cfg(unix)]
struct FakeWorker {
    _directory: tempfile::TempDir,
    path: PathBuf,
}

#[cfg(unix)]
impl FakeWorker {
    fn python(body: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("fake-caldav-worker");
        std::fs::write(
            &path,
            format!("#!/usr/bin/python3\nimport struct, sys, time\n{body}\n"),
        )
        .unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(&path, permissions).unwrap();
        Self {
            _directory: directory,
            path,
        }
    }
}

async fn crash_fixture(
    worker_path: PathBuf,
    operation_timeout: Duration,
) -> (
    tempfile::TempDir,
    Backend,
    lizard_mail_backend::CalendarAccountId,
    lizard_mail_backend::IsolatedCalDavEngine,
) {
    let profile = tempfile::tempdir().unwrap();
    let mut config = BackendConfig::new(profile.path());
    config.credential_storage = CredentialStoragePolicy::ProfileOnly;
    let backend = Backend::open(config).await.unwrap();
    let account = backend
        .calendar_accounts()
        .add(NewCalendarAccount {
            name: "Crash containment".into(),
            base_url: "https://localhost:9/dav/".into(),
            username: "reader@example.test".into(),
            credential_ref: "test-only:caldav-worker".into(),
        })
        .await
        .unwrap();
    let engine = backend
        .isolated_caldav_engine(
            Arc::new(FixedCredentials),
            CalDavEngineConfig::default(),
            CalDavIsolationConfig {
                worker_path,
                operation_timeout,
                ..CalDavIsolationConfig::default()
            },
        )
        .unwrap();
    (profile, backend, account.id, engine)
}

fn sandbox_available() -> bool {
    let profile = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(worker_path())
        .arg("--sandbox-self-test")
        .arg(profile.path())
        .output()
        .unwrap();
    if output.status.success() {
        return true;
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Landlock sandbox was not fully enforced")
            && (stderr.contains("NotImplemented")
                || stderr.contains("NotEnforced")
                || stderr.contains("NotEnabled")
                || stderr.contains("PartiallyEnforced")),
        "CalDAV worker failed for an unexpected reason: {stderr}"
    );
    false
}

#[test]
#[cfg(target_os = "linux")]
fn worker_sandbox_is_enforced_or_fails_closed() {
    let profile = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(worker_path())
        .arg("--sandbox-self-test")
        .arg(profile.path())
        .output()
        .unwrap();
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("Landlock sandbox was not fully enforced")
                && (stderr.contains("NotImplemented")
                    || stderr.contains("NotEnforced")
                    || stderr.contains("NotEnabled")
                    || stderr.contains("PartiallyEnforced")),
            "sandbox failed for an unexpected reason: {stderr}"
        );
        return;
    }
    let evidence: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    for field in [
        "database_write_allowed",
        "blob_read_denied",
        "blob_write_denied",
        "credential_read_denied",
        "unrelated_profile_write_denied",
        "outside_read_denied",
        "outside_write_denied",
        "execute_denied",
        "udp_socket_denied",
        "unlisted_tcp_port_denied",
    ] {
        assert_eq!(evidence[field], true, "failed sandbox property {field}");
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn worker_seccomp_kills_x32_syscall_numbers() {
    use std::os::unix::process::ExitStatusExt;

    let status = std::process::Command::new(worker_path())
        .arg("--seccomp-x32-self-test")
        .status()
        .unwrap();
    assert_eq!(status.signal(), Some(libc::SIGSYS));
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn worker_seccomp_denies_descendants_but_allows_threads() {
    let output = std::process::Command::new(worker_path())
        .arg("--seccomp-process-self-test")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "seccomp process self-test failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn worker_crash_is_contained_and_never_falls_back_in_process() {
    let worker = if cfg!(windows) {
        PathBuf::from("C:\\Windows\\System32\\where.exe")
    } else {
        PathBuf::from("/bin/false")
    };
    let (_profile, backend, account_id, engine) =
        crash_fixture(worker, Duration::from_secs(5)).await;

    let error = engine.discover(account_id).await.unwrap_err();
    assert!(error.to_string().contains("worker"));
    assert_eq!(
        backend
            .calendar_accounts()
            .get(account_id)
            .await
            .unwrap()
            .id,
        account_id
    );
    assert!(backend
        .calendars()
        .list(Some(account_id))
        .await
        .unwrap()
        .is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn parent_rejects_malformed_and_timed_out_worker_protocols() {
    let malformed = FakeWorker::python(
        "header = sys.stdin.buffer.read(4)\nlength = struct.unpack('>I', header)[0]\nsys.stdin.buffer.read(length)\nsys.stdout.buffer.write(struct.pack('>I', 1) + b'{')\nsys.stdout.buffer.flush()",
    );
    let (_profile, _backend, account_id, engine) =
        crash_fixture(malformed.path.clone(), Duration::from_secs(2)).await;
    let error = engine.discover(account_id).await.unwrap_err().to_string();
    assert!(error.contains("invalid CalDAV worker response"), "{error}");

    let stalled = FakeWorker::python("time.sleep(10)");
    let (_profile, _backend, account_id, engine) =
        crash_fixture(stalled.path.clone(), Duration::from_millis(100)).await;
    let started = std::time::Instant::now();
    let error = engine.discover(account_id).await.unwrap_err().to_string();
    assert!(error.contains("wall-clock limit"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disposable_worker_discovers_and_syncs_over_private_tls() {
    if !sandbox_available() {
        eprintln!("Landlock is unavailable; the CalDAV worker correctly failed closed");
        return;
    }
    let server = CalDavServer::start().await;
    let profile = tempfile::tempdir().unwrap();
    let mut backend_config = BackendConfig::new(profile.path());
    backend_config.credential_storage = CredentialStoragePolicy::ProfileOnly;
    let backend = Backend::open(backend_config).await.unwrap();
    let account = backend
        .calendar_accounts()
        .add_with_credential(
            "Isolated calendar fixture",
            &server.base_url,
            "reader@example.test",
            ImapCredential::OAuth2 {
                access_token: SecretValue::new("calendar-oauth-token"),
            },
        )
        .await
        .unwrap();
    let engine = backend
        .isolated_caldav_engine(
            Arc::new(backend.credentials()),
            CalDavEngineConfig {
                request_timeout_seconds: 3,
                use_webpki_roots: false,
                additional_root_certificates_der: vec![server.root_der.clone()],
                ..CalDavEngineConfig::default()
            },
            CalDavIsolationConfig {
                worker_path: worker_path(),
                operation_timeout: Duration::from_secs(15),
                ..CalDavIsolationConfig::default()
            },
        )
        .unwrap();

    let discovery = engine.discover(account.id).await.unwrap();
    assert_eq!(discovery.calendars.len(), 1);
    let report = engine
        .sync_calendar(discovery.calendars[0].id)
        .await
        .unwrap();
    assert_eq!(report.created, 1);
    let events = backend
        .calendars()
        .list_events(lizard_mail_backend::CalendarEventFilter::new(
            discovery.calendars[0].id,
        ))
        .await
        .unwrap();
    assert_eq!(events.items.len(), 1);
    assert_eq!(events.items[0].summary.as_deref(), Some("Remote meeting"));
    assert!(server.requests().iter().all(|request| {
        request.authorization.as_deref() == Some("Bearer calendar-oauth-token")
    }));
}
