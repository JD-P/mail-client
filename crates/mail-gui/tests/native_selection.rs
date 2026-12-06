#![cfg(target_os = "linux")]

use lizard_mail_backend::{
    AccountKind, Backend, BackendConfig, CredentialStoragePolicy, FindingPresentation, FolderKind,
    ImapSecurity, ImapSettings, IngestMessage, NewAccount, NewFolder, RemoteMessageIdentity,
    UserClassification,
};
use std::io::Write;
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const CLIPBOARD_PROOF: &str = "NATIVE CLIPBOARD PROOF";
const INPUT_SETTLE: Duration = Duration::from_millis(100);

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run(program: &str, arguments: &[&str]) -> Output {
    Command::new(program)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("could not run {program}: {error}"))
}

fn xdotool(arguments: &[&str]) -> Output {
    run("xdotool", arguments)
}

fn require_success(program: &str, arguments: &[&str]) {
    let result = run(program, arguments);
    assert!(
        result.status.success(),
        "{program} {arguments:?} failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn wait_for_window(child: &mut Child) -> String {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait().expect("inspect GUI process") {
            panic!("the GUI exited before opening its window: {status}");
        }
        let result = xdotool(&["search", "--onlyvisible", "--name", "^Lizard Mail$"]);
        if result.status.success() {
            if let Some(window) = String::from_utf8_lossy(&result.stdout)
                .lines()
                .find(|line| !line.trim().is_empty())
            {
                return window.trim().to_owned();
            }
        }
        assert!(
            Instant::now() < deadline,
            "the Lizard Mail native window did not appear within 30 seconds"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

fn clear_clipboard() {
    let mut child = Command::new("xclip")
        .args(["-selection", "clipboard", "-in"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start xclip clipboard owner");
    child
        .stdin
        .take()
        .expect("xclip stdin")
        .write_all(b"")
        .expect("clear clipboard");
    let _ = child.wait();
}

fn clipboard_text() -> Option<String> {
    let result = run("xclip", &["-selection", "clipboard", "-out"]);
    result
        .status
        .success()
        .then(|| String::from_utf8_lossy(&result.stdout).into_owned())
}

fn move_pointer(window: &str, x: u32, y: u32) {
    require_success(
        "xdotool",
        &[
            "mousemove",
            "--sync",
            "--window",
            window,
            &x.to_string(),
            &y.to_string(),
        ],
    );
    // XSync only waits for the X server. Give the client time to consume the
    // move before sending a button event at the new position.
    thread::sleep(INPUT_SETTLE);
}

fn native_drag(window: &str, y: u32) {
    move_pointer(window, 625, y);
    require_success("xdotool", &["mousedown", "1"]);
    thread::sleep(INPUT_SETTLE);
    move_pointer(window, 1450, y);
    require_success("xdotool", &["mouseup", "1"]);
}

fn copy_from_context_menu(window: &str, y: u32) {
    let y = if y == 460 { y + 1 } else { y };
    move_pointer(window, 790, y);
    require_success("xdotool", &["click", "3"]);
    thread::sleep(INPUT_SETTLE);
    // The menu opens above the pointer in the lower half of the 920px window.
    let item_y = if y < 460 { y + 12 } else { y - 12 };
    move_pointer(window, 805, item_y);
    require_success("xdotool", &["click", "1"]);
}

fn fixture_message(fallback: bool) -> Vec<u8> {
    let line = format!(
        "<p style=\"margin:0;font-size:25px;line-height:42px\">{CLIPBOARD_PROOF} — ordinary rendered email prose remains selectable.</p>"
    );
    let headers = concat!(
            "From: Selection Fixture <native-selection@outside.example>\r\n",
            "To: Reader <reader@example.test>\r\n",
            "Date: Tue, 1 Dec 2026 12:00:00 +0000\r\n",
            "Message-ID: <native-selection@outside.example>\r\n",
            "Subject: Native clipboard selection fixture\r\n",
            "Authentication-Results: mx.fixture.example; dmarc=pass header.from=outside.example; spf=pass smtp.mailfrom=outside.example\r\n",
            "MIME-Version: 1.0\r\n",
    );
    if fallback {
        // Keep the plain alternative short and exceed the renderer's DOM
        // depth limit with the HTML alternative.
        let plain =
            format!("{CLIPBOARD_PROOF} — plain text fallback remains selectable.\r\n").repeat(30);
        let open = "<div>".repeat(160);
        let close = "</div>".repeat(160);
        format!(
            "{headers}Content-Type: multipart/alternative; boundary=fixture\r\n\r\n\
            --fixture\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{plain}\
            --fixture\r\nContent-Type: text/html; charset=utf-8\r\n\r\n\
            <html><body>{open}HTML alternative{close}</body></html>\r\n--fixture--\r\n"
        )
        .into_bytes()
    } else {
        let body = line.repeat(18);
        format!("{headers}Content-Type: text/html; charset=utf-8\r\n\r\n<!doctype html><html><body>{body}</body></html>\r\n").into_bytes()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a native X11 display, xdotool, and xclip"]
async fn native_window_drag_copies_rendered_prose_to_the_os_clipboard() {
    verify_native_copy(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a native X11 display, xdotool, and xclip"]
async fn native_window_copies_plain_text_when_html_rendering_fails() {
    verify_native_copy(true).await;
}

async fn verify_native_copy(fallback: bool) {
    assert!(
        std::env::var_os("DISPLAY").is_some(),
        "run this test under xvfb-run or a disposable X11 display"
    );
    require_success("xdotool", &["version"]);
    require_success("xclip", &["-version"]);

    let profile = tempfile::tempdir().expect("create native GUI test profile");
    let mut config = BackendConfig::new(profile.path());
    config.credential_storage = CredentialStoragePolicy::ProfileOnly;
    let backend = Backend::open(config).await.expect("open fixture profile");
    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Native selection fixture".into(),
            kind: AccountKind::Imap,
            credential_ref: None,
            imap: Some(ImapSettings {
                host: "127.0.0.1".into(),
                port: 9,
                username: "reader@example.test".into(),
                security: ImapSecurity::ImplicitTls,
            }),
        })
        .await
        .expect("create fixture receiving account");
    backend
        .accounts()
        .set_trusted_authserv_ids(account.id, vec!["mx.fixture.example".into()])
        .await
        .expect("trust the fixture delivery authenticator");
    let folder = backend
        .folders()
        .add(NewFolder {
            account_id: Some(account.id),
            name: "INBOX".into(),
            kind: FolderKind::Remote,
            remote_name: Some("INBOX".into()),
        })
        .await
        .expect("create fixture inbox");
    let message = backend
        .messages()
        .ingest(IngestMessage {
            raw: fixture_message(fallback),
            remote: Some(RemoteMessageIdentity {
                account_id: account.id,
                folder_id: folder.id,
                uid_validity: 1,
                uid: 1,
                mod_sequence: None,
                flags: Vec::new(),
            }),
            received_at: None,
            user_classification: None,
        })
        .await
        .expect("ingest selectable HTML message");
    backend
        .messages()
        .classify(message, Some(UserClassification::NotSpam))
        .await
        .expect("place fixture in Cold");
    let stored = backend
        .messages()
        .get(message)
        .await
        .expect("load native selection fixture");
    backend
        .threads()
        .set_actionable_once(stored.summary.thread_id, true)
        .await
        .expect("promote the fixture so HTML rendering is enabled");
    assert!(
        stored
            .findings
            .iter()
            .all(|finding| finding.presentation != FindingPresentation::OpenInterstitial),
        "native selection fixture must open directly: {:?}",
        stored
            .findings
            .iter()
            .map(|finding| finding.code.as_str())
            .collect::<Vec<_>>()
    );
    drop(backend);

    let child = Command::new(env!("CARGO_BIN_EXE_lizard-mail-gui"))
        .arg("--profile")
        .arg(profile.path())
        .env("WINIT_UNIX_BACKEND", "x11")
        .env("WGPU_BACKEND", "gl")
        .env("LIBGL_ALWAYS_SOFTWARE", "1")
        .stdout(Stdio::null())
        .stderr(
            if std::env::var_os("LIZARD_MAIL_READER_TRACE").is_some_and(|value| value == "1") {
                Stdio::inherit()
            } else {
                Stdio::null()
            },
        )
        .spawn()
        .expect("start the real GUI executable");
    let mut child = ChildGuard(child);
    let window = wait_for_window(&mut child.0);
    require_success("xdotool", &["windowmove", &window, "0", "0"]);
    require_success("xdotool", &["windowsize", &window, "1480", "920"]);
    require_success("xdotool", &["windowfocus", "--sync", &window]);

    // Wait for bootstrap and the initial queue load, then use the same public
    // keyboard path as a person: 1 opens Action and Enter opens its first row.
    thread::sleep(Duration::from_secs(2));
    require_success(
        "xdotool",
        &["key", "--window", &window, "--clearmodifiers", "1"],
    );
    thread::sleep(Duration::from_secs(2));
    require_success(
        "xdotool",
        &["key", "--window", &window, "--clearmodifiers", "Return"],
    );

    // Header height can change slightly with fonts and DPI. Probe only the
    // reader column at several body rows; every fixture row contains the
    // proof phrase, so success requires a genuine drag and clipboard read.
    let deadline = Instant::now() + Duration::from_secs(30);
    let rows = [340, 382, 424, 466, 508, 550, 592, 634, 676, 718, 760, 802];
    let (selected_y, copied) = 'outer: loop {
        if let Some(status) = child.0.try_wait().expect("inspect GUI process") {
            panic!("the GUI exited during native selection: {status}");
        }
        for y in rows {
            clear_clipboard();
            native_drag(&window, y);
            if fallback {
                thread::sleep(INPUT_SETTLE);
                require_success("xdotool", &["key", "--clearmodifiers", "ctrl+c"]);
            }
            // Let the client finish the clipboard write before another drag
            // can clear its selection or make a late write look like success.
            if let Some(text) = wait_for_clipboard(Duration::from_secs(1), |text| {
                text.contains(CLIPBOARD_PROOF)
            }) {
                break 'outer (y, text);
            }
        }
        assert!(
            Instant::now() < deadline,
            "native drags never selected copyable text (fallback={fallback})"
        );
        thread::sleep(Duration::from_millis(250));
    };

    if fallback {
        assert!(copied.contains("plain text fallback remains selectable"));
    } else {
        assert!(copied.contains("ordinary rendered email prose"));
        clear_clipboard();
        require_success("xdotool", &["key", "--clearmodifiers", "ctrl+c"]);
        assert_clipboard(&copied, "Ctrl+C");
    }

    clear_clipboard();
    copy_from_context_menu(&window, selected_y);
    assert_clipboard(&copied, "right-click Copy");
}

fn assert_clipboard(expected: &str, action: &str) {
    assert!(
        wait_for_clipboard(Duration::from_secs(3), |text| text == expected).is_some(),
        "{action} did not copy the selected prose"
    );
}

fn wait_for_clipboard(timeout: Duration, matches: impl Fn(&str) -> bool) -> Option<String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(text) = clipboard_text().filter(|text| matches(text)) {
            return Some(text);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(100));
    }
}
