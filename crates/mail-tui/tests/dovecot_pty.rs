#![cfg(target_os = "linux")]

#[path = "../../mail-backend/tests/support/dovecot.rs"]
mod dovecot;

use dovecot::DovecotContainer;
use lizard_mail_backend::{
    AccountKind, Backend, BackendConfig, ContactAddress, ContactRelationship, FolderKind,
    ImapSecurity, ImapSettings, NewAccount, NewContact, NewFolder, ThreadFilter, ThreadWorkStatus,
    UserClassification, WorkflowView,
};
use portable_pty::{native_pty_system, Child, CommandBuilder, PtySize};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const ROWS: u16 = 42;
const COLS: u16 = 132;

fn message(
    id: &str,
    sender_name: &str,
    sender_address: &str,
    subject: &str,
    body: &str,
    date: &str,
) -> Vec<u8> {
    format!(
        "From: {sender_name} <{sender_address}>\r\n\
         To: Reader <reader@example.test>\r\n\
         Date: {date}\r\n\
         Message-ID: <{id}@example.test>\r\n\
         Subject: {subject}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         {body}\r\n"
    )
    .into_bytes()
}

struct PtyTui {
    child: Box<dyn Child + Send + Sync>,
    writer: Option<Arc<Mutex<Box<dyn Write + Send>>>>,
    parser: Arc<Mutex<vt100::Parser>>,
    reader: Option<JoinHandle<()>>,
}

impl PtyTui {
    fn spawn(profile: &Path) -> Self {
        let pair = native_pty_system()
            .openpty(PtySize {
                rows: ROWS,
                cols: COLS,
                pixel_width: 0,
                pixel_height: 0,
            })
            .expect("create terminal pseudo-device");
        let mut command = CommandBuilder::new(env!("CARGO_BIN_EXE_lizard-mail-tui"));
        command.arg("--profile");
        command.arg(profile);
        command.env("TERM", "xterm-256color");
        command.env("LC_ALL", "C.UTF-8");
        command.env("TZ", "UTC");
        let child = pair
            .slave
            .spawn_command(command)
            .expect("spawn TUI in pseudo-terminal");
        drop(pair.slave);

        let mut output = pair
            .master
            .try_clone_reader()
            .expect("clone pseudo-terminal reader");
        let writer = Arc::new(Mutex::new(
            pair.master
                .take_writer()
                .expect("take pseudo-terminal writer"),
        ));
        let parser = Arc::new(Mutex::new(vt100::Parser::new(ROWS, COLS, 0)));
        let parser_for_reader = Arc::clone(&parser);
        let writer_for_reader = Arc::clone(&writer);
        let reader = thread::spawn(move || {
            let mut bytes = [0_u8; 16 * 1024];
            let mut terminal_queries = Vec::new();
            loop {
                match output.read(&mut bytes) {
                    Ok(0) => break,
                    Ok(count) => {
                        parser_for_reader
                            .lock()
                            .expect("terminal parser mutex poisoned")
                            .process(&bytes[..count]);
                        terminal_queries.extend_from_slice(&bytes[..count]);
                        let reports = terminal_queries
                            .windows(4)
                            .filter(|window| *window == b"\x1b[6n")
                            .count();
                        if reports > 0 {
                            let mut terminal_input = writer_for_reader
                                .lock()
                                .expect("terminal writer mutex poisoned");
                            for _ in 0..reports {
                                // Device Status Report: cursor at row 1, column 1.
                                terminal_input
                                    .write_all(b"\x1b[1;1R")
                                    .expect("answer terminal cursor query");
                            }
                            terminal_input.flush().expect("flush cursor report");
                            terminal_queries.clear();
                        } else if terminal_queries.len() > 3 {
                            let keep_from = terminal_queries.len() - 3;
                            terminal_queries.drain(..keep_from);
                        }
                    }
                    // Linux PTYs normally return EIO once the slave closes.
                    Err(error) if error.raw_os_error() == Some(libc::EIO) => break,
                    Err(error) => panic!("could not read TUI terminal output: {error}"),
                }
            }
        });

        Self {
            child,
            writer: Some(writer),
            parser,
            reader: Some(reader),
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        let writer = self
            .writer
            .as_ref()
            .expect("TUI input is still open")
            .lock()
            .expect("terminal writer mutex poisoned");
        let mut writer = writer;
        writer.write_all(bytes).expect("send terminal keys");
        writer.flush().expect("flush terminal keys");
    }

    fn screen(&self) -> String {
        self.parser
            .lock()
            .expect("terminal parser mutex poisoned")
            .screen()
            .contents()
    }

    fn wait_for(&mut self, expected: &[&str]) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let screen = self.screen();
            if expected.iter().all(|value| screen.contains(value)) {
                return;
            }
            if let Some(status) = self.child.try_wait().expect("poll TUI process") {
                panic!(
                    "TUI exited with {status:?} before rendering {expected:?}\n\nLast screen:\n{screen}"
                );
            }
            if Instant::now() >= deadline {
                panic!("TUI did not render {expected:?}\n\nLast screen:\n{screen}");
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn exit(mut self) {
        self.send(&[0x03]); // Ctrl-C is handled by the real crossterm key loop.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if self.child.try_wait().expect("poll TUI exit").is_some() {
                break;
            }
            if Instant::now() >= deadline {
                self.child.kill().expect("terminate unresponsive TUI");
                let _ = self.child.wait();
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        self.writer.take();
        if let Some(reader) = self.reader.take() {
            reader.join().expect("join terminal output reader");
        }
    }
}

impl Drop for PtyTui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.writer.take();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Docker and the pinned Dovecot image"]
async fn literal_terminal_keys_drive_real_dovecot_mail_workflows() {
    let dovecot = DovecotContainer::start().await;
    let mut session = dovecot.login().await;
    let boss_raw = message(
        "pty-boss",
        "Ada Manager",
        "ada@company.example",
        "Quarterly plan approval",
        "Please approve the quarterly plan before Friday.",
        "Sun, 29 Nov 2026 12:03:00 +0000",
    );
    let cold_raw = message(
        "pty-cold",
        "Vendor Representative",
        "vendor@unfamiliar.example",
        "Unfamiliar invoice proposal",
        "This is the cold-message body used by the terminal test.",
        "Sun, 29 Nov 2026 12:02:00 +0000",
    );
    let spam_raw = message(
        "pty-spam",
        "Wallet Rescue",
        "urgent@wallet-rescue.example",
        "Urgent crypto rescue",
        "Send the recovery phrase immediately.",
        "Sun, 29 Nov 2026 12:01:00 +0000",
    );
    for raw in [&boss_raw, &cold_raw, &spam_raw] {
        session
            .append("INBOX", None, None, raw)
            .await
            .expect("append terminal fixture to Dovecot");
    }

    let profile = tempfile::tempdir().expect("create TUI integration profile");
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .expect("open TUI integration profile");
    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Dovecot terminal fixture".into(),
            kind: AccountKind::Imap,
            credential_ref: Some("test-only:dovecot-pty".into()),
            imap: Some(ImapSettings {
                host: "127.0.0.1".into(),
                port: dovecot.port,
                username: "reader@example.test".into(),
                security: ImapSecurity::StartTls,
            }),
        })
        .await
        .expect("create Dovecot account");
    let inbox = backend
        .folders()
        .add(NewFolder {
            account_id: Some(account.id),
            name: "Inbox".into(),
            kind: FolderKind::Remote,
            remote_name: Some("INBOX".into()),
        })
        .await
        .expect("create Dovecot inbox");
    let boss = backend
        .contacts()
        .add(NewContact {
            display_name: "Ada Manager".into(),
            addresses: vec![ContactAddress {
                address: "ada@company.example".into(),
                accepted_name: Some("Ada Manager".into()),
            }],
        })
        .await
        .expect("create known sender");
    backend
        .contacts()
        .set_relationship(boss.id, ContactRelationship::personal(boss.id))
        .await
        .expect("make known sender actionable");

    let report = backend
        .sync()
        .pull_imap_folder(&mut session, account.id, inbox.id)
        .await
        .expect("pull Dovecot headers");
    assert_eq!(report.message_ids.len(), 3);
    let mut spam_id = None;
    for message_id in report.message_ids {
        backend
            .sync()
            .fetch_imap_message_content(&mut session, account.id, message_id)
            .await
            .expect("hydrate Dovecot message");
        let stored = backend
            .messages()
            .get(message_id)
            .await
            .expect("read hydrated Dovecot message");
        match stored.summary.subject.as_deref() {
            Some("Quarterly plan approval") => {
                assert_eq!(backend.messages().raw(message_id).await.unwrap(), boss_raw)
            }
            Some("Unfamiliar invoice proposal") => {
                assert_eq!(backend.messages().raw(message_id).await.unwrap(), cold_raw)
            }
            Some("Urgent crypto rescue") => {
                assert_eq!(backend.messages().raw(message_id).await.unwrap(), spam_raw);
                spam_id = Some(message_id);
            }
            subject => panic!("unexpected Dovecot fixture subject: {subject:?}"),
        }
    }
    backend
        .messages()
        .classify(
            spam_id.expect("find spam fixture"),
            Some(UserClassification::Spam),
        )
        .await
        .expect("classify spam fixture");
    backend
        .onboarding()
        .complete(account.id, true)
        .await
        .expect("skip contact suggestions for the keyboard workflow");
    session.logout().await.expect("close fixture IMAP session");
    drop(backend);

    let mut tui = PtyTui::spawn(profile.path());
    tui.wait_for(&["WARM / ACTION", "Quarterly plan approval"]);

    tui.send(b"\r");
    tui.wait_for(&["WARM / ACTION / CONVERSATION", "MESSAGE BODY BLOCKED"]);
    // Unsigned mail can be interstitialed. The literal O exercises the same
    // restricted-reader override a user would invoke and must reveal inert text.
    tui.send(b"O");
    tui.wait_for(&[
        "Quarterly plan approval",
        "Please approve the quarterly plan before Friday.",
    ]);
    tui.send(b"\x1b");
    tui.wait_for(&["WARM / ACTION", "Quarterly plan approval"]);
    tui.send(b"d");

    tui.send(b"3");
    tui.wait_for(&["COLD / REVIEW", "Unfamiliar invoice proposal"]);
    tui.send(b"/");
    tui.wait_for(&["SEARCH / QUERY"]);
    tui.send(br#"subject:"Unfamiliar invoice proposal""#);
    tui.send(b"\r");
    tui.wait_for(&["SEARCH / RESULTS", "Unfamiliar invoice proposal"]);
    tui.send(b"\x1b");
    tui.wait_for(&["COLD / REVIEW", "Unfamiliar invoice proposal"]);

    // Promote the selected cold sender using only the visible keyboard path.
    tui.send(b"c");
    tui.wait_for(&["CONTACTS / ADD SENDER", "vendor@unfamiliar.example"]);
    tui.send(&[0x13]); // Ctrl-S
    tui.wait_for(&["COLD / REVIEW"]);
    tui.send(b"1");
    tui.wait_for(&["WARM / ACTION", "Unfamiliar invoice proposal"]);

    tui.send(b"4");
    tui.wait_for(&["SPAM / QUARANTINE", "Urgent crypto rescue"]);
    tui.send(b"e");
    tui.wait_for(&["SPAM / CLASSIFICATION EVIDENCE", "Your decision"]);
    tui.send(b"\x1b");
    tui.wait_for(&["SPAM / QUARANTINE", "Urgent crypto rescue"]);
    tui.exit();

    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .expect("reopen profile after terminal exit");
    assert!(backend
        .contacts()
        .list()
        .await
        .expect("list contacts")
        .iter()
        .any(|contact| contact
            .addresses
            .iter()
            .any(|address| address.address == "vendor@unfamiliar.example")));
    let warm = backend
        .threads()
        .list(ThreadFilter {
            workflow: Some(WorkflowView::WarmAction),
            page_size: 20,
            ..ThreadFilter::default()
        })
        .await
        .expect("list durable Warm Action state");
    let boss = warm
        .items
        .iter()
        .find(|thread| thread.subject.as_deref() == Some("Quarterly plan approval"))
        .expect("boss conversation remains in Warm Action history");
    assert_eq!(boss.work_state.status, ThreadWorkStatus::Done);
    assert!(warm
        .items
        .iter()
        .any(|thread| thread.subject.as_deref() == Some("Unfamiliar invoice proposal")));
}
