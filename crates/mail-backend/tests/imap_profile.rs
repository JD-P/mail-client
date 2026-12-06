//! Wall-clock profiling harness for the signed macOS IMAP worker.
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::future::BoxFuture;
use lizard_mail_backend::{
    AccountKind, Backend, BackendConfig, CredentialProvider, CredentialStoragePolicy,
    ImapAccountEngineConfig, ImapAccountSyncReport, ImapCredential, ImapSecurity, ImapSettings,
    ImapSyncIsolationConfig, MessageContentAvailability, MessageFilter, NewAccount, SecretValue,
};
use std::fmt::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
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

const USER: &str = "profile@example.test";
const TOKEN: &str = "synthetic-profile-token";

struct FixtureCredential;

impl CredentialProvider for FixtureCredential {
    fn resolve<'a>(
        &'a self,
        reference: &'a str,
    ) -> BoxFuture<'a, lizard_mail_backend::Result<ImapCredential>> {
        assert_eq!(reference, "fixture:profile");
        Box::pin(async {
            Ok(ImapCredential::OAuth2 {
                access_token: SecretValue::new(TOKEN),
            })
        })
    }
}

struct Mail {
    headers: String,
    raw: String,
}

fn make_mail(uid: usize, kib: usize) -> Mail {
    let headers = format!(
        "From: Example Sender <sender@example.test>\r\nTo: {USER}\r\nSubject: Worker timing {uid}\r\nMessage-ID: <timing-{uid}@example.test>\r\nDate: Sun, 06 Dec 2026 18:00:00 +0000\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
    );
    let mut raw = headers.clone();
    let start = raw.len();
    writeln!(raw, "Message {uid}\r").unwrap();
    let line = "Synthetic IMAP benchmark message body with ordinary ASCII text.\r\n";
    while raw.len() - start + line.len() <= kib * 1024 {
        raw.push_str(line);
    }
    Mail { headers, raw }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Command {
    Auth,
    Examine,
    Headers,
    Size,
    Body,
    Logout,
    Other,
}

struct Event {
    kind: Command,
    start: Instant,
    end: Instant,
    body_bytes: usize,
}

struct SessionTrace {
    accepted: Instant,
    events: Vec<Event>,
}

fn selected_uids(sequence: &str, count: usize) -> Vec<usize> {
    sequence
        .split(',')
        .flat_map(|item| {
            let uid = |value: &str| {
                if value == "*" {
                    count
                } else {
                    value.parse().unwrap()
                }
            };
            let (start, end) = item
                .split_once(':')
                .map_or_else(|| (uid(item), uid(item)), |(a, b)| (uid(a), uid(b)));
            start.min(end).max(1)..=start.max(end).min(count)
        })
        .collect()
}

async fn serve(
    listener: Arc<TcpListener>,
    tls: TlsAcceptor,
    mail: Arc<Vec<Mail>>,
    count: usize,
    delay: Duration,
) -> SessionTrace {
    let (socket, _) = listener.accept().await.unwrap();
    let accepted = Instant::now();
    socket.set_nodelay(true).unwrap();
    let mut stream = BufReader::new(tls.accept(socket).await.unwrap());
    stream
        .write_all(b"* OK Synthetic IMAP profile\r\n")
        .await
        .unwrap();
    let mut events = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        assert_ne!(
            stream.read_line(&mut line).await.unwrap(),
            0,
            "closed before logout"
        );
        let start = Instant::now();
        let (tag, request) = line.trim_end().split_once(' ').unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let mut response = String::new();
        let mut body_bytes = 0;
        let kind = match request {
            "CAPABILITY" => {
                response.push_str("* CAPABILITY IMAP4rev1 AUTH=XOAUTH2\r\n");
                Command::Other
            }
            "AUTHENTICATE XOAUTH2" => {
                stream.write_all(b"+ \r\n").await.unwrap();
                let mut token = String::new();
                stream.read_line(&mut token).await.unwrap();
                let expected = format!("user={USER}\x01auth=Bearer {TOKEN}\x01\x01");
                assert_eq!(
                    STANDARD.decode(token.trim_end()).unwrap(),
                    expected.as_bytes()
                );
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                Command::Auth
            }
            value if value.starts_with("LIST ") => {
                response.push_str("* LIST () \"/\" \"INBOX\"\r\n");
                Command::Other
            }
            value if value.starts_with("LSUB ") => {
                response.push_str("* LSUB () \"/\" \"INBOX\"\r\n");
                Command::Other
            }
            value if value.starts_with("EXAMINE ") => {
                write!(response, "* FLAGS (\\Seen)\r\n* {count} EXISTS\r\n* OK [UIDVALIDITY 1] Stable UIDs\r\n* OK [UIDNEXT {}] Next UID\r\n", count + 1).unwrap();
                Command::Examine
            }
            value if value.starts_with("UID SEARCH ") => {
                let criteria = value.strip_prefix("UID SEARCH ").unwrap();
                let uids = if criteria == "ALL" {
                    (1..=count).collect()
                } else {
                    selected_uids(criteria.strip_prefix("UID ").unwrap(), count)
                };
                response.push_str("* SEARCH");
                for uid in uids {
                    write!(response, " {uid}").unwrap();
                }
                response.push_str("\r\n");
                Command::Other
            }
            value if value.starts_with("UID FETCH ") => {
                let (sequence, fields) = value
                    .strip_prefix("UID FETCH ")
                    .unwrap()
                    .split_once(' ')
                    .unwrap();
                let uids = selected_uids(sequence, count);
                if fields.contains("HEADER.FIELDS") {
                    for uid in uids {
                        let msg = &mail[uid - 1];
                        let size = msg.raw.len();
                        let header_size = msg.headers.len();
                        let body_size = size - header_size;
                        write!(response, "* {uid} FETCH (UID {uid} FLAGS () RFC822.SIZE {size} BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" {body_size} 1) BODY[HEADER.FIELDS (SUBJECT)] {{{header_size}}}\r\n{})\r\n", msg.headers).unwrap();
                    }
                    Command::Headers
                } else if let Some(range) = fields.split_once("BODY.PEEK[]<").map(|value| value.1) {
                    assert_eq!(uids.len(), 1);
                    let uid = uids[0];
                    let (offset, length) =
                        range.split_once('>').unwrap().0.split_once('.').unwrap();
                    let offset = offset.parse::<usize>().unwrap();
                    let length = length.parse::<usize>().unwrap();
                    let raw = &mail[uid - 1].raw;
                    let body = &raw[offset..(offset + length).min(raw.len())];
                    body_bytes = body.len();
                    write!(
                        response,
                        "* {uid} FETCH (UID {uid} BODY[]<{offset}> {{{body_bytes}}}\r\n{body})\r\n"
                    )
                    .unwrap();
                    Command::Body
                } else if fields.contains("RFC822.SIZE") {
                    for uid in uids {
                        write!(
                            response,
                            "* {uid} FETCH (UID {uid} RFC822.SIZE {})\r\n",
                            mail[uid - 1].raw.len()
                        )
                        .unwrap();
                    }
                    Command::Size
                } else {
                    assert_eq!(fields, "(UID FLAGS)");
                    for uid in uids {
                        write!(response, "* {uid} FETCH (UID {uid} FLAGS ())\r\n").unwrap();
                    }
                    Command::Other
                }
            }
            "LOGOUT" => {
                response.push_str("* BYE Closing fixture session\r\n");
                Command::Logout
            }
            other => panic!("unexpected fixture command: {other}"),
        };
        write!(response, "{tag} OK complete\r\n").unwrap();
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        events.push(Event {
            kind,
            start,
            end: Instant::now(),
            body_bytes,
        });
        if kind == Command::Logout {
            return SessionTrace { accepted, events };
        }
    }
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}

fn print_sample(
    case: &str,
    trial: usize,
    started: Instant,
    finished: Instant,
    trace: &SessionTrace,
    report: &ImapAccountSyncReport,
) {
    let events = &trace.events;
    let auth = events
        .iter()
        .find(|event| event.kind == Command::Auth)
        .unwrap()
        .end;
    let logout = events.last().unwrap().start;
    let first_size = events.iter().position(|event| event.kind == Command::Size);
    let body_idx = first_size.map_or(events.len() - 1, |idx| {
        assert_eq!(events[idx - 1].kind == Command::Examine, true);
        idx - 1
    });
    let body_start = events[body_idx].start;
    let body_events = &events[body_idx..events.len() - 1];
    let after_payload: Duration = events
        .windows(2)
        .filter(|pair| pair[0].kind == Command::Body)
        .map(|pair| pair[1].start - pair[0].end)
        .sum();
    let body_replies: Duration = body_events
        .iter()
        .map(|event| event.end - event.start)
        .sum();
    let payload_bytes: usize = body_events.iter().map(|event| event.body_bytes).sum();
    let header_fetches = events
        .iter()
        .filter(|event| event.kind == Command::Headers)
        .count();
    let body_fetches = body_events
        .iter()
        .filter(|event| event.kind == Command::Body)
        .count();
    println!(
        "IMAP_PROFILE {case} {trial} {:.3} {:.3} {:.3} {:.3} {:.3} {:.3} {:.3} {:.3} {} {} {} {} {} {} {} {}",
        ms(finished - started), ms(trace.accepted - started), ms(auth - trace.accepted),
        ms(body_start - auth), ms(logout - body_start), ms(finished - logout),
        ms(body_replies), ms(after_payload), events.len(), body_events.len(),
        header_fetches, body_fetches, payload_bytes, report.folders[0].fetched_messages,
        report.offline_downloaded_messages, report.offline_download_failures,
    );
}

async fn explain_failures(backend: &Backend, case: &str, trial: usize) {
    let items = backend
        .messages()
        .list(MessageFilter {
            page_size: 128,
            ..Default::default()
        })
        .await
        .unwrap()
        .items;
    for item in items {
        let status = backend.messages().content_status(item.id).await.unwrap();
        if status.availability != MessageContentAvailability::Complete {
            println!(
                "IMAP_PROFILE_FAILURE {case} {trial} {:?} {} / {} {:?}",
                status.availability,
                status.downloaded_bytes,
                status.expected_bytes,
                status.last_error
            );
        }
    }
}

#[tokio::test]
async fn profile_signed_worker() {
    let worker =
        PathBuf::from(std::env::var_os("LIZARD_PROFILE_WORKER").expect("path to signed worker"));
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let root_der = certificate.cert.der().to_vec();
    let tls = TlsAcceptor::from(Arc::new(
        ServerConfig::builder_with_provider(Arc::new(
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
        .unwrap(),
    ));
    let trial_count =
        std::env::var("LIZARD_PROFILE_TRIALS").map_or(5, |value| value.parse().unwrap());
    println!("IMAP_PROFILE_COLUMNS case trial total_ms startup_ms tls_auth_ms discovery_headers_ms bodies_ms finish_ms body_server_replies_ms post_payload_gaps_ms commands body_commands header_fetches body_fetches payload_bytes headers_saved bodies_saved body_failures");
    for (case, count, kib, delay_ms, after_startup) in [
        ("fresh_1_small", 1, 2, 0, true),
        ("fresh_25_small", 25, 2, 0, true),
        ("fresh_100_small", 100, 2, 0, true),
        ("fresh_25_large", 25, 256, 0, true),
        ("fresh_25_small_delay40", 25, 2, 40, true),
        ("startup_25_small", 25, 2, 0, false),
    ] {
        let mail = Arc::new(
            (1..=count + 1)
                .map(|uid| make_mail(uid, kib))
                .collect::<Vec<_>>(),
        );
        for trial in 1..=trial_count {
            let profile = tempfile::tempdir().unwrap();
            let mut config = BackendConfig::new(profile.path());
            config.credential_storage = CredentialStoragePolicy::ProfileOnly;
            let backend = Backend::open(config).await.unwrap();
            let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
            let account = backend
                .accounts()
                .add(NewAccount {
                    name: "IMAP profiling fixture".into(),
                    kind: AccountKind::Imap,
                    credential_ref: Some("fixture:profile".into()),
                    imap: Some(ImapSettings {
                        host: "localhost".into(),
                        port: listener.local_addr().unwrap().port(),
                        username: USER.into(),
                        security: ImapSecurity::ImplicitTls,
                    }),
                })
                .await
                .unwrap();
            let engine = backend
                .isolated_imap_account_engine(
                    Arc::new(FixtureCredential),
                    ImapAccountEngineConfig {
                        use_webpki_roots: false,
                        additional_root_certificates_der: vec![root_der.clone()],
                        ..ImapAccountEngineConfig::default()
                    },
                    ImapSyncIsolationConfig {
                        worker_path: worker.clone(),
                        operation_timeout: Duration::from_secs(90),
                        ..ImapSyncIsolationConfig::default()
                    },
                )
                .unwrap();
            if after_startup {
                // The backend schedules startup search recovery after 250 ms.
                // Time the usual sync against a running app separately.
                tokio::time::sleep(Duration::from_millis(750)).await;
            }
            let mut passes = vec![(case, count, count)];
            if count == 100 {
                passes.extend([
                    ("unchanged_100", count, 0),
                    ("incremental_1_into_100", count + 1, 1),
                ]);
            }
            for (pass, total_mail, new_mail) in passes {
                let server = tokio::spawn(serve(
                    Arc::clone(&listener),
                    tls.clone(),
                    Arc::clone(&mail),
                    total_mail,
                    Duration::from_millis(delay_ms),
                ));
                let started = Instant::now();
                let report = engine
                    .sync_once(account.id)
                    .await
                    .expect("sync through signed worker");
                let finished = Instant::now();
                let trace = server.await.unwrap();
                assert_eq!(report.folders.len(), 1, "{pass}: {report:?}");
                assert_eq!(
                    report.folders[0].fetched_messages, new_mail,
                    "{pass}: {report:?}"
                );
                print_sample(pass, trial, started, finished, &trace, &report);
                if report.offline_download_failures > 0 || !report.offline_copy_complete {
                    explain_failures(&backend, pass, trial).await;
                    let retry = tokio::spawn(serve(
                        Arc::clone(&listener),
                        tls.clone(),
                        Arc::clone(&mail),
                        total_mail,
                        Duration::from_millis(delay_ms),
                    ));
                    let retry_start = Instant::now();
                    let retry_report = engine.sync_once(account.id).await.unwrap();
                    let retry_end = Instant::now();
                    let retry_trace = retry.await.unwrap();
                    print_sample(
                        &format!("recovery_{pass}"),
                        trial,
                        retry_start,
                        retry_end,
                        &retry_trace,
                        &retry_report,
                    );
                    if !retry_report.offline_copy_complete {
                        explain_failures(&backend, &format!("recovery_{pass}"), trial).await;
                        break;
                    }
                    continue;
                }
                assert_eq!(
                    report.offline_downloaded_messages, new_mail,
                    "{pass}: {report:?}"
                );
                assert_eq!(
                    trace
                        .events
                        .iter()
                        .map(|event| event.body_bytes)
                        .sum::<usize>(),
                    mail[total_mail - new_mail..total_mail]
                        .iter()
                        .map(|msg| msg.raw.len())
                        .sum::<usize>()
                );
            }
        }
    }
}
