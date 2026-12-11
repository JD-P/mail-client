//! Local consent and the network broker for an approved image manifest.
//! Image decoding belongs to the renderer worker.
use crate::{
    backend::insert_event, Backend, BackendError, ContactId, MessageId, RemoteContentPolicy, Result,
};
use chrono::Utc;
use futures_util::{stream, StreamExt};
use reqwest::{header, redirect::Policy, Client};
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use turso::Connection;
use url::{Host, Url};

const MAX_IMAGES: usize = 256;
const MAX_ENCODED_BYTES: usize = 10 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const BATCH_TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RemoteImagePreference {
    pub policy: RemoteContentPolicy,
    pub manual_override: bool,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RemoteImagePrompt {
    pub contact_id: ContactId,
    pub sender: String,
    pub enabled: i64,
    pub recent: i64,
}

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub enum RemoteImagePromptAnswer {
    Always,
    NeverAskAgain,
}

struct MessageConsent {
    preference: RemoteImagePreference,
    sender: Option<String>,
    contact_id: Option<ContactId>,
    prompt_dismissed: bool,
}

impl Backend {
    pub async fn remote_image_preference(&self, id: MessageId) -> Result<RemoteImagePreference> {
        let connection = self.inner.interactive_connection.lock().await;
        Ok(message_consent(&connection, id).await?.preference)
    }

    /// Record a deliberate enable once per message and count it in the sender's
    /// latest 30 messages. Automatic loads never enter this history.
    pub async fn enable_remote_images_once(
        &self,
        id: MessageId,
    ) -> Result<Option<RemoteImagePrompt>> {
        let mut connection = self.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        let consent = message_consent(&transaction, id).await?;
        if consent.preference.policy == RemoteContentPolicy::Block {
            return Err(BackendError::InvalidInput(
                "This contact blocks remote images".into(),
            ));
        }
        let changed = transaction.execute(
            "INSERT INTO message_remote_image_overrides(message_id) VALUES (?1) ON CONFLICT DO NOTHING",
            (id.to_string(),),
        ).await?;

        let mut prompt = None;
        if changed != 0
            && consent.preference.policy == RemoteContentPolicy::Ask
            && !consent.prompt_dismissed
        {
            if let (Some(contact_id), Some(sender)) = (consent.contact_id, consent.sender) {
                let mut rows = transaction.query(
                    "WITH recent AS (
                        SELECT id FROM messages
                        WHERE from_identity = ?1 COLLATE BINARY
                        ORDER BY received_at DESC, id DESC
                        LIMIT 30
                    )
                    SELECT count(ov.message_id), count(*)
                    FROM recent LEFT JOIN message_remote_image_overrides ov ON ov.message_id = recent.id",
                    (sender.as_str(),),
                ).await?;
                if let Some(row) = rows.next().await? {
                    let enabled = row.get(0)?;
                    let recent = row.get(1)?;
                    if enabled >= 5 {
                        prompt = Some(RemoteImagePrompt {
                            contact_id,
                            sender,
                            enabled,
                            recent,
                        });
                    }
                }
            }
        }
        transaction.commit().await?;
        Ok(prompt)
    }

    /// An old prompt must never overwrite a newer contact edit or grant an
    /// address that has since moved to a different contact.
    pub async fn answer_remote_image_prompt(
        &self,
        prompt: &RemoteImagePrompt,
        answer: RemoteImagePromptAnswer,
    ) -> Result<()> {
        let mut connection = self.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        let contact = prompt.contact_id.to_string();
        let sender = prompt.sender.as_str();
        let now = Utc::now().timestamp();
        let event = match answer {
            RemoteImagePromptAnswer::Always => {
                let changed = transaction.execute(
                    "UPDATE contact_relationships SET remote_content = 'allow', updated_at = ?3
                    WHERE contact_id = ?1 AND remote_content = 'ask'
                    AND EXISTS (SELECT 1 FROM contact_addresses WHERE contact_id = ?1 AND address = ?2 COLLATE BINARY)",
                    (contact.as_str(), sender, now),
                ).await?;
                if changed != 0 {
                    Some(
                        insert_event(
                            &transaction,
                            now,
                            "contact_relationship_changed",
                            contact,
                            json!({"contact_id":prompt.contact_id, "remote_content":"allow"}),
                        )
                        .await?,
                    )
                } else {
                    None
                }
            }
            RemoteImagePromptAnswer::NeverAskAgain => {
                transaction.execute(
                    "INSERT INTO remote_image_prompt_dismissals(contact_id)
                    SELECT cr.contact_id FROM contact_relationships cr
                    JOIN contact_addresses ca ON ca.contact_id = cr.contact_id
                    WHERE cr.contact_id = ?1 AND cr.remote_content = 'ask' AND ca.address = ?2 COLLATE BINARY
                    ON CONFLICT DO NOTHING",
                    (contact.as_str(), sender),
                ).await?;
                None
            }
        };
        transaction.commit().await?;
        drop(connection);
        if let Some(event) = event {
            let _ = self.inner.events.send(event);
        }
        Ok(())
    }
}

async fn message_consent(connection: &Connection, id: MessageId) -> Result<MessageConsent> {
    let mut rows = connection
        .query(
            "SELECT m.from_identity, ca.contact_id, COALESCE(cr.remote_content, 'ask'),
            ov.message_id IS NOT NULL, dismissed.contact_id IS NOT NULL
        FROM messages m
        LEFT JOIN contact_addresses ca ON ca.address = m.from_identity COLLATE BINARY
        LEFT JOIN contact_relationships cr ON cr.contact_id = ca.contact_id
        LEFT JOIN message_remote_image_overrides ov ON ov.message_id = m.id
        LEFT JOIN remote_image_prompt_dismissals dismissed ON dismissed.contact_id = ca.contact_id
        WHERE m.id = ?1",
            (id.to_string(),),
        )
        .await?;
    let row = rows
        .next()
        .await?
        .ok_or_else(|| BackendError::InvalidInput("Message is unavailable".into()))?;
    let policy = match row.get::<String>(2)?.as_str() {
        "allow" => RemoteContentPolicy::Allow,
        "block" => RemoteContentPolicy::Block,
        "ask" => RemoteContentPolicy::Ask,
        _ => {
            return Err(BackendError::InvalidInput(
                "Invalid remote image preference".into(),
            ))
        }
    };
    let contact_id = row
        .get::<Option<String>>(1)?
        .map(|id| {
            id.parse()
                .map_err(|_| BackendError::InvalidInput("Invalid contact identifier".into()))
        })
        .transpose()?;
    Ok(MessageConsent {
        preference: RemoteImagePreference {
            policy,
            manual_override: row.get(3)?,
        },
        sender: row.get(0)?,
        contact_id,
        prompt_dismissed: row.get(4)?,
    })
}

#[derive(Clone, Debug)]
pub struct FetchedImage {
    /// The exact key used by the isolated renderer, including its original URL spelling.
    pub source: String,
    pub bytes: Vec<u8>,
}

/// Download from a fixed manifest after frontend authorization. Only
/// original bytes cross from this broker to the sandboxed image decoder.
pub async fn fetch_approved_images(sources: Vec<String>) -> Vec<FetchedImage> {
    let mut images = Vec::new();
    let mut total = 0;
    let deadline = tokio::time::Instant::now() + BATCH_TIMEOUT;
    let requests = stream::iter(sources.into_iter().take(MAX_IMAGES))
        .map(|source| async move {
            let bytes = tokio::time::timeout(REQUEST_TIMEOUT, download(&source, resolve_public))
                .await
                .ok()??;
            Some(FetchedImage { source, bytes })
        })
        .buffer_unordered(4);
    tokio::pin!(requests);
    while let Ok(Some(image)) = tokio::time::timeout_at(deadline, requests.next()).await {
        if let Some(image) = image {
            if image.bytes.len() <= MAX_ENCODED_BYTES - total {
                total += image.bytes.len();
                images.push(image);
            }
        }
        if total == MAX_ENCODED_BYTES {
            break;
        }
    }
    // Make admission to the renderer's decoded-memory budget deterministic.
    images.sort_by(|left, right| left.source.cmp(&right.source));
    images
}

async fn download(
    source: &str,
    resolve: impl AsyncFn(&Url) -> Option<(String, Vec<SocketAddr>)>,
) -> Option<Vec<u8>> {
    use tokio_rustls::rustls::crypto::{ring, CryptoProvider};
    if CryptoProvider::get_default().is_none() {
        let _ = ring::default_provider().install_default();
    }
    let mut url = Url::parse(source).ok()?;
    for hop in 0..=MAX_REDIRECTS {
        url.set_fragment(None);
        let (hostname, addresses) = resolve(&url).await?;
        // Pin the validated DNS results on every hop. A redirect, second
        // lookup, proxy, or cookie jar must not expand this capability.
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .referer(false)
            .connect_timeout(Duration::from_secs(4))
            .resolve_to_addrs(&hostname, &addresses)
            .build()
            .ok()?;
        let response = client
            .get(url.clone())
            .header(header::ACCEPT, "image/png,image/jpeg,image/gif,image/webp")
            .send()
            .await
            .ok()?;
        if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) && hop < MAX_REDIRECTS
        {
            let next = url
                .join(response.headers().get(header::LOCATION)?.to_str().ok()?)
                .ok()?;
            if url.scheme() == "https" && next.scheme() != "https" {
                return None;
            }
            url = next;
            continue;
        }
        if !response.status().is_success() {
            return None;
        }
        return bounded_body(response).await;
    }
    None
}

async fn bounded_body(mut response: reqwest::Response) -> Option<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|n| n > MAX_ENCODED_BYTES as u64)
    {
        return None;
    }
    if let Some(kind) = response.headers().get(header::CONTENT_TYPE) {
        let kind = kind
            .to_str()
            .ok()?
            .split(';')
            .next()?
            .trim()
            .to_ascii_lowercase();
        if !matches!(
            kind.as_str(),
            "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "application/octet-stream"
        ) {
            return None;
        }
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > MAX_ENCODED_BYTES - bytes.len() {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    (!bytes.is_empty()).then_some(bytes)
}

async fn resolve_public(url: &Url) -> Option<(String, Vec<SocketAddr>)> {
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    let port = url.port_or_known_default()?;
    let (hostname, addresses) = match url.host()? {
        Host::Domain(name) => {
            let addresses = tokio::net::lookup_host((name, port)).await.ok()?.collect();
            (name.to_owned(), addresses)
        }
        Host::Ipv4(address) => (
            address.to_string(),
            vec![SocketAddr::new(address.into(), port)],
        ),
        Host::Ipv6(address) => (
            address.to_string(),
            vec![SocketAddr::new(address.into(), port)],
        ),
    };
    if addresses.is_empty() || addresses.iter().any(|address| !public_ip(address.ip())) {
        return None;
    }
    Some((hostname, addresses))
}

fn public_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => public_ipv4(address),
        IpAddr::V6(address) => public_ipv6(address),
    }
}

fn public_ipv4(ip: Ipv4Addr) -> bool {
    match ip.octets() {
        [0 | 10 | 127 | 224..=255, ..]
        | [100, 64..=127, ..]
        | [169, 254, ..]
        | [172, 16..=31, ..]
        | [192, 0, 0 | 2, _]
        | [192, 88, 99, _]
        | [192, 168, ..]
        | [198, 18 | 19, ..]
        | [198, 51, 100, _]
        | [203, 0, 113, _] => false,
        _ => true,
    }
}

fn public_ipv6(ip: Ipv6Addr) -> bool {
    let [first, second, ..] = ip.segments();
    first & 0xe000 == 0x2000
        && !(first == 0x2001 && (second < 0x0200 || second == 0x0db8))
        && first != 0x2002
        && first != 0x3fff
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn broker_refuses_local_and_non_http_destinations() {
        for source in [
            "http://127.0.0.1/image.png",
            "http://0177.0.0.1/image.png",
            "http://[::1]/image.png",
            "http://[::ffff:127.0.0.1]/image.png",
            "http://169.254.169.254/image.png",
            "http://192.168.1.8/image.png",
            "http://100.64.1.8/image.png",
            "http://[fc00::1]/image.png",
            "http://name:secret@1.1.1.1/image.png",
            "file:///tmp/image.png",
        ] {
            assert!(
                resolve_public(&Url::parse(source).unwrap()).await.is_none(),
                "{source}"
            );
        }
        assert!(
            resolve_public(&Url::parse("https://1.1.1.1/image.png").unwrap())
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn pinned_http_get_streams_image_bytes_and_rechecks_redirects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for (path, reply) in [
                ("/image.png", b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 3\r\nConnection: close\r\nSet-Cookie: private=value\r\n\r\nPNG".as_slice()),
                ("/redirect", b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/private.png\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice()),
                ("/styles.css", b"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nContent-Length: 3\r\nConnection: close\r\n\r\nCSS".as_slice()),
            ] {
                let (mut stream, _) = socket.accept().await.unwrap();
                let mut received = Vec::new();
                while !received.ends_with(b"\r\n\r\n") {
                    received.push(stream.read_u8().await.unwrap());
                }
                let request = std::str::from_utf8(&received).unwrap().to_ascii_lowercase();
                assert!(request.starts_with(&format!("get {path} http/1.1")));
                assert!(!request.contains("\r\ncookie:"));
                assert!(!request.contains("\r\nreferer:"));
                stream.write_all(reply).await.unwrap();
            }
        });
        let resolver = async |url: &Url| {
            if url.host_str() == Some("images.example.test") {
                Some(("images.example.test".into(), vec![address]))
            } else {
                resolve_public(url).await
            }
        };
        let origin = format!("http://images.example.test:{}", address.port());
        let check = async {
            assert_eq!(
                download(&format!("{origin}/image.png"), resolver).await,
                Some(b"PNG".to_vec())
            );
            assert!(download(&format!("{origin}/redirect"), resolver)
                .await
                .is_none());
            assert!(download(&format!("{origin}/styles.css"), resolver)
                .await
                .is_none());
            server.await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(5), check)
            .await
            .unwrap();
    }
}
