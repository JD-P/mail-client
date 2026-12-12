use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;
use std::path::Path;
use subtle::ConstantTimeEq;
use turso::transaction::TransactionBehavior;
use turso::Connection;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::Result;

pub const TOKEN_BYTES: usize = 32;
const INVITE_LIFETIME_SECONDS: i64 = 15 * 60;
const BASE32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Clone)]
pub struct Token(Zeroizing<[u8; TOKEN_BYTES]>);

impl Token {
    pub fn generate() -> io::Result<Self> {
        let mut bytes = Zeroizing::new([0; TOKEN_BYTES]);
        getrandom::fill(&mut *bytes).map_err(io::Error::other)?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: Zeroizing<[u8; TOKEN_BYTES]>) -> Self {
        Self(bytes)
    }

    pub fn from_encoded(encoded: &str) -> Option<Self> {
        if encoded.len() != 43 {
            return None;
        }
        let mut bytes = Zeroizing::new([0; TOKEN_BYTES]);
        let len = URL_SAFE_NO_PAD.decode_slice(encoded, &mut *bytes).ok()?;
        (len == TOKEN_BYTES).then_some(Self(bytes))
    }

    pub fn bytes(&self) -> &[u8; TOKEN_BYTES] {
        &self.0
    }

    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(&*self.0))
    }

    pub fn matches(&self, other: &Self) -> bool {
        self.0.ct_eq(&*other.0).into()
    }

    pub(super) fn proof(&self, challenge: &Self) -> Self {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.bytes()).expect("fixed length HMAC key");
        mac.update(b"lizard-http-local-proof-v1\0");
        mac.update(challenge.bytes());
        Self::from_bytes(Zeroizing::new(mac.finalize().into_bytes().into()))
    }

    fn hash(&self) -> Vec<u8> {
        self.owner_tag().to_vec()
    }

    pub(super) fn owner_tag(&self) -> [u8; 32] {
        Sha256::digest(&*self.0).into()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    ReadOnly,
    ReadWrite,
    Admin,
}

impl Access {
    fn from_db(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::ReadOnly),
            1 => Some(Self::ReadWrite),
            2 => Some(Self::Admin),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub label: String,
    pub access: Access,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize)]
pub struct PairRequest {
    pub code: String,
    pub label: String,
}

#[derive(Serialize, Deserialize)]
pub struct PairResponse {
    pub device: Device,
    pub token: String,
}

#[derive(Clone)]
pub struct Devices {
    database: turso::Database,
}

impl Devices {
    /// Use the profile's database without opening the search index. The local
    /// operator can administer a running server through its private profile.
    pub async fn open(profile: &Path) -> Result<Self> {
        let path = profile.join("mail.db");
        if !path.is_file() {
            return Err(crate::BackendError::InvalidInput(
                "Start the server to initialize this profile before adding a device".into(),
            ));
        }
        let path = path
            .to_str()
            .ok_or_else(|| crate::BackendError::InvalidInput("Profile path is not UTF-8".into()))?;
        let database = crate::backend::profile_database_builder(path).build().await?;
        let store = Self { database };
        let connection = store.connection()?;
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS http_pairing_invites (
                hash BLOB PRIMARY KEY, access INTEGER NOT NULL, expires_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS http_devices (
                id TEXT PRIMARY KEY, hash BLOB UNIQUE NOT NULL, label TEXT NOT NULL,
                access INTEGER NOT NULL, created_at INTEGER NOT NULL
             );",
            )
            .await?;
        Ok(store)
    }

    fn connection(&self) -> Result<Connection> {
        let connection = self.database.connect()?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        Ok(connection)
    }

    pub async fn invite(&self, access: Access) -> Result<String> {
        let mut bytes = Zeroizing::new([0; 8]);
        getrandom::fill(&mut *bytes).map_err(random_error)?;
        let connection = self.connection()?;
        let now = Utc::now().timestamp();
        connection
            .execute(
                "DELETE FROM http_pairing_invites WHERE expires_at <= ?1",
                [now],
            )
            .await?;
        connection
            .execute(
                "INSERT INTO http_pairing_invites (hash, access, expires_at) VALUES (?1, ?2, ?3)",
                (
                    invite_hash(&bytes),
                    access as i64,
                    now + INVITE_LIFETIME_SECONDS,
                ),
            )
            .await?;
        Ok(encode_invite(&bytes))
    }

    pub async fn redeem(&self, request: &PairRequest) -> Result<Option<PairResponse>> {
        let Some(code) = decode_invite(&request.code) else {
            return Ok(None);
        };
        let label = request.label.trim();
        if label.is_empty() || label.len() > 128 || label.chars().any(char::is_control) {
            return Err(crate::BackendError::InvalidInput(
                "Invalid device label".into(),
            ));
        }
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .await?;
        let now = Utc::now().timestamp();
        let access = {
            let mut rows = transaction.query(
                "DELETE FROM http_pairing_invites WHERE hash = ?1 AND expires_at > ?2 RETURNING access",
                (invite_hash(&code), now),
            ).await?;
            let access = match rows.next().await? {
                Some(row) => Access::from_db(row.get(0)?),
                None => None,
            };
            // Finish the statement before committing the consumption.
            while rows.next().await?.is_some() {}
            access
        };
        let Some(access) = access else {
            return Ok(None);
        };
        let token = Token::generate().map_err(random_error)?;
        let device = Device {
            id: Uuid::new_v4().to_string(),
            label: label.into(),
            access,
            created_at: now,
        };
        transaction.execute(
            "INSERT INTO http_devices (id, hash, label, access, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            (device.id.as_str(), token.hash(), label, access as i64, now),
        ).await?;
        transaction.commit().await?;
        Ok(Some(PairResponse {
            device,
            token: token.encode().to_string(),
        }))
    }

    pub async fn authenticate(&self, token: &Token) -> Result<Option<Access>> {
        let connection = self.connection()?;
        let mut rows = connection
            .query(
                "SELECT access FROM http_devices WHERE hash = ?1",
                (token.hash(),),
            )
            .await?;
        match rows.next().await? {
            Some(row) => Ok(Access::from_db(row.get(0)?)),
            None => Ok(None),
        }
    }

    pub async fn list(&self) -> Result<Vec<Device>> {
        let connection = self.connection()?;
        let mut rows = connection
            .query(
                "SELECT id, label, access, created_at FROM http_devices ORDER BY created_at, id",
                (),
            )
            .await?;
        let mut devices = Vec::new();
        while let Some(row) = rows.next().await? {
            if let Some(access) = Access::from_db(row.get(2)?) {
                devices.push(Device {
                    id: row.get(0)?,
                    label: row.get(1)?,
                    access,
                    created_at: row.get(3)?,
                });
            }
        }
        Ok(devices)
    }

    pub async fn revoke(&self, id: &str) -> Result<bool> {
        let connection = self.connection()?;
        Ok(connection
            .execute("DELETE FROM http_devices WHERE id = ?1", [id])
            .await?
            != 0)
    }
}

fn random_error(error: impl std::fmt::Display) -> crate::BackendError {
    crate::BackendError::CredentialStore(format!("Could not get system randomness: {error}"))
}

fn invite_hash(bytes: &[u8; 8]) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(b"lizard-pairing-v1\0");
    hash.update(bytes);
    hash.finalize().to_vec()
}

fn encode_invite(bytes: &[u8; 8]) -> String {
    let value = u64::from_be_bytes(*bytes);
    let mut code = String::with_capacity(15);
    for index in 0..13 {
        if index == 4 || index == 8 {
            code.push('-');
        }
        let digit = ((value >> ((12 - index) * 5)) & 31) as usize;
        code.push(BASE32[digit] as char);
    }
    code
}

fn decode_invite(code: &str) -> Option<Zeroizing<[u8; 8]>> {
    if code.len() > 32 {
        return None;
    }
    let mut digits = 0;
    let mut value = 0u64;
    for byte in code.bytes() {
        let byte = match byte.to_ascii_uppercase() {
            b'-' | b' ' => continue,
            b'O' => b'0',
            b'I' | b'L' => b'1',
            other => other,
        };
        let digit = BASE32.iter().position(|&candidate| candidate == byte)? as u64;
        if digits >= 13 || (digits == 0 && digit >= 16) {
            return None;
        }
        value = (value << 5) | digit;
        digits += 1;
    }
    (digits == 13).then(|| Zeroizing::new(value.to_be_bytes()))
}
