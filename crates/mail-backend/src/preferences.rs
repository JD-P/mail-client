use crate::backend::insert_event;
use crate::{Backend, BackendError, Result};
use chrono::Utc;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::json;

const MAX_KEY_BYTES: usize = 128;
const MAX_VALUE_BYTES: usize = 256 * 1024;

/// Small durable frontend preferences. This is deliberately not a generic
/// secret store: credentials and key material remain in their dedicated
/// providers, and values are size-bounded JSON.
#[derive(Clone)]
pub struct Preferences(Backend);

impl Preferences {
    pub(crate) fn new(backend: Backend) -> Self {
        Self(backend)
    }

    pub async fn get<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        validate_key(key)?;
        let connection = self.0.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT value_json FROM client_preferences WHERE key = ?1",
                (key,),
            )
            .await?;
        rows.next()
            .await?
            .map(|row| serde_json::from_str(&row.get::<String>(0)?).map_err(Into::into))
            .transpose()
    }

    pub async fn set<T: Serialize>(&self, key: &str, value: &T) -> Result<()> {
        validate_key(key)?;
        let value_json = serde_json::to_string(value)?;
        if value_json.len() > MAX_VALUE_BYTES {
            return Err(BackendError::InvalidInput(format!(
                "preference exceeds the {MAX_VALUE_BYTES}-byte limit"
            )));
        }
        let now = Utc::now().timestamp();
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        transaction
            .execute(
                r#"INSERT INTO client_preferences(key, value_json, updated_at)
                VALUES (?1, ?2, ?3)
                ON CONFLICT(key) DO UPDATE SET
                    value_json = excluded.value_json,
                    updated_at = excluded.updated_at"#,
                (key, value_json, now),
            )
            .await?;
        let event = insert_event(
            &transaction,
            now,
            "client_preference_changed",
            key.to_owned(),
            json!({"key": key}),
        )
        .await?;
        transaction.commit().await?;
        let _ = self.0.inner.events.send(event);
        Ok(())
    }

    pub async fn remove(&self, key: &str) -> Result<()> {
        validate_key(key)?;
        let connection = self.0.inner.connection.lock().await;
        connection
            .execute("DELETE FROM client_preferences WHERE key = ?1", (key,))
            .await?;
        Ok(())
    }
}

fn validate_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.len() > MAX_KEY_BYTES
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(BackendError::InvalidInput(
            "preference key must be a bounded ASCII identifier".into(),
        ));
    }
    Ok(())
}
