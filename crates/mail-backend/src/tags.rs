//! Account-scoped user tags with portable private-IMAP-keyword projection.
//!
//! Tag keywords are name-derived rather than ID-derived. This lets a second
//! Lizard profile reconstruct a server-side tag without a separate profile
//! synchronization channel. They remain organization metadata only: importing
//! one can never establish contact trust, alter spam evidence, or dismiss a
//! security finding.

use crate::backend::{enqueue_search_on, insert_event};
use crate::{AccountId, Backend, BackendError, MessageId, NewUserTag, Result, TagId, UserTag};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use serde_json::json;
use std::str::FromStr;

const MAX_TAG_NAME_BYTES: usize = 64;
pub(crate) const MAX_TAGS_PER_ACCOUNT: u64 = 256;
pub(crate) const TAG_KEYWORD_PREFIX: &str = "$LizardV1Tag";

#[derive(Clone)]
pub struct Tags(Backend);

impl Tags {
    pub(crate) fn new(backend: Backend) -> Self {
        Self(backend)
    }

    pub async fn add(&self, tag: NewUserTag) -> Result<UserTag> {
        let name = normalize_name(&tag.name)?;
        self.0.accounts().get(tag.account_id).await?;
        let value = UserTag {
            id: TagId::new(),
            account_id: tag.account_id,
            imap_keyword: keyword_for_name(&name),
            name,
            created_at: Utc::now().timestamp(),
            updated_at: Utc::now().timestamp(),
        };
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        let mut rows = transaction
            .query(
                "SELECT count(*) FROM user_tags WHERE account_id = ?1",
                (value.account_id.to_string(),),
            )
            .await?;
        let tag_count = rows
            .next()
            .await?
            .ok_or_else(|| BackendError::InvalidInput("tag count returned no row".into()))?
            .get::<i64>(0)?;
        drop(rows);
        if tag_count < 0 || tag_count as u64 >= MAX_TAGS_PER_ACCOUNT {
            transaction.rollback().await?;
            return Err(BackendError::Conflict(format!(
                "an account may have at most {MAX_TAGS_PER_ACCOUNT} tags"
            )));
        }
        transaction
            .execute(
                "INSERT INTO user_tags(id, account_id, name, imap_keyword, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                turso::params![
                    value.id.to_string(),
                    value.account_id.to_string(),
                    value.name.clone(),
                    value.imap_keyword.clone(),
                    value.created_at,
                    value.updated_at,
                ],
            )
            .await
            .map_err(map_unique_conflict)?;
        let event = insert_event(
            &transaction,
            value.created_at,
            "user_tag_added",
            value.id.to_string(),
            json!({"tag_id": value.id, "account_id": value.account_id, "name": value.name}),
        )
        .await?;
        transaction.commit().await?;
        let _ = self.0.inner.events.send(event);
        Ok(value)
    }

    pub async fn get(&self, id: TagId) -> Result<UserTag> {
        let connection = self.0.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT id, account_id, name, imap_keyword, created_at, updated_at FROM user_tags WHERE id = ?1",
                (id.to_string(),),
            )
            .await?;
        rows.next()
            .await?
            .map(|row| tag_from_row(&row))
            .transpose()?
            .ok_or_else(|| BackendError::NotFound {
                entity: "tag",
                id: id.to_string(),
            })
    }

    pub async fn list(&self, account_id: Option<AccountId>) -> Result<Vec<UserTag>> {
        let connection = self.0.inner.connection.lock().await;
        let (sql, parameter) = if let Some(account_id) = account_id {
            (
                "SELECT id, account_id, name, imap_keyword, created_at, updated_at FROM user_tags WHERE account_id = ?1 ORDER BY name COLLATE NOCASE, id",
                Some(account_id.to_string()),
            )
        } else {
            (
                "SELECT id, account_id, name, imap_keyword, created_at, updated_at FROM user_tags ORDER BY name COLLATE NOCASE, account_id, id",
                None,
            )
        };
        let mut rows = match parameter {
            Some(parameter) => connection.query(sql, (parameter,)).await?,
            None => connection.query(sql, ()).await?,
        };
        let mut values = Vec::new();
        while let Some(row) = rows.next().await? {
            values.push(tag_from_row(&row)?);
        }
        Ok(values)
    }

    pub async fn for_message(&self, message_id: MessageId) -> Result<Vec<UserTag>> {
        let connection = self.0.inner.connection.lock().await;
        let mut rows = connection
            .query(
                r#"SELECT t.id, t.account_id, t.name, t.imap_keyword, t.created_at, t.updated_at
                FROM message_user_tags mt
                JOIN user_tags t ON t.id = mt.tag_id
                WHERE mt.message_id = ?1
                ORDER BY t.name COLLATE NOCASE, t.account_id, t.id"#,
                (message_id.to_string(),),
            )
            .await?;
        let mut values = Vec::new();
        while let Some(row) = rows.next().await? {
            values.push(tag_from_row(&row)?);
        }
        Ok(values)
    }

    pub async fn rename(&self, id: TagId, name: String) -> Result<UserTag> {
        let name = normalize_name(&name)?;
        let keyword = keyword_for_name(&name);
        let existing = self.get(id).await?;
        let now = Utc::now().timestamp();
        let _search_guard = self.0.inner.search_sync.write().await;
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        transaction
            .execute(
                "UPDATE user_tags SET name = ?1, imap_keyword = ?2, updated_at = ?3 WHERE id = ?4",
                (name, keyword, now, id.to_string()),
            )
            .await
            .map_err(map_unique_conflict)?;
        let message_ids = tagged_message_ids(&transaction, id).await?;
        for message_id in &message_ids {
            enqueue_search_on(&transaction, *message_id).await?;
            crate::portable_state::stage_message_on(&transaction, *message_id, now).await?;
        }
        let event = insert_event(
            &transaction,
            now,
            "user_tag_renamed",
            id.to_string(),
            json!({"tag_id": id, "account_id": existing.account_id, "message_count": message_ids.len()}),
        )
        .await?;
        transaction.commit().await?;
        drop(connection);
        self.0.flush_search_projection().await?;
        let _ = self.0.inner.events.send(event);
        self.get(id).await
    }

    pub async fn remove(&self, id: TagId) -> Result<()> {
        let existing = self.get(id).await?;
        let now = Utc::now().timestamp();
        let _search_guard = self.0.inner.search_sync.write().await;
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        let message_ids = tagged_message_ids(&transaction, id).await?;
        if transaction
            .execute("DELETE FROM user_tags WHERE id = ?1", (id.to_string(),))
            .await?
            == 0
        {
            transaction.rollback().await?;
            return Err(BackendError::NotFound {
                entity: "tag",
                id: id.to_string(),
            });
        }
        for message_id in &message_ids {
            enqueue_search_on(&transaction, *message_id).await?;
            crate::portable_state::stage_message_on(&transaction, *message_id, now).await?;
        }
        let event = insert_event(
            &transaction,
            now,
            "user_tag_removed",
            id.to_string(),
            json!({"tag_id": id, "account_id": existing.account_id, "message_count": message_ids.len()}),
        )
        .await?;
        transaction.commit().await?;
        drop(connection);
        self.0.flush_search_projection().await?;
        let _ = self.0.inner.events.send(event);
        Ok(())
    }

    pub async fn set_for_message(
        &self,
        message_id: MessageId,
        tag_id: TagId,
        present: bool,
    ) -> Result<()> {
        let tag = self.get(tag_id).await?;
        self.0.messages().get(message_id).await?;
        let now = Utc::now().timestamp();
        let _search_guard = self.0.inner.search_sync.write().await;
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        let mut rows = transaction
            .query(
                "SELECT 1 FROM message_instances WHERE message_id = ?1 AND account_id = ?2 LIMIT 1",
                (message_id.to_string(), tag.account_id.to_string()),
            )
            .await?;
        if rows.next().await?.is_none() {
            drop(rows);
            transaction.rollback().await?;
            return Err(BackendError::InvalidInput(
                "an account-scoped tag can only be applied to mail in that account".into(),
            ));
        }
        drop(rows);
        let changed = if present {
            transaction
                .execute(
                    "INSERT OR IGNORE INTO message_user_tags(message_id, tag_id, created_at) VALUES (?1, ?2, ?3)",
                    (message_id.to_string(), tag_id.to_string(), now),
                )
                .await?
        } else {
            transaction
                .execute(
                    "DELETE FROM message_user_tags WHERE message_id = ?1 AND tag_id = ?2",
                    (message_id.to_string(), tag_id.to_string()),
                )
                .await?
        };
        if changed > 0 {
            enqueue_search_on(&transaction, message_id).await?;
            crate::portable_state::stage_message_on(&transaction, message_id, now).await?;
        }
        let event = insert_event(
            &transaction,
            now,
            "message_user_tag_changed",
            message_id.to_string(),
            json!({"message_id": message_id, "tag_id": tag_id, "present": present}),
        )
        .await?;
        transaction.commit().await?;
        drop(connection);
        self.0.flush_search_projection().await?;
        let _ = self.0.inner.events.send(event);
        Ok(())
    }
}

pub(crate) fn keyword_for_name(name: &str) -> String {
    format!(
        "{TAG_KEYWORD_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(name.as_bytes())
    )
}

pub(crate) fn name_from_keyword(keyword: &str) -> Option<String> {
    let encoded = keyword.get(TAG_KEYWORD_PREFIX.len()..).filter(|_| {
        keyword
            .get(..TAG_KEYWORD_PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(TAG_KEYWORD_PREFIX))
    })?;
    let bytes = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    let name = String::from_utf8(bytes).ok()?;
    normalize_name(&name).ok()
}

fn normalize_name(value: &str) -> Result<String> {
    let name = value.trim();
    if name.is_empty() {
        return Err(BackendError::InvalidInput(
            "tag name cannot be empty".into(),
        ));
    }
    if name.len() > MAX_TAG_NAME_BYTES || name.chars().any(char::is_control) {
        return Err(BackendError::InvalidInput(format!(
            "tag name must be at most {MAX_TAG_NAME_BYTES} UTF-8 bytes and contain no controls"
        )));
    }
    Ok(name.to_owned())
}

fn tag_from_row(row: &turso::Row) -> Result<UserTag> {
    Ok(UserTag {
        id: TagId::from_str(&row.get::<String>(0)?).map_err(|_| {
            BackendError::InvalidInput("database contains an invalid tag ID".into())
        })?,
        account_id: AccountId::from_str(&row.get::<String>(1)?).map_err(|_| {
            BackendError::InvalidInput("database contains an invalid tag account ID".into())
        })?,
        name: row.get(2)?,
        imap_keyword: row.get(3)?,
        created_at: row.get(4)?,
        updated_at: row.get(5)?,
    })
}

async fn tagged_message_ids(connection: &turso::Connection, id: TagId) -> Result<Vec<MessageId>> {
    let mut rows = connection
        .query(
            "SELECT message_id FROM message_user_tags WHERE tag_id = ?1 ORDER BY message_id",
            (id.to_string(),),
        )
        .await?;
    let mut values = Vec::new();
    while let Some(row) = rows.next().await? {
        values.push(MessageId::from_str(&row.get::<String>(0)?).map_err(|_| {
            BackendError::InvalidInput("database contains an invalid tagged message ID".into())
        })?);
    }
    Ok(values)
}

fn map_unique_conflict(error: turso::Error) -> BackendError {
    let detail = error.to_string();
    if detail.to_ascii_lowercase().contains("unique") {
        BackendError::Conflict("that account already has a tag with this name".into())
    } else {
        BackendError::from(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_keywords_are_reversible_ascii_atoms() {
        for name in ["Receipts", "Projet été", "waiting-on-vendor"] {
            let keyword = keyword_for_name(name);
            assert!(keyword.is_ascii());
            assert_eq!(name_from_keyword(&keyword).as_deref(), Some(name));
            assert!(keyword.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'$' | b'-' | b'_')
            }));
        }
    }
}
