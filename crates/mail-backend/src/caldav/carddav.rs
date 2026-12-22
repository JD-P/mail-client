//! Address books share the DAV transport and worker. Directory membership
//! and local mail permissions are deliberately stored in separate tables.
use super::*;
use crate::{ContactAddress, ContactId, ContactProvenance, ContactProvenanceKind};
use std::collections::HashMap;

mod protocol;
#[cfg(test)]
mod tests;
mod trust;
mod vcard;

pub type CardDavId = Uuid;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardDavMode {
    Directory,
    #[default]
    Review,
    Automatic,
}

impl CardDavMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Directory => "Directory only",
            Self::Review => "Review new contacts",
            Self::Automatic => "Automatically trust",
        }
    }
    fn key(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::Review => "review",
            Self::Automatic => "automatic",
        }
    }
    fn parse(s: &str) -> Result<Self> {
        match s {
            "directory" => Ok(Self::Directory),
            "review" => Ok(Self::Review),
            "automatic" => Ok(Self::Automatic),
            _ => Err(invalid("Unknown address book mode")),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CardDavAccount {
    pub id: Uuid,
    pub name: String,
    pub base_url: String,
    pub username: String,
    pub last_sync: Option<i64>,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CardDavBook {
    pub id: Uuid,
    pub account_id: Uuid,
    pub name: String,
    pub url: String,
    pub mode: CardDavMode,
    pub last_sync: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CardDavEmail {
    pub address: String,
    pub trusted: bool,
    pub ignored: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CardDavCard {
    pub id: Uuid,
    pub book_id: Uuid,
    pub name: String,
    pub etag: String,
    pub emails: Vec<CardDavEmail>,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct CardDavDirectory {
    pub accounts: Vec<CardDavAccount>,
    pub books: Vec<CardDavBook>,
    pub cards: Vec<CardDavCard>,
}

impl CardDavDirectory {
    /// Complete only the current recipient. Insert the mailbox alone so a
    /// provider-supplied display name cannot add or disguise recipients.
    pub fn suggestions(&self, recipients: &str) -> Vec<(&str, &str)> {
        let query = recipients
            .rsplit([',', ';'])
            .next()
            .unwrap_or("")
            .trim()
            .to_lowercase();
        if query.is_empty() {
            return vec![];
        }
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for card in &self.cards {
            let name_matches = card.name.to_lowercase().contains(&query);
            for email in &card.emails {
                let address = email.address.as_str();
                if address != query
                    && (name_matches || address.to_lowercase().contains(&query))
                    && seen.insert(address)
                {
                    out.push((card.name.as_str(), address));
                    if out.len() == 5 {
                        return out;
                    }
                }
            }
        }
        out
    }
    pub fn complete(recipients: &str, address: &str) -> String {
        match recipients.rfind([',', ';']) {
            Some(pos) => format!("{} {}", &recipients[..=pos], address),
            None => address.into(),
        }
    }
}

/// Frontends supply opaque IDs and the exact version the user edited.
/// Only the worker resolves IDs to URLs and reads the original vCard.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum CardDavChange {
    Create {
        book: Uuid,
        name: String,
        emails: Vec<String>,
    },
    Edit {
        card: Uuid,
        etag: String,
        name: String,
        emails: Vec<String>,
    },
    Delete {
        card: Uuid,
        etag: String,
    },
}

#[derive(Clone)]
pub struct CardDav(Backend);

impl Backend {
    pub fn carddav(&self) -> CardDav {
        CardDav(self.clone())
    }
}

fn invalid(message: &str) -> BackendError {
    BackendError::InvalidInput(message.into())
}

impl CardDav {
    pub async fn add_account(
        &self,
        name: String,
        url: String,
        username: String,
        credential: ImapCredential,
    ) -> Result<Uuid> {
        let name = name.trim();
        let username = username.trim();
        require_bounded_nonempty("Address book account name", name, MAX_NAME_BYTES)?;
        require_bounded_nonempty("CardDAV username", username, MAX_USERNAME_BYTES)?;
        let url = validated_endpoint(url.trim())?;
        let reference = self.0.credentials().store(credential).await?;
        let id = Uuid::new_v4();
        let now = Utc::now().timestamp();
        let result = self.0.inner.connection.lock().await.execute(
            "INSERT INTO carddav_accounts(id,name,base_url,username,credential_ref,created_at) VALUES(?1,?2,?3,?4,?5,?6)",
            turso::params![id.to_string(),name,url.to_string(),username,reference.clone(),now],
        ).await;
        if let Err(error) = result {
            let _ = self.0.credentials().delete(&reference).await;
            return Err(error.into());
        }
        Ok(id)
    }

    // The shared worker needs the same endpoint fields for both protocols.
    // CardDAV accounts never appear in calendar listings.
    pub(crate) async fn endpoint(&self, id: Uuid) -> Result<CalendarAccount> {
        let db = self.0.inner.connection.lock().await;
        let mut rows = db.query("SELECT id,name,base_url,username,credential_ref,NULL,NULL,created_at,created_at FROM carddav_accounts WHERE id=?1",(id.to_string(),)).await?;
        let row = rows
            .next()
            .await?
            .ok_or_else(|| not_found("CardDAV account", id))?;
        calendar_account_from_row(&row)
    }

    pub async fn directory(&self) -> Result<CardDavDirectory> {
        let mut directory = CardDavDirectory::default();
        let mut connection = self.0.inner.connection.lock().await;
        let db = connection.transaction().await?;
        let mut accounts = db.query("SELECT id,name,base_url,username,last_sync,last_error FROM carddav_accounts ORDER BY name,id",()).await?;
        while let Some(row) = accounts.next().await? {
            directory.accounts.push(CardDavAccount {
                id: parse_id(row.get(0)?, "CardDAV account")?,
                name: row.get(1)?,
                base_url: row.get(2)?,
                username: row.get(3)?,
                last_sync: row.get(4)?,
                last_error: row.get(5)?,
            });
        }
        drop(accounts);
        let mut books = db
            .query(
                "SELECT id,account_id,name,url,mode,last_sync FROM carddav_books ORDER BY name,id",
                (),
            )
            .await?;
        while let Some(row) = books.next().await? {
            directory.books.push(CardDavBook {
                id: parse_id(row.get(0)?, "address book")?,
                account_id: parse_id(row.get(1)?, "CardDAV account")?,
                name: row.get(2)?,
                url: row.get(3)?,
                mode: CardDavMode::parse(&row.get::<String>(4)?)?,
                last_sync: row.get(5)?,
            });
        }
        drop(books);
        let mut rows=db.query(
            "SELECT c.id,c.book_id,c.name,c.etag,e.address,a.address IS NOT NULL,i.address IS NOT NULL
             FROM carddav_cards c LEFT JOIN carddav_emails e ON e.card_id=c.id
             LEFT JOIN contact_addresses a ON a.address=e.address
             LEFT JOIN carddav_ignored i ON i.address=e.address ORDER BY c.name,c.id,e.address",()).await?;
        while let Some(row) = rows.next().await? {
            let id = parse_id(row.get(0)?, "vCard")?;
            if directory.cards.last().is_none_or(|card| card.id != id) {
                directory.cards.push(CardDavCard {
                    id,
                    book_id: parse_id(row.get(1)?, "address book")?,
                    name: row.get(2)?,
                    etag: row.get(3)?,
                    emails: vec![],
                });
            }
            if let Some(address) = row.get::<Option<String>>(4)? {
                directory
                    .cards
                    .last_mut()
                    .unwrap()
                    .emails
                    .push(CardDavEmail {
                        address,
                        trusted: row.get(5)?,
                        ignored: row.get(6)?,
                    });
            }
        }
        drop(rows);
        db.commit().await?;
        Ok(directory)
    }

    pub async fn remove_account(&self, id: Uuid) -> Result<()> {
        let _gate = self.0.inner.carddav_gate.lock().await;
        let account = self.endpoint(id).await?;
        let mut connection = self.0.inner.connection.lock().await;
        let db = connection.transaction().await?;
        db.execute(
            "DELETE FROM carddav_accounts WHERE id=?1",
            (id.to_string(),),
        )
        .await?;
        self.0
            .queue_managed_credential_cleanup_on(
                &db,
                &account.credential_ref,
                Utc::now().timestamp(),
            )
            .await?;
        let event = trust::commit(db, id).await?;
        drop(connection);
        self.publish(event).await?;
        self.0.drain_credential_cleanup(1).await?;
        Ok(())
    }

    pub async fn set_mode(&self, book: Uuid, mode: CardDavMode) -> Result<()> {
        let _gate = self.0.inner.carddav_gate.lock().await;
        let mut connection = self.0.inner.connection.lock().await;
        let db = connection.transaction().await?;
        if db
            .execute(
                "UPDATE carddav_books SET mode=?1 WHERE id=?2",
                (mode.key(), book.to_string()),
            )
            .await?
            == 0
        {
            return Err(not_found("address book", book));
        }
        let event = trust::commit(db, book).await?;
        drop(connection);
        self.publish(event).await
    }

    pub async fn review(&self, card: Uuid, address: String, approve: bool) -> Result<()> {
        let _gate = self.0.inner.carddav_gate.lock().await;
        let mut connection = self.0.inner.connection.lock().await;
        let db = connection.transaction().await?;
        trust::review(&db, card, address, approve).await?;
        let event = trust::commit(db, card).await?;
        drop(connection);
        self.publish(event).await
    }

    async fn publish(&self, event: crate::BackendEvent) -> Result<()> {
        self.0.flush_search_projection().await?;
        let _ = self.0.inner.events.send(event);
        if !self.0.inner.search_deferred {
            self.0.schedule_heuristic_reevaluation();
        }
        Ok(())
    }

    pub async fn sync(&self, id: Uuid) -> Result<()> {
        self.perform(id, None).await
    }

    pub async fn change(&self, id: Uuid, change: CardDavChange) -> Result<()> {
        self.perform(id, Some(change)).await
    }

    async fn perform(&self, id: Uuid, change: Option<CardDavChange>) -> Result<()> {
        let _gate = self
            .0
            .inner
            .carddav_gate
            .try_lock()
            .map_err(|_| BackendError::Conflict("Address book sync in progress".into()))?;
        let result = match self.0.managed_caldav_engine(Default::default()) {
            Ok(engine) => engine.carddav(id, change).await,
            Err(error) => Err(error),
        };
        if let Err(e) = &result {
            let mut connection = self.0.inner.connection.lock().await;
            let db = connection.transaction().await?;
            db.execute(
                "UPDATE carddav_accounts SET last_error=?1 WHERE id=?2",
                (bounded_string(e.to_string(), 512), id.to_string()),
            )
            .await?;
            let event = insert_event(
                &db,
                Utc::now().timestamp(),
                "carddav_status",
                id.to_string(),
                json!({}),
            )
            .await?;
            db.commit().await?;
            let _ = self.0.inner.events.send(event);
        }
        result
    }

    pub(crate) async fn poll(&self) {
        let mut timer = tokio::time::interval(Duration::from_secs(300));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            timer.tick().await;
            if let Ok(ids) = self.account_ids().await {
                for id in ids {
                    let _ = self.sync(id).await;
                }
            }
        }
    }

    async fn account_ids(&self) -> Result<Vec<Uuid>> {
        let db = self.0.inner.connection.lock().await;
        let mut rows = db
            .query("SELECT id FROM carddav_accounts ORDER BY created_at", ())
            .await?;
        let mut ids = vec![];
        while let Some(row) = rows.next().await? {
            ids.push(parse_id(row.get(0)?, "CardDAV account")?);
        }
        Ok(ids)
    }
}
