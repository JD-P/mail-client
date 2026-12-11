use crate::backend::{insert_event, not_found, parse_id};
use crate::{
    Backend, BackendError, ContactId, FilterAction, FilterCondition, FilterRuleId, FolderId,
    MailingListSuggestion, MetaContact, MetaContactId, MetaContactKind, NewMetaContact, Result,
    WarmRoute,
};
use chrono::Utc;
use serde_json::json;
use std::collections::HashSet;

const MAX_META_CONTACT_NAME_BYTES: usize = 256;
const MAX_META_CONTACT_MEMBERS: usize = 2_000;
const MAX_META_CONTACTS: i64 = 2_000;
const MAX_SUGGESTIONS: usize = 200;

#[derive(Clone)]
pub struct MetaContacts(Backend);

impl MetaContacts {
    pub(crate) fn new(backend: Backend) -> Self {
        Self(backend)
    }

    pub async fn add(&self, value: NewMetaContact) -> Result<MetaContact> {
        let value = normalize(value)?;
        let now = Utc::now().timestamp();
        let id = MetaContactId::new();
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        let mut rows = transaction
            .query("SELECT count(*) FROM meta_contacts", ())
            .await?;
        let count = rows
            .next()
            .await?
            .ok_or_else(|| BackendError::InvalidInput("meta-contact count returned no row".into()))?
            .get::<i64>(0)?;
        drop(rows);
        if count >= MAX_META_CONTACTS {
            transaction.rollback().await?;
            return Err(BackendError::Conflict(format!(
                "a profile may have at most {MAX_META_CONTACTS} meta-contacts"
            )));
        }
        validate_references(&transaction, None, &value).await?;
        transaction
            .execute(
                "INSERT INTO meta_contacts(id, name, kind, list_id, warm_route, show_in_main, remote_folder_id, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
                turso::params![
                    id.to_string(),
                    value.name.clone(),
                    kind_text(value.kind),
                    value.list_id.clone(),
                    route_text(value.warm_route),
                    value.show_in_main,
                    value.remote_folder_id.map(|folder| folder.to_string()),
                    now,
                ],
            )
            .await?;
        replace_members(&transaction, id, &value, now).await?;
        replace_projection_rules(&transaction, id, &value, now).await?;
        if let Some(list_id) = &value.list_id {
            transaction
                .execute(
                    "INSERT INTO mailing_list_suggestion_decisions(list_id, decision, decided_at) VALUES (?1, 'accepted', ?2) ON CONFLICT(list_id) DO UPDATE SET decision = 'accepted', decided_at = excluded.decided_at",
                    (list_id.clone(), now),
                )
                .await?;
        }
        let event = insert_event(
            &transaction,
            now,
            "meta_contact_added",
            id.to_string(),
            json!({"meta_contact_id": id, "kind": value.kind}),
        )
        .await?;
        transaction.commit().await?;
        drop(connection);
        let _ = self.0.inner.events.send(event);
        self.get(id).await
    }

    pub async fn update(&self, id: MetaContactId, value: NewMetaContact) -> Result<MetaContact> {
        let value = normalize(value)?;
        let now = Utc::now().timestamp();
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        let mut rows = transaction
            .query(
                "SELECT kind FROM meta_contacts WHERE id = ?1",
                (id.to_string(),),
            )
            .await?;
        let existing_kind = rows
            .next()
            .await?
            .ok_or_else(|| not_found("meta-contact", id))?
            .get::<String>(0)?;
        drop(rows);
        if parse_kind(&existing_kind)? != value.kind {
            return Err(BackendError::InvalidInput(
                "a contact group and mailing-list contact are distinct identities; create the other kind instead of converting one"
                    .into(),
            ));
        }
        validate_references(&transaction, Some(id), &value).await?;
        let changed = transaction
            .execute(
                "UPDATE meta_contacts SET name = ?1, kind = ?2, list_id = ?3, warm_route = ?4, show_in_main = ?5, remote_folder_id = ?6, updated_at = ?7 WHERE id = ?8",
                turso::params![
                    value.name.clone(),
                    kind_text(value.kind),
                    value.list_id.clone(),
                    route_text(value.warm_route),
                    value.show_in_main,
                    value.remote_folder_id.map(|folder| folder.to_string()),
                    now,
                    id.to_string(),
                ],
            )
            .await?;
        if changed == 0 {
            transaction.rollback().await?;
            return Err(not_found("meta-contact", id));
        }
        delete_projection_rules(&transaction, id).await?;
        transaction
            .execute(
                "DELETE FROM meta_contact_remote_members WHERE meta_contact_id = ?1",
                (id.to_string(),),
            )
            .await?;
        transaction
            .execute(
                "DELETE FROM meta_contact_members WHERE meta_contact_id = ?1",
                (id.to_string(),),
            )
            .await?;
        replace_members(&transaction, id, &value, now).await?;
        replace_projection_rules(&transaction, id, &value, now).await?;
        if let Some(list_id) = &value.list_id {
            transaction
                .execute(
                    "INSERT INTO mailing_list_suggestion_decisions(list_id, decision, decided_at) VALUES (?1, 'accepted', ?2) ON CONFLICT(list_id) DO UPDATE SET decision = 'accepted', decided_at = excluded.decided_at",
                    (list_id.clone(), now),
                )
                .await?;
        }
        let event = insert_event(
            &transaction,
            now,
            "meta_contact_updated",
            id.to_string(),
            json!({"meta_contact_id": id, "kind": value.kind}),
        )
        .await?;
        transaction.commit().await?;
        drop(connection);
        let _ = self.0.inner.events.send(event);
        self.get(id).await
    }

    pub async fn get(&self, id: MetaContactId) -> Result<MetaContact> {
        let connection = self.0.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT id, name, kind, list_id, warm_route, show_in_main, remote_folder_id, created_at, updated_at FROM meta_contacts WHERE id = ?1",
                (id.to_string(),),
            )
            .await?;
        let row = rows
            .next()
            .await?
            .ok_or_else(|| not_found("meta-contact", id))?;
        let mut value = meta_contact_from_row(&row)?;
        drop(rows);
        value.member_contact_ids = member_ids(&connection, id).await?;
        Ok(value)
    }

    pub async fn list(&self) -> Result<Vec<MetaContact>> {
        let connection = self.0.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT id, name, kind, list_id, warm_route, show_in_main, remote_folder_id, created_at, updated_at FROM meta_contacts ORDER BY name COLLATE NOCASE, id",
                (),
            )
            .await?;
        let mut values = Vec::new();
        while let Some(row) = rows.next().await? {
            values.push(meta_contact_from_row(&row)?);
        }
        drop(rows);
        for value in &mut values {
            value.member_contact_ids = member_ids(&connection, value.id).await?;
        }
        Ok(values)
    }

    pub async fn remove(&self, id: MetaContactId) -> Result<()> {
        let now = Utc::now().timestamp();
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        delete_projection_rules(&transaction, id).await?;
        if transaction
            .execute("DELETE FROM meta_contacts WHERE id = ?1", (id.to_string(),))
            .await?
            == 0
        {
            transaction.rollback().await?;
            return Err(not_found("meta-contact", id));
        }
        let event = insert_event(
            &transaction,
            now,
            "meta_contact_removed",
            id.to_string(),
            json!({"meta_contact_id": id}),
        )
        .await?;
        transaction.commit().await?;
        let _ = self.0.inner.events.send(event);
        Ok(())
    }

    /// Suggest only lists with at least `minimum_known_senders` distinct
    /// address-book senders. Unknown posters therefore cannot manufacture a
    /// trust-adjacent prompt by sending repeated List-Id headers.
    pub async fn mailing_list_suggestions(
        &self,
        minimum_known_senders: usize,
        limit: usize,
    ) -> Result<Vec<MailingListSuggestion>> {
        let minimum = minimum_known_senders.max(3);
        let limit = limit.clamp(1, MAX_SUGGESTIONS);
        let connection = self.0.inner.connection.lock().await;
        let mut rows = connection
            .query(
                r#"SELECT lower(trim(m.list_id)),
                    count(DISTINCT m.from_identity COLLATE BINARY), count(*), max(m.received_at)
                FROM messages m
                JOIN contact_addresses ca ON ca.address = m.from_identity COLLATE BINARY
                WHERE m.list_id IS NOT NULL AND trim(m.list_id) != ''
                  AND NOT EXISTS (
                    SELECT 1 FROM meta_contacts mc
                    WHERE mc.kind = 'mailing_list'
                      AND mc.list_id = m.list_id COLLATE NOCASE
                  )
                  AND NOT EXISTS (
                    SELECT 1 FROM mailing_list_suggestion_decisions d
                    WHERE d.list_id = m.list_id COLLATE NOCASE
                  )
                GROUP BY lower(trim(m.list_id))
                HAVING count(DISTINCT m.from_identity COLLATE BINARY) >= ?1
                ORDER BY max(m.received_at) DESC, lower(trim(m.list_id))
                LIMIT ?2"#,
                (minimum as i64, limit as i64),
            )
            .await?;
        let mut raw = Vec::new();
        while let Some(row) = rows.next().await? {
            raw.push((
                row.get::<String>(0)?,
                row.get::<i64>(1)?,
                row.get::<i64>(2)?,
                row.get::<i64>(3)?,
            ));
        }
        drop(rows);
        let mut suggestions = Vec::with_capacity(raw.len());
        for (list_id, sender_count, message_count, latest_received_at) in raw {
            let mut member_rows = connection
                .query(
                    r#"SELECT DISTINCT ca.contact_id
                    FROM messages m
                    JOIN contact_addresses ca ON ca.address = m.from_identity COLLATE BINARY
                    WHERE m.list_id = ?1 COLLATE NOCASE
                    ORDER BY ca.contact_id"#,
                    (list_id.clone(),),
                )
                .await?;
            let mut known_contact_ids = Vec::new();
            while let Some(row) = member_rows.next().await? {
                known_contact_ids.push(parse_id(row.get::<String>(0)?, "contact")?);
            }
            suggestions.push(MailingListSuggestion {
                proposed_name: proposed_list_name(&list_id),
                list_id,
                known_sender_addresses: u64::try_from(sender_count).unwrap_or(0),
                known_contact_ids,
                message_count: u64::try_from(message_count).unwrap_or(0),
                latest_received_at,
            });
        }
        Ok(suggestions)
    }

    pub async fn dismiss_mailing_list_suggestion(&self, list_id: &str) -> Result<()> {
        let list_id = normalize_list_id(list_id)?;
        let now = Utc::now().timestamp();
        let connection = self.0.inner.connection.lock().await;
        connection
            .execute(
                "INSERT INTO mailing_list_suggestion_decisions(list_id, decision, decided_at) VALUES (?1, 'dismissed', ?2) ON CONFLICT(list_id) DO UPDATE SET decision = 'dismissed', decided_at = excluded.decided_at",
                (list_id, now),
            )
            .await?;
        Ok(())
    }
}

pub(crate) async fn projected_groups_for_contact(
    transaction: &turso::transaction::Transaction<'_>,
    contact_id: ContactId,
) -> Result<Vec<MetaContactId>> {
    let mut rows = transaction
        .query(
            "SELECT meta_contact_id FROM meta_contact_remote_members WHERE contact_id = ?1 ORDER BY meta_contact_id",
            (contact_id.to_string(),),
        )
        .await?;
    let mut values = Vec::new();
    while let Some(row) = rows.next().await? {
        values.push(parse_id(row.get::<String>(0)?, "meta-contact")?);
    }
    Ok(values)
}

/// Rebuild generated sender rules after an address-book edit, deletion, or
/// merge. The caller supplies the formerly affected groups because deleting a
/// contact cascades its membership before rules can be reconstructed.
pub(crate) async fn rebuild_projection_rules_for(
    transaction: &turso::transaction::Transaction<'_>,
    group_ids: &[MetaContactId],
    now: i64,
) -> Result<()> {
    let mut unique = HashSet::new();
    for id in group_ids.iter().copied().filter(|id| unique.insert(*id)) {
        let mut rows = transaction
            .query(
                "SELECT name, kind, list_id, warm_route, show_in_main, remote_folder_id FROM meta_contacts WHERE id = ?1 AND remote_folder_id IS NOT NULL",
                (id.to_string(),),
            )
            .await?;
        let Some(row) = rows.next().await? else {
            continue;
        };
        let name = row.get::<String>(0)?;
        let kind = parse_kind(&row.get::<String>(1)?)?;
        let list_id = row.get::<Option<String>>(2)?;
        let warm_route = parse_route(&row.get::<String>(3)?)?;
        let show_in_main = row.get::<bool>(4)?;
        let remote_folder_id = row
            .get::<Option<String>>(5)?
            .map(|value| parse_id(value, "folder"))
            .transpose()?;
        drop(rows);
        let mut member_rows = transaction
            .query(
                "SELECT contact_id FROM meta_contact_members WHERE meta_contact_id = ?1 ORDER BY contact_id",
                (id.to_string(),),
            )
            .await?;
        let mut member_contact_ids = Vec::new();
        while let Some(row) = member_rows.next().await? {
            member_contact_ids.push(parse_id(row.get::<String>(0)?, "contact")?);
        }
        drop(member_rows);
        let value = NewMetaContact {
            name,
            kind,
            list_id,
            warm_route,
            show_in_main,
            remote_folder_id,
            member_contact_ids,
        };
        delete_projection_rules(transaction, id).await?;
        replace_projection_rules(transaction, id, &value, now).await?;
    }
    Ok(())
}

async fn validate_references(
    transaction: &turso::transaction::Transaction<'_>,
    current: Option<MetaContactId>,
    value: &NewMetaContact,
) -> Result<()> {
    if let Some(list_id) = &value.list_id {
        let mut rows = transaction
            .query(
                "SELECT id FROM meta_contacts WHERE list_id = ?1 COLLATE NOCASE AND (?2 IS NULL OR id != ?2) LIMIT 1",
                (list_id.clone(), current.map(|id| id.to_string())),
            )
            .await?;
        if rows.next().await?.is_some() {
            return Err(BackendError::Conflict(format!(
                "a mailing-list contact already owns List-Id {list_id}"
            )));
        }
    }
    if let Some(folder_id) = value.remote_folder_id {
        let mut rows = transaction
            .query(
                "SELECT kind, remote_name FROM folders WHERE id = ?1",
                (folder_id.to_string(),),
            )
            .await?;
        let Some(row) = rows.next().await? else {
            return Err(not_found("folder", folder_id));
        };
        if row.get::<String>(0)? != "remote" || row.get::<Option<String>>(1)?.is_none() {
            return Err(BackendError::InvalidInput(
                "a meta-contact server projection requires a remote IMAP folder".into(),
            ));
        }
    }
    for contact_id in &value.member_contact_ids {
        let mut rows = transaction
            .query(
                "SELECT 1 FROM contacts WHERE id = ?1",
                (contact_id.to_string(),),
            )
            .await?;
        if rows.next().await?.is_none() {
            return Err(not_found("contact", contact_id));
        }
        if value.remote_folder_id.is_some() && value.kind == MetaContactKind::ContactGroup {
            let mut conflicts = transaction
                .query(
                    r#"SELECT mc.name
                    FROM meta_contact_remote_members projection
                    JOIN meta_contacts mc ON mc.id = projection.meta_contact_id
                    WHERE projection.contact_id = ?1
                      AND (?2 IS NULL OR projection.meta_contact_id != ?2)
                    LIMIT 1"#,
                    (contact_id.to_string(), current.map(|id| id.to_string())),
                )
                .await?;
            if let Some(row) = conflicts.next().await? {
                return Err(BackendError::Conflict(format!(
                    "this contact is already projected into the server folder for {}; leave it out of one group before enabling both projections",
                    row.get::<String>(0)?
                )));
            }
        }
    }
    Ok(())
}

async fn replace_members(
    transaction: &turso::transaction::Transaction<'_>,
    id: MetaContactId,
    value: &NewMetaContact,
    now: i64,
) -> Result<()> {
    for contact_id in &value.member_contact_ids {
        transaction
            .execute(
                "INSERT INTO meta_contact_members(meta_contact_id, contact_id, added_at) VALUES (?1, ?2, ?3)",
                (id.to_string(), contact_id.to_string(), now),
            )
            .await?;
        if value.remote_folder_id.is_some() && value.kind == MetaContactKind::ContactGroup {
            transaction
                .execute(
                    "INSERT INTO meta_contact_remote_members(meta_contact_id, contact_id) VALUES (?1, ?2)",
                    (id.to_string(), contact_id.to_string()),
                )
                .await?;
        }
    }
    Ok(())
}

async fn delete_projection_rules(
    transaction: &turso::transaction::Transaction<'_>,
    id: MetaContactId,
) -> Result<()> {
    transaction
        .execute(
            "DELETE FROM filter_rules WHERE id IN (SELECT rule_id FROM meta_contact_projection_rules WHERE meta_contact_id = ?1)",
            (id.to_string(),),
        )
        .await?;
    Ok(())
}

async fn replace_projection_rules(
    transaction: &turso::transaction::Transaction<'_>,
    id: MetaContactId,
    value: &NewMetaContact,
    now: i64,
) -> Result<()> {
    let Some(destination_folder_id) = value.remote_folder_id else {
        return Ok(());
    };
    let source_folder_id = projection_source_folder(transaction, destination_folder_id).await?;
    let predicates = match value.kind {
        MetaContactKind::MailingList => vec![(
            value.list_id.clone().ok_or_else(|| {
                BackendError::InvalidInput("mailing-list projection has no List-Id".into())
            })?,
            FilterCondition::ListIdEquals {
                value: value.list_id.clone().unwrap_or_default(),
            },
        )],
        MetaContactKind::ContactGroup => {
            let mut predicates = Vec::new();
            for contact_id in &value.member_contact_ids {
                let mut rows = transaction
                    .query(
                        "SELECT address FROM contact_addresses WHERE contact_id = ?1 ORDER BY address",
                        (contact_id.to_string(),),
                    )
                    .await?;
                while let Some(row) = rows.next().await? {
                    let address = row.get::<String>(0)?;
                    predicates.push((
                        address.clone(),
                        FilterCondition::SenderAddressEquals { value: address },
                    ));
                }
            }
            predicates
        }
    };
    for (label, condition) in predicates {
        let rule_id = FilterRuleId::new();
        let name = format!("{} → server folder ({label})", value.name);
        // Projection is deliberately scoped to the account's INBOX. Without
        // this guard, a copy already filed elsewhere could enqueue a move
        // whose declared source mailbox does not actually contain it.
        let conditions = vec![
            FilterCondition::DeliveryFolder {
                id: source_folder_id,
            },
            condition,
        ];
        let actions = vec![FilterAction::MoveToRemoteFolder {
            source_folder_id,
            destination_folder_id,
        }];
        transaction
            .execute(
                "INSERT INTO filter_rules(id, name, revision, priority, enabled, conditions_json, actions_json, created_at, updated_at, deleted_at) VALUES (?1, ?2, 1, 100, 1, ?3, ?4, ?5, ?5, NULL)",
                (
                    rule_id.to_string(),
                    name.clone(),
                    serde_json::to_string(&conditions)?,
                    serde_json::to_string(&actions)?,
                    now,
                ),
            )
            .await?;
        transaction
            .execute(
                "INSERT INTO filter_rule_versions(rule_id, revision, name, conditions_json, actions_json, created_at) VALUES (?1, 1, ?2, ?3, ?4, ?5)",
                (
                    rule_id.to_string(),
                    name,
                    serde_json::to_string(&conditions)?,
                    serde_json::to_string(&actions)?,
                    now,
                ),
            )
            .await?;
        transaction
            .execute(
                "INSERT INTO meta_contact_projection_rules(meta_contact_id, rule_id) VALUES (?1, ?2)",
                (id.to_string(), rule_id.to_string()),
            )
            .await?;
    }
    Ok(())
}

async fn projection_source_folder(
    transaction: &turso::transaction::Transaction<'_>,
    destination: FolderId,
) -> Result<FolderId> {
    let mut rows = transaction
        .query(
            "SELECT account_id FROM folders WHERE id = ?1 AND kind = 'remote' AND remote_name IS NOT NULL",
            (destination.to_string(),),
        )
        .await?;
    let account_id = rows
        .next()
        .await?
        .ok_or_else(|| not_found("remote destination folder", destination))?
        .get::<String>(0)?;
    drop(rows);
    let mut rows = transaction
        .query(
            "SELECT id FROM folders WHERE account_id = ?1 AND kind = 'remote' AND lower(remote_name) = 'inbox' AND id != ?2 ORDER BY id LIMIT 1",
            (account_id.clone(), destination.to_string()),
        )
        .await?;
    let source = rows
        .next()
        .await?
        .ok_or_else(|| {
            BackendError::Conflict(
                "server-folder projection needs a discovered INBOX on the same account".into(),
            )
        })?
        .get::<String>(0)?;
    parse_id(source, "folder")
}

async fn member_ids(connection: &turso::Connection, id: MetaContactId) -> Result<Vec<ContactId>> {
    let mut rows = connection
        .query(
            "SELECT contact_id FROM meta_contact_members WHERE meta_contact_id = ?1 ORDER BY contact_id",
            (id.to_string(),),
        )
        .await?;
    let mut values = Vec::new();
    while let Some(row) = rows.next().await? {
        values.push(parse_id(row.get::<String>(0)?, "contact")?);
    }
    Ok(values)
}

fn normalize(mut value: NewMetaContact) -> Result<NewMetaContact> {
    value.name = value.name.trim().to_owned();
    if value.name.is_empty() || value.name.len() > MAX_META_CONTACT_NAME_BYTES {
        return Err(BackendError::InvalidInput(format!(
            "meta-contact name must contain 1 to {MAX_META_CONTACT_NAME_BYTES} bytes"
        )));
    }
    value.list_id = match (value.kind, value.list_id.take()) {
        (MetaContactKind::ContactGroup, None) => None,
        (MetaContactKind::ContactGroup, Some(_)) => {
            return Err(BackendError::InvalidInput(
                "a contact group cannot own a List-Id".into(),
            ))
        }
        (MetaContactKind::MailingList, Some(list_id)) => Some(normalize_list_id(&list_id)?),
        (MetaContactKind::MailingList, None) => {
            return Err(BackendError::InvalidInput(
                "a mailing-list contact requires a List-Id".into(),
            ))
        }
    };
    if value.member_contact_ids.len() > MAX_META_CONTACT_MEMBERS {
        return Err(BackendError::InvalidInput(format!(
            "a meta-contact may contain at most {MAX_META_CONTACT_MEMBERS} contacts"
        )));
    }
    let mut unique = HashSet::new();
    value.member_contact_ids.retain(|id| unique.insert(*id));
    Ok(value)
}

fn normalize_list_id(value: &str) -> Result<String> {
    let value = value.trim().trim_matches(['<', '>']).trim().to_lowercase();
    if value.is_empty()
        || value.len() > 998
        || value.chars().any(char::is_whitespace)
        || value.chars().any(char::is_control)
    {
        return Err(BackendError::InvalidInput(
            "List-Id must be a non-empty single header token".into(),
        ));
    }
    Ok(value)
}

fn proposed_list_name(list_id: &str) -> String {
    list_id
        .split('.')
        .next()
        .filter(|part| !part.is_empty())
        .map(|part| part.replace(['-', '_'], " "))
        .unwrap_or_else(|| list_id.to_owned())
}

fn kind_text(value: MetaContactKind) -> &'static str {
    match value {
        MetaContactKind::ContactGroup => "contact_group",
        MetaContactKind::MailingList => "mailing_list",
    }
}

fn parse_kind(value: &str) -> Result<MetaContactKind> {
    match value {
        "contact_group" => Ok(MetaContactKind::ContactGroup),
        "mailing_list" => Ok(MetaContactKind::MailingList),
        other => Err(BackendError::InvalidInput(format!(
            "database contains invalid meta-contact kind {other}"
        ))),
    }
}

fn route_text(value: WarmRoute) -> &'static str {
    match value {
        WarmRoute::Action => "action",
        WarmRoute::Fyi => "fyi",
    }
}

fn parse_route(value: &str) -> Result<WarmRoute> {
    match value {
        "action" => Ok(WarmRoute::Action),
        "fyi" => Ok(WarmRoute::Fyi),
        other => Err(BackendError::InvalidInput(format!(
            "database contains invalid meta-contact route {other}"
        ))),
    }
}

fn meta_contact_from_row(row: &turso::Row) -> Result<MetaContact> {
    Ok(MetaContact {
        id: parse_id(row.get::<String>(0)?, "meta-contact")?,
        name: row.get(1)?,
        kind: parse_kind(&row.get::<String>(2)?)?,
        list_id: row.get(3)?,
        warm_route: parse_route(&row.get::<String>(4)?)?,
        show_in_main: row.get(5)?,
        remote_folder_id: row
            .get::<Option<String>>(6)?
            .map(|value| parse_id(value, "folder"))
            .transpose()?,
        member_contact_ids: Vec::new(),
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}
