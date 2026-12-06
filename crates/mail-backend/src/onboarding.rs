use crate::backend::{insert_event, SPAM_PREDICATE};
use crate::{
    AccountId, Backend, BackendError, Contact, ContactProvenance, ContactProvenanceKind,
    ContactRelationship, ContactSuggestion, NewContact, NewContactRelationship, RelationshipKind,
    Result, WarmRoute,
};
use chrono::Utc;
use serde_json::json;

#[derive(Clone)]
pub struct Onboarding(Backend);

impl Onboarding {
    pub(crate) fn new(backend: Backend) -> Self {
        Self(backend)
    }

    /// Alternates frequent senders and people the account has replied to.
    /// Sender frequency uses the most recent 90 days. `since` bounds reply
    /// history, and sent recipients fill any unused places in the reply list.
    pub async fn contact_suggestions(
        &self,
        account_id: AccountId,
        since: i64,
        limit: usize,
    ) -> Result<Vec<ContactSuggestion>> {
        if since <= 0 {
            return Err(BackendError::InvalidInput(
                "contact suggestion start time must be positive Unix seconds".into(),
            ));
        }
        self.0.accounts().get(account_id).await?;
        let limit = limit.clamp(1, 100);
        let since = since.max((Utc::now() - chrono::Duration::days(183)).timestamp());
        let senders_since = since.max((Utc::now() - chrono::Duration::days(90)).timestamp());
        let connection = self.0.inner.connection.lock().await;
        let sql = format!(
            r#"
            WITH history AS (
                SELECT m.id, m.rfc_message_id, m.from_address, m.from_name, m.received_at,
                    m.list_id, m.to_addresses, m.cc_addresses, m.bcc_addresses,
                    m.in_reply_to_json, m.references_json,
                    EXISTS(SELECT 1 FROM account_identities ai WHERE ai.account_id = ?2
                        AND ai.email_address = m.from_address COLLATE NOCASE) AS from_self
                FROM messages m
                WHERE m.received_at >= ?1 AND NOT ({SPAM_PREDICATE})
                AND EXISTS(SELECT 1 FROM message_instances mi
                    WHERE mi.account_id = ?2 AND mi.message_id = m.id)
            ), candidates(address, name, id, received_at, list_mail, kind) AS (
                SELECT lower(from_address), NULLIF(trim(from_name), ''), COALESCE(rfc_message_id, id), received_at,
                    list_id IS NOT NULL, 0
                FROM history WHERE from_self = 0 AND received_at >= ?4
                UNION ALL
                SELECT lower(original.from_address), NULLIF(trim(original.from_name), ''),
                    COALESCE(reply.rfc_message_id, reply.id), reply.received_at, 0, 1
                FROM history reply
                JOIN json_each(CASE WHEN json_array_length(reply.in_reply_to_json) > 0
                    THEN reply.in_reply_to_json
                    ELSE json_array(json_extract(reply.references_json, '$[#-1]')) END) refs
                JOIN history original ON original.rfc_message_id = refs.value
                WHERE reply.from_self = 1 AND original.from_self = 0
                UNION ALL
                SELECT lower(trim(recipient.value)), NULL, COALESCE(m.rfc_message_id, m.id), m.received_at, 0, 2
                FROM history m
                JOIN json_each(json_array(m.to_addresses, m.cc_addresses, m.bcc_addresses)) arrays
                JOIN json_each(arrays.value) recipient
                WHERE m.from_self = 1
            ), totals AS (
                SELECT address, MAX(name) AS name, COUNT(DISTINCT id) AS messages,
                    MAX(received_at) AS latest, SUM(list_mail) AS list_count,
                    COUNT(DISTINCT CASE WHEN kind = 0 THEN id END) AS senders,
                    COUNT(DISTINCT CASE WHEN kind = 1 THEN id END) AS replies,
                    COUNT(DISTINCT CASE WHEN kind = 2 THEN id END) AS outgoing
                FROM candidates c
                WHERE c.address IS NOT NULL AND trim(c.address) != ''
                AND NOT EXISTS (SELECT 1 FROM contact_addresses ca WHERE ca.address = c.address COLLATE NOCASE)
                AND NOT EXISTS (SELECT 1 FROM account_identities ai WHERE ai.email_address = c.address COLLATE NOCASE)
                AND NOT EXISTS (SELECT 1 FROM onboarding_contact_decisions o
                    WHERE o.account_id = ?2 AND o.address = c.address COLLATE NOCASE)
                GROUP BY address
            ), ranked AS (
                SELECT *, ROW_NUMBER() OVER(ORDER BY senders DESC, latest DESC, address) AS sender_rank,
                    ROW_NUMBER() OVER(ORDER BY replies DESC, outgoing DESC, latest DESC, address) AS reply_rank
                FROM totals
            )
            SELECT address, name, messages, latest, list_count, senders, replies, outgoing,
                sender_rank, reply_rank
            FROM ranked WHERE (senders > 0 AND sender_rank <= ?3)
                OR ((replies > 0 OR outgoing > 0) AND reply_rank <= ?3)"#
        );
        let mut rows = connection
            .query(
                &sql,
                turso::params![since, account_id.to_string(), limit as i64, senders_since],
            )
            .await?;
        let mut candidates = Vec::new();
        let mut senders = Vec::new();
        let mut replies = Vec::new();
        while let Some(row) = rows.next().await? {
            let address: String = row.get(0)?;
            let received = row.get::<i64>(5)?.max(0) as u64;
            let replied = row.get::<i64>(6)?.max(0) as u64;
            let outgoing = row.get::<i64>(7)?.max(0) as u64;
            let list_count = row.get::<i64>(4)?.max(0) as u64;
            let index = candidates.len();
            if received > 0 {
                senders.push((row.get::<i64>(8)?, index));
            }
            if replied > 0 || outgoing > 0 {
                replies.push((row.get::<i64>(9)?, index));
            }
            let kind = if replied > 0 || outgoing > 0 {
                RelationshipKind::Person
            } else if list_count > 0 && list_count.saturating_mul(2) >= received {
                RelationshipKind::Newsletter
            } else if looks_automated(&address) {
                RelationshipKind::AutomatedService
            } else {
                RelationshipKind::Person
            };
            let action = kind == RelationshipKind::Person;
            let mut reasons = Vec::new();
            if received > 0 {
                reasons.push(format!("{received} received in the past 90 days"));
            }
            if replied > 0 {
                reasons.push(format!("{replied} replies in the past six months"));
            } else if outgoing > 0 {
                reasons.push(format!(
                    "{outgoing} messages you sent in the past six months"
                ));
            }
            candidates.push(Some(ContactSuggestion {
                account_id,
                address,
                claimed_name: row.get(1)?,
                message_count: row.get::<i64>(2)?.max(0) as u64,
                latest_received_at: row.get(3)?,
                suggested_kind: kind,
                suggested_warm_route: if action {
                    WarmRoute::Action
                } else {
                    WarmRoute::Fyi
                },
                suggested_may_create_obligations: action,
                suggestion_reasons: reasons,
            }));
        }
        senders.sort_unstable();
        replies.sort_unstable();
        let mut lists = [replies.into_iter(), senders.into_iter()];
        let mut suggestions = Vec::new();
        while suggestions.len() < limit {
            let mut added = false;
            for list in &mut lists {
                if let Some(candidate) = list.find_map(|(_, index)| candidates[index].take()) {
                    suggestions.push(candidate);
                    added = true;
                    if suggestions.len() == limit {
                        break;
                    }
                }
            }
            if !added {
                break;
            }
        }
        Ok(suggestions)
    }

    pub async fn accept_contact(
        &self,
        account_id: AccountId,
        suggested_address: &str,
        contact: NewContact,
        relationship: NewContactRelationship,
    ) -> Result<Contact> {
        let suggested_address = normalize_address(suggested_address)?;
        if !contact.addresses.iter().any(|candidate| {
            normalize_address(&candidate.address).is_ok_and(|address| address == suggested_address)
        }) {
            return Err(BackendError::InvalidInput(
                "accepted onboarding contact must retain the suggested address".into(),
            ));
        }
        let route_is_action = relationship.warm_route == WarmRoute::Action;
        if route_is_action != relationship.may_create_obligations {
            return Err(BackendError::InvalidInput(
                "Warm Action routing and obligation permission must change together".into(),
            ));
        }
        let contact = self
            .0
            .contacts()
            .add_with_provenance(
                contact,
                ContactProvenance {
                    kind: ContactProvenanceKind::OnboardingSuggestion,
                    source_label: Some(format!("account:{account_id}")),
                    imported_at: Some(Utc::now().timestamp()),
                },
            )
            .await?;
        self.0
            .contacts()
            .set_relationship(
                contact.id,
                ContactRelationship {
                    contact_id: contact.id,
                    kind: relationship.kind,
                    warm_route: relationship.warm_route,
                    may_create_obligations: relationship.may_create_obligations,
                    notify: relationship.notify,
                    remote_content: relationship.remote_content,
                    updated_at: 0,
                },
            )
            .await?;
        self.record_decision(account_id, &suggested_address, "accepted")
            .await?;
        Ok(contact)
    }

    pub async fn dismiss_contact(
        &self,
        account_id: AccountId,
        suggested_address: &str,
    ) -> Result<()> {
        let address = normalize_address(suggested_address)?;
        self.record_decision(account_id, &address, "dismissed")
            .await
    }

    pub async fn state(&self, account_id: AccountId) -> Result<crate::OnboardingAccountState> {
        self.0.accounts().get(account_id).await?;
        let connection = self.0.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT completed_at, skipped FROM onboarding_account_state WHERE account_id = ?1",
                (account_id.to_string(),),
            )
            .await?;
        Ok(rows
            .next()
            .await?
            .map(|row| {
                Ok::<_, BackendError>(crate::OnboardingAccountState {
                    account_id,
                    completed_at: row.get(0)?,
                    skipped: row.get(1)?,
                })
            })
            .transpose()?
            .unwrap_or(crate::OnboardingAccountState {
                account_id,
                completed_at: None,
                skipped: false,
            }))
    }

    pub async fn complete(
        &self,
        account_id: AccountId,
        skipped: bool,
    ) -> Result<crate::OnboardingAccountState> {
        self.0.accounts().get(account_id).await?;
        let now = Utc::now().timestamp();
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        transaction
            .execute(
                r#"INSERT INTO onboarding_account_state(account_id, completed_at, skipped)
                VALUES (?1, ?2, ?3)
                ON CONFLICT(account_id) DO UPDATE SET
                    completed_at = excluded.completed_at,
                    skipped = excluded.skipped"#,
                (account_id.to_string(), now, skipped),
            )
            .await?;
        let event = insert_event(
            &transaction,
            now,
            "onboarding_completed",
            account_id.to_string(),
            json!({"account_id": account_id, "skipped": skipped}),
        )
        .await?;
        transaction.commit().await?;
        drop(connection);
        let _ = self.0.inner.events.send(event);
        self.state(account_id).await
    }

    /// Rerunning onboarding reconsiders prior dismissals. Existing accepted
    /// contacts remain contacts and are therefore naturally excluded.
    pub async fn reset(&self, account_id: AccountId) -> Result<()> {
        self.0.accounts().get(account_id).await?;
        let now = Utc::now().timestamp();
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        transaction
            .execute(
                "DELETE FROM onboarding_contact_decisions WHERE account_id = ?1",
                (account_id.to_string(),),
            )
            .await?;
        transaction
            .execute(
                "DELETE FROM onboarding_account_state WHERE account_id = ?1",
                (account_id.to_string(),),
            )
            .await?;
        let event = insert_event(
            &transaction,
            now,
            "onboarding_reset",
            account_id.to_string(),
            json!({"account_id": account_id}),
        )
        .await?;
        transaction.commit().await?;
        let _ = self.0.inner.events.send(event);
        Ok(())
    }

    pub async fn review(&self, account_id: AccountId) -> Result<crate::OnboardingReview> {
        self.0.accounts().get(account_id).await?;
        let connection = self.0.inner.connection.lock().await;
        let mut rows = connection
            .query(
                r#"SELECT
                    COALESCE(SUM(CASE WHEN o.decision = 'accepted' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN o.decision = 'dismissed' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN o.decision = 'accepted' AND cr.warm_route = 'action' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN o.decision = 'accepted' AND cr.warm_route = 'fyi' THEN 1 ELSE 0 END), 0)
                FROM onboarding_contact_decisions o
                LEFT JOIN contact_addresses ca ON ca.address = o.address COLLATE NOCASE
                LEFT JOIN contact_relationships cr ON cr.contact_id = ca.contact_id
                WHERE o.account_id = ?1"#,
                (account_id.to_string(),),
            )
            .await?;
        let row = rows.next().await?.ok_or_else(|| {
            BackendError::InvalidInput("onboarding review returned no row".into())
        })?;
        let count = |index| -> Result<u64> {
            u64::try_from(row.get::<i64>(index)?).map_err(|_| {
                BackendError::InvalidInput("onboarding review count is invalid".into())
            })
        };
        Ok(crate::OnboardingReview {
            account_id,
            accepted_contacts: count(0)?,
            dismissed_senders: count(1)?,
            action_contacts: count(2)?,
            fyi_contacts: count(3)?,
        })
    }

    async fn record_decision(
        &self,
        account_id: AccountId,
        address: &str,
        decision: &'static str,
    ) -> Result<()> {
        let now = Utc::now().timestamp();
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        let mut rows = transaction
            .query(
                "SELECT 1 FROM accounts WHERE id = ?1",
                (account_id.to_string(),),
            )
            .await?;
        if rows.next().await?.is_none() {
            drop(rows);
            transaction.rollback().await?;
            return Err(BackendError::NotFound {
                entity: "account",
                id: account_id.to_string(),
            });
        }
        drop(rows);
        transaction
            .execute(
                r#"INSERT INTO onboarding_contact_decisions(
                    account_id, address, decision, decided_at
                ) VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT(account_id, address) DO UPDATE SET
                    decision = excluded.decision,
                    decided_at = excluded.decided_at"#,
                turso::params![account_id.to_string(), address, decision, now],
            )
            .await?;
        let event = insert_event(
            &transaction,
            now,
            "onboarding_contact_decided",
            format!("{account_id}:{address}"),
            json!({
                "account_id": account_id,
                "address": address,
                "decision": decision,
            }),
        )
        .await?;
        transaction.commit().await?;
        let _ = self.0.inner.events.send(event);
        Ok(())
    }
}

fn normalize_address(value: &str) -> Result<String> {
    let value = value.trim().to_lowercase();
    if value.is_empty() || !value.contains('@') || value.len() > 320 {
        return Err(BackendError::InvalidInput(
            "invalid onboarding email address".into(),
        ));
    }
    Ok(value)
}

fn looks_automated(address: &str) -> bool {
    let local = address.split('@').next().unwrap_or_default();
    [
        "no-reply",
        "noreply",
        "do-not-reply",
        "donotreply",
        "notifications",
        "alerts",
        "mailer-daemon",
    ]
    .iter()
    .any(|marker| local.contains(marker))
}
