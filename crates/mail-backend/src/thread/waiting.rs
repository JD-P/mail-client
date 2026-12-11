use super::{work_status_text, ThreadInput, Threads};
use crate::backend::insert_event;
use crate::{BackendError, MessageId, Result, ThreadId, ThreadWaitRule, ThreadWorkStatus};
use chrono::Utc;
use serde_json::json;
use turso::Connection;

impl Threads {
    pub async fn waiting_rule(&self, id: ThreadId) -> Result<Option<ThreadWaitRule>> {
        let connection = self.0.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT on_reply, until_at, pin_on_return, keep_visible FROM thread_wait_rules WHERE thread_id = ?1",
                (id.to_string(),),
            )
            .await?;
        if let Some(row) = rows.next().await? {
            return Ok(Some(ThreadWaitRule {
                on_reply: row.get(0)?,
                until_at: row.get(1)?,
                pin_on_return: row.get(2)?,
                keep_visible: row.get(3)?,
            }));
        }
        drop(rows);
        let legacy = super::load_work_state_on(&connection, id).await?;
        Ok(match legacy.status {
            ThreadWorkStatus::Waiting | ThreadWorkStatus::Snoozed => Some(ThreadWaitRule {
                on_reply: legacy.status == ThreadWorkStatus::Waiting,
                until_at: legacy.snoozed_until,
                pin_on_return: false,
                keep_visible: false,
            }),
            _ => None,
        })
    }

    pub async fn set_waiting_rule(&self, message: MessageId, rule: ThreadWaitRule) -> Result<()> {
        let now = Utc::now().timestamp();
        if !rule.on_reply && rule.until_at.is_none() {
            return Err(BackendError::InvalidInput(
                "Choose a reply or a return time".into(),
            ));
        }
        if rule.until_at.is_some_and(|until| until <= now) {
            return Err(BackendError::InvalidInput(
                "Choose a return time in the future".into(),
            ));
        }
        if rule.keep_visible && !rule.pin_on_return {
            return Err(BackendError::InvalidInput(
                "Keeping the mail visible requires pinning on return".into(),
            ));
        }

        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        let thread_id = {
            let mut rows = transaction
                .query(
                    "SELECT thread_id FROM messages WHERE id = ?1",
                    (message.to_string(),),
                )
                .await?;
            let row = rows.next().await?.ok_or_else(|| BackendError::NotFound {
                entity: "message",
                id: message.to_string(),
            })?;
            super::parse_thread_id(row.get(0)?)?
        };
        let id = thread_id.to_string();
        let updated = transaction.execute(
            "UPDATE thread_work_state SET status = 'active', snoozed_until = NULL, updated_at = ?2 WHERE thread_id = ?1 AND status <> 'active'",
            (id.clone(), now),
        ).await?;
        transaction
            .execute(
                "DELETE FROM thread_inbox_pins WHERE thread_id = ?1",
                (id.clone(),),
            )
            .await?;
        transaction
            .execute(
                r#"INSERT INTO thread_wait_rules
                (thread_id, message_id, on_reply, until_at, pin_on_return, keep_visible, created_at)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                ON CONFLICT(thread_id) DO UPDATE SET
                    message_id = excluded.message_id, on_reply = excluded.on_reply,
                    until_at = excluded.until_at, pin_on_return = excluded.pin_on_return,
                    keep_visible = excluded.keep_visible, created_at = excluded.created_at"#,
                turso::params![
                    id.clone(),
                    message.to_string(),
                    rule.on_reply,
                    rule.until_at,
                    rule.pin_on_return,
                    rule.keep_visible,
                    now
                ],
            )
            .await?;
        if updated != 0 {
            crate::portable_state::stage_thread_on(&transaction, thread_id, now).await?;
        }
        let event =
            insert_event(&transaction, now, "thread_waiting_changed", id, json!({})).await?;
        transaction.commit().await?;
        drop(connection);
        let _ = self.0.inner.events.send(event);
        Ok(())
    }

    pub async fn unpin(&self, thread: ThreadId) -> Result<()> {
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        let id = thread.to_string();
        if transaction
            .execute(
                "DELETE FROM thread_inbox_pins WHERE thread_id = ?1",
                (id.clone(),),
            )
            .await?
            == 0
        {
            return Ok(());
        }
        let event = insert_event(
            &transaction,
            Utc::now().timestamp(),
            "thread_unpinned",
            id,
            json!({}),
        )
        .await?;
        transaction.commit().await?;
        drop(connection);
        let _ = self.0.inner.events.send(event);
        Ok(())
    }

    /// Apply due rules and existing snoozes in bounded transactions.
    pub async fn finish_due_waits(&self) -> Result<usize> {
        let now = Utc::now().timestamp();
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        let mut rows = transaction.query(
            "SELECT thread_id, message_id, pin_on_return FROM thread_wait_rules WHERE until_at <= ?1 ORDER BY until_at, thread_id LIMIT 200",
            (now,),
        ).await?;
        let mut due = Vec::new();
        while let Some(row) = rows.next().await? {
            due.push((
                row.get::<String>(0)?,
                row.get::<String>(1)?,
                row.get::<bool>(2)?,
            ));
        }
        drop(rows);
        for (thread, message, pin) in &due {
            finish_wait_on(&transaction, thread, message, *pin, now).await?;
        }
        let mut rows = transaction.query(
            "SELECT thread_id FROM thread_work_state WHERE status = 'snoozed' AND snoozed_until <= ?1 ORDER BY snoozed_until, thread_id LIMIT 200",
            (now,),
        ).await?;
        let mut legacy = Vec::new();
        while let Some(row) = rows.next().await? {
            legacy.push(super::parse_thread_id(row.get(0)?)?);
        }
        drop(rows);
        for id in &legacy {
            transaction.execute(
                "UPDATE thread_work_state SET status = ?2, snoozed_until = NULL, updated_at = ?3 WHERE thread_id = ?1",
                (id.to_string(), work_status_text(ThreadWorkStatus::Active), now),
            ).await?;
            crate::portable_state::stage_thread_on(&transaction, *id, now).await?;
        }
        let count = due.len() + legacy.len();
        transaction.commit().await?;
        Ok(count)
    }
}

pub(super) async fn finish_on_reply(
    connection: &Connection,
    thread: ThreadId,
    input: &ThreadInput,
    now: i64,
) -> Result<()> {
    let id = thread.to_string();
    let mut rows = connection.query(
        r#"SELECT message_id, pin_on_return FROM thread_wait_rules
        WHERE thread_id = ?1 AND on_reply = 1 AND created_at <= ?2
          AND NOT EXISTS (SELECT 1 FROM account_identities WHERE email_address = ?3 COLLATE BINARY)"#,
        (
            id.clone(),
            input.received_at,
            input
                .from_address
                .as_deref()
                .map(super::normalize_address),
        ),
    ).await?;
    let matched = match rows.next().await? {
        Some(row) => Some((row.get::<String>(0)?, row.get::<bool>(1)?)),
        None => None,
    };
    drop(rows);
    if let Some((message, pin)) = matched {
        finish_wait_on(connection, &id, &message, pin, now).await?;
    }
    Ok(())
}

async fn finish_wait_on(
    connection: &Connection,
    thread: &str,
    message: &str,
    pin: bool,
    now: i64,
) -> Result<()> {
    connection
        .execute(
            "DELETE FROM thread_wait_rules WHERE thread_id = ?1",
            (thread,),
        )
        .await?;
    if pin {
        connection.execute(
            r#"INSERT INTO thread_inbox_pins (thread_id, message_id, pinned_at) VALUES (?1, ?2, ?3)
                ON CONFLICT(thread_id) DO UPDATE SET message_id = excluded.message_id, pinned_at = excluded.pinned_at"#,
            (thread, message, now),
        ).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Backend, BackendConfig, ContactAddress, IngestMessage, MessageFilter, NewContact,
        UserClassification, WorkflowView,
    };

    async fn add_sender(backend: &Backend) {
        backend
            .contacts()
            .add(NewContact {
                display_name: "Known sender".into(),
                addresses: vec![ContactAddress {
                    address: "sender@example.test".into(),
                    accepted_name: None,
                }],
            })
            .await
            .unwrap();
    }

    async fn ingest(
        backend: &Backend,
        from: &str,
        id: &str,
        subject: &str,
        received_at: i64,
        reply_to: Option<&str>,
    ) -> MessageId {
        let reference = reply_to.map_or_else(String::new, |parent| {
            format!(
                "In-Reply-To: <{parent}@example.test>\r\nReferences: <{parent}@example.test>\r\n"
            )
        });
        backend.ingest(IngestMessage {
            raw: format!("From: {from}\r\nTo: reader@example.test\r\nMessage-ID: <{id}@example.test>\r\nSubject: {subject}\r\n{reference}\r\nBody.").into_bytes(),
            remote: None,
            received_at: Some(received_at),
            user_classification: Some(UserClassification::NotSpam),
        }).await.unwrap()
    }

    #[tokio::test]
    async fn waiting_reply_consumes_the_rule_once_before_the_deadline() {
        let profile = tempfile::tempdir().unwrap();
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        add_sender(&backend).await;
        let now = Utc::now().timestamp();
        let anchor = ingest(
            &backend,
            "sender@example.test",
            "anchor",
            "Status",
            now - 50,
            None,
        )
        .await;
        let thread = backend
            .messages()
            .get(anchor)
            .await
            .unwrap()
            .summary
            .thread_id;
        let threads = backend.threads();
        threads
            .set_waiting_rule(
                anchor,
                ThreadWaitRule {
                    on_reply: true,
                    until_at: Some(now + 3600),
                    pin_on_return: true,
                    keep_visible: false,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            backend
                .messages()
                .workflow_page(WorkflowView::WarmAction, 10)
                .await
                .unwrap()
                .1,
            0
        );
        assert_eq!(
            backend
                .messages()
                .workflow_page(WorkflowView::Deferred, 10)
                .await
                .unwrap()
                .1,
            1
        );
        ingest(
            &backend,
            "sender@example.test",
            "earlier",
            "Re: Status",
            now - 20,
            Some("anchor"),
        )
        .await;
        assert!(threads.waiting_rule(thread).await.unwrap().is_some());
        let reply = ingest(
            &backend,
            "sender@example.test",
            "later",
            "Re: Status",
            now + 15,
            Some("anchor"),
        )
        .await;
        assert_eq!(
            backend
                .messages()
                .get(reply)
                .await
                .unwrap()
                .summary
                .thread_id,
            thread
        );
        assert!(threads.waiting_rule(thread).await.unwrap().is_none());
        let pin = backend
            .messages()
            .get(anchor)
            .await
            .unwrap()
            .summary
            .inbox_pinned_at;
        assert!(pin.is_some());
        assert_eq!(threads.finish_due_waits().await.unwrap(), 0);
        assert_eq!(
            backend
                .messages()
                .get(anchor)
                .await
                .unwrap()
                .summary
                .inbox_pinned_at,
            pin
        );
        threads
            .set_work_state(thread, ThreadWorkStatus::Done, None)
            .await
            .unwrap();
        assert!(backend
            .messages()
            .get(anchor)
            .await
            .unwrap()
            .summary
            .inbox_pinned_at
            .is_none());
    }

    #[tokio::test]
    async fn timed_waits_survive_restart_and_move_only_pins_to_the_top() {
        let profile = tempfile::tempdir().unwrap();
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        add_sender(&backend).await;
        let now = Utc::now().timestamp();
        let oldest = ingest(
            &backend,
            "sender@example.test",
            "old",
            "Boarding pass",
            now - 300,
            None,
        )
        .await;
        let hidden = ingest(
            &backend,
            "sender@example.test",
            "hidden",
            "Deferred work",
            now - 200,
            None,
        )
        .await;
        let newest = ingest(
            &backend,
            "sender@example.test",
            "new",
            "Recent mail",
            now - 100,
            None,
        )
        .await;
        let threads = backend.threads();
        let timed = ThreadWaitRule {
            on_reply: false,
            until_at: Some(now + 3600),
            pin_on_return: false,
            keep_visible: false,
        };
        threads.set_waiting_rule(hidden, timed).await.unwrap();
        threads
            .set_waiting_rule(
                oldest,
                ThreadWaitRule {
                    pin_on_return: true,
                    keep_visible: true,
                    ..timed
                },
            )
            .await
            .unwrap();
        let (page, _) = backend
            .messages()
            .workflow_page(WorkflowView::WarmAction, 10)
            .await
            .unwrap();
        assert_eq!(
            page.items.iter().map(|mail| mail.id).collect::<Vec<_>>(),
            [newest, oldest]
        );
        {
            let connection = backend.inner.connection.lock().await;
            connection
                .execute("UPDATE thread_wait_rules SET until_at = ?1", (now - 1,))
                .await
                .unwrap();
        }
        drop(threads);
        drop(backend);

        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let threads = backend.threads();
        assert_eq!(threads.finish_due_waits().await.unwrap(), 2);
        assert_eq!(threads.finish_due_waits().await.unwrap(), 0);
        let (page, count) = backend
            .messages()
            .workflow_page(WorkflowView::WarmAction, 1)
            .await
            .unwrap();
        assert_eq!(count, 3);
        assert_eq!(page.items[0].id, oldest);
        let tail = backend
            .messages()
            .list(MessageFilter {
                workflow: Some(WorkflowView::WarmAction),
                sort: WorkflowView::WarmAction.message_sort(),
                cursor: page.next_cursor,
                ..MessageFilter::default()
            })
            .await
            .unwrap();
        assert_eq!(
            tail.items.iter().map(|mail| mail.id).collect::<Vec<_>>(),
            [newest, hidden]
        );
        threads.unpin(page.items[0].thread_id).await.unwrap();
        let (page, _) = backend
            .messages()
            .workflow_page(WorkflowView::WarmAction, 3)
            .await
            .unwrap();
        assert_eq!(
            page.items.iter().map(|mail| mail.id).collect::<Vec<_>>(),
            [newest, hidden, oldest]
        );
    }
}
