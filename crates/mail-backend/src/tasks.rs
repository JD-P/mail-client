use crate::backend::{insert_event, not_found, parse_id, summary_from_row_at, SUMMARY_COLUMNS};
use crate::{Backend, BackendError, MailTask, MailTaskId, MailTaskStatus, NewMailTask, Result};
use chrono::Utc;
use serde_json::json;

pub const MAX_TASK_DESCRIPTION_BYTES: usize = 500;
const MAX_TASK_PAGE_SIZE: usize = 500;

#[derive(Clone)]
pub struct MailTasks(Backend);

impl MailTasks {
    pub(crate) fn new(backend: Backend) -> Self {
        Self(backend)
    }

    /// Create a task, or replace the one-line description of the existing
    /// task anchored to this exact message. This does not alter thread state.
    pub async fn upsert(&self, task: NewMailTask) -> Result<MailTask> {
        let description = normalize_description(&task.description)?;
        let now = Utc::now().timestamp();
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        let mut rows = transaction
            .query(
                "SELECT thread_id FROM messages WHERE id = ?1",
                (task.message_id.to_string(),),
            )
            .await?;
        let thread_id = rows
            .next()
            .await?
            .ok_or_else(|| not_found("message", task.message_id))?
            .get::<String>(0)?;
        drop(rows);
        let mut rows = transaction
            .query(
                "SELECT id, created_at FROM mail_tasks WHERE message_id = ?1",
                (task.message_id.to_string(),),
            )
            .await?;
        let existing = rows
            .next()
            .await?
            .map(|row| Ok::<_, BackendError>((row.get::<String>(0)?, row.get::<i64>(1)?)))
            .transpose()?;
        drop(rows);
        let (id, created_at) = existing.unwrap_or_else(|| (MailTaskId::new().to_string(), now));
        transaction
            .execute(
                r#"INSERT INTO mail_tasks(id, message_id, thread_id, description, status, created_at, updated_at, completed_at)
                VALUES (?1, ?2, ?3, ?4, 'open', ?5, ?6, NULL)
                ON CONFLICT(message_id) DO UPDATE SET
                    description = excluded.description,
                    status = 'open',
                    updated_at = excluded.updated_at,
                    completed_at = NULL"#,
                (
                    id.clone(),
                    task.message_id.to_string(),
                    thread_id,
                    description,
                    created_at,
                    now,
                ),
            )
            .await?;
        let event = insert_event(
            &transaction,
            now,
            "mail_task_upserted",
            id.clone(),
            json!({"mail_task_id": id, "message_id": task.message_id}),
        )
        .await?;
        transaction.commit().await?;
        drop(connection);
        let _ = self.0.inner.events.send(event);
        self.for_message(task.message_id)
            .await?
            .ok_or_else(|| BackendError::InvalidInput("saved mail task disappeared".into()))
    }

    pub async fn set_status(&self, id: MailTaskId, status: MailTaskStatus) -> Result<MailTask> {
        let now = Utc::now().timestamp();
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        let changed = transaction
            .execute(
                "UPDATE mail_tasks SET status = ?1, updated_at = ?2, completed_at = ?3 WHERE id = ?4",
                (
                    status_text(status),
                    now,
                    (status == MailTaskStatus::Done).then_some(now),
                    id.to_string(),
                ),
            )
            .await?;
        if changed == 0 {
            transaction.rollback().await?;
            return Err(not_found("mail task", id));
        }
        let event = insert_event(
            &transaction,
            now,
            "mail_task_status_updated",
            id.to_string(),
            json!({"mail_task_id": id, "status": status}),
        )
        .await?;
        transaction.commit().await?;
        drop(connection);
        let _ = self.0.inner.events.send(event);
        self.get(id).await
    }

    pub async fn get(&self, id: MailTaskId) -> Result<MailTask> {
        let values = self.query(Some(id), None, MAX_TASK_PAGE_SIZE).await?;
        values
            .into_iter()
            .next()
            .ok_or_else(|| not_found("mail task", id))
    }

    pub async fn for_message(&self, message_id: crate::MessageId) -> Result<Option<MailTask>> {
        let connection = self.0.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT id FROM mail_tasks WHERE message_id = ?1",
                (message_id.to_string(),),
            )
            .await?;
        let id = rows
            .next()
            .await?
            .map(|row| parse_id(row.get::<String>(0)?, "mail task"))
            .transpose()?;
        drop(rows);
        drop(connection);
        match id {
            Some(id) => self.get(id).await.map(Some),
            None => Ok(None),
        }
    }

    pub async fn list(
        &self,
        status: Option<MailTaskStatus>,
        limit: usize,
    ) -> Result<Vec<MailTask>> {
        self.query(None, status, limit.clamp(1, MAX_TASK_PAGE_SIZE))
            .await
    }

    pub async fn remove(&self, id: MailTaskId) -> Result<()> {
        let now = Utc::now().timestamp();
        let mut connection = self.0.inner.connection.lock().await;
        let transaction = connection.transaction().await?;
        if transaction
            .execute("DELETE FROM mail_tasks WHERE id = ?1", (id.to_string(),))
            .await?
            == 0
        {
            transaction.rollback().await?;
            return Err(not_found("mail task", id));
        }
        let event = insert_event(
            &transaction,
            now,
            "mail_task_removed",
            id.to_string(),
            json!({"mail_task_id": id}),
        )
        .await?;
        transaction.commit().await?;
        drop(connection);
        let _ = self.0.inner.events.send(event);
        Ok(())
    }

    async fn query(
        &self,
        id: Option<MailTaskId>,
        status: Option<MailTaskStatus>,
        limit: usize,
    ) -> Result<Vec<MailTask>> {
        let mut clauses = Vec::new();
        let mut parameters = Vec::new();
        if let Some(id) = id {
            clauses.push("task.id = ?".to_owned());
            parameters.push(turso::Value::Text(id.to_string()));
        }
        if let Some(status) = status {
            clauses.push("task.status = ?".to_owned());
            parameters.push(turso::Value::Text(status_text(status).into()));
        }
        let where_clause = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        parameters.push(turso::Value::Integer(limit as i64));
        let sql = format!(
            "SELECT task.id, task.message_id, task.thread_id, task.description, task.status, task.created_at, task.updated_at, task.completed_at, {SUMMARY_COLUMNS} FROM mail_tasks task JOIN messages m ON m.id = task.message_id {where_clause} ORDER BY CASE task.status WHEN 'open' THEN 0 ELSE 1 END, task.updated_at DESC, task.id LIMIT ?"
        );
        let connection = self.0.inner.connection.lock().await;
        let mut rows = connection
            .query(sql, turso::params_from_iter(parameters))
            .await?;
        let mut values = Vec::new();
        while let Some(row) = rows.next().await? {
            values.push(MailTask {
                id: parse_id(row.get::<String>(0)?, "mail task")?,
                message_id: parse_id(row.get::<String>(1)?, "message")?,
                thread_id: parse_id(row.get::<String>(2)?, "thread")?,
                description: row.get(3)?,
                status: parse_status(&row.get::<String>(4)?)?,
                created_at: row.get(5)?,
                updated_at: row.get(6)?,
                completed_at: row.get(7)?,
                message: summary_from_row_at(&row, 8)?,
            });
        }
        Ok(values)
    }
}

fn normalize_description(value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > MAX_TASK_DESCRIPTION_BYTES || value.contains(['\r', '\n'])
    {
        return Err(BackendError::InvalidInput(format!(
            "task description must be one line containing 1 to {MAX_TASK_DESCRIPTION_BYTES} bytes"
        )));
    }
    Ok(value.to_owned())
}

fn status_text(status: MailTaskStatus) -> &'static str {
    match status {
        MailTaskStatus::Open => "open",
        MailTaskStatus::Done => "done",
    }
}

fn parse_status(value: &str) -> Result<MailTaskStatus> {
    match value {
        "open" => Ok(MailTaskStatus::Open),
        "done" => Ok(MailTaskStatus::Done),
        other => Err(BackendError::InvalidInput(format!(
            "database contains invalid mail-task status {other}"
        ))),
    }
}
