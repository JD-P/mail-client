use super::{client, protocol_error, Get, JmapEngine, Session, Set};
use crate::{AccountId, BackendError, Result, Submission, SubmissionStatus};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

impl JmapEngine {
    /// Drain one existing Outbox entry using the verified JMAP destination.
    /// Uncertain acceptance after submission is never automatically retried.
    pub(crate) async fn submit_queued(
        &self,
        pending: &Submission,
        cancellation: &CancellationToken,
    ) -> Result<Option<Submission>> {
        let account = pending.account_id;
        let id = pending.id;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let outbox = self.backend.outbox();
        let (_, raw, recipients, from) = match outbox.begin(id).await {
            Ok(values) => values,
            Err(BackendError::Conflict(_)) => return Ok(None),
            Err(error) => return Err(error),
        };

        let prepared = tokio::select! {
            _ = cancellation.cancelled() => Err(protocol_error("delivery cancelled before submission")),
            result = self.prepare_submission(account, &raw, &from) => result,
        };
        let (session, message_id, identity_id, drafts, sent) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                outbox.mark_retry(id, error.to_string(), 60, None).await?;
                return Ok(Some(outbox.get(id).await?));
            }
        };
        if cancellation.is_cancelled() {
            self.discard_import(&session, &message_id).await;
            outbox
                .mark_retry(
                    id,
                    "delivery cancelled before JMAP submission".into(),
                    0,
                    None,
                )
                .await?;
            return Ok(Some(outbox.get(id).await?));
        }
        let result = self
            .send_import(
                &session,
                &message_id,
                &identity_id,
                drafts,
                sent,
                &from,
                &recipients,
            )
            .await;
        match result {
            Ok(true) => {
                outbox
                    .mark_sent(id, raw, "Accepted by JMAP EmailSubmission".into())
                    .await?
            }
            Ok(false) => {
                self.discard_import(&session, &message_id).await;
                outbox
                    .mark_failed(
                        id,
                        SubmissionStatus::Failed,
                        "server rejected JMAP submission".into(),
                        None,
                    )
                    .await?;
            }
            Err(error) => {
                outbox
                    .mark_failed(id, SubmissionStatus::Ambiguous, error.to_string(), None)
                    .await?;
            }
        }
        Ok(Some(outbox.get(id).await?))
    }

    async fn prepare_submission(
        &self,
        id: AccountId,
        raw: &[u8],
        from: &str,
    ) -> Result<(Session, String, String, String, String)> {
        let session = self.session(id).await?;
        if !session.can_submit {
            return Err(protocol_error(
                "the account does not advertise JMAP submission",
            ));
        }
        let identities: Get<Identity> = session
            .method(
                "Identity/get",
                json!({
                    "accountId": session.account_id, "properties": ["id", "email"]
                }),
            )
            .await?;
        let from = crate::identity::normalize_address(from)?;
        let identity = identities
            .list
            .iter()
            .find(|identity| {
                client::valid_principal_id(&identity.id)
                    && crate::identity::normalize_address(&identity.email)
                        .ok()
                        .as_ref()
                        == Some(&from)
            })
            .ok_or_else(|| {
                protocol_error("the server has no submission identity for this From address")
            })?;
        let mailboxes: Get<SubmissionMailbox> = session
            .method(
                "Mailbox/get",
                json!({
                    "accountId": session.account_id, "properties": ["id", "role"]
                }),
            )
            .await?;
        let find_role = |role| {
            let mut candidates = mailboxes.list.iter().filter(|mailbox| {
                mailbox.role.as_deref() == Some(role) && client::valid_id(&mailbox.id)
            });
            let first = candidates.next()?;
            candidates.next().is_none().then(|| first.id.clone())
        };
        let drafts = find_role("drafts")
            .ok_or_else(|| protocol_error("server has no unique Drafts mailbox"))?;
        let sent =
            find_role("sent").ok_or_else(|| protocol_error("server has no unique Sent mailbox"))?;
        let blob_id = session.upload(raw.to_vec()).await?;
        let imported: Set = session.method("Email/import", json!({
            "accountId": session.account_id,
            "emails": {"draft": {"blobId": blob_id, "mailboxIds": {drafts.clone(): true}, "keywords": {"$draft": true, "$seen": true}}}
        })).await?;
        let email_id = imported.created_id("draft")?;
        Ok((session, email_id, identity.id.clone(), drafts, sent))
    }

    async fn send_import(
        &self,
        session: &Session,
        email_id: &str,
        identity_id: &str,
        drafts: String,
        sent: String,
        from: &str,
        recipients: &[String],
    ) -> Result<bool> {
        let result: Set = match session.call("EmailSubmission/set", json!({
            "accountId": session.account_id,
            "create": {"send": {
                "emailId": email_id, "identityId": identity_id,
                "envelope": {
                    "mailFrom": {"email": from},
                    "rcptTo": recipients.iter().map(|email| json!({"email": email})).collect::<Vec<_>>()
                }
            }},
            "onSuccessUpdateEmail": {"#send": {
                (format!("mailboxIds/{drafts}")): Value::Null,
                (format!("mailboxIds/{sent}")): true,
                "keywords/$draft": Value::Null
            }}
        })).await? {
            client::Call::Result(result) => result,
            client::Call::Error(_) => return Ok(false),
        };
        if result.created_id("send").is_ok() {
            return Ok(true);
        }
        if result.not_created.contains_key("send") {
            return Ok(false);
        }
        Err(protocol_error(
            "server did not acknowledge the JMAP submission",
        ))
    }

    async fn discard_import(&self, session: &Session, email_id: &str) {
        let _ = session
            .method::<Set>(
                "Email/set",
                json!({
                    "accountId": session.account_id, "destroy": [email_id]
                }),
            )
            .await;
    }
}

#[derive(Deserialize)]
struct Identity {
    id: String,
    email: String,
}

#[derive(Deserialize)]
struct SubmissionMailbox {
    id: String,
    role: Option<String>,
}
