use crate::backend::{enqueue_search_on, insert_event};
use crate::{BackendError, BackendEvent, FolderId, MessageId, Result};
use chrono::Utc;
use serde_json::json;
use turso::Connection;

const REPAIR_BATCH_SIZE: i64 = 256;

fn preferred_pair(
    original: (String, i64, String),
    candidate: (String, i64, String),
) -> (String, String) {
    let original_complete = original.2 == "complete";
    let candidate_complete = candidate.2 == "complete";
    if original_complete != candidate_complete {
        if original_complete {
            return (original.0, candidate.0);
        }
        return (candidate.0, original.0);
    }
    if (original.1, &original.0) <= (candidate.1, &candidate.0) {
        (original.0, candidate.0)
    } else {
        (candidate.0, original.0)
    }
}

/// Consolidate complete byte-identical records left by clients that imported
/// each IMAP mailbox as an independent message. Provider IDs remain the
/// primary identity; the blob hash is only a fallback within one account and
/// never overrides contradictory provider IDs or two deliveries in one
/// mailbox.
pub(crate) async fn repair_existing_on(transaction: &Connection) -> Result<Vec<BackendEvent>> {
    let mut events = Vec::new();
    repair_provider_copies_on(transaction, &mut events).await?;
    repair_hash_copies_on(transaction, &mut events).await?;
    Ok(events)
}

async fn repair_provider_copies_on(
    transaction: &Connection,
    events: &mut Vec<BackendEvent>,
) -> Result<()> {
    let mut after_original = String::new();
    let mut after_candidate = String::new();
    loop {
        let mut rows = transaction
            .query(
                r#"SELECT DISTINCT original.id, candidate.id,
                       original.created_at, candidate.created_at,
                       original.content_availability, candidate.content_availability
                FROM message_instances source
                JOIN message_instances peer
                  ON peer.account_id = source.account_id
                 AND peer.server_object_id = source.server_object_id
                 AND peer.message_id > source.message_id
                JOIN messages original ON original.id = source.message_id
                JOIN messages candidate ON candidate.id = peer.message_id
                WHERE (original.id > ?1
                       OR (original.id = ?1 AND candidate.id > ?2))
                  AND source.server_object_id <> ''
                  AND source.folder_id <> peer.folder_id
                  AND original.thread_id = candidate.thread_id
                  AND original.content_availability IN ('headers_only', 'complete')
                  AND candidate.content_availability IN ('headers_only', 'complete')
                  AND NOT EXISTS (
                      SELECT 1 FROM message_instances instance
                      WHERE instance.message_id IN (original.id, candidate.id)
                        AND instance.account_id <> source.account_id
                  )
                  AND NOT EXISTS (
                      SELECT 1
                      FROM message_instances a JOIN message_instances b USING(folder_id)
                      WHERE a.message_id = original.id
                        AND b.message_id = candidate.id
                  )
                  AND NOT EXISTS (
                      SELECT 1
                      FROM message_instances a
                      JOIN message_instances b ON b.account_id = a.account_id
                      WHERE a.message_id = original.id
                        AND b.message_id = candidate.id
                        AND a.server_object_id <> ''
                        AND b.server_object_id <> ''
                        AND a.server_object_id <> b.server_object_id
                  )
                ORDER BY original.id, candidate.id
                LIMIT ?3"#,
                (
                    after_original.clone(),
                    after_candidate.clone(),
                    REPAIR_BATCH_SIZE,
                ),
            )
            .await?;
        let mut candidates = Vec::new();
        while let Some(row) = rows.next().await? {
            candidates.push((
                row.get::<String>(0)?,
                row.get::<String>(1)?,
                row.get::<i64>(2)?,
                row.get::<i64>(3)?,
                row.get::<String>(4)?,
                row.get::<String>(5)?,
            ));
        }
        drop(rows);
        let Some(last) = candidates.last() else {
            break;
        };
        after_original.clone_from(&last.0);
        after_candidate.clone_from(&last.1);
        for (
            original,
            candidate,
            original_created,
            candidate_created,
            original_kind,
            candidate_kind,
        ) in candidates
        {
            let (first, second) = preferred_pair(
                (original, original_created, original_kind),
                (candidate, candidate_created, candidate_kind),
            );
            if let Some(event) = merge_on(transaction, &first, &second).await? {
                events.push(event);
            } else if let Some(event) = merge_on(transaction, &second, &first).await? {
                events.push(event);
            }
        }
        tokio::task::yield_now().await;
    }
    Ok(())
}

async fn repair_hash_copies_on(
    transaction: &Connection,
    events: &mut Vec<BackendEvent>,
) -> Result<()> {
    let mut after_original = String::new();
    let mut after_candidate = String::new();
    loop {
        let mut rows = transaction
            .query(
                r#"SELECT DISTINCT original.id, candidate.id,
                       original.created_at, candidate.created_at
                FROM messages original
                JOIN messages candidate
                  ON candidate.blob_hash = original.blob_hash
                 AND candidate.thread_id = original.thread_id
                 AND candidate.size_bytes = original.size_bytes
                 AND candidate.content_availability = original.content_availability
                 AND candidate.id > original.id
                JOIN message_instances source ON source.message_id = original.id
                JOIN message_instances peer
                  ON peer.message_id = candidate.id
                 AND peer.account_id = source.account_id
                 AND peer.folder_id <> source.folder_id
                WHERE (original.id > ?1
                       OR (original.id = ?1 AND candidate.id > ?2))
                  AND original.content_availability IN ('headers_only', 'complete')
                  AND (
                      original.content_availability = 'complete'
                      OR (source.server_object_id <> ''
                          AND peer.server_object_id = source.server_object_id)
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM message_instances instance
                      WHERE instance.message_id IN (original.id, candidate.id)
                        AND instance.account_id <> source.account_id
                  )
                  AND NOT EXISTS (
                      SELECT 1
                      FROM message_instances a JOIN message_instances b USING(folder_id)
                      WHERE a.message_id = original.id
                        AND b.message_id = candidate.id
                  )
                  AND NOT EXISTS (
                      SELECT 1
                      FROM message_instances a
                      JOIN message_instances b ON b.account_id = a.account_id
                      WHERE a.message_id = original.id
                        AND b.message_id = candidate.id
                        AND a.server_object_id <> ''
                        AND b.server_object_id <> ''
                        AND a.server_object_id <> b.server_object_id
                  )
                ORDER BY original.id, candidate.id
                LIMIT ?3"#,
                (
                    after_original.clone(),
                    after_candidate.clone(),
                    REPAIR_BATCH_SIZE,
                ),
            )
            .await?;
        let mut candidates = Vec::new();
        while let Some(row) = rows.next().await? {
            candidates.push((
                row.get::<String>(0)?,
                row.get::<String>(1)?,
                row.get::<i64>(2)?,
                row.get::<i64>(3)?,
            ));
        }
        drop(rows);
        let Some(last) = candidates.last() else {
            break;
        };
        after_original.clone_from(&last.0);
        after_candidate.clone_from(&last.1);
        for (original, candidate, original_created, candidate_created) in candidates {
            let (first, second) = preferred_pair(
                (original, original_created, "complete".into()),
                (candidate, candidate_created, "complete".into()),
            );
            if let Some(event) = merge_on(transaction, &first, &second).await? {
                events.push(event);
            } else if let Some(event) = merge_on(transaction, &second, &first).await? {
                events.push(event);
            }
        }
        tokio::task::yield_now().await;
    }
    Ok(())
}

/// Reconcile an existing pair once an authenticated IMAP fetch has supplied
/// matching provider IDs. The caller owns the transaction that records the ID.
pub(crate) async fn repair_on(
    transaction: &Connection,
    folder: FolderId,
    uid_validity: u32,
    uid: u32,
) -> Result<Option<BackendEvent>> {
    let mut rows = transaction
        .query(
            r#"SELECT original.id, candidate.id, original.created_at, candidate.created_at,
                original.content_availability, candidate.content_availability
            FROM message_instances source
            JOIN message_instances peer ON peer.account_id = source.account_id
                AND peer.server_object_id = source.server_object_id
            JOIN messages original ON original.id = source.message_id
            JOIN messages candidate ON candidate.id = peer.message_id
            WHERE source.folder_id = ?1 AND source.uid_validity = ?2 AND source.imap_uid = ?3
              AND source.server_object_id <> '' AND original.id <> candidate.id
              AND original.thread_id = candidate.thread_id
              AND original.content_availability IN ('headers_only', 'complete')
              AND candidate.content_availability IN ('headers_only', 'complete')
              AND NOT EXISTS (
                  SELECT 1 FROM message_instances instance
                  WHERE instance.message_id IN (original.id, candidate.id)
                    AND (instance.account_id <> source.account_id
                         OR instance.server_object_id IS NOT source.server_object_id)
              )
              AND NOT EXISTS (
                  SELECT 1 FROM message_instances a JOIN message_instances b USING(folder_id)
                  WHERE a.message_id = original.id AND b.message_id = candidate.id
              )
            ORDER BY candidate.created_at, candidate.id LIMIT 1"#,
            (folder.to_string(), i64::from(uid_validity), i64::from(uid)),
        )
        .await?;
    let Some(row) = rows.next().await? else {
        return Ok(None);
    };
    let original = (
        row.get::<String>(0)?,
        row.get::<i64>(2)?,
        row.get::<String>(4)?,
    );
    let peer = (
        row.get::<String>(1)?,
        row.get::<i64>(3)?,
        row.get::<String>(5)?,
    );
    drop(rows);

    // Prefer the complete body, then the oldest record, when both
    // orientations preserve explicit user state.
    let (first, second) = preferred_pair(original, peer);
    if let Some(event) = merge_on(transaction, &first, &second).await? {
        return Ok(Some(event));
    }
    merge_on(transaction, &second, &first).await
}

async fn merge_on(
    transaction: &Connection,
    keep: &str,
    remove: &str,
) -> Result<Option<BackendEvent>> {
    let ids = (keep, remove);
    // Explicit state with no conflict-free merge rule keeps the record alive.
    // Derived MIME, search and classifier projections can follow the identical
    // bytes in the retained record.
    let mut rows = transaction.query(
        r#"SELECT 1 FROM messages kept JOIN messages old ON old.id = ?2
        WHERE kept.id = ?1
          AND (old.snoozed_until IS NULL OR old.snoozed_until IS kept.snoozed_until)
          AND (old.muted = 0 OR old.muted = kept.muted)
          AND (old.priority = 'normal' OR old.priority = kept.priority)
          AND (old.user_classification IS NULL OR old.user_classification IS kept.user_classification)
          AND (json_extract(old.dkim_json, '$.status') <> 'pass'
               OR json_extract(kept.dkim_json, '$.status') = 'pass')
          AND NOT EXISTS (SELECT 1 FROM mail_tasks a JOIN mail_tasks b
                          ON a.message_id = ?1 AND b.message_id = ?2)
          AND NOT EXISTS (SELECT 1 FROM account_storage_reservations WHERE message_id IN (?1, ?2))
          AND NOT EXISTS (SELECT 1 FROM spam_user_training WHERE message_id = ?2)
          AND NOT EXISTS (SELECT 1 FROM imap_mutations WHERE message_id = ?2)
          AND NOT EXISTS (SELECT 1 FROM filter_rule_applications WHERE message_id = ?2)
          AND NOT EXISTS (SELECT 1 FROM workflow_similarity_rules WHERE seed_message_id = ?2)
          AND NOT EXISTS (SELECT 1 FROM message_remote_image_overrides WHERE message_id = ?2)
          AND NOT EXISTS (SELECT 1 FROM openpgp_decrypted_messages WHERE message_id = ?2)
          AND NOT EXISTS (SELECT 1 FROM sent_reconciliation WHERE message_id = ?2)
          AND NOT EXISTS (SELECT 1 FROM messages WHERE parent_message_id = ?2)
          AND NOT EXISTS (SELECT 1 FROM drafts WHERE parent_message_id = ?2)
          AND NOT EXISTS (SELECT 1 FROM submissions WHERE sent_message_id = ?2)
          AND NOT EXISTS (SELECT 1 FROM calendar_events WHERE source_message_id = ?2)
          AND NOT EXISTS (
              SELECT 1 FROM heuristic_findings f JOIN heuristic_finding_responses r
              ON r.finding_id = f.id WHERE f.message_id = ?2
          )"#,
        ids,
    ).await?;
    let can_merge = rows.next().await?.is_some();
    drop(rows);
    if !can_merge {
        return Ok(None);
    }

    for sql in [
        "UPDATE message_instances SET message_id = ?1 WHERE message_id = ?2",
        "UPDATE provider_spam_evidence SET message_id = ?1 WHERE message_id = ?2",
        "UPDATE portable_keyword_projection SET message_id = ?1 WHERE message_id = ?2",
        "UPDATE mail_tasks SET message_id = ?1 WHERE message_id = ?2",
        "UPDATE thread_wait_rules SET message_id = ?1 WHERE message_id = ?2",
        "UPDATE thread_inbox_pins SET message_id = ?1 WHERE message_id = ?2",
        "INSERT OR IGNORE INTO local_folder_memberships(message_id, folder_id, created_at)
         SELECT ?1, folder_id, created_at FROM local_folder_memberships WHERE message_id = ?2",
        "INSERT OR IGNORE INTO message_user_tags(message_id, tag_id)
         SELECT ?1, tag_id FROM message_user_tags WHERE message_id = ?2",
        "INSERT OR IGNORE INTO message_body_pins(message_id, pinned_at)
         SELECT ?1, pinned_at FROM message_body_pins WHERE message_id = ?2",
        "INSERT OR IGNORE INTO dkim_verified_bodies(message_id, blob_hash, evidence_json)
         SELECT ?1, blob_hash, evidence_json FROM dkim_verified_bodies WHERE message_id = ?2",
        "INSERT OR IGNORE INTO imap_import_pending(message_id, account_id)
         SELECT ?1, account_id FROM imap_import_pending WHERE message_id = ?2",
        "UPDATE messages SET is_read = min(is_read, (SELECT is_read FROM messages WHERE id = ?2)),
             is_starred = max(is_starred, (SELECT is_starred FROM messages WHERE id = ?2)),
             received_at = max(received_at, (SELECT received_at FROM messages WHERE id = ?2)),
             spam_since = CASE
                 WHEN spam_since IS NULL THEN (SELECT spam_since FROM messages WHERE id = ?2)
                 WHEN (SELECT spam_since FROM messages WHERE id = ?2) IS NULL THEN spam_since
                 ELSE min(spam_since, (SELECT spam_since FROM messages WHERE id = ?2))
             END
         WHERE id = ?1",
    ] {
        transaction.execute(sql, ids).await?;
    }
    transaction
        .execute("DELETE FROM messages WHERE id = ?1", (remove,))
        .await?;
    transaction
        .execute(
            "INSERT OR IGNORE INTO search_index_delete_queue(message_id) VALUES (?1)",
            (remove,),
        )
        .await?;
    let canonical = keep
        .parse::<MessageId>()
        .map_err(|_| BackendError::InvalidInput("database contains invalid message ID".into()))?;
    crate::spam::refresh_spam_since_on(transaction, canonical, Utc::now().timestamp()).await?;
    enqueue_search_on(transaction, canonical).await?;
    insert_event(
        transaction,
        Utc::now().timestamp(),
        "message_copies_reconciled",
        keep.to_owned(),
        json!({ "message_id": canonical, "removed_message_id": remove }),
    )
    .await
    .map(Some)
}
