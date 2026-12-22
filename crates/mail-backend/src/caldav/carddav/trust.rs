use super::*;
use turso::transaction::Transaction;

// Only these rows are owned by automatic membership. Reviewed addresses
// become ordinary local contacts, independent of later directory changes.
pub(super) async fn commit(db: Transaction<'_>, id: Uuid) -> Result<crate::BackendEvent> {
    let now = Utc::now().timestamp();
    let mut rows = db
        .query(
            "SELECT a.contact_id,a.address FROM carddav_automatic a
         WHERE NOT EXISTS (SELECT 1 FROM carddav_emails e JOIN carddav_cards c ON e.card_id=c.id
            JOIN carddav_books b ON c.book_id=b.id WHERE e.address=a.address AND b.mode='automatic')
         OR EXISTS (SELECT 1 FROM carddav_ignored i WHERE i.address=a.address)",
            (),
        )
        .await?;
    let mut retired = vec![];
    while let Some(row) = rows.next().await? {
        retired.push((
            parse_id::<ContactId>(row.get(0)?, "contact")?,
            row.get::<String>(1)?,
        ));
    }
    drop(rows);
    let mut groups = vec![];
    for (contact, address) in retired {
        groups.extend(crate::meta_contact::projected_groups_for_contact(&db, contact).await?);
        db.execute("DELETE FROM contacts WHERE id=?1", (contact.to_string(),))
            .await?;
        enqueue(&db, &address).await?;
    }
    crate::meta_contact::rebuild_projection_rules_for(&db, &groups, now).await?;
    let mut rows=db.query(
        "SELECT e.address,MIN(c.name) FROM carddav_emails e JOIN carddav_cards c ON e.card_id=c.id
         JOIN carddav_books b ON c.book_id=b.id
         LEFT JOIN contact_addresses a ON a.address=e.address
         LEFT JOIN carddav_ignored i ON i.address=e.address
         WHERE b.mode='automatic' AND a.address IS NULL AND i.address IS NULL GROUP BY e.address",()).await?;
    let mut new = vec![];
    while let Some(row) = rows.next().await? {
        new.push((row.get::<String>(0)?, row.get::<String>(1)?));
    }
    drop(rows);
    for (address, name) in new {
        add(&db, address, name, true).await?;
    }
    let event = insert_event(&db, now, "carddav_changed", id.to_string(), json!({})).await?;
    db.commit().await?;
    Ok(event)
}

pub(super) async fn review(
    db: &Transaction<'_>,
    card: Uuid,
    address: String,
    approve: bool,
) -> Result<()> {
    let mut rows = db
        .query(
            "SELECT c.name FROM carddav_cards c JOIN carddav_emails e ON e.card_id=c.id
         JOIN carddav_books b ON b.id=c.book_id WHERE c.id=?1 AND e.address=?2 AND b.mode='review'
         AND NOT EXISTS (SELECT 1 FROM contact_addresses a WHERE a.address=e.address)",
            (card.to_string(), address.clone()),
        )
        .await?;
    let name = rows
        .next()
        .await?
        .ok_or_else(|| invalid("This address is no longer available for review"))?
        .get::<String>(0)?;
    drop(rows);
    if approve {
        db.execute(
            "DELETE FROM carddav_ignored WHERE address=?1",
            (address.clone(),),
        )
        .await?;
        add(db, address, name, false).await?;
    } else {
        db.execute(
            "INSERT OR IGNORE INTO carddav_ignored(address) VALUES(?1)",
            (address,),
        )
        .await?;
    }
    Ok(())
}

async fn add(db: &Connection, address: String, name: String, automatic: bool) -> Result<()> {
    // Never attach a new alias to an existing contact. Even two addresses on
    // the same vCard can have different permissions and separate review.
    let address = crate::identity::normalize_address(&address)?;
    let now = Utc::now().timestamp();
    let id = ContactId::new();
    let provenance = ContactProvenance {
        kind: ContactProvenanceKind::CardDav,
        source_label: Some(if automatic { "Automatic" } else { "Approved" }.into()),
        imported_at: Some(now),
    };
    db.execute("INSERT INTO contacts(id,display_name,provenance_json,created_at,updated_at) VALUES(?1,?2,?3,?4,?4)",
        (id.to_string(),name,serde_json::to_string(&provenance)?,now)).await?;
    db.execute(
        "INSERT INTO contact_addresses(contact_id,address) VALUES(?1,?2)",
        (id.to_string(), address.clone()),
    )
    .await?;
    db.execute("INSERT INTO contact_relationships(contact_id,warm_route,may_create_obligations,notify,remote_content,updated_at)
        VALUES(?1,'fyi',0,0,'ask',?2)",(id.to_string(),now)).await?;
    crate::backend::insert_contact_history_on(
        db,
        id,
        &ContactAddress {
            address: address.clone(),
            accepted_name: None,
        },
        "added",
        now,
    )
    .await?;
    if automatic {
        db.execute(
            "INSERT INTO carddav_automatic(address,contact_id) VALUES(?1,?2)",
            (address.clone(), id.to_string()),
        )
        .await?;
    }
    enqueue(db, &address).await
}

async fn enqueue(db: &Connection, address: &str) -> Result<()> {
    db.execute(
        "INSERT INTO search_index_queue(message_id,revision)
      SELECT id,1 FROM messages WHERE from_identity=?1 COLLATE BINARY
      ON CONFLICT(message_id) DO UPDATE SET revision=search_index_queue.revision+1",
        (address,),
    )
    .await?;
    Ok(())
}
