use super::*;

const CARD: &str = "urn:ietf:params:xml:ns:carddav";
const PROPERTIES: &str = r#"<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav"><d:prop><d:current-user-principal/><c:addressbook-home-set/><d:resourcetype/><d:displayname/></d:prop></d:propfind>"#;
const LIST: &str = r#"<d:propfind xmlns:d="DAV:"><d:prop><d:getetag/><d:resourcetype/><d:sync-token/></d:prop></d:propfind>"#;
const MAX_BOOKS: usize = 128;
const MAX_BYTES: usize = 64 * 1024 * 1024;

struct Session<'a> {
    engine: &'a CalDavEngine,
    account: &'a CalendarAccount,
    credential: ImapCredential,
}

struct Book {
    id: Uuid,
    url: Url,
    name: String,
    token: Option<String>,
    revision: i64,
    known: HashMap<String, (Uuid, String)>,
}

struct Delta {
    updates: Vec<(String, String, vcard::Parsed)>,
    deleted: Vec<String>,
    token: Option<String>,
}

fn problem(detail: &str) -> BackendError {
    BackendError::CalDav(format!("CardDAV: {detail}"))
}
fn http_error(response: &CalDavHttpResponse) -> BackendError {
    problem(&format!("server returned HTTP {}", response.status))
}

fn is_book(prop: Node<'_, '_>) -> bool {
    prop.children().any(|n| {
        element_is(n, DAV_NAMESPACE, "resourcetype")
            && n.children().any(|c| element_is(c, CARD, "addressbook"))
    })
}
fn book_name(prop: Node<'_, '_>) -> String {
    child_text(prop, DAV_NAMESPACE, "displayname")
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .map(|s| bounded_string(s, 256))
        .unwrap_or_else(|| "Address book".to_owned())
}
fn collection(mut url: Url) -> Url {
    if !url.path().ends_with('/') {
        url.path_segments_mut()
            .expect("validated HTTPS URL")
            .push("");
    }
    url
}
fn validate_card_url(book: &Url, url: &Url) -> Result<()> {
    if !same_origin(book, url)
        || !url
            .path()
            .strip_prefix(book.path())
            .is_some_and(|part| !part.is_empty() && !part.contains('/'))
    {
        return Err(problem("card URL outside this address book"));
    }
    Ok(())
}
fn etag(value: String) -> Result<String> {
    let tag = value.strip_prefix("W/").unwrap_or(&value);
    if value.len() > 1024
        || tag.len() < 2
        || !tag.starts_with('"')
        || !tag.ends_with('"')
        || tag[1..tag.len() - 1].contains('"')
        || tag.chars().any(char::is_control)
    {
        return Err(problem("invalid resource ETag"));
    }
    Ok(value)
}
fn checked_token(value: Option<String>) -> Result<Option<String>> {
    let value = value.filter(|s| !s.is_empty());
    if let Some(v) = &value {
        validate_property_value("CardDAV sync token", v, MAX_SYNC_TOKEN_BYTES)?;
    }
    Ok(value)
}

impl CalDavEngine {
    pub(crate) async fn run_carddav(
        &self,
        account: CalendarAccount,
        change: Option<CardDavChange>,
    ) -> Result<bool> {
        let credential = self.credentials.resolve(&account.credential_ref).await?;
        let session = Session {
            engine: self,
            account: &account,
            credential,
        };
        let mut books = session.load().await?;
        if let Some(change) = change {
            let book = session.write(&books, change).await?;
            let delta = session.changes(book).await.map_err(|_| {
                problem("server accepted the change but refresh failed. Sync before editing again")
            })?;
            return session.persist(vec![(book, delta)], &[], true).await;
        }
        let found = session.discover().await?;
        let mut current = vec![];
        let mut changed = false;
        for (url, name) in found {
            let mut book = books.remove(url.as_str()).unwrap_or_else(|| Book {
                id: Uuid::new_v4(),
                url,
                name: String::new(),
                token: None,
                revision: 0,
                known: HashMap::new(),
            });
            changed |= book.revision == 0 || book.name != name;
            book.name = name;
            current.push(book);
        }
        // Retire missing collections only after a complete, valid discovery.
        let removed: Vec<_> = books.values().map(|b| b.id).collect();
        let mut changes = vec![];
        let mut bytes = 0;
        let mut resources = 0;
        for book in &current {
            let delta = session.changes(book).await?;
            bytes += delta
                .updates
                .iter()
                .map(|(_, _, card)| card.raw.len())
                .sum::<usize>();
            resources += delta.updates.len() + delta.deleted.len();
            if bytes > MAX_BYTES || resources > self.config.max_resources_per_response {
                return Err(problem("address books exceed the account sync limit"));
            }
            changes.push((book, delta));
        }
        changed |= !removed.is_empty() || resources != 0;
        session.persist(changes, &removed, changed).await
    }
}

impl Session<'_> {
    async fn load(&self) -> Result<HashMap<String, Book>> {
        let db = self.engine.backend.inner.connection.lock().await;
        let mut rows = db
            .query(
                "SELECT id,url,name,token,revision FROM carddav_books WHERE account_id=?1",
                (self.account.id.to_string(),),
            )
            .await?;
        let mut books = HashMap::new();
        while let Some(row) = rows.next().await? {
            let id: String = row.get(0)?;
            let url: String = row.get(1)?;
            let mut known = HashMap::new();
            let mut cards = db
                .query(
                    "SELECT id,url,etag FROM carddav_cards WHERE book_id=?1",
                    (id.clone(),),
                )
                .await?;
            while let Some(card) = cards.next().await? {
                known.insert(
                    card.get(1)?,
                    (parse_id(card.get(0)?, "vCard")?, card.get(2)?),
                );
            }
            books.insert(
                url.clone(),
                Book {
                    id: parse_id(id, "address book")?,
                    url: validated_endpoint(&url)?,
                    name: row.get(2)?,
                    token: row.get(3)?,
                    revision: row.get(4)?,
                    known,
                },
            );
        }
        Ok(books)
    }

    async fn xml(
        &self,
        url: &Url,
        method: &[u8],
        depth: &str,
        body: String,
    ) -> Result<CalDavHttpResponse> {
        self.engine
            .request_xml_allow_status(
                self.account,
                &self.credential,
                Method::from_bytes(method).expect("constant method"),
                url.clone(),
                Some(depth),
                body,
            )
            .await
    }

    fn document<'d>(&self, r: &'d CalDavHttpResponse) -> Result<Document<'d>> {
        if r.status != StatusCode::MULTI_STATUS {
            return Err(http_error(r));
        }
        let doc = parse_xml(&r.body, &self.engine.config)?;
        if !element_is(doc.root_element(), DAV_NAMESPACE, "multistatus") {
            return Err(problem("expected a DAV multistatus"));
        }
        Ok(doc)
    }

    async fn discover(&self) -> Result<Vec<(Url, String)>> {
        let base = validated_endpoint(&self.account.base_url)?;
        let mut url = base.clone();
        let mut visited = HashSet::new();
        for _ in 0..5 {
            if !visited.insert(url.clone()) {
                return Err(problem("discovery loop"));
            }
            let r = self.xml(&url, b"PROPFIND", "0", PROPERTIES.into()).await?;
            if r.status == StatusCode::MULTI_STATUS {
                let doc = self.document(&r)?;
                let prop = doc
                    .root_element()
                    .children()
                    .filter(|n| element_is(*n, DAV_NAMESPACE, "response"))
                    .find_map(successful_prop);
                if let Some(prop) = prop.filter(|p| is_book(*p)) {
                    return Ok(vec![(collection(r.final_url.clone()), book_name(prop))]);
                }
                if let Some(href) = find_property_href(&doc, CARD, "addressbook-home-set") {
                    url = resolve_server_href(self.account, &r.final_url, &href)?;
                    break;
                }
                if let Some(href) =
                    find_property_href(&doc, DAV_NAMESPACE, "current-user-principal")
                {
                    let principal = resolve_server_href(self.account, &r.final_url, &href)?;
                    if principal != url {
                        url = principal;
                        continue;
                    }
                }
                if prop.is_some_and(|p| find_descendant(p, DAV_NAMESPACE, "collection").is_some()) {
                    url = r.final_url.clone();
                    break;
                }
            }
            if url != base || !matches!(r.status.as_u16(), 207 | 404 | 405) {
                return Err(http_error(&r));
            }
            url = base.join("/.well-known/carddav").map_err(url_error)?;
        }
        let r = self.xml(&url, b"PROPFIND", "1", PROPERTIES.into()).await?;
        let doc = self.document(&r)?;
        let mut books = vec![];
        let mut seen = HashSet::new();
        let mut home = false;
        for row in doc
            .root_element()
            .children()
            .filter(|n| element_is(*n, DAV_NAMESPACE, "response"))
        {
            let prop =
                successful_prop(row).ok_or_else(|| problem("incomplete address book listing"))?;
            let href = collection(resolve_server_href(
                self.account,
                &r.final_url,
                &response_href(row)?,
            )?);
            if href == collection(r.final_url.clone()) {
                home = true;
            }
            if is_book(prop) && seen.insert(href.clone()) {
                if books.len() >= MAX_BOOKS {
                    return Err(problem("too many address books"));
                }
                books.push((href, book_name(prop)));
            }
        }
        if books.is_empty() && !home {
            return Err(problem("no address books discovered"));
        }
        Ok(books)
    }

    async fn changes(&self, book: &Book) -> Result<Delta> {
        if let Some(token) = &book.token {
            let body = format!(
                r#"<d:sync-collection xmlns:d="DAV:"><d:sync-token>{}</d:sync-token><d:sync-level>1</d:sync-level><d:prop><d:getetag/></d:prop></d:sync-collection>"#,
                xml_escape(token)
            );
            // RFC 6578 uses Depth 0 for the REPORT itself. sync-level
            // selects the collection's immediate members.
            let r = self.xml(&book.url, b"REPORT", "0", body).await?;
            if !matches!(r.status.as_u16(), 403 | 405 | 409 | 501) {
                return self.read_listing(book, r, true).await;
            }
        }
        let r = self.xml(&book.url, b"PROPFIND", "1", LIST.into()).await?;
        self.read_listing(book, r, false).await
    }

    async fn read_listing(
        &self,
        book: &Book,
        r: CalDavHttpResponse,
        incremental: bool,
    ) -> Result<Delta> {
        let doc = self.document(&r)?;
        let mut token = checked_token(
            doc.root_element()
                .children()
                .find(|n| element_is(*n, DAV_NAMESPACE, "sync-token"))
                .and_then(|n| n.text())
                .map(|s| s.trim().to_owned()),
        )?;
        if incremental && token.is_none() {
            return Err(problem("missing incremental sync token"));
        }
        let mut listed = HashSet::new();
        let mut deleted = vec![];
        let mut changed = vec![];
        let mut found_self = false;
        for row in doc
            .root_element()
            .children()
            .filter(|n| element_is(*n, DAV_NAMESPACE, "response"))
        {
            let url = resolve_server_href(self.account, &r.final_url, &response_href(row)?)?;
            let status = direct_status(row);
            if collection(url.clone()) == book.url {
                let prop = successful_prop(row)
                    .ok_or_else(|| problem("incomplete collection response"))?;
                if !incremental {
                    token = checked_token(child_text(prop, DAV_NAMESPACE, "sync-token"))?;
                }
                found_self = true;
                continue;
            }
            validate_card_url(&book.url, &url)?;
            if !listed.insert(url.to_string())
                || listed.len() > self.engine.config.max_resources_per_response
            {
                return Err(problem("duplicate or excessive resource listing"));
            }
            if incremental
                && status
                    .as_deref()
                    .is_some_and(|s| s.split_whitespace().nth(1) == Some("404"))
            {
                deleted.push(url.to_string());
                continue;
            }
            let prop = successful_prop(row).ok_or_else(|| problem("incomplete card listing"))?;
            if find_descendant(prop, DAV_NAMESPACE, "collection").is_some() {
                continue;
            }
            let tag = etag(
                child_text(prop, DAV_NAMESPACE, "getetag")
                    .ok_or_else(|| problem("missing resource ETag"))?,
            )?;
            if book
                .known
                .get(url.as_str())
                .is_none_or(|(_, old)| old != &tag)
            {
                changed.push((url, tag));
            }
        }
        if !incremental {
            if !found_self {
                return Err(problem("incomplete full address book listing"));
            }
            deleted.extend(
                book.known
                    .keys()
                    .filter(|url| !listed.contains(*url))
                    .cloned(),
            );
        }
        let mut updates = vec![];
        let mut total = 0;
        for chunk in changed.chunks(50) {
            let mut body = String::from(
                r#"<c:addressbook-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav"><d:prop><d:getetag/><c:address-data/></d:prop>"#,
            );
            for (url, _) in chunk {
                body.push_str(&format!(
                    "<d:href>{}</d:href>",
                    xml_escape(&url[url::Position::BeforePath..])
                ));
            }
            body.push_str("</c:addressbook-multiget>");
            let r = self.xml(&book.url, b"REPORT", "0", body).await?;
            let doc = self.document(&r)?;
            let mut expected: HashMap<_, _> = chunk.iter().map(|(u, e)| (u.as_str(), e)).collect();
            for row in doc
                .root_element()
                .children()
                .filter(|n| element_is(*n, DAV_NAMESPACE, "response"))
            {
                let url = resolve_server_href(self.account, &r.final_url, &response_href(row)?)?;
                let tag = expected
                    .remove(url.as_str())
                    .ok_or_else(|| problem("unexpected multiget resource"))?;
                let prop =
                    successful_prop(row).ok_or_else(|| problem("incomplete multiget result"))?;
                if child_text(prop, DAV_NAMESPACE, "getetag").as_ref() != Some(tag) {
                    return Err(problem("address book changed during sync. Retry sync"));
                }
                let data = child_raw_text(prop, CARD, "address-data")
                    .ok_or_else(|| problem("missing vCard data"))?;
                total += data.len();
                if total > MAX_BYTES {
                    return Err(problem("vCard data exceeds sync limit"));
                }
                updates.push((url.to_string(), tag.clone(), vcard::parse(data)?));
            }
            if !expected.is_empty() {
                return Err(problem("server omitted requested cards"));
            }
        }
        Ok(Delta {
            updates,
            deleted,
            token,
        })
    }

    async fn write<'a>(
        &self,
        books: &'a HashMap<String, Book>,
        change: CardDavChange,
    ) -> Result<&'a Book> {
        let (book, url, tag, body) = match change {
            CardDavChange::Create { book, name, emails } => {
                let book = books
                    .values()
                    .find(|b| b.id == book)
                    .ok_or_else(|| not_found("address book", book))?;
                let url = book
                    .url
                    .join(&format!("{}.vcf", Uuid::new_v4()))
                    .map_err(url_error)?;
                (
                    book,
                    url,
                    "*".to_owned(),
                    Some(vcard::render(None, name, emails)?),
                )
            }
            CardDavChange::Edit { card, ref etag, .. }
            | CardDavChange::Delete { card, ref etag } => {
                let (book, url, current) = books
                    .values()
                    .find_map(|b| {
                        b.known
                            .iter()
                            .find(|(_, v)| v.0 == card)
                            .map(|(url, (_, tag))| (b, url, tag))
                    })
                    .ok_or_else(|| not_found("vCard", card))?;
                if current != etag || current.starts_with("W/") {
                    return Err(BackendError::Conflict(
                        "A current, strong ETag is required. Refresh the address book".into(),
                    ));
                }
                let body = if let CardDavChange::Edit { name, emails, .. } = change {
                    let db = self.engine.backend.inner.connection.lock().await;
                    let mut rows = db
                        .query(
                            "SELECT raw FROM carddav_cards WHERE id=?1 AND etag=?2",
                            (card.to_string(), current.clone()),
                        )
                        .await?;
                    let raw = rows
                        .next()
                        .await?
                        .ok_or_else(|| not_found("vCard", card))?
                        .get::<String>(0)?;
                    Some(vcard::render(Some(&raw), name, emails)?)
                } else {
                    None
                };
                (book, validated_endpoint(url)?, current.clone(), body)
            }
        };
        validate_card_url(&book.url, &url)?;
        let r = self
            .engine
            .request(
                self.account,
                &self.credential,
                CalDavHttpRequest {
                    method: if body.is_some() {
                        Method::PUT
                    } else {
                        Method::DELETE
                    },
                    url,
                    depth: None,
                    content_type: body.as_ref().map(|_| "text/vcard; charset=utf-8".into()),
                    body: body.map(String::into_bytes),
                    if_match: Some(tag),
                    max_response_bytes: MAX_ERROR_BODY_BYTES,
                },
            )
            .await?;
        if matches!(r.status.as_u16(), 409 | 412) {
            return Err(BackendError::Conflict(
                "Contact changed on another device. Sync and review before retrying".into(),
            ));
        }
        if !matches!(r.status.as_u16(), 200 | 201 | 204) {
            return Err(http_error(&r));
        }
        Ok(book)
    }

    async fn persist(
        &self,
        changes: Vec<(&Book, Delta)>,
        removed: &[Uuid],
        changed: bool,
    ) -> Result<bool> {
        let backend = &self.engine.backend;
        let mut connection = backend.inner.connection.lock().await;
        let db = connection.transaction().await?;
        let now = Utc::now().timestamp();
        let account = self.account.id.to_string();
        if db.execute("UPDATE carddav_accounts SET last_sync=?1,last_error=NULL WHERE id=?2 AND credential_ref=?3",
            (now,account.clone(),self.account.credential_ref.clone())).await?!=1 {
            return Err(BackendError::Conflict("CardDAV account changed during sync".into()));
        }
        for book in removed {
            db.execute(
                "DELETE FROM carddav_books WHERE id=?1 AND account_id=?2",
                (book.to_string(), account.clone()),
            )
            .await?;
        }
        for (book, delta) in changes {
            let book_id = book.id.to_string();
            if book.revision==0 {
                db.execute("INSERT INTO carddav_books(id,account_id,url,name,token,revision,last_sync) VALUES(?1,?2,?3,?4,?5,1,?6)",
                    turso::params![book_id.clone(),account.clone(),book.url.as_str(),book.name.clone(),delta.token,now]).await?;
            } else if db.execute("UPDATE carddav_books SET token=?1,name=?2,revision=revision+1,last_sync=?3 WHERE id=?4 AND account_id=?5 AND revision=?6",
                turso::params![delta.token,book.name.clone(),now,book_id.clone(),account.clone(),book.revision]).await?!=1 {
                return Err(BackendError::Conflict("Address book changed during sync".into()));
            }
            for url in delta.deleted {
                db.execute(
                    "DELETE FROM carddav_cards WHERE book_id=?1 AND url=?2",
                    (book_id.clone(), url),
                )
                .await?;
            }
            for (url, tag, card) in delta.updates {
                let id = book
                    .known
                    .get(&url)
                    .map(|v| v.0)
                    .unwrap_or_else(Uuid::new_v4)
                    .to_string();
                db.execute("INSERT INTO carddav_cards(id,book_id,url,etag,raw,name) VALUES(?1,?2,?3,?4,?5,?6)
                   ON CONFLICT(id) DO UPDATE SET etag=excluded.etag,raw=excluded.raw,name=excluded.name",
                    turso::params![id.clone(),book_id.clone(),url,tag,card.raw,card.name]).await?;
                db.execute("DELETE FROM carddav_emails WHERE card_id=?1", (id.clone(),))
                    .await?;
                for address in card.emails {
                    db.execute(
                        "INSERT INTO carddav_emails(card_id,address) VALUES(?1,?2)",
                        (id.clone(), address),
                    )
                    .await?;
                }
            }
        }
        if !changed {
            // Advance tokens and timestamps, but avoid recalculating contact
            // membership and refreshing inboxes for an unchanged directory.
            let event = insert_event(&db, now, "carddav_status", account, json!({})).await?;
            db.commit().await?;
            let _ = backend.inner.events.send(event);
            return Ok(false);
        }
        let event = trust::commit(db, self.account.id.as_uuid()).await?;
        drop(connection);
        backend.carddav().publish(event).await?;
        Ok(true)
    }
}
