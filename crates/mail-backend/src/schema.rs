use crate::Result;
use chrono::Utc;
use std::collections::HashSet;

pub(crate) async fn migrate(connection: &turso::Connection) -> Result<()> {
    connection
        .execute_batch(
            r#"
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS schema_meta (
                version INTEGER NOT NULL
            );
            INSERT INTO schema_meta(version)
                SELECT 38 WHERE NOT EXISTS (SELECT 1 FROM schema_meta);

            CREATE TABLE IF NOT EXISTS maintenance_jobs (
                name TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                credential_ref TEXT,
                settings_json TEXT,
                trusted_authserv_ids_json TEXT NOT NULL DEFAULT '[]',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS credential_cleanup_queue (
                reference TEXT PRIMARY KEY,
                queued_at INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT
            );

            CREATE TABLE IF NOT EXISTS jmap_sync_state (
                account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                remote_account_id TEXT NOT NULL,
                email_state TEXT,
                synchronized_at INTEGER,
                can_submit INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS jmap_mailboxes (
                folder_id TEXT PRIMARY KEY REFERENCES folders(id) ON DELETE CASCADE,
                role TEXT,
                subscribed INTEGER NOT NULL DEFAULT 0,
                present INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS jmap_email (
                placement_key INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                email_id TEXT NOT NULL,
                blob_id TEXT NOT NULL,
                thread_id TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                message_id TEXT REFERENCES messages(id) ON DELETE SET NULL,
                scan_id TEXT,
                UNIQUE(account_id, email_id)
            );
            CREATE INDEX IF NOT EXISTS jmap_email_message ON jmap_email(message_id);

            CREATE TABLE IF NOT EXISTS carddav_accounts (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, base_url TEXT NOT NULL,
                username TEXT NOT NULL, credential_ref TEXT NOT NULL,
                last_error TEXT, last_sync INTEGER, created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS carddav_books (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL REFERENCES carddav_accounts(id) ON DELETE CASCADE,
                url TEXT NOT NULL, name TEXT NOT NULL,
                mode TEXT NOT NULL DEFAULT 'review' CHECK(mode IN ('review','directory','automatic')),
                token TEXT, revision INTEGER NOT NULL DEFAULT 0, last_sync INTEGER,
                UNIQUE(account_id, url)
            );
            CREATE TABLE IF NOT EXISTS carddav_cards (
                id TEXT PRIMARY KEY,
                book_id TEXT NOT NULL REFERENCES carddav_books(id) ON DELETE CASCADE,
                url TEXT NOT NULL, etag TEXT NOT NULL, raw TEXT NOT NULL, name TEXT NOT NULL,
                UNIQUE(book_id, url)
            );
            CREATE TABLE IF NOT EXISTS carddav_emails (
                card_id TEXT NOT NULL REFERENCES carddav_cards(id) ON DELETE CASCADE,
                address TEXT NOT NULL COLLATE BINARY,
                PRIMARY KEY(card_id, address)
            );
            CREATE INDEX IF NOT EXISTS carddav_address ON carddav_emails(address);
            CREATE TABLE IF NOT EXISTS carddav_ignored (
                address TEXT PRIMARY KEY COLLATE BINARY
            );

            CREATE TABLE IF NOT EXISTS calendar_accounts (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                base_url TEXT NOT NULL,
                username TEXT NOT NULL,
                credential_ref TEXT NOT NULL,
                principal_url TEXT,
                home_url TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS calendar_collections (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL REFERENCES calendar_accounts(id) ON DELETE CASCADE,
                remote_url TEXT NOT NULL,
                display_name TEXT NOT NULL,
                description TEXT,
                color TEXT,
                supports_events INTEGER NOT NULL,
                writable INTEGER NOT NULL,
                sync_token TEXT,
                ctag TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                UNIQUE(account_id, remote_url)
            );

            CREATE TABLE IF NOT EXISTS calendar_events (
                id TEXT PRIMARY KEY,
                calendar_id TEXT NOT NULL REFERENCES calendar_collections(id) ON DELETE CASCADE,
                remote_href TEXT NOT NULL,
                etag TEXT,
                uid TEXT NOT NULL,
                recurrence_id TEXT,
                summary TEXT,
                description TEXT,
                location TEXT,
                starts_at_json TEXT,
                ends_at_json TEXT,
                organizer TEXT,
                attendees_json TEXT NOT NULL DEFAULT '[]',
                status TEXT,
                raw_icalendar TEXT NOT NULL,
                source_message_id TEXT REFERENCES messages(id) ON DELETE SET NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                UNIQUE(calendar_id, remote_href)
            );

            CREATE TABLE IF NOT EXISTS account_storage_quotas (
                account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                max_bytes INTEGER NOT NULL CHECK(max_bytes >= 0),
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS account_storage_usage (
                account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes >= 0)
            );

            CREATE TABLE IF NOT EXISTS account_storage_reservations (
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                reserved_bytes INTEGER NOT NULL CHECK(reserved_bytes >= 0),
                updated_at INTEGER NOT NULL,
                PRIMARY KEY(account_id, message_id)
            );

            CREATE TABLE IF NOT EXISTS account_identities (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                revision INTEGER NOT NULL DEFAULT 1 CHECK(revision > 0),
                email_address TEXT NOT NULL COLLATE BINARY,
                display_name TEXT,
                reply_to TEXT,
                openpgp_fingerprint TEXT REFERENCES openpgp_certificates(fingerprint)
                    ON DELETE SET NULL,
                is_default INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                UNIQUE(account_id, email_address)
            );

            CREATE TABLE IF NOT EXISTS account_body_policies (
                account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                policy_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS folders (
                id TEXT PRIMARY KEY,
                account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                remote_name TEXT,
                uid_validity INTEGER,
                uid_next INTEGER,
                created_at INTEGER NOT NULL,
                UNIQUE(account_id, remote_name)
            );

            CREATE TABLE IF NOT EXISTS folder_shortcuts (
                digit INTEGER PRIMARY KEY CHECK(digit IN (0, 5, 6, 7, 8, 9)),
                folder_id TEXT NOT NULL UNIQUE REFERENCES folders(id) ON DELETE CASCADE,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS threads (
                id TEXT PRIMARY KEY,
                subject TEXT,
                normalized_subject TEXT,
                sender_trust TEXT NOT NULL,
                openpgp_encryption_required INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS thread_work_state (
                thread_id TEXT PRIMARY KEY REFERENCES threads(id) ON DELETE CASCADE,
                status TEXT NOT NULL DEFAULT 'active'
                    CHECK(status IN ('active', 'waiting', 'snoozed', 'done')),
                snoozed_until INTEGER,
                actionable_once INTEGER NOT NULL DEFAULT 0,
                route_override TEXT CHECK(route_override IN ('action', 'fyi')),
                route_override_source TEXT
                    CHECK(route_override_source IN ('manual', 'similarity_rule')),
                route_override_rule_id TEXT,
                updated_at INTEGER NOT NULL,
                CHECK(status = 'snoozed' OR snoozed_until IS NULL)
            );

            CREATE TABLE IF NOT EXISTS thread_wait_rules (
                thread_id TEXT PRIMARY KEY REFERENCES threads(id) ON DELETE CASCADE,
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                on_reply INTEGER NOT NULL,
                until_at INTEGER,
                pin_on_return INTEGER NOT NULL,
                keep_visible INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                CHECK(on_reply = 1 OR until_at IS NOT NULL),
                CHECK(keep_visible = 0 OR pin_on_return = 1)
            );
            CREATE INDEX IF NOT EXISTS thread_wait_rules_due
                ON thread_wait_rules(until_at, thread_id);

            CREATE TABLE IF NOT EXISTS thread_inbox_pins (
                thread_id TEXT PRIMARY KEY REFERENCES threads(id) ON DELETE CASCADE,
                message_id TEXT NOT NULL UNIQUE REFERENCES messages(id) ON DELETE CASCADE,
                pinned_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mail_tasks (
                id TEXT PRIMARY KEY,
                message_id TEXT NOT NULL UNIQUE REFERENCES messages(id) ON DELETE CASCADE,
                thread_id TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open'
                    CHECK(status IN ('open', 'done')),
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                completed_at INTEGER,
                CHECK(status = 'done' OR completed_at IS NULL)
            );

            CREATE TABLE IF NOT EXISTS thread_participants (
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                thread_id TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
                address TEXT NOT NULL COLLATE BINARY,
                PRIMARY KEY(message_id, address)
            );

            CREATE TABLE IF NOT EXISTS messages (
                id TEXT PRIMARY KEY,
                blob_hash TEXT NOT NULL,
                rfc_message_id TEXT,
                thread_message_id TEXT,
                thread_id TEXT REFERENCES threads(id),
                parent_message_id TEXT REFERENCES messages(id) ON DELETE SET NULL,
                threading_source TEXT,
                sender_trust TEXT,
                normalized_subject TEXT,
                in_reply_to_json TEXT NOT NULL DEFAULT '[]',
                references_json TEXT NOT NULL DEFAULT '[]',
                subject TEXT,
                from_address TEXT,
                from_identity TEXT,
                from_name TEXT,
                to_addresses TEXT NOT NULL,
                cc_addresses TEXT NOT NULL,
                bcc_addresses TEXT NOT NULL,
                sender_addresses TEXT NOT NULL DEFAULT '[]',
                reply_to_addresses TEXT NOT NULL DEFAULT '[]',
                delivered_to_addresses TEXT NOT NULL,
                list_id TEXT,
                body_text TEXT NOT NULL,
                body_html TEXT,
                preview TEXT NOT NULL,
                sent_at INTEGER,
                received_at INTEGER NOT NULL,
                size_bytes INTEGER NOT NULL,
                has_attachment INTEGER NOT NULL,
                attachment_names TEXT NOT NULL,
                is_read INTEGER NOT NULL,
                is_starred INTEGER NOT NULL,
                snoozed_until INTEGER,
                muted INTEGER NOT NULL DEFAULT 0,
                priority TEXT NOT NULL DEFAULT 'normal'
                    CHECK(priority IN ('low', 'normal', 'high')),
                user_classification TEXT,
                spam_since INTEGER,
                content_state TEXT NOT NULL,
                search_metadata TEXT NOT NULL,
                dkim_json TEXT NOT NULL,
                delivery_auth_json TEXT NOT NULL,
                mime_state TEXT NOT NULL DEFAULT 'complete',
                mime_detail TEXT,
                content_availability TEXT NOT NULL DEFAULT 'complete',
                downloaded_bytes INTEGER NOT NULL DEFAULT 0,
                download_error TEXT,
                download_updated_at INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS message_body_pins (
                message_id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
                pinned_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS message_instances (
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                folder_id TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
                uid_validity INTEGER NOT NULL,
                imap_uid INTEGER NOT NULL,
                mod_sequence INTEGER,
                flags_json TEXT NOT NULL,
                server_object_id TEXT,
                PRIMARY KEY(folder_id, uid_validity, imap_uid)
            );

            CREATE TABLE IF NOT EXISTS provider_spam_evidence (
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                folder_id TEXT NOT NULL,
                uid_validity INTEGER NOT NULL,
                imap_uid INTEGER NOT NULL,
                source TEXT NOT NULL CHECK(source IN (
                    'imap_junk_mailbox',
                    'jmap_junk_mailbox',
                    'imap_junk_keyword',
                    'imap_not_junk_keyword'
                )),
                verdict TEXT NOT NULL CHECK(verdict IN ('spam', 'not_spam')),
                observed_at INTEGER NOT NULL,
                PRIMARY KEY(folder_id, uid_validity, imap_uid, source),
                FOREIGN KEY(folder_id, uid_validity, imap_uid)
                    REFERENCES message_instances(folder_id, uid_validity, imap_uid)
                    ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS spam_model_meta (
                singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                seed_corpus_hash TEXT NOT NULL,
                seed_spam_messages INTEGER NOT NULL,
                seed_ham_messages INTEGER NOT NULL,
                user_spam_messages INTEGER NOT NULL,
                user_ham_messages INTEGER NOT NULL,
                model_version INTEGER NOT NULL CHECK(model_version > 0),
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS spam_token_counts (
                token TEXT PRIMARY KEY,
                seed_spam_documents INTEGER NOT NULL CHECK(seed_spam_documents >= 0),
                seed_ham_documents INTEGER NOT NULL CHECK(seed_ham_documents >= 0),
                user_spam_documents INTEGER NOT NULL CHECK(user_spam_documents >= 0),
                user_ham_documents INTEGER NOT NULL CHECK(user_ham_documents >= 0)
            );

            CREATE TABLE IF NOT EXISTS spam_user_training (
                message_id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
                classification TEXT NOT NULL CHECK(classification IN ('spam', 'not_spam')),
                tokens_json TEXT NOT NULL,
                trained_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS local_spam_assessments (
                message_id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
                verdict TEXT NOT NULL CHECK(verdict IN ('spam', 'not_spam', 'uncertain')),
                score REAL NOT NULL CHECK(score >= 0.0 AND score <= 1.0),
                model_version INTEGER NOT NULL,
                evidence_json TEXT NOT NULL,
                evaluated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS local_spam_domain_priors (
                message_id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
                receiving_account_id TEXT,
                evidence_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS local_spam_prior_receiving_account
                ON local_spam_domain_priors(receiving_account_id)
                WHERE receiving_account_id IS NOT NULL;

            CREATE TABLE IF NOT EXISTS spam_classification_queue (
                message_id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
                reason TEXT NOT NULL,
                queued_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS local_folder_memberships (
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                folder_id TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
                created_at INTEGER NOT NULL,
                PRIMARY KEY(message_id, folder_id)
            );

            CREATE TABLE IF NOT EXISTS user_tags (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                name TEXT NOT NULL COLLATE NOCASE,
                imap_keyword TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                UNIQUE(account_id, name),
                UNIQUE(account_id, imap_keyword)
            );

            CREATE TABLE IF NOT EXISTS message_user_tags (
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                tag_id TEXT NOT NULL REFERENCES user_tags(id) ON DELETE CASCADE,
                created_at INTEGER NOT NULL,
                PRIMARY KEY(message_id, tag_id)
            );

            CREATE TABLE IF NOT EXISTS client_preferences (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS onboarding_account_state (
                account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                completed_at INTEGER,
                skipped INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS imap_import_pending (
                message_id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS imap_import_pending_account
                ON imap_import_pending(account_id);

            CREATE TABLE IF NOT EXISTS dkim_verified_bodies (
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                blob_hash TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                PRIMARY KEY (message_id, blob_hash)
            );

            CREATE TABLE IF NOT EXISTS attachments (
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                ordinal INTEGER NOT NULL,
                part_id INTEGER NOT NULL DEFAULT 0,
                name TEXT,
                declared_media_type TEXT,
                detected_media_type TEXT,
                decoded_size INTEGER NOT NULL,
                inline INTEGER NOT NULL,
                content_id TEXT,
                blob_hash TEXT,
                decode_state TEXT NOT NULL DEFAULT 'complete',
                decode_problems_json TEXT NOT NULL DEFAULT '[]',
                PRIMARY KEY(message_id, ordinal)
            );

            CREATE TABLE IF NOT EXISTS mime_parts (
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                part_id INTEGER NOT NULL,
                parent_part_id INTEGER,
                child_ids_json TEXT NOT NULL,
                kind TEXT NOT NULL,
                role TEXT NOT NULL,
                declared_media_type TEXT,
                name TEXT,
                content_id TEXT,
                content_location TEXT,
                inline INTEGER NOT NULL,
                attachment INTEGER NOT NULL,
                decoded_size INTEGER NOT NULL,
                decode_state TEXT NOT NULL,
                parse_flags_json TEXT NOT NULL,
                decode_problems_json TEXT NOT NULL,
                in_plain_body INTEGER NOT NULL,
                in_html_body INTEGER NOT NULL,
                PRIMARY KEY(message_id, part_id)
            );

            CREATE TABLE IF NOT EXISTS mime_part_blobs (
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                part_id INTEGER NOT NULL,
                blob_hash TEXT NOT NULL,
                decoded_size INTEGER NOT NULL,
                PRIMARY KEY(message_id, part_id),
                FOREIGN KEY(message_id, part_id)
                    REFERENCES mime_parts(message_id, part_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS message_links (
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                ordinal INTEGER NOT NULL,
                destination TEXT NOT NULL,
                scheme TEXT NOT NULL,
                host TEXT,
                registrable_domain TEXT,
                source TEXT NOT NULL,
                PRIMARY KEY(message_id, ordinal)
            );

            CREATE TABLE IF NOT EXISTS contacts (
                id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                provenance_json TEXT NOT NULL DEFAULT '{"kind":"manual","source_label":null,"imported_at":null}',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS carddav_automatic (
                address TEXT PRIMARY KEY COLLATE BINARY,
                contact_id TEXT NOT NULL UNIQUE REFERENCES contacts(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS contact_addresses (
                contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
                address TEXT PRIMARY KEY COLLATE BINARY,
                accepted_name TEXT
            );

            CREATE TABLE IF NOT EXISTS contact_address_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
                address TEXT NOT NULL COLLATE BINARY,
                accepted_name TEXT,
                kind TEXT NOT NULL CHECK(kind IN (
                    'added', 'removed', 'accepted_name_changed', 'merged'
                )),
                occurred_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS contact_relationships (
                contact_id TEXT PRIMARY KEY REFERENCES contacts(id) ON DELETE CASCADE,
                kind TEXT NOT NULL DEFAULT 'person'
                    CHECK(kind IN ('person', 'organization', 'merchant', 'newsletter', 'automated_service', 'other')),
                warm_route TEXT NOT NULL DEFAULT 'action'
                    CHECK(warm_route IN ('action', 'fyi')),
                may_create_obligations INTEGER NOT NULL DEFAULT 1,
                notify INTEGER NOT NULL DEFAULT 1,
                remote_content TEXT NOT NULL DEFAULT 'ask'
                    CHECK(remote_content IN ('ask', 'allow', 'block')),
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS message_remote_image_overrides (
                message_id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS remote_image_prompt_dismissals (
                contact_id TEXT PRIMARY KEY REFERENCES contacts(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS meta_contacts (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                kind TEXT NOT NULL CHECK(kind IN ('contact_group', 'mailing_list')),
                list_id TEXT COLLATE NOCASE,
                warm_route TEXT NOT NULL DEFAULT 'fyi'
                    CHECK(warm_route IN ('action', 'fyi')),
                show_in_main INTEGER NOT NULL DEFAULT 0,
                remote_folder_id TEXT REFERENCES folders(id) ON DELETE SET NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                UNIQUE(list_id),
                CHECK((kind = 'contact_group' AND list_id IS NULL)
                    OR (kind = 'mailing_list' AND list_id IS NOT NULL))
            );

            CREATE TABLE IF NOT EXISTS meta_contact_members (
                meta_contact_id TEXT NOT NULL REFERENCES meta_contacts(id) ON DELETE CASCADE,
                contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
                added_at INTEGER NOT NULL,
                PRIMARY KEY(meta_contact_id, contact_id)
            );

            -- This projection makes the one-server-folder-per-contact rule a
            -- database invariant while still allowing unrestricted overlap
            -- among purely virtual contact groups.
            CREATE TABLE IF NOT EXISTS meta_contact_remote_members (
                meta_contact_id TEXT NOT NULL REFERENCES meta_contacts(id) ON DELETE CASCADE,
                contact_id TEXT PRIMARY KEY REFERENCES contacts(id) ON DELETE CASCADE,
                FOREIGN KEY(meta_contact_id, contact_id)
                    REFERENCES meta_contact_members(meta_contact_id, contact_id)
                    ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS mailing_list_suggestion_decisions (
                list_id TEXT PRIMARY KEY COLLATE NOCASE,
                decision TEXT NOT NULL CHECK(decision IN ('accepted', 'dismissed')),
                decided_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS onboarding_contact_decisions (
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                address TEXT NOT NULL COLLATE BINARY,
                decision TEXT NOT NULL CHECK(decision IN ('accepted', 'dismissed')),
                decided_at INTEGER NOT NULL,
                PRIMARY KEY(account_id, address)
            );

            CREATE TABLE IF NOT EXISTS workflow_similarity_rules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                sender_address TEXT NOT NULL COLLATE BINARY,
                seed_message_id TEXT REFERENCES messages(id) ON DELETE SET NULL,
                route TEXT NOT NULL CHECK(route IN ('action', 'fyi')),
                profile_subject TEXT,
                profile_body_text TEXT NOT NULL,
                cutoff_millis INTEGER NOT NULL
                    CHECK(cutoff_millis BETWEEN 100 AND 1000),
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS openpgp_settings (
                singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                encrypted_search_policy TEXT NOT NULL DEFAULT 'unset'
                    CHECK(encrypted_search_policy IN ('unset', 'enabled', 'disabled')),
                updated_at INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO openpgp_settings(singleton, updated_at)
                VALUES (1, 0);

            CREATE TABLE IF NOT EXISTS openpgp_certificates (
                fingerprint TEXT PRIMARY KEY,
                certificate_bytes BLOB NOT NULL,
                user_ids_json TEXT NOT NULL,
                signing_capable INTEGER NOT NULL,
                encryption_capable INTEGER NOT NULL,
                revoked INTEGER NOT NULL,
                revocation_observed_at INTEGER,
                revocation_observations_json TEXT NOT NULL DEFAULT '{}',
                key_created_at INTEGER NOT NULL,
                key_expires_at INTEGER,
                source TEXT NOT NULL,
                imported_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS openpgp_certificate_bindings (
                address TEXT NOT NULL COLLATE BINARY,
                fingerprint TEXT NOT NULL REFERENCES openpgp_certificates(fingerprint)
                    ON DELETE CASCADE,
                state TEXT NOT NULL CHECK(state IN ('candidate', 'accepted', 'retired', 'rejected')),
                source TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY(address, fingerprint)
            );

            CREATE TABLE IF NOT EXISTS openpgp_verification_keys (
                certificate_fingerprint TEXT NOT NULL
                    REFERENCES openpgp_certificates(fingerprint) ON DELETE CASCADE,
                key_fingerprint TEXT NOT NULL,
                legacy_key_id TEXT NOT NULL,
                PRIMARY KEY(certificate_fingerprint, key_fingerprint)
            );

            CREATE TABLE IF NOT EXISTS openpgp_secret_key_providers (
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                fingerprint TEXT NOT NULL REFERENCES openpgp_certificates(fingerprint)
                    ON DELETE CASCADE,
                kind TEXT NOT NULL CHECK(kind IN ('software', 'gnu_pg', 'yubi_key')),
                credential_ref TEXT,
                gnu_pg_home TEXT,
                card_serial TEXT,
                is_default INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                PRIMARY KEY(account_id, fingerprint)
            );

            CREATE TABLE IF NOT EXISTS openpgp_message_evidence (
                message_id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
                evidence_json TEXT NOT NULL,
                evaluated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS openpgp_decrypted_messages (
                message_id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
                decrypted_blob_hash TEXT NOT NULL,
                decrypted_size_bytes INTEGER NOT NULL,
                body_text TEXT NOT NULL,
                subject TEXT,
                from_address TEXT,
                to_addresses_json TEXT NOT NULL,
                cc_addresses_json TEXT NOT NULL,
                attachments_json TEXT NOT NULL,
                attachment_names TEXT NOT NULL,
                has_attachment INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS openpgp_draft_security (
                draft_id TEXT PRIMARY KEY REFERENCES drafts(id) ON DELETE CASCADE,
                requested_mode TEXT NOT NULL CHECK(requested_mode IN (
                    'automatic', 'sign_only', 'encrypt_and_sign', 'plaintext'
                )),
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS changes (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                occurred_at INTEGER NOT NULL,
                kind TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS search_index_meta (
                singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                generation TEXT NOT NULL
            );
            INSERT OR IGNORE INTO search_index_meta(singleton, generation)
                VALUES (1, lower(hex(randomblob(16))));

            CREATE TABLE IF NOT EXISTS search_index_queue (
                message_id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
                revision INTEGER NOT NULL CHECK(revision > 0)
            );

            CREATE TABLE IF NOT EXISTS search_index_delete_queue (
                message_id TEXT PRIMARY KEY
            );

            CREATE TABLE IF NOT EXISTS imap_account_state (
                account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                capabilities_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'idle',
                last_attempt_at INTEGER,
                last_success_at INTEGER,
                next_retry_at INTEGER,
                failure_count INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                hydration_completed_messages INTEGER NOT NULL DEFAULT 0,
                hydration_total_messages INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS imap_mailbox_state (
                folder_id TEXT PRIMARY KEY REFERENCES folders(id) ON DELETE CASCADE,
                delimiter TEXT,
                attributes_json TEXT NOT NULL DEFAULT '[]',
                permanent_flags_json TEXT NOT NULL DEFAULT '[]',
                custom_keywords_supported INTEGER,
                subscribed INTEGER,
                selectable INTEGER NOT NULL DEFAULT 1,
                remote_present INTEGER NOT NULL DEFAULT 1,
                highest_modseq INTEGER,
                exists_count INTEGER,
                sync_status TEXT NOT NULL DEFAULT 'not_started',
                completeness TEXT NOT NULL DEFAULT 'not_started',
                last_attempt_at INTEGER,
                last_success_at INTEGER,
                last_error TEXT
            );

            CREATE TABLE IF NOT EXISTS imap_mutations (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                message_id TEXT NOT NULL,
                source_folder_id TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
                source_uid_validity INTEGER NOT NULL,
                source_uid INTEGER NOT NULL,
                source_modseq INTEGER,
                source_flags_json TEXT NOT NULL,
                operation_json TEXT NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                completed_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS imap_mutation_conflicts (
                id TEXT PRIMARY KEY,
                mutation_id TEXT NOT NULL REFERENCES imap_mutations(id) ON DELETE CASCADE,
                kind TEXT NOT NULL,
                expected_json TEXT NOT NULL,
                observed_json TEXT NOT NULL,
                detail TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                resolved_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS portable_keyword_projection (
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                folder_id TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
                uid_validity INTEGER NOT NULL,
                imap_uid INTEGER NOT NULL,
                desired_keywords_json TEXT NOT NULL,
                mutation_id TEXT REFERENCES imap_mutations(id) ON DELETE SET NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY(folder_id, uid_validity, imap_uid)
            );

            CREATE TABLE IF NOT EXISTS smtp_accounts (
                account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                settings_json TEXT NOT NULL,
                credential_ref TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS drafts (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                identity_id TEXT REFERENCES account_identities(id) ON DELETE SET NULL,
                revision INTEGER NOT NULL CHECK(revision > 0),
                status TEXT NOT NULL,
                thread_id TEXT NOT NULL,
                parent_message_id TEXT REFERENCES messages(id) ON DELETE SET NULL,
                to_addresses TEXT NOT NULL,
                cc_addresses TEXT NOT NULL,
                bcc_addresses TEXT NOT NULL,
                subject TEXT NOT NULL,
                body_text TEXT NOT NULL,
                body_html TEXT,
                in_reply_to TEXT,
                references_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS draft_attachments (
                id TEXT PRIMARY KEY,
                draft_id TEXT NOT NULL REFERENCES drafts(id) ON DELETE CASCADE,
                ordinal INTEGER NOT NULL,
                name TEXT NOT NULL,
                media_type TEXT NOT NULL,
                disposition TEXT NOT NULL,
                content_id TEXT,
                blob_hash TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                UNIQUE(draft_id, ordinal)
            );

            CREATE TABLE IF NOT EXISTS submissions (
                id TEXT PRIMARY KEY,
                draft_id TEXT NOT NULL UNIQUE REFERENCES drafts(id) ON DELETE CASCADE,
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                rfc_message_id TEXT NOT NULL UNIQUE,
                envelope_from TEXT NOT NULL,
                recipients_json TEXT NOT NULL,
                raw_blob_hash TEXT NOT NULL,
                raw_size_bytes INTEGER NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at INTEGER,
                last_error TEXT,
                smtp_response TEXT,
                sent_message_id TEXT REFERENCES messages(id) ON DELETE SET NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                completed_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS sent_reconciliation (
                rfc_message_id TEXT PRIMARY KEY,
                blob_hash TEXT NOT NULL,
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                submission_id TEXT NOT NULL UNIQUE REFERENCES submissions(id) ON DELETE CASCADE,
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                reconciled_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS filter_rules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                revision INTEGER NOT NULL CHECK(revision > 0),
                priority INTEGER NOT NULL,
                enabled INTEGER NOT NULL,
                conditions_json TEXT NOT NULL,
                actions_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                deleted_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS filter_rule_applications (
                rule_id TEXT NOT NULL REFERENCES filter_rules(id) ON DELETE CASCADE,
                rule_revision INTEGER NOT NULL,
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                actions_json TEXT NOT NULL,
                prior_state_json TEXT NOT NULL DEFAULT '{"local_folder_ids":[],"remote_mutation_ids":[]}',
                applied_at INTEGER NOT NULL,
                undone_at INTEGER,
                PRIMARY KEY(rule_id, rule_revision, message_id)
            );

            CREATE TABLE IF NOT EXISTS filter_rule_evaluations (
                rule_id TEXT NOT NULL REFERENCES filter_rules(id) ON DELETE CASCADE,
                rule_revision INTEGER NOT NULL,
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                status TEXT NOT NULL,
                evidence_revision TEXT NOT NULL,
                trace_json TEXT NOT NULL,
                evaluated_at INTEGER NOT NULL,
                PRIMARY KEY(rule_id, message_id)
            );

            CREATE TABLE IF NOT EXISTS saved_searches (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                query TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS filter_rule_versions (
                rule_id TEXT NOT NULL REFERENCES filter_rules(id) ON DELETE CASCADE,
                revision INTEGER NOT NULL,
                name TEXT NOT NULL,
                conditions_json TEXT NOT NULL,
                actions_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY(rule_id, revision)
            );

            CREATE TABLE IF NOT EXISTS meta_contact_projection_rules (
                meta_contact_id TEXT NOT NULL REFERENCES meta_contacts(id) ON DELETE CASCADE,
                rule_id TEXT NOT NULL UNIQUE REFERENCES filter_rules(id) ON DELETE CASCADE,
                PRIMARY KEY(meta_contact_id, rule_id)
            );

            CREATE TABLE IF NOT EXISTS heuristics (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                version INTEGER NOT NULL CHECK(version > 0),
                source TEXT NOT NULL,
                source_kind TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                compiled_json TEXT NOT NULL,
                required_features_json TEXT NOT NULL,
                maximum_steps INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                deleted_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS heuristic_findings (
                id TEXT PRIMARY KEY,
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                heuristic_id TEXT NOT NULL REFERENCES heuristics(id) ON DELETE CASCADE,
                heuristic_version INTEGER NOT NULL,
                code TEXT NOT NULL,
                presentation TEXT NOT NULL,
                severity TEXT NOT NULL,
                target_kind TEXT NOT NULL,
                target_id TEXT,
                text TEXT,
                evidence_json TEXT NOT NULL,
                source_kind TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS heuristic_versions (
                heuristic_id TEXT NOT NULL REFERENCES heuristics(id) ON DELETE CASCADE,
                version INTEGER NOT NULL,
                source TEXT NOT NULL,
                source_kind TEXT NOT NULL,
                compiled_json TEXT NOT NULL,
                required_features_json TEXT NOT NULL,
                maximum_steps INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY(heuristic_id, version)
            );

            CREATE TABLE IF NOT EXISTS heuristic_finding_responses (
                finding_id TEXT PRIMARY KEY REFERENCES heuristic_findings(id) ON DELETE CASCADE,
                dismissed_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS heuristic_evaluations (
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                heuristic_id TEXT NOT NULL REFERENCES heuristics(id) ON DELETE CASCADE,
                heuristic_version INTEGER NOT NULL,
                status TEXT NOT NULL,
                detail TEXT,
                evidence_revision TEXT NOT NULL DEFAULT '',
                compiler_version INTEGER NOT NULL DEFAULT 1,
                trace_json TEXT NOT NULL DEFAULT '[]',
                evaluated_at INTEGER NOT NULL,
                PRIMARY KEY(message_id, heuristic_id)
            );

            CREATE INDEX IF NOT EXISTS messages_received
                ON messages(received_at DESC, id DESC);
            CREATE INDEX IF NOT EXISTS messages_sender
                ON messages(from_address COLLATE NOCASE);
            CREATE INDEX IF NOT EXISTS instances_message
                ON message_instances(message_id);
            CREATE INDEX IF NOT EXISTS instances_account_folder
                ON message_instances(account_id, folder_id, message_id);
            CREATE INDEX IF NOT EXISTS provider_spam_evidence_message
                ON provider_spam_evidence(message_id, verdict, source);
            CREATE INDEX IF NOT EXISTS local_spam_assessments_verdict
                ON local_spam_assessments(verdict, message_id);
            CREATE INDEX IF NOT EXISTS spam_classification_queue_order
                ON spam_classification_queue(queued_at, message_id);
            CREATE INDEX IF NOT EXISTS local_memberships_folder
                ON local_folder_memberships(folder_id, message_id);
            CREATE INDEX IF NOT EXISTS message_links_message
                ON message_links(message_id, ordinal);
            CREATE INDEX IF NOT EXISTS mime_parts_message
                ON mime_parts(message_id, part_id);
            CREATE INDEX IF NOT EXISTS changes_sequence
                ON changes(sequence);
            CREATE INDEX IF NOT EXISTS filter_rules_execution
                ON filter_rules(enabled, priority, id);
            CREATE INDEX IF NOT EXISTS saved_searches_name
                ON saved_searches(name COLLATE NOCASE, id);
            CREATE INDEX IF NOT EXISTS heuristic_findings_message
                ON heuristic_findings(message_id, presentation, severity, id);
            CREATE INDEX IF NOT EXISTS heuristics_execution
                ON heuristics(enabled, id);
            CREATE INDEX IF NOT EXISTS imap_mutations_due
                ON imap_mutations(account_id, status, created_at, id);
            CREATE INDEX IF NOT EXISTS imap_mutation_conflicts_active
                ON imap_mutation_conflicts(mutation_id, resolved_at, created_at);
            CREATE INDEX IF NOT EXISTS portable_keyword_projection_folder
                ON portable_keyword_projection(folder_id, updated_at, message_id);
            CREATE INDEX IF NOT EXISTS message_user_tags_tag
                ON message_user_tags(tag_id, message_id);
            CREATE TRIGGER IF NOT EXISTS portable_keyword_projection_instance_delete
            AFTER DELETE ON message_instances
            BEGIN
                DELETE FROM portable_keyword_projection
                WHERE folder_id = OLD.folder_id
                  AND uid_validity = OLD.uid_validity
                  AND imap_uid = OLD.imap_uid;
            END;
            CREATE INDEX IF NOT EXISTS submissions_due
                ON submissions(status, next_attempt_at, created_at, id);
            CREATE INDEX IF NOT EXISTS calendar_collections_account
                ON calendar_collections(account_id, display_name, id);
            CREATE INDEX IF NOT EXISTS calendar_events_calendar
                ON calendar_events(calendar_id, updated_at, id);
            CREATE INDEX IF NOT EXISTS calendar_events_uid
                ON calendar_events(calendar_id, uid, recurrence_id);
            CREATE INDEX IF NOT EXISTS thread_work_state_queue
                ON thread_work_state(status, snoozed_until, updated_at, thread_id);
            CREATE INDEX IF NOT EXISTS mail_tasks_queue
                ON mail_tasks(status, updated_at DESC, id);
            CREATE INDEX IF NOT EXISTS contact_relationships_route
                ON contact_relationships(warm_route, may_create_obligations, contact_id);
            CREATE INDEX IF NOT EXISTS meta_contacts_kind_route
                ON meta_contacts(kind, warm_route, show_in_main, id);
            CREATE INDEX IF NOT EXISTS meta_contact_members_contact
                ON meta_contact_members(contact_id, meta_contact_id);
            CREATE INDEX IF NOT EXISTS meta_contact_projection_rules_meta
                ON meta_contact_projection_rules(meta_contact_id, rule_id);
            CREATE INDEX IF NOT EXISTS onboarding_contact_decisions_account
                ON onboarding_contact_decisions(account_id, decision, address);
            CREATE INDEX IF NOT EXISTS workflow_similarity_rules_sender
                ON workflow_similarity_rules(sender_address, enabled, id);

            -- A remote mailbox may disappear through IMAP deletion or account
            -- removal. The SET NULL foreign-key action must also retire the
            -- generated move rules and release unique projection ownership.
            CREATE TRIGGER IF NOT EXISTS meta_contact_projection_folder_removed
            AFTER UPDATE OF remote_folder_id ON meta_contacts
            WHEN OLD.remote_folder_id IS NOT NULL AND NEW.remote_folder_id IS NULL
            BEGIN
                DELETE FROM filter_rules
                WHERE id IN (
                    SELECT rule_id FROM meta_contact_projection_rules
                    WHERE meta_contact_id = NEW.id
                );
                DELETE FROM meta_contact_remote_members
                WHERE meta_contact_id = NEW.id;
            END;
            "#,
        )
        .await?;

    let mut rows = connection
        .query("SELECT version FROM schema_meta LIMIT 1", ())
        .await?;
    let mut version = rows
        .next()
        .await?
        .ok_or_else(|| crate::BackendError::InvalidInput("missing schema version".into()))?
        .get::<i64>(0)?;
    drop(rows);
    if version == 1 {
        connection
            .execute("DROP INDEX IF EXISTS messages_fts", ())
            .await?;
        let mut rows = connection.query("PRAGMA table_info(messages)", ()).await?;
        let mut has_search_metadata = false;
        while let Some(row) = rows.next().await? {
            has_search_metadata |= row.get::<String>(1)? == "search_metadata";
        }
        drop(rows);
        if !has_search_metadata {
            connection
                .execute(
                    "ALTER TABLE messages ADD COLUMN search_metadata TEXT NOT NULL DEFAULT '{}'",
                    (),
                )
                .await?;
        }
        connection
            .execute(
                r#"UPDATE messages SET search_metadata = '{"received_at":' || received_at || '}'"#,
                (),
            )
            .await?;
        // Update the version last. Every preceding step is idempotent, so
        // an interrupted migration resumes safely on the next open.
        connection
            .execute("UPDATE schema_meta SET version = 2", ())
            .await?;
        version = 2;
    }
    if version == 2 {
        connection
            .execute_batch(
                r#"
                DROP INDEX IF EXISTS messages_fts;
                INSERT OR IGNORE INTO search_index_queue(message_id, revision)
                    SELECT id, 1 FROM messages;
                UPDATE schema_meta SET version = 3;
                "#,
            )
            .await?;
        version = 3;
    }
    if version == 3 {
        connection
            .execute("UPDATE schema_meta SET version = 4", ())
            .await?;
        version = 4;
    }
    if version == 4 {
        let mut rows = connection.query("PRAGMA table_info(messages)", ()).await?;
        let mut has_dkim_json = false;
        while let Some(row) = rows.next().await? {
            has_dkim_json |= row.get::<String>(1)? == "dkim_json";
        }
        drop(rows);
        if !has_dkim_json {
            connection
                .execute(
                    r#"ALTER TABLE messages ADD COLUMN dkim_json TEXT NOT NULL DEFAULT '{"status":"not_evaluated","signatures":[],"evaluated_at":0,"detail":"DKIM was not evaluated before this schema version"}'"#,
                    (),
                )
                .await?;
        }
        connection
            .execute("UPDATE schema_meta SET version = 5", ())
            .await?;
        version = 5;
    }
    if version == 5 {
        // Version-six tables are created idempotently by the common schema
        // batch above. Update the version last so an interrupted open simply
        // retries their creation.
        connection
            .execute("UPDATE schema_meta SET version = 6", ())
            .await?;
        version = 6;
    }
    if version == 6 {
        // Version-seven tables and indexes are created idempotently by the
        // common schema batch above.
        connection
            .execute("UPDATE schema_meta SET version = 7", ())
            .await?;
        version = 7;
    }
    if version == 7 {
        // A version-eight upgrade can be interrupted between ALTER TABLE
        // statements. Probe each column so reopening resumes safely.
        let mut rows = connection.query("PRAGMA table_info(messages)", ()).await?;
        let mut columns = HashSet::new();
        while let Some(row) = rows.next().await? {
            columns.insert(row.get::<String>(1)?);
        }
        drop(rows);
        for (name, definition) in [
            ("thread_id", "TEXT REFERENCES threads(id)"),
            ("thread_message_id", "TEXT"),
            (
                "parent_message_id",
                "TEXT REFERENCES messages(id) ON DELETE SET NULL",
            ),
            ("threading_source", "TEXT"),
            ("sender_trust", "TEXT"),
            ("normalized_subject", "TEXT"),
            ("in_reply_to_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("references_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("reply_to_addresses", "TEXT NOT NULL DEFAULT '[]'"),
        ] {
            if !columns.contains(name) {
                connection
                    .execute(
                        &format!("ALTER TABLE messages ADD COLUMN {name} {definition}"),
                        (),
                    )
                    .await?;
            }
        }
        connection
            .execute("UPDATE schema_meta SET version = 8", ())
            .await?;
        version = 8;
    }
    if version == 8 {
        let mut rows = connection.query("PRAGMA table_info(messages)", ()).await?;
        let mut message_columns = HashSet::new();
        while let Some(row) = rows.next().await? {
            message_columns.insert(row.get::<String>(1)?);
        }
        drop(rows);
        for (name, definition) in [
            ("mime_state", "TEXT NOT NULL DEFAULT 'complete'"),
            ("mime_detail", "TEXT"),
        ] {
            if !message_columns.contains(name) {
                connection
                    .execute(
                        &format!("ALTER TABLE messages ADD COLUMN {name} {definition}"),
                        (),
                    )
                    .await?;
            }
        }
        let mut rows = connection
            .query("PRAGMA table_info(attachments)", ())
            .await?;
        let mut attachment_columns = HashSet::new();
        while let Some(row) = rows.next().await? {
            attachment_columns.insert(row.get::<String>(1)?);
        }
        drop(rows);
        for (name, definition) in [
            ("part_id", "INTEGER NOT NULL DEFAULT 0"),
            ("detected_media_type", "TEXT"),
            ("blob_hash", "TEXT"),
            ("decode_state", "TEXT NOT NULL DEFAULT 'complete'"),
            ("decode_problems_json", "TEXT NOT NULL DEFAULT '[]'"),
        ] {
            if !attachment_columns.contains(name) {
                connection
                    .execute(
                        &format!("ALTER TABLE attachments ADD COLUMN {name} {definition}"),
                        (),
                    )
                    .await?;
            }
        }
        connection
            .execute("UPDATE schema_meta SET version = 9", ())
            .await?;
        version = 9;
    }
    if version == 9 {
        // Existing messages were ingested from complete RFC 5322 payloads.
        // Probe every column so an interrupted migration resumes safely.
        let mut rows = connection.query("PRAGMA table_info(messages)", ()).await?;
        let mut columns = HashSet::new();
        while let Some(row) = rows.next().await? {
            columns.insert(row.get::<String>(1)?);
        }
        drop(rows);
        for (name, definition) in [
            ("content_availability", "TEXT NOT NULL DEFAULT 'complete'"),
            ("downloaded_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("download_error", "TEXT"),
            ("download_updated_at", "INTEGER NOT NULL DEFAULT 0"),
        ] {
            if !columns.contains(name) {
                connection
                    .execute(
                        &format!("ALTER TABLE messages ADD COLUMN {name} {definition}"),
                        (),
                    )
                    .await?;
            }
        }
        connection
            .execute(
                "UPDATE messages SET downloaded_bytes = size_bytes, download_updated_at = created_at WHERE content_availability = 'complete' AND downloaded_bytes = 0",
                (),
            )
            .await?;
        connection
            .execute("UPDATE schema_meta SET version = 10", ())
            .await?;
        version = 10;
    }
    if version == 10 {
        // Preserve standardized provider observations which were already
        // present as IMAP mailbox attributes and per-message keywords.
        connection
            .execute_batch(
                r#"
                INSERT OR IGNORE INTO provider_spam_evidence (
                    message_id, account_id, folder_id, uid_validity, imap_uid,
                    source, verdict, observed_at
                )
                SELECT mi.message_id, mi.account_id, mi.folder_id,
                    mi.uid_validity, mi.imap_uid,
                    'imap_junk_mailbox', 'spam', unixepoch()
                FROM message_instances mi
                JOIN imap_mailbox_state mailbox ON mailbox.folder_id = mi.folder_id
                JOIN json_each(mailbox.attributes_json) attribute
                WHERE attribute.value = '\Junk' COLLATE NOCASE;

                INSERT OR IGNORE INTO provider_spam_evidence (
                    message_id, account_id, folder_id, uid_validity, imap_uid,
                    source, verdict, observed_at
                )
                SELECT mi.message_id, mi.account_id, mi.folder_id,
                    mi.uid_validity, mi.imap_uid,
                    'imap_junk_keyword', 'spam', unixepoch()
                FROM message_instances mi
                JOIN json_each(mi.flags_json) flag
                WHERE flag.value = '$Junk' COLLATE NOCASE;

                INSERT OR IGNORE INTO provider_spam_evidence (
                    message_id, account_id, folder_id, uid_validity, imap_uid,
                    source, verdict, observed_at
                )
                SELECT mi.message_id, mi.account_id, mi.folder_id,
                    mi.uid_validity, mi.imap_uid,
                    'imap_not_junk_keyword', 'not_spam', unixepoch()
                FROM message_instances mi
                JOIN json_each(mi.flags_json) flag
                WHERE flag.value = '$NotJunk' COLLATE NOCASE;

                INSERT INTO search_index_queue(message_id, revision)
                    SELECT DISTINCT message_id, 1 FROM provider_spam_evidence
                    WHERE true
                    ON CONFLICT(message_id) DO UPDATE
                    SET revision = search_index_queue.revision + 1;
                UPDATE schema_meta SET version = 11;
                "#,
            )
            .await?;
        version = 11;
    }
    if version == 11 {
        // Version-twelve classifier tables and indexes are created
        // idempotently by the common schema batch. The bundled seed corpus is
        // installed by the classifier after structural migration completes.
        connection
            .execute("UPDATE schema_meta SET version = 12", ())
            .await?;
        version = 12;
    }
    if version == 12 {
        // Sender is distinct from From under RFC 5322 and is required for
        // provenance-preserving reply/identity evidence. Existing rows are
        // backfilled from immutable raw headers after the blob store opens.
        let mut rows = connection.query("PRAGMA table_info(messages)", ()).await?;
        let mut columns = HashSet::new();
        while let Some(row) = rows.next().await? {
            columns.insert(row.get::<String>(1)?);
        }
        drop(rows);
        if !columns.contains("sender_addresses") {
            connection
                .execute("ALTER TABLE messages ADD COLUMN sender_addresses TEXT", ())
                .await?;
        }
        connection
            .execute("UPDATE schema_meta SET version = 13", ())
            .await?;
        version = 13;
    }
    if version == 13 {
        // Version fourteen separates trusted delivery-time observations from
        // attacker-supplied Authentication-Results copies. Existing messages
        // are reparsed from immutable raw bytes after the blob store opens.
        let mut rows = connection.query("PRAGMA table_info(accounts)", ()).await?;
        let mut account_columns = HashSet::new();
        while let Some(row) = rows.next().await? {
            account_columns.insert(row.get::<String>(1)?);
        }
        drop(rows);
        if !account_columns.contains("trusted_authserv_ids_json") {
            connection
                .execute(
                    "ALTER TABLE accounts ADD COLUMN trusted_authserv_ids_json TEXT NOT NULL DEFAULT '[]'",
                    (),
                )
                .await?;
        }
        let mut rows = connection.query("PRAGMA table_info(messages)", ()).await?;
        let mut message_columns = HashSet::new();
        while let Some(row) = rows.next().await? {
            message_columns.insert(row.get::<String>(1)?);
        }
        drop(rows);
        if !message_columns.contains("delivery_auth_json") {
            connection
                .execute(
                    "ALTER TABLE messages ADD COLUMN delivery_auth_json TEXT",
                    (),
                )
                .await?;
        }
        connection
            .execute("UPDATE schema_meta SET version = 14", ())
            .await?;
        version = 14;
    }
    if version == 14 {
        // Version fifteen completes durable organization state. Every step is
        // independently probed so interrupted upgrades resume safely.
        let mut rows = connection.query("PRAGMA table_info(messages)", ()).await?;
        let mut message_columns = HashSet::new();
        while let Some(row) = rows.next().await? {
            message_columns.insert(row.get::<String>(1)?);
        }
        drop(rows);
        if !message_columns.contains("snoozed_until") {
            connection
                .execute("ALTER TABLE messages ADD COLUMN snoozed_until INTEGER", ())
                .await?;
        }
        if !message_columns.contains("muted") {
            connection
                .execute(
                    "ALTER TABLE messages ADD COLUMN muted INTEGER NOT NULL DEFAULT 0",
                    (),
                )
                .await?;
        }
        if !message_columns.contains("priority") {
            connection
                .execute(
                    "ALTER TABLE messages ADD COLUMN priority TEXT NOT NULL DEFAULT 'normal'",
                    (),
                )
                .await?;
        }

        let mut rows = connection.query("PRAGMA table_info(contacts)", ()).await?;
        let mut contact_columns = HashSet::new();
        while let Some(row) = rows.next().await? {
            contact_columns.insert(row.get::<String>(1)?);
        }
        drop(rows);
        if !contact_columns.contains("provenance_json") {
            connection
                .execute(
                    r#"ALTER TABLE contacts ADD COLUMN provenance_json TEXT NOT NULL DEFAULT '{"kind":"manual","source_label":null,"imported_at":null}'"#,
                    (),
                )
                .await?;
        }
        if !contact_columns.contains("updated_at") {
            connection
                .execute("ALTER TABLE contacts ADD COLUMN updated_at INTEGER", ())
                .await?;
            connection
                .execute("UPDATE contacts SET updated_at = created_at", ())
                .await?;
        }

        let mut rows = connection
            .query("PRAGMA table_info(filter_rule_applications)", ())
            .await?;
        let mut application_columns = HashSet::new();
        while let Some(row) = rows.next().await? {
            application_columns.insert(row.get::<String>(1)?);
        }
        drop(rows);
        if !application_columns.contains("prior_state_json") {
            connection
                .execute(
                    r#"ALTER TABLE filter_rule_applications ADD COLUMN prior_state_json TEXT NOT NULL DEFAULT '{"local_folder_ids":[],"remote_mutation_ids":[]}'"#,
                    (),
                )
                .await?;
        }
        if !application_columns.contains("undone_at") {
            connection
                .execute(
                    "ALTER TABLE filter_rule_applications ADD COLUMN undone_at INTEGER",
                    (),
                )
                .await?;
        }
        connection
            .execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS saved_searches (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    query TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS saved_searches_name
                    ON saved_searches(name COLLATE NOCASE, id);
                UPDATE schema_meta SET version = 15;
                "#,
            )
            .await?;
        version = 15;
    }
    if version == 15 {
        connection
            .execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS credential_cleanup_queue (
                    reference TEXT PRIMARY KEY,
                    queued_at INTEGER NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT
                );
                UPDATE schema_meta SET version = 16;
                "#,
            )
            .await?;
        version = 16;
    }
    if version == 16 {
        connection
            .execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS account_storage_quotas (
                    account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                    max_bytes INTEGER NOT NULL CHECK(max_bytes >= 0),
                    updated_at INTEGER NOT NULL
                );
                UPDATE schema_meta SET version = 17;
                "#,
            )
            .await?;
        version = 17;
    }
    if version == 17 {
        let mut rows = connection.query("PRAGMA table_info(threads)", ()).await?;
        let mut has_openpgp_requirement = false;
        while let Some(row) = rows.next().await? {
            has_openpgp_requirement |= row.get::<String>(1)? == "openpgp_encryption_required";
        }
        drop(rows);
        if !has_openpgp_requirement {
            connection
                .execute(
                    "ALTER TABLE threads ADD COLUMN openpgp_encryption_required INTEGER NOT NULL DEFAULT 0",
                    (),
                )
                .await?;
        }
        connection
            .execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS openpgp_settings (
                    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                    encrypted_search_policy TEXT NOT NULL DEFAULT 'unset'
                        CHECK(encrypted_search_policy IN ('unset', 'enabled', 'disabled')),
                    updated_at INTEGER NOT NULL
                );
                INSERT OR IGNORE INTO openpgp_settings(singleton, updated_at) VALUES (1, 0);
                CREATE TABLE IF NOT EXISTS openpgp_certificates (
                    fingerprint TEXT PRIMARY KEY,
                    certificate_bytes BLOB NOT NULL,
                    user_ids_json TEXT NOT NULL,
                    signing_capable INTEGER NOT NULL,
                    encryption_capable INTEGER NOT NULL,
                    revoked INTEGER NOT NULL,
                    revocation_observed_at INTEGER,
                    revocation_observations_json TEXT NOT NULL DEFAULT '{}',
                    key_created_at INTEGER NOT NULL,
                    key_expires_at INTEGER,
                    source TEXT NOT NULL,
                    imported_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS openpgp_certificate_bindings (
                    address TEXT NOT NULL COLLATE BINARY,
                    fingerprint TEXT NOT NULL REFERENCES openpgp_certificates(fingerprint) ON DELETE CASCADE,
                    state TEXT NOT NULL CHECK(state IN ('candidate', 'accepted', 'retired', 'rejected')),
                    source TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY(address, fingerprint)
                );
                CREATE TABLE IF NOT EXISTS openpgp_secret_key_providers (
                    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                    fingerprint TEXT NOT NULL REFERENCES openpgp_certificates(fingerprint) ON DELETE CASCADE,
                    kind TEXT NOT NULL CHECK(kind IN ('software', 'gnu_pg', 'yubi_key')),
                    credential_ref TEXT,
                    gnu_pg_home TEXT,
                    card_serial TEXT,
                    is_default INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY(account_id, fingerprint)
                );
                CREATE TABLE IF NOT EXISTS openpgp_message_evidence (
                    message_id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
                    evidence_json TEXT NOT NULL,
                    evaluated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS openpgp_decrypted_messages (
                    message_id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
                    decrypted_blob_hash TEXT NOT NULL,
                    decrypted_size_bytes INTEGER NOT NULL,
                    body_text TEXT NOT NULL,
                    subject TEXT,
                    from_address TEXT,
                    to_addresses_json TEXT NOT NULL,
                    cc_addresses_json TEXT NOT NULL,
                    attachments_json TEXT NOT NULL,
                    attachment_names TEXT NOT NULL,
                    has_attachment INTEGER NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS openpgp_draft_security (
                    draft_id TEXT PRIMARY KEY REFERENCES drafts(id) ON DELETE CASCADE,
                    requested_mode TEXT NOT NULL CHECK(requested_mode IN ('automatic', 'sign_only', 'encrypt_and_sign', 'plaintext')),
                    updated_at INTEGER NOT NULL
                );
                UPDATE schema_meta SET version = 18;
                "#,
            )
            .await?;
        version = 18;
    }
    if version == 18 {
        let mut rows = connection.query("PRAGMA table_info(drafts)", ()).await?;
        let mut has_identity_id = false;
        while let Some(row) = rows.next().await? {
            has_identity_id |= row.get::<String>(1)? == "identity_id";
        }
        drop(rows);
        if !has_identity_id {
            connection
                .execute(
                    "ALTER TABLE drafts ADD COLUMN identity_id TEXT REFERENCES account_identities(id) ON DELETE SET NULL",
                    (),
                )
                .await?;
        }
        backfill_account_identities(connection).await?;
        connection
            .execute(
                "UPDATE drafts SET identity_id = (SELECT ai.id FROM account_identities ai WHERE ai.account_id = drafts.account_id ORDER BY ai.is_default DESC, ai.created_at, ai.id LIMIT 1) WHERE identity_id IS NULL",
                (),
            )
            .await?;
        connection
            .execute("UPDATE schema_meta SET version = 19", ())
            .await?;
        version = 19;
    }
    if version == 19 {
        let mut rows = connection
            .query("PRAGMA table_info(heuristic_evaluations)", ())
            .await?;
        let mut columns = HashSet::new();
        while let Some(row) = rows.next().await? {
            columns.insert(row.get::<String>(1)?);
        }
        drop(rows);
        if !columns.contains("evidence_revision") {
            connection
                .execute(
                    "ALTER TABLE heuristic_evaluations ADD COLUMN evidence_revision TEXT NOT NULL DEFAULT ''",
                    (),
                )
                .await?;
        }
        if !columns.contains("compiler_version") {
            connection
                .execute(
                    "ALTER TABLE heuristic_evaluations ADD COLUMN compiler_version INTEGER NOT NULL DEFAULT 1",
                    (),
                )
                .await?;
        }
        if !columns.contains("trace_json") {
            connection
                .execute(
                    "ALTER TABLE heuristic_evaluations ADD COLUMN trace_json TEXT NOT NULL DEFAULT '[]'",
                    (),
                )
                .await?;
        }
        connection
            .execute("UPDATE schema_meta SET version = 20", ())
            .await?;
        version = 20;
    }
    if version == 20 {
        // Version twenty-one calendar tables are created idempotently by the
        // common schema batch above.
        connection
            .execute("UPDATE schema_meta SET version = 21", ())
            .await?;
        version = 21;
    }
    if version == 21 {
        // Version twenty-two adds independent conversation work state,
        // relationship policy and first-account contact onboarding. Tables and
        // indexes are created idempotently by the common schema batch above.
        connection
            .execute_batch(
                r#"
                INSERT OR IGNORE INTO contact_relationships(
                    contact_id, kind, warm_route, may_create_obligations,
                    notify, remote_content, updated_at
                )
                SELECT id, 'person', 'action', 1, 1, 'ask',
                    CASE WHEN updated_at > 0 THEN updated_at ELSE created_at END
                FROM contacts;
                UPDATE schema_meta SET version = 22;
                "#,
            )
            .await?;
        version = 22;
    }
    if version == 22 {
        let mut rows = connection
            .query("PRAGMA table_info(thread_work_state)", ())
            .await?;
        let mut columns = HashSet::new();
        while let Some(row) = rows.next().await? {
            columns.insert(row.get::<String>(1)?);
        }
        drop(rows);
        if !columns.contains("route_override") {
            connection
                .execute(
                    "ALTER TABLE thread_work_state ADD COLUMN route_override TEXT",
                    (),
                )
                .await?;
        }
        if !columns.contains("route_override_source") {
            connection
                .execute(
                    "ALTER TABLE thread_work_state ADD COLUMN route_override_source TEXT",
                    (),
                )
                .await?;
        }
        if !columns.contains("route_override_rule_id") {
            connection
                .execute(
                    "ALTER TABLE thread_work_state ADD COLUMN route_override_rule_id TEXT",
                    (),
                )
                .await?;
        }
        connection
            .execute_batch(
                r#"
                UPDATE thread_work_state
                SET route_override = 'action', route_override_source = 'manual'
                WHERE actionable_once = 1 AND route_override IS NULL;
                UPDATE schema_meta SET version = 23;
                "#,
            )
            .await?;
        version = 23;
    }
    if version == 23 {
        let mut rows = connection
            .query("PRAGMA table_info(imap_account_state)", ())
            .await?;
        let mut columns = HashSet::new();
        while let Some(row) = rows.next().await? {
            columns.insert(row.get::<String>(1)?);
        }
        drop(rows);
        if !columns.contains("hydration_completed_messages") {
            connection
                .execute(
                    "ALTER TABLE imap_account_state ADD COLUMN hydration_completed_messages INTEGER NOT NULL DEFAULT 0",
                    (),
                )
                .await?;
        }
        if !columns.contains("hydration_total_messages") {
            connection
                .execute(
                    "ALTER TABLE imap_account_state ADD COLUMN hydration_total_messages INTEGER NOT NULL DEFAULT 0",
                    (),
                )
                .await?;
        }
        connection
            .execute("UPDATE schema_meta SET version = 24", ())
            .await?;
        version = 24;
    }
    if version == 24 {
        // Account usage used to be recomputed by scanning every message for
        // every download chunk. Materialize the current totals once; triggers
        // installed below keep this ledger exact after the migration.
        connection
            .execute_batch(
                r#"
                INSERT OR REPLACE INTO account_storage_usage(account_id, used_bytes)
                SELECT a.id, COALESCE(t.used_bytes, 0)
                FROM accounts a
                LEFT JOIN (
                    SELECT instances.account_id,
                        SUM(m.downloaded_bytes) AS used_bytes
                    FROM (
                        SELECT DISTINCT account_id, message_id
                        FROM message_instances
                    ) instances
                    JOIN messages m ON m.id = instances.message_id
                    GROUP BY instances.account_id
                ) t ON t.account_id = a.id;
                UPDATE schema_meta SET version = 25;
                "#,
            )
            .await?;
        version = 25;
    }
    if version == 25 {
        connection
            .execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS folder_shortcuts (
                    digit INTEGER PRIMARY KEY CHECK(digit IN (0, 5, 6, 7, 8, 9)),
                    folder_id TEXT NOT NULL UNIQUE REFERENCES folders(id) ON DELETE CASCADE,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                UPDATE schema_meta SET version = 26;
                "#,
            )
            .await?;
        version = 26;
    }
    if version == 26 {
        let mut rows = connection
            .query("PRAGMA table_info(imap_mailbox_state)", ())
            .await?;
        let mut mailbox_columns = HashSet::new();
        while let Some(row) = rows.next().await? {
            mailbox_columns.insert(row.get::<String>(1)?);
        }
        drop(rows);
        if !mailbox_columns.contains("permanent_flags_json") {
            connection
                .execute(
                    "ALTER TABLE imap_mailbox_state ADD COLUMN permanent_flags_json TEXT NOT NULL DEFAULT '[]'",
                    (),
                )
                .await?;
        }
        if !mailbox_columns.contains("custom_keywords_supported") {
            connection
                .execute(
                    "ALTER TABLE imap_mailbox_state ADD COLUMN custom_keywords_supported INTEGER",
                    (),
                )
                .await?;
        }
        connection
            .execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS portable_keyword_projection (
                    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                    folder_id TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
                    uid_validity INTEGER NOT NULL,
                    imap_uid INTEGER NOT NULL,
                    desired_keywords_json TEXT NOT NULL,
                    mutation_id TEXT REFERENCES imap_mutations(id) ON DELETE SET NULL,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY(folder_id, uid_validity, imap_uid)
                );
                UPDATE schema_meta SET version = 27;
                "#,
            )
            .await?;
        version = 27;
    }
    if version == 27 {
        connection
            .execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS user_tags (
                    id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                    name TEXT NOT NULL COLLATE NOCASE,
                    imap_keyword TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    UNIQUE(account_id, name),
                    UNIQUE(account_id, imap_keyword)
                );
                CREATE TABLE IF NOT EXISTS message_user_tags (
                    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                    tag_id TEXT NOT NULL REFERENCES user_tags(id) ON DELETE CASCADE,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY(message_id, tag_id)
                );
                CREATE TABLE IF NOT EXISTS contact_address_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
                    address TEXT NOT NULL COLLATE NOCASE,
                    accepted_name TEXT,
                    kind TEXT NOT NULL CHECK(kind IN (
                        'added', 'removed', 'accepted_name_changed', 'merged'
                    )),
                    occurred_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS client_preferences (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS onboarding_account_state (
                    account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                    completed_at INTEGER,
                    skipped INTEGER NOT NULL DEFAULT 0
                );
                "#,
            )
            .await?;
        let mut rows = connection
            .query("PRAGMA table_info(imap_mailbox_state)", ())
            .await?;
        let mut has_subscribed = false;
        while let Some(row) = rows.next().await? {
            has_subscribed |= row.get::<String>(1)? == "subscribed";
        }
        drop(rows);
        if !has_subscribed {
            connection
                .execute(
                    "ALTER TABLE imap_mailbox_state ADD COLUMN subscribed INTEGER",
                    (),
                )
                .await?;
        }
        connection
            .execute("UPDATE schema_meta SET version = 28", ())
            .await?;
        version = 28;
    }
    if version == 28 {
        // The idempotent bootstrap above creates these tables for both new
        // and existing profiles. Advancing the version here records that the
        // meta-contact and explicit mail-task contracts are available.
        connection
            .execute("UPDATE schema_meta SET version = 29", ())
            .await?;
        version = 29;
    }
    if version == 29 {
        connection
            .execute("UPDATE schema_meta SET version = 30", ())
            .await?;
        version = 30;
    }
    if version == 30 {
        connection
            .execute("UPDATE schema_meta SET version = 31", ())
            .await?;
        version = 31;
    }
    if version == 31 {
        let mut columns = connection
            .query("PRAGMA table_info(message_instances)", ())
            .await?;
        let mut has_object_id = false;
        while let Some(row) = columns.next().await? {
            has_object_id |= row.get::<String>(1)? == "server_object_id";
        }
        drop(columns);
        if !has_object_id {
            connection
                .execute(
                    "ALTER TABLE message_instances ADD COLUMN server_object_id TEXT",
                    (),
                )
                .await?;
        }
        connection
            .execute("UPDATE schema_meta SET version = 32", ())
            .await?;
        version = 32;
    }
    if version == 32 {
        let mut columns = connection.query("PRAGMA table_info(messages)", ()).await?;
        let mut has_spam_since = false;
        while let Some(row) = columns.next().await? {
            has_spam_since |= row.get::<String>(1)? == "spam_since";
        }
        drop(columns);
        if !has_spam_since {
            connection
                .execute("ALTER TABLE messages ADD COLUMN spam_since INTEGER", ())
                .await?;
        }
        // Profiles that predate the transition timestamp receive a complete
        // retention period after upgrading. Receipt time is deliberately not
        // used: retention begins when mail enters Spam.
        connection
            .execute(
                &format!(
                    "UPDATE messages AS m SET spam_since = ?1 WHERE spam_since IS NULL AND {}",
                    crate::backend::SPAM_PREDICATE
                ),
                (Utc::now().timestamp(),),
            )
            .await?;
        connection
            .execute("UPDATE schema_meta SET version = 33", ())
            .await?;
        version = 33;
    }
    if version == 33 {
        connection
            .execute(
                "INSERT OR IGNORE INTO maintenance_jobs(name, created_at) VALUES ('repair_imap_folder_copies_v2', ?1)",
                (Utc::now().timestamp(),),
            )
            .await?;
        connection
            .execute("UPDATE schema_meta SET version = 34", ())
            .await?;
        version = 34;
    }
    if version == 34 {
        connection
            .execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS openpgp_verification_keys (
                    certificate_fingerprint TEXT NOT NULL
                        REFERENCES openpgp_certificates(fingerprint) ON DELETE CASCADE,
                    key_fingerprint TEXT NOT NULL,
                    legacy_key_id TEXT NOT NULL,
                    PRIMARY KEY(certificate_fingerprint, key_fingerprint)
                );
                INSERT OR IGNORE INTO maintenance_jobs(name, created_at)
                    VALUES ('backfill_openpgp_verification_keys_v1', unixepoch());
                UPDATE schema_meta SET version = 35;
                "#,
            )
            .await?;
        version = 35;
    }
    if version == 35 {
        let mut rows = connection
            .query("PRAGMA table_info(openpgp_certificates)", ())
            .await?;
        let mut has_observed_at = false;
        let mut has_observations = false;
        while let Some(row) = rows.next().await? {
            let name = row.get::<String>(1)?;
            has_observed_at |= name == "revocation_observed_at";
            has_observations |= name == "revocation_observations_json";
        }
        drop(rows);
        if !has_observed_at {
            connection
                .execute(
                    "ALTER TABLE openpgp_certificates ADD COLUMN revocation_observed_at INTEGER",
                    (),
                )
                .await?;
        }
        if !has_observations {
            connection
                .execute(
                    "ALTER TABLE openpgp_certificates ADD COLUMN revocation_observations_json TEXT NOT NULL DEFAULT '{}'",
                    (),
                )
                .await?;
        }
        connection
            .execute_batch(
                r#"
                UPDATE openpgp_certificates
                    SET revocation_observed_at = updated_at
                    WHERE revoked = 1 AND revocation_observed_at IS NULL;
                UPDATE schema_meta SET version = 36;
                "#,
            )
            .await?;
        version = 36;
    }
    if version == 36 {
        let mut rows = connection.query("PRAGMA table_info(messages)", ()).await?;
        let mut has_from_identity = false;
        while let Some(row) = rows.next().await? {
            has_from_identity |= row.get::<String>(1)? == "from_identity";
        }
        drop(rows);
        if !has_from_identity {
            connection
                .execute("ALTER TABLE messages ADD COLUMN from_identity TEXT", ())
                .await?;
        }
        if table_uses_nocase(connection, "contact_addresses").await? {
            connection
                .execute_batch(
                    r#"
                ALTER TABLE contact_addresses RENAME TO contact_addresses_casefolded;
                CREATE TABLE contact_addresses (
                    contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
                    address TEXT PRIMARY KEY COLLATE BINARY,
                    accepted_name TEXT
                );
                INSERT INTO contact_addresses(contact_id, address, accepted_name)
                    SELECT contact_id, address, accepted_name
                    FROM contact_addresses_casefolded;
                DROP TABLE contact_addresses_casefolded;
                "#,
                )
                .await?;
        }
        if table_uses_nocase(connection, "thread_participants").await? {
            connection
                .execute_batch(
                    r#"
                ALTER TABLE thread_participants RENAME TO thread_participants_casefolded;
                CREATE TABLE thread_participants (
                    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                    thread_id TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
                    address TEXT NOT NULL COLLATE BINARY,
                    PRIMARY KEY(message_id, address)
                );
                INSERT INTO thread_participants(message_id, thread_id, address)
                    SELECT message_id, thread_id, address
                    FROM thread_participants_casefolded;
                DROP TABLE thread_participants_casefolded;
                "#,
                )
                .await?;
        }
        if table_uses_nocase(connection, "onboarding_contact_decisions").await? {
            connection
                .execute_batch(
                    r#"
                    ALTER TABLE onboarding_contact_decisions RENAME TO onboarding_contact_decisions_casefolded;
                    CREATE TABLE onboarding_contact_decisions (
                        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                        address TEXT NOT NULL COLLATE BINARY,
                        decision TEXT NOT NULL CHECK(decision IN ('accepted', 'dismissed')),
                        decided_at INTEGER NOT NULL,
                        PRIMARY KEY(account_id, address)
                    );
                    INSERT INTO onboarding_contact_decisions(account_id, address, decision, decided_at)
                        SELECT account_id, address, decision, decided_at
                        FROM onboarding_contact_decisions_casefolded;
                    DROP TABLE onboarding_contact_decisions_casefolded;
                    "#,
                )
                .await?;
        }
        if table_uses_nocase(connection, "openpgp_certificate_bindings").await? {
            connection
                .execute_batch(
                r#"
                ALTER TABLE openpgp_certificate_bindings
                    RENAME TO openpgp_certificate_bindings_casefolded;
                CREATE TABLE openpgp_certificate_bindings (
                    address TEXT NOT NULL COLLATE BINARY,
                    fingerprint TEXT NOT NULL REFERENCES openpgp_certificates(fingerprint)
                        ON DELETE CASCADE,
                    state TEXT NOT NULL CHECK(state IN ('candidate', 'accepted', 'retired', 'rejected')),
                    source TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY(address, fingerprint)
                );
                INSERT INTO openpgp_certificate_bindings(
                    address, fingerprint, state, source, created_at, updated_at
                )
                    SELECT address, fingerprint, state, source, created_at, updated_at
                    FROM openpgp_certificate_bindings_casefolded;
                DROP TABLE openpgp_certificate_bindings_casefolded;
                "#,
                )
                .await?;
        }
        let mut rows = connection
            .query(
                "SELECT id, from_address FROM messages WHERE from_address IS NOT NULL",
                (),
            )
            .await?;
        let mut identities = Vec::new();
        while let Some(row) = rows.next().await? {
            let id = row.get::<String>(0)?;
            let address = row.get::<String>(1)?;
            let identity = crate::identity::normalize_address(&address).ok();
            identities.push((id, identity));
        }
        drop(rows);
        for (id, identity) in identities {
            connection
                .execute(
                    "UPDATE messages SET from_identity = ?2 WHERE id = ?1",
                    (id, identity),
                )
                .await?;
        }
        connection
            .execute("UPDATE schema_meta SET version = 37", ())
            .await?;
        version = 37;
    }
    if version == 37 {
        // JMAP uses the standard Mailbox/role value `junk` independently of
        // the optional $Junk keyword. Extend the provider-evidence source
        // contract and recover role evidence for already projected mail.
        let migration = format!(
            r#"
                BEGIN IMMEDIATE;
                ALTER TABLE provider_spam_evidence
                    RENAME TO provider_spam_evidence_v37;
                CREATE TABLE provider_spam_evidence (
                    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                    folder_id TEXT NOT NULL,
                    uid_validity INTEGER NOT NULL,
                    imap_uid INTEGER NOT NULL,
                    source TEXT NOT NULL CHECK(source IN (
                        'imap_junk_mailbox',
                        'jmap_junk_mailbox',
                        'imap_junk_keyword',
                        'imap_not_junk_keyword'
                    )),
                    verdict TEXT NOT NULL CHECK(verdict IN ('spam', 'not_spam')),
                    observed_at INTEGER NOT NULL,
                    PRIMARY KEY(folder_id, uid_validity, imap_uid, source),
                    FOREIGN KEY(folder_id, uid_validity, imap_uid)
                        REFERENCES message_instances(folder_id, uid_validity, imap_uid)
                        ON DELETE CASCADE
                );
                INSERT INTO provider_spam_evidence(
                    message_id, account_id, folder_id, uid_validity, imap_uid,
                    source, verdict, observed_at
                )
                    SELECT message_id, account_id, folder_id, uid_validity,
                        imap_uid, source, verdict, observed_at
                    FROM provider_spam_evidence_v37;
                DROP TABLE provider_spam_evidence_v37;
                CREATE INDEX provider_spam_evidence_message
                    ON provider_spam_evidence(message_id, verdict, source);
                INSERT OR IGNORE INTO provider_spam_evidence(
                    message_id, account_id, folder_id, uid_validity, imap_uid,
                    source, verdict, observed_at
                )
                    SELECT mi.message_id, mi.account_id, mi.folder_id,
                        mi.uid_validity, mi.imap_uid,
                        'jmap_junk_mailbox', 'spam', unixepoch()
                    FROM message_instances mi
                    JOIN jmap_mailboxes mailbox ON mailbox.folder_id = mi.folder_id
                    WHERE mailbox.present = 1
                      AND mailbox.role = 'junk' COLLATE NOCASE;
                INSERT INTO search_index_queue(message_id, revision)
                    SELECT DISTINCT message_id, 1 FROM provider_spam_evidence
                    WHERE source = 'jmap_junk_mailbox'
                    ON CONFLICT(message_id) DO UPDATE
                    SET revision = search_index_queue.revision + 1;
                UPDATE messages AS m SET spam_since = CASE
                    WHEN {spam_predicate} THEN COALESCE(spam_since, unixepoch())
                    ELSE NULL
                END
                WHERE m.id IN (
                    SELECT message_id FROM provider_spam_evidence
                    WHERE source = 'jmap_junk_mailbox'
                );
                UPDATE schema_meta SET version = 38;
                COMMIT;
            "#,
            spam_predicate = crate::backend::SPAM_PREDICATE,
        );
        connection.execute_batch(&migration).await?;
        version = 38;
    }
    if version != 38 {
        return Err(crate::BackendError::InvalidInput(format!(
            "unsupported database schema version {version}"
        )));
    }
    connection
        .execute_batch(
            r#"
            CREATE INDEX IF NOT EXISTS messages_from_received
                ON messages(from_address COLLATE NOCASE, received_at DESC, id DESC)
                WHERE from_address IS NOT NULL;
            CREATE INDEX IF NOT EXISTS messages_from_identity_received
                ON messages(from_identity COLLATE BINARY, received_at DESC, id DESC)
                WHERE from_identity IS NOT NULL;
            CREATE INDEX IF NOT EXISTS messages_thread
                ON messages(thread_id, received_at, id);
            CREATE INDEX IF NOT EXISTS messages_thread_message_id
                ON messages(thread_message_id, sender_trust, thread_id);
            CREATE INDEX IF NOT EXISTS threads_subject_fallback
                ON threads(sender_trust, normalized_subject, updated_at DESC);
            CREATE INDEX IF NOT EXISTS thread_participants_address
                ON thread_participants(address, thread_id, message_id);
            CREATE INDEX IF NOT EXISTS thread_participants_thread
                ON thread_participants(thread_id, address);
            CREATE INDEX IF NOT EXISTS messages_content_availability
                ON messages(content_availability);
            CREATE INDEX IF NOT EXISTS messages_spam_since
                ON messages(spam_since, id) WHERE spam_since IS NOT NULL;
            CREATE INDEX IF NOT EXISTS messages_list_id_received
                ON messages(list_id COLLATE NOCASE, received_at DESC, id)
                WHERE list_id IS NOT NULL;
            CREATE INDEX IF NOT EXISTS instances_account_message
                ON message_instances(account_id, message_id);
            CREATE INDEX IF NOT EXISTS instances_message_account_folder
                ON message_instances(message_id, account_id, folder_id);
            CREATE INDEX IF NOT EXISTS instances_server_object
                ON message_instances(account_id, server_object_id, message_id)
                WHERE server_object_id IS NOT NULL;
            CREATE INDEX IF NOT EXISTS instances_message_server_object
                ON message_instances(message_id, server_object_id, account_id, folder_id)
                WHERE server_object_id <> '';
            CREATE INDEX IF NOT EXISTS instances_missing_server_object
                ON message_instances(folder_id, uid_validity, imap_uid)
                WHERE server_object_id IS NULL;
            CREATE INDEX IF NOT EXISTS messages_complete_blob
                ON messages(blob_hash, received_at, id)
                WHERE content_availability = 'complete';
            CREATE INDEX IF NOT EXISTS messages_parent
                ON messages(parent_message_id) WHERE parent_message_id IS NOT NULL;
            CREATE INDEX IF NOT EXISTS imap_mutations_message
                ON imap_mutations(message_id);
            CREATE INDEX IF NOT EXISTS filter_rule_applications_message
                ON filter_rule_applications(message_id);
            CREATE INDEX IF NOT EXISTS calendar_events_source_message
                ON calendar_events(source_message_id) WHERE source_message_id IS NOT NULL;
            CREATE INDEX IF NOT EXISTS account_storage_reservations_message
                ON account_storage_reservations(message_id, account_id);
            CREATE INDEX IF NOT EXISTS openpgp_bindings_address
                ON openpgp_certificate_bindings(address COLLATE BINARY, state, fingerprint);
            CREATE INDEX IF NOT EXISTS openpgp_verification_keys_fingerprint
                ON openpgp_verification_keys(key_fingerprint, certificate_fingerprint);
            CREATE INDEX IF NOT EXISTS openpgp_verification_keys_key_id
                ON openpgp_verification_keys(legacy_key_id, certificate_fingerprint);
            CREATE INDEX IF NOT EXISTS openpgp_providers_account
                ON openpgp_secret_key_providers(account_id, kind, fingerprint);
            CREATE INDEX IF NOT EXISTS account_identities_account
                ON account_identities(account_id, is_default DESC, created_at, id);
            CREATE INDEX IF NOT EXISTS contact_address_history_contact
                ON contact_address_history(contact_id, occurred_at DESC, id DESC);
            CREATE INDEX IF NOT EXISTS filter_rule_evaluations_message
                ON filter_rule_evaluations(message_id, rule_id);
            CREATE UNIQUE INDEX IF NOT EXISTS account_identities_one_default
                ON account_identities(account_id) WHERE is_default = 1;

            CREATE TRIGGER IF NOT EXISTS account_storage_usage_account_insert
            AFTER INSERT ON accounts
            BEGIN
                INSERT OR IGNORE INTO account_storage_usage(account_id, used_bytes)
                VALUES (NEW.id, 0);
            END;

            CREATE TRIGGER IF NOT EXISTS account_storage_usage_instance_insert
            AFTER INSERT ON message_instances
            WHEN (
                SELECT count(*) FROM message_instances
                WHERE account_id = NEW.account_id AND message_id = NEW.message_id
            ) = 1
            BEGIN
                UPDATE account_storage_usage
                SET used_bytes = used_bytes + COALESCE((
                    SELECT downloaded_bytes FROM messages WHERE id = NEW.message_id
                ), 0)
                WHERE account_id = NEW.account_id;
            END;

            CREATE TRIGGER IF NOT EXISTS account_storage_usage_instance_delete
            BEFORE DELETE ON message_instances
            WHEN (
                SELECT count(*) FROM message_instances
                WHERE account_id = OLD.account_id AND message_id = OLD.message_id
            ) = 1
            BEGIN
                UPDATE account_storage_usage
                SET used_bytes = used_bytes - COALESCE((
                    SELECT downloaded_bytes FROM messages WHERE id = OLD.message_id
                ), 0)
                WHERE account_id = OLD.account_id;
            END;

            CREATE TRIGGER IF NOT EXISTS account_storage_usage_instance_update_before
            BEFORE UPDATE OF account_id, message_id ON message_instances
            WHEN (
                SELECT count(*) FROM message_instances
                WHERE account_id = OLD.account_id AND message_id = OLD.message_id
            ) = 1
            BEGIN
                UPDATE account_storage_usage
                SET used_bytes = used_bytes - COALESCE((
                    SELECT downloaded_bytes FROM messages WHERE id = OLD.message_id
                ), 0)
                WHERE account_id = OLD.account_id;
            END;

            CREATE TRIGGER IF NOT EXISTS account_storage_usage_instance_update_after
            AFTER UPDATE OF account_id, message_id ON message_instances
            WHEN (
                SELECT count(*) FROM message_instances
                WHERE account_id = NEW.account_id AND message_id = NEW.message_id
            ) = 1
            BEGIN
                UPDATE account_storage_usage
                SET used_bytes = used_bytes + COALESCE((
                    SELECT downloaded_bytes FROM messages WHERE id = NEW.message_id
                ), 0)
                WHERE account_id = NEW.account_id;
            END;

            CREATE TRIGGER IF NOT EXISTS account_storage_usage_message_update
            AFTER UPDATE OF downloaded_bytes ON messages
            WHEN NEW.downloaded_bytes != OLD.downloaded_bytes
            BEGIN
                UPDATE account_storage_usage
                SET used_bytes = used_bytes + NEW.downloaded_bytes - OLD.downloaded_bytes
                WHERE account_id IN (
                    SELECT DISTINCT account_id FROM message_instances
                    WHERE message_id = NEW.id
                );
            END;

            CREATE TRIGGER IF NOT EXISTS account_storage_usage_message_delete
            BEFORE DELETE ON messages
            BEGIN
                UPDATE account_storage_usage
                SET used_bytes = used_bytes - OLD.downloaded_bytes
                WHERE account_id IN (
                    SELECT DISTINCT account_id FROM message_instances
                    WHERE message_id = OLD.id
                );
            END;
            "#,
        )
        .await?;
    prepare_connection(connection).await?;
    Ok(())
}

async fn table_uses_nocase(connection: &turso::Connection, table: &str) -> Result<bool> {
    let mut rows = connection
        .query(
            "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = ?1",
            (table,),
        )
        .await?;
    Ok(rows
        .next()
        .await?
        .and_then(|row| row.get::<Option<String>>(0).ok().flatten())
        .is_some_and(|sql| sql.to_ascii_lowercase().contains("collate nocase")))
}

/// Create the connection-local scratch tables every backend connection needs.
///
/// Isolated synchronization workers deliberately skip migrations, so they must
/// still be able to stage normalized ingest batches in their own connection's
/// temporary database.
pub(crate) async fn prepare_connection(connection: &turso::Connection) -> Result<()> {
    // Scratch rows never need durability. Keeping them in the connection's
    // temporary database avoids doubling main-database WAL traffic while a
    // normalized batch is copied into the authoritative messages table.
    connection
        .execute_batch(
            r#"
            CREATE TEMP TABLE IF NOT EXISTS ingest_message_stage (
                batch_id TEXT NOT NULL,
                position INTEGER NOT NULL,
                id TEXT NOT NULL,
                blob_hash TEXT NOT NULL,
                rfc_message_id TEXT,
                subject TEXT,
                from_address TEXT,
                from_identity TEXT,
                from_name TEXT,
                to_addresses TEXT NOT NULL,
                cc_addresses TEXT NOT NULL,
                bcc_addresses TEXT NOT NULL,
                sender_addresses TEXT NOT NULL,
                reply_to_addresses TEXT NOT NULL,
                delivered_to_addresses TEXT NOT NULL,
                list_id TEXT,
                body_text TEXT NOT NULL,
                body_html TEXT,
                preview TEXT NOT NULL,
                sent_at INTEGER,
                received_at INTEGER NOT NULL,
                size_bytes INTEGER NOT NULL,
                has_attachment INTEGER NOT NULL,
                attachment_names TEXT NOT NULL,
                is_read INTEGER NOT NULL,
                is_starred INTEGER NOT NULL,
                user_classification TEXT,
                content_state TEXT NOT NULL,
                search_metadata TEXT NOT NULL,
                dkim_json TEXT NOT NULL,
                delivery_auth_json TEXT NOT NULL,
                mime_state TEXT NOT NULL,
                mime_detail TEXT,
                content_availability TEXT NOT NULL,
                downloaded_bytes INTEGER NOT NULL,
                download_error TEXT,
                download_updated_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY(batch_id, position)
            );
            "#,
        )
        .await?;
    Ok(())
}

async fn backfill_account_identities(connection: &turso::Connection) -> Result<()> {
    let mut rows = connection
        .query(
            r#"SELECT a.id, a.name, a.settings_json, s.settings_json,
                (SELECT p.fingerprint FROM openpgp_secret_key_providers p
                 WHERE p.account_id = a.id
                 ORDER BY p.is_default DESC, p.created_at, p.fingerprint LIMIT 1)
            FROM accounts a
            LEFT JOIN smtp_accounts s ON s.account_id = a.id
            WHERE NOT EXISTS (
                SELECT 1 FROM account_identities i WHERE i.account_id = a.id
            )
            ORDER BY a.id"#,
            (),
        )
        .await?;
    let mut identities = Vec::new();
    while let Some(row) = rows.next().await? {
        let account_id = row.get::<String>(0)?;
        let display_name = row.get::<String>(1)?;
        let imap = row
            .get::<Option<String>>(2)?
            .and_then(|value| serde_json::from_str::<crate::ImapSettings>(&value).ok())
            .map(|settings| settings.username);
        let smtp = row
            .get::<Option<String>>(3)?
            .and_then(|value| serde_json::from_str::<crate::SmtpSettings>(&value).ok())
            .map(|settings| settings.username);
        let Some(address) = smtp
            .or(imap)
            .and_then(|value| crate::identity::normalize_address(&value).ok())
        else {
            continue;
        };
        identities.push((
            account_id,
            display_name,
            address,
            row.get::<Option<String>>(4)?,
        ));
    }
    drop(rows);
    let now = chrono::Utc::now().timestamp();
    for (account_id, display_name, address, fingerprint) in identities {
        connection
            .execute(
                r#"INSERT OR IGNORE INTO account_identities(
                    id, account_id, revision, email_address, display_name,
                    reply_to, openpgp_fingerprint, is_default, created_at, updated_at
                ) VALUES (?1, ?2, 1, ?3, ?4, NULL, ?5, 1, ?6, ?6)"#,
                turso::params![
                    uuid::Uuid::new_v4().to_string(),
                    account_id,
                    address,
                    display_name,
                    fingerprint,
                    now,
                ],
            )
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn version_thirty_seven_rebuilds_contact_identity_without_local_part_folding() {
        let profile = tempfile::tempdir().unwrap();
        let backend = crate::Backend::open(crate::BackendConfig::new(profile.path()))
            .await
            .unwrap();
        backend
            .contacts()
            .add(crate::NewContact {
                display_name: "Administrator".into(),
                addresses: vec![crate::ContactAddress {
                    address: "Admin@Case.Test".into(),
                    accepted_name: None,
                }],
            })
            .await
            .unwrap();
        let message_id = backend
            .messages()
            .ingest(crate::IngestMessage {
                raw: b"From: Other <admin@case.test>\r\nSubject: case variant\r\n\r\nbody\r\n"
                    .to_vec(),
                remote: None,
                received_at: Some(1),
                user_classification: Some(crate::UserClassification::NotSpam),
            })
            .await
            .unwrap();
        drop(backend);

        let path = profile.path().join("mail.db");
        let database = turso::Builder::new_local(path.to_str().unwrap())
            .experimental_index_method(true)
            .build()
            .await
            .unwrap();
        let connection = database.connect().unwrap();
        connection
            .execute_batch(
                r#"
                ALTER TABLE contact_addresses RENAME TO contact_addresses_binary;
                CREATE TABLE contact_addresses (
                    contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
                    address TEXT PRIMARY KEY COLLATE NOCASE,
                    accepted_name TEXT
                );
                INSERT INTO contact_addresses(contact_id, address, accepted_name)
                    SELECT contact_id, address, accepted_name FROM contact_addresses_binary;
                DROP TABLE contact_addresses_binary;
                UPDATE messages SET from_identity = NULL;
                UPDATE schema_meta SET version = 36;
                "#,
            )
            .await
            .unwrap();
        drop(connection);
        drop(database);

        let reopened = crate::Backend::open(crate::BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let message = reopened.messages().get(message_id).await.unwrap();
        assert_eq!(message.summary.inbox_class, crate::InboxClass::Cold);
        let connection = reopened.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT from_identity, (SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = 'contact_addresses') FROM messages WHERE id = ?1",
                (message_id.to_string(),),
            )
            .await
            .unwrap();
        let row = rows.next().await.unwrap().unwrap();
        assert_eq!(row.get::<String>(0).unwrap(), "admin@case.test");
        assert!(!row
            .get::<String>(1)
            .unwrap()
            .to_ascii_lowercase()
            .contains("collate nocase"));
    }

    #[tokio::test]
    async fn version_thirty_eight_recovers_existing_jmap_junk_role_evidence() {
        let profile = tempfile::tempdir().unwrap();
        let backend = crate::Backend::open(crate::BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let account = crate::AccountId::new();
        let folder = crate::FolderId::new();
        {
            let connection = backend.inner.connection.lock().await;
            connection
                .execute(
                    "INSERT INTO accounts(id, name, kind, created_at) VALUES (?1, 'JMAP migration', 'jmap', 1)",
                    (account.to_string(),),
                )
                .await
                .unwrap();
            connection
                .execute(
                    "INSERT INTO folders(id, account_id, name, kind, remote_name, created_at) VALUES (?1, ?2, 'Junk', 'remote', 'junk-id', 1)",
                    (folder.to_string(), account.to_string()),
                )
                .await
                .unwrap();
            connection
                .execute(
                    "INSERT INTO jmap_mailboxes(folder_id, role, subscribed, present) VALUES (?1, 'junk', 1, 1)",
                    (folder.to_string(),),
                )
                .await
                .unwrap();
        }
        let message = backend
            .messages()
            .ingest(crate::IngestMessage {
                raw: b"From: Existing <existing@example.test>\r\nSubject: old JMAP junk\r\n\r\nbody\r\n"
                    .to_vec(),
                remote: Some(crate::RemoteMessageIdentity {
                    account_id: account,
                    folder_id: folder,
                    uid_validity: 0,
                    uid: 17,
                    mod_sequence: None,
                    flags: Vec::new(),
                }),
                received_at: Some(1_800_000_000),
                user_classification: None,
            })
            .await
            .unwrap();
        drop(backend);

        let path = profile.path().join("mail.db");
        let database = turso::Builder::new_local(path.to_str().unwrap())
            .experimental_index_method(true)
            .build()
            .await
            .unwrap();
        let connection = database.connect().unwrap();
        connection
            .execute_batch(
                r#"
                DROP INDEX provider_spam_evidence_message;
                ALTER TABLE provider_spam_evidence RENAME TO provider_spam_evidence_v38;
                CREATE TABLE provider_spam_evidence (
                    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                    folder_id TEXT NOT NULL,
                    uid_validity INTEGER NOT NULL,
                    imap_uid INTEGER NOT NULL,
                    source TEXT NOT NULL CHECK(source IN (
                        'imap_junk_mailbox',
                        'imap_junk_keyword',
                        'imap_not_junk_keyword'
                    )),
                    verdict TEXT NOT NULL CHECK(verdict IN ('spam', 'not_spam')),
                    observed_at INTEGER NOT NULL,
                    PRIMARY KEY(folder_id, uid_validity, imap_uid, source),
                    FOREIGN KEY(folder_id, uid_validity, imap_uid)
                        REFERENCES message_instances(folder_id, uid_validity, imap_uid)
                        ON DELETE CASCADE
                );
                INSERT INTO provider_spam_evidence
                    SELECT * FROM provider_spam_evidence_v38
                    WHERE source != 'jmap_junk_mailbox';
                DROP TABLE provider_spam_evidence_v38;
                CREATE INDEX provider_spam_evidence_message
                    ON provider_spam_evidence(message_id, verdict, source);
                UPDATE messages SET spam_since = NULL;
                UPDATE schema_meta SET version = 37;
                "#,
            )
            .await
            .unwrap();
        drop(connection);
        drop(database);

        let reopened = crate::Backend::open(crate::BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let loaded = reopened.messages().get(message).await.unwrap();
        assert_eq!(loaded.summary.inbox_class, crate::InboxClass::Spam);
        assert_eq!(
            loaded.provider_spam.verdict,
            crate::ProviderSpamVerdict::Spam
        );
        assert_eq!(loaded.provider_spam.evidence.len(), 1);
        assert_eq!(
            loaded.provider_spam.evidence[0].source,
            crate::ProviderSpamEvidenceSource::JmapJunkMailbox
        );
        let connection = reopened.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT version, spam_since FROM schema_meta, messages WHERE messages.id = ?1",
                (message.to_string(),),
            )
            .await
            .unwrap();
        let row = rows.next().await.unwrap().unwrap();
        assert_eq!(row.get::<i64>(0).unwrap(), 38);
        assert!(row.get::<Option<i64>>(1).unwrap().is_some());
    }

    #[tokio::test]
    async fn sync_worker_connection_can_stage_ingest_batches() {
        let profile = tempfile::tempdir().unwrap();
        let parent = crate::Backend::open(crate::BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let observed = parent.storage().usage().await.unwrap();
        let worker =
            crate::Backend::open_sync_worker(crate::BackendConfig::new(profile.path()), observed)
                .await
                .unwrap();
        // The worker sandbox has no writable temporary directory, so its
        // scratch database must stay in memory.
        let temp_store = {
            let connection = worker.inner.connection.lock().await;
            let mut rows = connection.query("PRAGMA temp_store", ()).await.unwrap();
            rows.next()
                .await
                .unwrap()
                .map(|row| row.get::<i64>(0))
                .transpose()
                .unwrap()
        };
        assert_eq!(temp_store, Some(2));
        let id = worker
            .messages()
            .ingest(crate::IngestMessage::local(
                b"From: worker@example.test\r\nSubject: staged\r\n\r\nbody\r\n".to_vec(),
            ))
            .await
            .unwrap();
        assert!(worker.messages().get(id).await.is_ok());
    }

    #[tokio::test]
    async fn replaces_version_one_fts_with_native_index_queue() {
        let profile = tempfile::tempdir().unwrap();
        let path = profile.path().join("mail.db");
        let database = turso::Builder::new_local(path.to_str().unwrap())
            .experimental_index_method(true)
            .build()
            .await
            .unwrap();
        let connection = database.connect().unwrap();
        connection
            .execute_batch(
                r#"
                CREATE TABLE schema_meta (version INTEGER NOT NULL);
                INSERT INTO schema_meta VALUES (1);
                CREATE TABLE messages (
                    id TEXT PRIMARY KEY,
                    blob_hash TEXT NOT NULL,
                    rfc_message_id TEXT,
                    subject TEXT,
                    from_address TEXT,
                    from_name TEXT,
                    to_addresses TEXT NOT NULL,
                    cc_addresses TEXT NOT NULL,
                    bcc_addresses TEXT NOT NULL,
                    delivered_to_addresses TEXT NOT NULL,
                    list_id TEXT,
                    body_text TEXT NOT NULL,
                    body_html TEXT,
                    preview TEXT NOT NULL,
                    sent_at INTEGER,
                    received_at INTEGER NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    has_attachment INTEGER NOT NULL,
                    attachment_names TEXT NOT NULL,
                    is_read INTEGER NOT NULL,
                    is_starred INTEGER NOT NULL,
                    user_classification TEXT,
                    content_state TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                INSERT INTO messages VALUES (
                    'message-1', 'blob', NULL, 'migration subject', NULL, NULL,
                    '[]', '[]', '[]', '[]', NULL, 'migration needle', NULL,
                    'migration', NULL, 123, 16, 0, '', 0, 0, NULL, 'safe', 123
                );
                CREATE INDEX messages_fts ON messages USING fts (
                    subject, body_text, from_address, from_name, to_addresses,
                    cc_addresses, bcc_addresses, delivered_to_addresses,
                    list_id, attachment_names
                );
                "#,
            )
            .await
            .unwrap();

        migrate(&connection).await.unwrap();

        let mut rows = connection
            .query(
                "SELECT version, search_metadata FROM schema_meta, messages LIMIT 1",
                (),
            )
            .await
            .unwrap();
        let row = rows.next().await.unwrap().unwrap();
        assert_eq!(row.get::<i64>(0).unwrap(), 38);
        assert_eq!(row.get::<String>(1).unwrap(), r#"{"received_at":123}"#);
        drop(rows);

        let mut rows = connection
            .query(
                "SELECT q.message_id, q.revision, length(meta.generation) FROM search_index_queue q, search_index_meta meta WHERE meta.singleton = 1",
                (),
            )
            .await
            .unwrap();
        let row = rows.next().await.unwrap().unwrap();
        assert_eq!(row.get::<String>(0).unwrap(), "message-1");
        assert_eq!(row.get::<i64>(1).unwrap(), 1);
        assert_eq!(row.get::<i64>(2).unwrap(), 32);
        drop(rows);
        let mut rows = connection
            .query(
                "SELECT count(*) FROM sqlite_schema WHERE name = 'messages_fts'",
                (),
            )
            .await
            .unwrap();
        assert_eq!(
            rows.next().await.unwrap().unwrap().get::<i64>(0).unwrap(),
            0
        );
        drop(rows);

        // Simulate interruption after the column was added but before the
        // schema version advanced. Reopening must resume rather than attempt
        // to add the column twice.
        connection
            .execute_batch("UPDATE schema_meta SET version = 1;")
            .await
            .unwrap();
        migrate(&connection).await.unwrap();
        let mut rows = connection
            .query("SELECT version FROM schema_meta", ())
            .await
            .unwrap();
        assert_eq!(
            rows.next().await.unwrap().unwrap().get::<i64>(0).unwrap(),
            38
        );
        drop(rows);

        // Version eleven recovers standardized evidence that was already
        // represented by the server's mailbox attributes and keywords.
        connection
            .execute_batch(
                r#"
                INSERT INTO accounts(id, name, kind, created_at)
                    VALUES ('account-1', 'Migration account', 'imap', 123);
                INSERT INTO folders(
                    id, account_id, name, kind, remote_name, created_at
                ) VALUES (
                    'folder-1', 'account-1', 'Junk', 'remote', 'Junk', 123
                );
                INSERT INTO imap_mailbox_state(folder_id, attributes_json)
                    VALUES ('folder-1', '["\\Junk"]');
                INSERT INTO message_instances(
                    message_id, account_id, folder_id, uid_validity,
                    imap_uid, flags_json
                ) VALUES (
                    'message-1', 'account-1', 'folder-1', 7, 9,
                    '["$Junk","$NotJunk"]'
                );
                DELETE FROM provider_spam_evidence;
                UPDATE schema_meta SET version = 10;
                "#,
            )
            .await
            .unwrap();
        migrate(&connection).await.unwrap();
        let mut rows = connection
            .query(
                "SELECT source, verdict FROM provider_spam_evidence ORDER BY source",
                (),
            )
            .await
            .unwrap();
        let mut recovered = Vec::new();
        while let Some(row) = rows.next().await.unwrap() {
            recovered.push((row.get::<String>(0).unwrap(), row.get::<String>(1).unwrap()));
        }
        assert_eq!(
            recovered,
            vec![
                ("imap_junk_keyword".into(), "spam".into()),
                ("imap_junk_mailbox".into(), "spam".into()),
                ("imap_not_junk_keyword".into(), "not_spam".into()),
            ]
        );
    }

    #[tokio::test]
    async fn version_eighteen_backfills_identity_and_existing_draft() {
        let profile = tempfile::tempdir().unwrap();
        let path = profile.path().join("mail.db");
        let database = turso::Builder::new_local(path.to_str().unwrap())
            .experimental_index_method(true)
            .build()
            .await
            .unwrap();
        let connection = database.connect().unwrap();
        connection
            .execute_batch(
                r#"
                PRAGMA foreign_keys = ON;
                CREATE TABLE schema_meta (version INTEGER NOT NULL);
                INSERT INTO schema_meta VALUES (18);
                CREATE TABLE accounts (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    credential_ref TEXT,
                    settings_json TEXT,
                    trusted_authserv_ids_json TEXT NOT NULL DEFAULT '[]',
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE smtp_accounts (
                    account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                    settings_json TEXT NOT NULL,
                    credential_ref TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE drafts (
                    id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                    revision INTEGER NOT NULL CHECK(revision > 0),
                    status TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    parent_message_id TEXT,
                    to_addresses TEXT NOT NULL,
                    cc_addresses TEXT NOT NULL,
                    bcc_addresses TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body_text TEXT NOT NULL,
                    body_html TEXT,
                    in_reply_to TEXT,
                    references_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                INSERT INTO accounts(id, name, kind, created_at)
                    VALUES ('account-identity', 'Migration Identity', 'local', 1);
                INSERT INTO smtp_accounts(account_id, settings_json, credential_ref, updated_at)
                    VALUES (
                        'account-identity',
                        '{"host":"smtp.example.test","port":465,"username":"CaseSensitive@Example.Test","security":"implicit_tls","auth":"password"}',
                        'external:migration', 1
                    );
                INSERT INTO drafts(
                    id, account_id, revision, status, thread_id,
                    to_addresses, cc_addresses, bcc_addresses, subject,
                    body_text, references_json, created_at, updated_at
                ) VALUES (
                    'draft-identity', 'account-identity', 1, 'editing',
                    'thread-identity', '[]', '[]', '[]', 'subject', 'body',
                    '[]', 1, 1
                );
                "#,
            )
            .await
            .unwrap();

        migrate(&connection).await.unwrap();
        let mut rows = connection
            .query(
                r#"SELECT schema_meta.version, i.email_address, i.is_default,
                    d.identity_id = i.id
                FROM schema_meta, account_identities i
                JOIN drafts d ON d.account_id = i.account_id
                WHERE i.account_id = 'account-identity'"#,
                (),
            )
            .await
            .unwrap();
        let row = rows.next().await.unwrap().unwrap();
        assert_eq!(row.get::<i64>(0).unwrap(), 38);
        assert_eq!(row.get::<String>(1).unwrap(), "CaseSensitive@example.test");
        assert!(row.get::<bool>(2).unwrap());
        assert!(row.get::<bool>(3).unwrap());
    }

    #[tokio::test]
    async fn version_twenty_two_preserves_actionable_routes_and_adds_similarity_rules() {
        let profile = tempfile::tempdir().unwrap();
        let path = profile.path().join("mail.db");
        let database = turso::Builder::new_local(path.to_str().unwrap())
            .experimental_index_method(true)
            .build()
            .await
            .unwrap();
        let connection = database.connect().unwrap();
        connection
            .execute_batch(
                r#"
                CREATE TABLE schema_meta (version INTEGER NOT NULL);
                INSERT INTO schema_meta VALUES (22);
                CREATE TABLE thread_work_state (
                    thread_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    snoozed_until INTEGER,
                    actionable_once INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                );
                INSERT INTO thread_work_state(
                    thread_id, status, actionable_once, updated_at
                ) VALUES ('thread-old-actionable', 'active', 1, 123);
                "#,
            )
            .await
            .unwrap();

        migrate(&connection).await.unwrap();

        let mut rows = connection
            .query(
                r#"SELECT schema_meta.version, route_override,
                    route_override_source, route_override_rule_id
                FROM schema_meta, thread_work_state
                WHERE thread_id = 'thread-old-actionable'"#,
                (),
            )
            .await
            .unwrap();
        let row = rows.next().await.unwrap().unwrap();
        assert_eq!(row.get::<i64>(0).unwrap(), 38);
        assert_eq!(row.get::<String>(1).unwrap(), "action");
        assert_eq!(row.get::<String>(2).unwrap(), "manual");
        assert_eq!(row.get::<Option<String>>(3).unwrap(), None);
        drop(rows);

        let mut rows = connection
            .query(
                "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'workflow_similarity_rules'",
                (),
            )
            .await
            .unwrap();
        assert_eq!(
            rows.next().await.unwrap().unwrap().get::<i64>(0).unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn version_twenty_three_adds_durable_hydration_progress() {
        let profile = tempfile::tempdir().unwrap();
        let path = profile.path().join("mail.db");
        let database = turso::Builder::new_local(path.to_str().unwrap())
            .experimental_index_method(true)
            .build()
            .await
            .unwrap();
        let connection = database.connect().unwrap();
        connection
            .execute_batch(
                r#"
                CREATE TABLE schema_meta (version INTEGER NOT NULL);
                INSERT INTO schema_meta VALUES (23);
                CREATE TABLE imap_account_state (
                    account_id TEXT PRIMARY KEY,
                    capabilities_json TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'idle',
                    last_attempt_at INTEGER,
                    last_success_at INTEGER,
                    next_retry_at INTEGER,
                    failure_count INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT
                );
                "#,
            )
            .await
            .unwrap();

        migrate(&connection).await.unwrap();
        let mut rows = connection
            .query("SELECT version FROM schema_meta", ())
            .await
            .unwrap();
        assert_eq!(
            rows.next().await.unwrap().unwrap().get::<i64>(0).unwrap(),
            38
        );
        drop(rows);
        let mut rows = connection
            .query("PRAGMA table_info(imap_account_state)", ())
            .await
            .unwrap();
        let mut columns = HashSet::new();
        while let Some(row) = rows.next().await.unwrap() {
            columns.insert(row.get::<String>(1).unwrap());
        }
        assert!(columns.contains("hydration_completed_messages"));
        assert!(columns.contains("hydration_total_messages"));
    }

    #[tokio::test]
    async fn version_twenty_five_adds_durable_folder_shortcuts() {
        let profile = tempfile::tempdir().unwrap();
        let path = profile.path().join("mail.db");
        let database = turso::Builder::new_local(path.to_str().unwrap())
            .experimental_index_method(true)
            .build()
            .await
            .unwrap();
        let connection = database.connect().unwrap();
        connection
            .execute_batch(
                r#"
                PRAGMA foreign_keys = ON;
                CREATE TABLE schema_meta (version INTEGER NOT NULL);
                INSERT INTO schema_meta VALUES (25);
                CREATE TABLE folders (
                    id TEXT PRIMARY KEY,
                    account_id TEXT,
                    name TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    remote_name TEXT,
                    created_at INTEGER NOT NULL
                );
                INSERT INTO folders(id, name, kind, created_at)
                VALUES ('folder-one', 'One', 'local', 1);
                "#,
            )
            .await
            .unwrap();

        migrate(&connection).await.unwrap();
        connection
            .execute(
                "INSERT INTO folder_shortcuts(digit, folder_id, created_at, updated_at) VALUES (5, 'folder-one', 1, 1)",
                (),
            )
            .await
            .unwrap();
        let mut rows = connection
            .query(
                "SELECT schema_meta.version, folder_shortcuts.folder_id FROM schema_meta, folder_shortcuts",
                (),
            )
            .await
            .unwrap();
        let row = rows.next().await.unwrap().unwrap();
        assert_eq!(row.get::<i64>(0).unwrap(), 38);
        assert_eq!(row.get::<String>(1).unwrap(), "folder-one");
    }

    #[tokio::test]
    async fn version_twenty_six_adds_portable_keyword_state() {
        let profile = tempfile::tempdir().unwrap();
        let path = profile.path().join("mail.db");
        let database = turso::Builder::new_local(path.to_str().unwrap())
            .experimental_index_method(true)
            .build()
            .await
            .unwrap();
        let connection = database.connect().unwrap();
        connection
            .execute_batch(
                r#"
                CREATE TABLE schema_meta (version INTEGER NOT NULL);
                INSERT INTO schema_meta VALUES (26);
                CREATE TABLE imap_mailbox_state (
                    folder_id TEXT PRIMARY KEY,
                    delimiter TEXT,
                    attributes_json TEXT NOT NULL DEFAULT '[]',
                    selectable INTEGER NOT NULL DEFAULT 1,
                    remote_present INTEGER NOT NULL DEFAULT 1,
                    highest_modseq INTEGER,
                    exists_count INTEGER,
                    sync_status TEXT NOT NULL DEFAULT 'not_started',
                    completeness TEXT NOT NULL DEFAULT 'not_started',
                    last_attempt_at INTEGER,
                    last_success_at INTEGER,
                    last_error TEXT
                );
                "#,
            )
            .await
            .unwrap();

        migrate(&connection).await.unwrap();
        let mut rows = connection
            .query("PRAGMA table_info(imap_mailbox_state)", ())
            .await
            .unwrap();
        let mut columns = HashSet::new();
        while let Some(row) = rows.next().await.unwrap() {
            columns.insert(row.get::<String>(1).unwrap());
        }
        assert!(columns.contains("permanent_flags_json"));
        assert!(columns.contains("custom_keywords_supported"));
        drop(rows);
        let mut rows = connection
            .query(
                "SELECT schema_meta.version, count(*) FROM schema_meta, sqlite_schema WHERE sqlite_schema.type = 'table' AND sqlite_schema.name = 'portable_keyword_projection'",
                (),
            )
            .await
            .unwrap();
        let row = rows.next().await.unwrap().unwrap();
        assert_eq!(row.get::<i64>(0).unwrap(), 38);
        assert_eq!(row.get::<i64>(1).unwrap(), 1);
    }

    #[tokio::test]
    async fn version_twenty_eight_adds_meta_contacts_and_explicit_mail_tasks() {
        let profile = tempfile::tempdir().unwrap();
        let path = profile.path().join("mail.db");
        let database = turso::Builder::new_local(path.to_str().unwrap())
            .experimental_index_method(true)
            .build()
            .await
            .unwrap();
        let connection = database.connect().unwrap();
        connection
            .execute_batch(
                r#"
                CREATE TABLE schema_meta (version INTEGER NOT NULL);
                INSERT INTO schema_meta VALUES (28);
                "#,
            )
            .await
            .unwrap();

        migrate(&connection).await.unwrap();
        let mut rows = connection
            .query(
                "SELECT name FROM sqlite_schema WHERE type = 'table' AND name IN ('mail_tasks', 'meta_contacts', 'meta_contact_members', 'meta_contact_remote_members', 'mailing_list_suggestion_decisions', 'meta_contact_projection_rules') ORDER BY name",
                (),
            )
            .await
            .unwrap();
        let mut tables = Vec::new();
        while let Some(row) = rows.next().await.unwrap() {
            tables.push(row.get::<String>(0).unwrap());
        }
        assert_eq!(
            tables,
            [
                "mail_tasks",
                "mailing_list_suggestion_decisions",
                "meta_contact_members",
                "meta_contact_projection_rules",
                "meta_contact_remote_members",
                "meta_contacts",
            ]
        );
        drop(rows);
        let mut rows = connection
            .query("SELECT version FROM schema_meta", ())
            .await
            .unwrap();
        assert_eq!(
            rows.next().await.unwrap().unwrap().get::<i64>(0).unwrap(),
            38
        );
    }

    #[tokio::test]
    async fn deleting_a_projected_remote_folder_retires_generated_rules() {
        let profile = tempfile::tempdir().unwrap();
        let backend = crate::Backend::open(crate::BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let account = backend
            .accounts()
            .add(crate::NewAccount {
                name: "Projection cleanup".into(),
                kind: crate::AccountKind::Imap,
                credential_ref: Some("test:projection-cleanup".into()),
                imap: Some(crate::ImapSettings {
                    host: "imap.example.test".into(),
                    port: 993,
                    username: "reader@example.test".into(),
                    security: crate::ImapSecurity::ImplicitTls,
                }),
            })
            .await
            .unwrap();
        backend
            .folders()
            .add(crate::NewFolder {
                account_id: Some(account.id),
                name: "Inbox".into(),
                kind: crate::FolderKind::Remote,
                remote_name: Some("INBOX".into()),
            })
            .await
            .unwrap();
        let destination = backend
            .folders()
            .add(crate::NewFolder {
                account_id: Some(account.id),
                name: "Family".into(),
                kind: crate::FolderKind::Remote,
                remote_name: Some("Family".into()),
            })
            .await
            .unwrap();
        let contact = backend
            .contacts()
            .add(crate::NewContact {
                display_name: "Alice".into(),
                addresses: vec![crate::ContactAddress {
                    address: "alice@example.test".into(),
                    accepted_name: None,
                }],
            })
            .await
            .unwrap();
        backend
            .meta_contacts()
            .add(crate::NewMetaContact {
                name: "Family".into(),
                kind: crate::MetaContactKind::ContactGroup,
                list_id: None,
                warm_route: crate::WarmRoute::Action,
                show_in_main: true,
                remote_folder_id: Some(destination.id),
                member_contact_ids: vec![contact.id],
            })
            .await
            .unwrap();

        let connection = backend.inner.connection.lock().await;
        connection
            .execute(
                "DELETE FROM folders WHERE id = ?1",
                (destination.id.to_string(),),
            )
            .await
            .unwrap();
        let mut rows = connection
            .query(
                "SELECT remote_folder_id, (SELECT count(*) FROM filter_rules), (SELECT count(*) FROM meta_contact_remote_members) FROM meta_contacts LIMIT 1",
                (),
            )
            .await
            .unwrap();
        let row = rows.next().await.unwrap().unwrap();
        assert_eq!(row.get::<Option<String>>(0).unwrap(), None);
        assert_eq!(row.get::<i64>(1).unwrap(), 0);
        assert_eq!(row.get::<i64>(2).unwrap(), 0);
    }

    #[tokio::test]
    async fn version_thirty_two_backfills_spam_retention_from_upgrade_time() {
        let profile = tempfile::tempdir().unwrap();
        let backend = crate::Backend::open(crate::BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let id = backend
            .messages()
            .ingest(crate::IngestMessage {
                raw: b"From: sender@example.test\r\nSubject: migrated spam\r\n\r\nbody\r\n"
                    .to_vec(),
                remote: None,
                received_at: Some(1),
                user_classification: Some(crate::UserClassification::Spam),
            })
            .await
            .unwrap();
        drop(backend);

        let path = profile.path().join("mail.db");
        let database = turso::Builder::new_local(path.to_str().unwrap())
            .experimental_index_method(true)
            .build()
            .await
            .unwrap();
        let connection = database.connect().unwrap();
        connection
            .execute_batch(
                "UPDATE messages SET spam_since = NULL; UPDATE schema_meta SET version = 32;",
            )
            .await
            .unwrap();
        drop(connection);
        drop(database);

        let migration_started_at = Utc::now().timestamp();
        let reopened = crate::Backend::open(crate::BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let connection = reopened.inner.connection.lock().await;
        let mut rows = connection
            .query(
                "SELECT spam_since, received_at, (SELECT version FROM schema_meta) FROM messages WHERE id = ?1",
                (id.to_string(),),
            )
            .await
            .unwrap();
        let row = rows.next().await.unwrap().unwrap();
        assert!(row.get::<i64>(0).unwrap() >= migration_started_at);
        assert_eq!(row.get::<i64>(1).unwrap(), 1);
        assert_eq!(row.get::<i64>(2).unwrap(), 38);
    }

    #[tokio::test]
    async fn version_twenty_four_backfills_incremental_account_usage() {
        let profile = tempfile::tempdir().unwrap();
        let backend = crate::Backend::open(crate::BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let account = backend
            .accounts()
            .add(crate::NewAccount {
                name: "Migration storage".into(),
                kind: crate::AccountKind::Imap,
                credential_ref: Some("test:migration-storage".into()),
                imap: Some(crate::ImapSettings {
                    host: "imap.example.test".into(),
                    port: 993,
                    username: "reader@example.test".into(),
                    security: crate::ImapSecurity::ImplicitTls,
                }),
            })
            .await
            .unwrap();
        let folder = backend
            .folders()
            .add(crate::NewFolder {
                account_id: Some(account.id),
                name: "Inbox".into(),
                kind: crate::FolderKind::Remote,
                remote_name: Some("INBOX".into()),
            })
            .await
            .unwrap();
        let raw = b"From: sender@example.test\r\nSubject: migration usage\r\n\r\nbody\r\n".to_vec();
        backend
            .messages()
            .ingest(crate::IngestMessage {
                raw: raw.clone(),
                remote: Some(crate::RemoteMessageIdentity {
                    account_id: account.id,
                    folder_id: folder.id,
                    uid_validity: 1,
                    uid: 1,
                    mod_sequence: None,
                    flags: Vec::new(),
                }),
                received_at: None,
                user_classification: None,
            })
            .await
            .unwrap();
        drop(backend);

        let path = profile.path().join("mail.db");
        let database = turso::Builder::new_local(path.to_str().unwrap())
            .experimental_index_method(true)
            .build()
            .await
            .unwrap();
        let connection = database.connect().unwrap();
        connection
            .execute_batch(
                r#"
                DROP TRIGGER account_storage_usage_account_insert;
                DROP TRIGGER account_storage_usage_instance_insert;
                DROP TRIGGER account_storage_usage_instance_delete;
                DROP TRIGGER account_storage_usage_instance_update_before;
                DROP TRIGGER account_storage_usage_instance_update_after;
                DROP TRIGGER account_storage_usage_message_update;
                DROP TRIGGER account_storage_usage_message_delete;
                DROP TABLE account_storage_reservations;
                DROP TABLE account_storage_usage;
                UPDATE schema_meta SET version = 24;
                "#,
            )
            .await
            .unwrap();
        drop(connection);
        drop(database);

        let reopened = crate::Backend::open(crate::BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let quota = reopened.storage().account_quota(account.id).await.unwrap();
        assert_eq!(quota.used_bytes, raw.len() as u64);
        let connection = reopened.inner.connection.lock().await;
        let mut rows = connection
            .query("SELECT version FROM schema_meta", ())
            .await
            .unwrap();
        assert_eq!(
            rows.next().await.unwrap().unwrap().get::<i64>(0).unwrap(),
            38
        );
    }
}
