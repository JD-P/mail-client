#!/usr/bin/env python3
"""Retained source-contract and policy-composition probe for Pass 12.

The probe deliberately uses only the reviewed checkout and an in-memory
SQLite database.  It proves the adapter mismatch without contacting a real
JMAP service or depending on a provider-specific implementation.
"""

import sqlite3
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
REVIEWED_COMMIT = "11864d500f3a863fc406aa205dda6aadb4703a23"


def reviewed_source(path: str) -> str:
    """Read the exact reviewed baseline even after the live tree is fixed."""
    return subprocess.run(
        ["git", "show", f"{REVIEWED_COMMIT}:{path}"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout


PROJECTION = reviewed_source("crates/mail-backend/src/jmap/projection.rs")
BACKEND = reviewed_source("crates/mail-backend/src/backend.rs")
MACOS = reviewed_source("crates/mail-backend/src/imap_worker/macos.rs")


def function(source: str, start: str, end: str) -> str:
    return source[source.index(start) : source.index(end, source.index(start))]


refresh = function(
    BACKEND,
    "pub(crate) async fn refresh_provider_spam_evidence_in_transaction",
    "pub(crate) async fn refresh_junk_mailbox_evidence_in_transaction",
)

# The JMAP adapter persists the standard role, but the shared evidence bridge
# considers only IMAP mailbox attributes and the portable junk keywords.
assert "INSERT INTO jmap_mailboxes(folder_id, role" in PROJECTION
assert "mailbox.role.as_deref()" in PROJECTION
assert "refresh_provider_spam_evidence_in_transaction(&tx, message, &remote)" in PROJECTION
assert "SELECT attributes_json FROM imap_mailbox_state" in refresh
assert "jmap_mailboxes" not in refresh
assert '("imap_junk_keyword", "spam")' in refresh
assert '("imap_not_junk_keyword", "not_spam")' in refresh

# Reproduce the policy consequence with the same state dimensions.  The
# provider says that the placement is Junk, the sender is a saved contact,
# and the Email object has no optional $junk keyword.
db = sqlite3.connect(":memory:")
db.executescript(
    """
    CREATE TABLE jmap_mailboxes(folder_id TEXT PRIMARY KEY, role TEXT);
    CREATE TABLE message_instances(
        message_id TEXT, account_id TEXT, folder_id TEXT,
        uid_validity INTEGER, imap_uid INTEGER, flags_json TEXT
    );
    CREATE TABLE contact_addresses(address TEXT PRIMARY KEY);
    CREATE TABLE provider_spam_evidence(
        message_id TEXT, folder_id TEXT, source TEXT, verdict TEXT
    );
    INSERT INTO jmap_mailboxes VALUES ('folder-junk', 'junk');
    INSERT INTO message_instances VALUES
        ('message-1', 'account-1', 'folder-junk', 0, 1, '[]');
    INSERT INTO contact_addresses VALUES ('saved@example.test');
    """
)

role = db.execute(
    "SELECT role FROM jmap_mailboxes WHERE folder_id = 'folder-junk'"
).fetchone()[0]
provider_spam = db.execute(
    "SELECT EXISTS(SELECT 1 FROM provider_spam_evidence "
    "WHERE message_id = 'message-1' AND verdict = 'spam')"
).fetchone()[0]
classification = "spam" if provider_spam else "warm"

print(f"stored JMAP mailbox role: {role}")
print("portable JMAP keywords: []")
print(f"provider spam evidence rows: {provider_spam}")
print(f"result for a saved sender: {classification}")
assert (role, provider_spam, classification) == ("junk", 0, "warm")

# Retain the macOS containment contract observed during the same pass.  This
# is an unscored hardening observation, not part of the P12-A proof.
assert 'remote tcp "*:{port}"' in MACOS
print("macOS HTTP worker network filter: any host on the configured TCP port")
print("PASS: JMAP Junk role does not reach the common provider-spam policy")
