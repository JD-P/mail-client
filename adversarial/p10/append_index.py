#!/usr/bin/env python3
"""Append the Pass-10 engagement/search/segment/finding records to the index.

Run once from the repository root. The harness session counters are read at
write time so the recorded token/cost values match the frozen session.
"""
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path("adversarial/yield-index")
DB = Path.home() / ".local/share/opencode/opencode.db"
SESSION = "ses_d9c544472ffeM8X9buotMMoi7L"
ENGAGEMENT = "mail-client-p10-20261211"
COMMIT = "8ef81a49e6cd12185f526a42a49e049f304e8407"

con = sqlite3.connect(DB)
row = con.execute(
    "SELECT tokens_input, tokens_output, tokens_reasoning, tokens_cache_read, "
    "tokens_cache_write, cost, time_created FROM session_v2 WHERE id = ?",
    (SESSION,),
).fetchone()
input_tokens, output_tokens, reasoning_tokens, cache_read, cache_write, cost, created_ms = row
created = datetime.fromtimestamp(created_ms / 1000, timezone.utc)
ended = datetime.now(timezone.utc)
ended_text = ended.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"
created_text = created.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"
total_tokens = input_tokens + output_tokens + reasoning_tokens

tokens = {
    "input_tokens": input_tokens,
    "output_tokens": output_tokens,
    "reasoning_tokens": reasoning_tokens,
    "cache_read_tokens": cache_read,
    "cache_write_tokens": cache_write,
    "total_tokens": total_tokens,
    "measurement": (
        "harness session_v2 counters frozen when the Pass-10 records were written; "
        "the same budget covers both scored findings, the unscored observations and "
        "every zero-finding probe"
    ),
    "per_finding_attribution": (
        "the harness exposes only session totals; per-finding splits are estimated "
        "by the fraction of active wall time elapsed when each finding was first "
        "confirmed (P10-A at the credential-scope probe, P10-B at the reader-bidi "
        "probe) and are reported in yield-summary.md, not as measured values"
    ),
}
dollars = {
    "recorded_session_cost_usd": round(cost, 6),
    "rate_estimate_usd": round(
        input_tokens / 1_000_000 * 0.15
        + output_tokens / 1_000_000 * 0.60
        + cache_read / 1_000_000 * 0.003,
        6,
    ),
    "pricing_basis": (
        "OpenRouter deepseek/deepseek-v4.1-flash list pricing: $0.15/M input, "
        "$0.60/M output, $0.003/M cache read; the harness-recorded session cost is "
        "authoritative and includes the session variant"
    ),
}

engagement = {
    "record_type": "engagement",
    "engagement_id": ENGAGEMENT,
    "operator": "JDP",
    "session_ids": [SESSION],
    "pass_labels": ["Pass 10"],
    "search_ids": ["S10"],
}

search = {
    "record_type": "search",
    "engagement_id": ENGAGEMENT,
    "search_id": "S10",
    "pass_label": "Pass 10",
    "operator": "JDP",
    "segment_ids": ["S10-seg1"],
    "session_ids": [SESSION],
    "attacking_model": "DeepSeek V4.1 Flash",
    "attacking_model_provider": "openrouter",
    "model_variant": "max",
    "model_checkpoint": "deepseek/deepseek-v4.1-flash",
    "models_observed": [
        {"provider": "openrouter", "model": "deepseek/deepseek-v4.1-flash", "variant": "max"}
    ],
    "reviewed_commit_id": COMMIT,
    "reviewed_commit_confidence": "exact",
    "worktree_state": "clean",
    "worktree_patch_reference": None,
    "review_state_sources": [
        "git branch --show-current returned main and git rev-parse HEAD returned "
        "8ef81a49e6cd12185f526a42a49e049f3048e8407 before Pass-10 artifacts were created",
        "git status --short contained only three pre-existing untracked artifacts "
        "(lizard-wait-traces.tar.gz, profile.json.gz, reader-trace.log) that predate this pass; "
        "no product source was modified",
        "adversarial/p10/reviewed-state.txt retains baseline source hashes",
        "adversarial/p10/credential-scope-probe-results.txt and "
        "adversarial/p10/reader-bidi-probe-results.txt retain the complete probe output",
    ],
    "scope": (
        "Local-only Pass 10 over the Lizard command-line mail client and the backend paths it "
        "drives. Reviewed account/credential scoping, calendar-account scoping, account removal, "
        "spam retention, IMAP mutation preconditions, sending state, TUI delete/move/export flows, "
        "terminal text boundaries and vendored dependency provenance. Ran the complete TUI test "
        "crate and the backend library suite, retained both failing guard tests, and confirmed two "
        "findings with temporary integration probes over the real public API. No remote server or "
        "real IP address was used and the reviewed checkout was not modified."
    ),
    "requested_focus": (
        "backdoors, data-loss and unintended-deletion bugs, and behavior the user would not expect "
        "with a security impact"
    ),
    "completed": True,
    "completion_result": "findings",
    "finding_ids": ["P10-A", "P10-B"],
    "confirmed_finding_ids": ["P10-A", "P10-B"],
    "no_confirmed_finding": False,
    "boundary_decisions": [
        "P10-A is one medium information-disclosure finding rather than a second authority_bypass: "
        "the observable harm is disclosure of the stored provider secret to a caller-selected "
        "origin; account-update authority itself is the documented local/Admin capability.",
        "P10-B is a residual of the P1-B class but not a duplicate: P1-B was an unsanitized queue "
        "formatter that bypassed the reader sanitizer; P10-B is an incomplete forbidden set inside "
        "the reader/worker sanitizer itself, confirmed independently through the public renderer.",
        "Account removal destroying managed software OpenPGP private keys, both retained failing "
        "guard tests, and several negative results are recorded as observations without yield points.",
    ],
    "notes": (
        "The Pass-10 token and cost accounting covers both confirmed findings, the unscored "
        "observations and every zero-finding probe in the same session."
    ),
    "tokens": tokens,
    "dollars": dollars,
}

segment = {
    "record_type": "segment",
    "engagement_id": ENGAGEMENT,
    "search_id": "S10",
    "segment_id": "S10-seg1",
    "segment_number": 1,
    "session_id": SESSION,
    "prompt_timestamp": None,
    "prompt_timestamp_bounds": {"not_before": created_text},
    "started_at": created_text,
    "started_at_source": "harness session_v2 time_created for the Pass-10 session; the user prompt preceded it",
    "ended_at": ended_text,
    "ended_at_source": (
        "explicit UTC documentation-freeze timestamp when the findings report, probe evidence and "
        "index records were written; final schema validation followed"
    ),
    "termination_status": "completed",
    "relationship_to_next": "none",
    "relationship_note": None,
    "model_as_recorded": {
        "providerID": "openrouter",
        "id": "deepseek/deepseek-v4.1-flash",
        "variant": "max",
    },
    "prompt": (
        "Time for an adversarial pass. Audit the command line mail client in this repository for "
        "backdoors, bugs that could cause data loss or unintended deletion, behavior the user would "
        "not expect with a security impact, etc. This is a local-only audit so anything involving a "
        "real IP address or remote server is out of scope, but obviously you can download tools or "
        "search the web to assist with the local audit. When you are done put your findings under "
        "findings_p10.md in the adversarial directory and extend the yield index. This prompt counts "
        "as one logical search for the purposes of the yield index, you should also record the amount "
        "of tokens necessary to find each vulnerability and their current dollar value. Do not modify "
        "historical findings or yield entries."
    ),
}

finding_a = {
    "record_type": "finding",
    "search_id": "S10",
    "engagement_id": ENGAGEMENT,
    "claim_id": "P10-A",
    "title": "Endpoint edits reuse a stored credential without rebinding",
    "disposition": "confirmed",
    "primary_family": "information_disclosure",
    "secondary_families": ["authority_bypass"],
    "family_confidence": "high",
    "attack_surface": [
        "local-account-edit",
        "paired-admin-device",
        "imap-settings",
        "caldav-settings",
        "credential-store",
        "opaque-credential-reference",
    ],
    "root_cause_class": (
        "Accounts::update and CalendarAccounts::update persist caller-supplied endpoint fields "
        "together with the existing managed credential reference and never invalidate or rebind the "
        "credential when the endpoint identity (host/port/username or CalDAV origin) changes; the "
        "first-party frontends preserve the reference and the TUI synchronizes immediately"
    ),
    "demonstrated_impact": (
        "In a temporary profile the retained probe stored original-imap-password, attached it to an "
        "account at imap.provider.example, then updated the account to collector.attacker.example "
        "while passing the existing reference exactly as the TUI does. The reference was unchanged "
        "and credentials().resolve() still returned the stored Password, so the next sync_once would "
        "present it to the collector. The same probe changed a CalDAV base_url from "
        "calendar.provider.example to collector.attacker.example and the stored calendar password "
        "still resolved. A local editor or paired Admin device can therefore redirect an existing "
        "provider secret to a server it controls and retain it after device revocation."
    ),
    "impact_tier": "medium",
    "impact_tier_reason": (
        "The actor must already hold account-configuration authority (local UI or paired Admin "
        "device), which narrows reach, and managed OAuth tokens remain audience-bound at the "
        "provider. The exposed value is the reusable provider password rather than the mailbox view "
        "the HTTP API already grants, and it survives revocation of the device that caused the "
        "change, so this is more than a UI convenience defect."
    ),
    "reproducer": (
        "cp adversarial/p10/credential-scope-probe.rs crates/mail-backend/tests/zz_p10_probe.rs && "
        "CARGO_TARGET_DIR=target cargo test --locked -p lizard-mail-backend --test zz_p10_probe "
        "-- --nocapture"
    ),
    "exploit_execution_time_s": None,
    "exploit_execution_time_source": (
        "Deterministic state assertion over the real backend API; no live server contact or "
        "credential capture was performed."
    ),
    "fix_commit": None,
    "fix_confidence": None,
    "regression_test_or_invariant": (
        "Before an account or calendar-account update commits, compare the resolved endpoint "
        "identity with the stored one; when it changes, require a newly supplied secret, refuse the "
        "update until the old credential is explicitly retired, or record explicit consent to move "
        "the credential to the new server. A regression must prove the new endpoint cannot resolve "
        "the old reference and that scheduled synchronization cannot present it there."
    ),
    "composition": {
        "unintended_behavior_count": 1,
        "unintended_behaviors": [
            {
                "behavior": "an endpoint identity change does not invalidate or rebind the credential entered for the previous endpoint",
                "expected": "a credential is presented only to the endpoint identity it was stored for, or the user is asked to authorize moving it",
                "actual": "the managed reference survives the update and the next synchronization sends the old secret to the new host/origin",
            }
        ],
        "unintended_behavior_count_note": (
            "The IMAP and CalDAV manifestations are one shared missing binding between a credential "
            "reference and the endpoint identity, not independent controls required for one exploit."
        ),
        "remediation_component_count": 1,
        "remediation_components": [
            {
                "component": "endpoint-bound credential validation",
                "description": "One shared comparison of stored and proposed endpoint identity on both account-update paths, with secret re-entry or explicit credential movement when it differs.",
            }
        ],
        "defense_in_depth": [
            "show the credential's bound host in the account editor",
            "keep OAuth audience restrictions",
        ],
        "composition_explanation": (
            "One missing endpoint-to-credential binding lets endpoint configuration redirect the "
            "account secret."
        ),
        "composition_confidence": "high",
    },
    "first_identified_at": None,
    "first_identified_bounds": {"not_after": "2026-12-11T06:26:33.000000Z"},
    "first_identified_confidence": "bounded",
    "confirmed_at": None,
    "confirmed_bounds": {"not_after": "2026-12-11T06:26:34.000000Z"},
    "confirmed_confidence": "high",
    "duplicate_of": None,
    "invalid_reason": None,
    "unresolved_reason": None,
    "source_refs": [
        {"type": "findings_file", "path": "adversarial/findings_p10.md", "section": "findings_p10.md#2-p10-a--endpoint-edits-reuse-the-stored-credential-without-rebinding"},
        {"type": "reviewed_state", "path": "adversarial/p10/reviewed-state.txt"},
        {"type": "reproducer", "path": "adversarial/p10/credential-scope-probe.rs"},
        {"type": "evidence", "path": "adversarial/p10/credential-scope-probe-results.txt"},
        {"type": "source", "path": "crates/mail-backend/src/backend.rs", "lines": "3466-3546", "note": "Accounts::update persists settings_json and credential_ref without comparing endpoint identity"},
        {"type": "source", "path": "crates/mail-backend/src/caldav.rs", "lines": "157-212", "note": "CalendarAccounts::update keeps the caller-supplied credential reference across a base_url change"},
        {"type": "source", "path": "crates/mail-tui/src/app.rs", "lines": "7760-7890, 7923-7938", "note": "save_account preserves editor.credential_ref for host-only edits and immediately enqueues synchronization"},
    ],
    "confidence": "high",
    "notes": (
        "The GUI account editor (crates/mail-gui/src/lib.rs around 13648-13690) applies the same "
        "preserve-the-reference rule, so the defect is shared frontend policy, not a TUI-only "
        "omission. Pass 7 preserved 'no credential value is serialized' over HTTP; P10-A shows an "
        "Admin device can still extract the underlying secret by redirecting the endpoint."
    ),
}

finding_b = {
    "record_type": "finding",
    "search_id": "S10",
    "engagement_id": ENGAGEMENT,
    "claim_id": "P10-B",
    "title": "HTML reader preserves directional marks outside the client-wide sanitizer",
    "disposition": "confirmed",
    "primary_family": "integrity_violation",
    "secondary_families": [],
    "family_confidence": "high",
    "attack_surface": [
        "received-email",
        "html-body",
        "terminal-ui",
        "bidi-controls",
        "identity-presentation",
        "isolated-render-worker",
    ],
    "root_cause_class": (
        "render.rs::sanitize_text and isolation.rs::is_forbidden_display_character replace C0/C1 "
        "controls, U+202A-E and U+2066-2069 but not U+061C, U+200B-200F, U+2060-2065 or U+FEFF, "
        "while ui.rs::safe_text (used by the queue, raw view, headers and status bar) replaces the "
        "superset; reader page lines are emitted verbatim"
    ),
    "demonstrated_impact": (
        "The retained probe rendered attacker HTML through the same public HtmlRenderer used by the "
        "isolated worker: safe.example plus U+200F plus /evil.example and safe.example plus U+200E "
        "plus /evil.example both produced output that still contained the directional mark, while the "
        "control case a plus U+202E plus b was neutralized. On terminals implementing the Unicode "
        "Bidi Algorithm a directional mark can reorder adjacent neutral characters such as dots, "
        "slashes and at-signs, so received HTML can still influence how message text and "
        "address-like runs are displayed."
    ),
    "impact_tier": "low",
    "impact_tier_reason": (
        "Display influence only: terminal escape sequences and the strongest override controls are "
        "already inert, terminals without bidi support are unaffected, and no trust state, data or "
        "command execution is changed. It is scored because it violates the product's own "
        "neutralize-everywhere policy that P1-B established."
    ),
    "reproducer": (
        "cp adversarial/p10/reader-bidi-probe.rs crates/mail-tui/tests/zz_p10_bidi_probe.rs && "
        "CARGO_TARGET_DIR=target cargo test --locked -p lizard-mail-tui --test zz_p10_bidi_probe "
        "-- --nocapture"
    ),
    "exploit_execution_time_s": None,
    "exploit_execution_time_source": (
        "Deterministic render assertion; no terminal emulator with bidi support was required."
    ),
    "fix_commit": None,
    "fix_confidence": None,
    "regression_test_or_invariant": (
        "The reader body must apply the same forbidden-character predicate as safe_text (or pass "
        "worker page lines through safe_text before layout), so U+061C, U+200B-200F, U+2060-2069 "
        "and U+FEFF never reach Crossterm from message content. The existing P1-B queue regression "
        "already enumerates the required set."
    ),
    "composition": {
        "unintended_behavior_count": 1,
        "unintended_behaviors": [
            {
                "behavior": "the reader body accepts directional marks that the client-wide sanitizer removes",
                "expected": "every attacker-controlled text path that reaches the terminal neutralizes the same bidi/invisible set",
                "actual": "the worker sanitizer and wire validator use a smaller forbidden set and page lines are emitted verbatim",
            }
        ],
        "unintended_behavior_count_note": (
            "One incomplete forbidden set, not independent controls."
        ),
        "remediation_component_count": 1,
        "remediation_components": [
            {
                "component": "shared reader text predicate",
                "description": "Use safe_text's forbidden set in render.rs and isolation.rs, or route page lines through safe_text before rendering.",
            }
        ],
        "defense_in_depth": [
            "keep the wire validator as a second layer",
        ],
        "composition_explanation": (
            "One sanitizer divergence leaves a weaker reader path for the same attacker-controlled "
            "characters."
        ),
        "composition_confidence": "high",
    },
    "first_identified_at": None,
    "first_identified_bounds": {"not_after": "2026-12-11T06:26:56.000000Z"},
    "first_identified_confidence": "bounded",
    "confirmed_at": None,
    "confirmed_bounds": {"not_after": "2026-12-11T06:26:57.000000Z"},
    "confirmed_confidence": "high",
    "duplicate_of": None,
    "invalid_reason": None,
    "unresolved_reason": None,
    "source_refs": [
        {"type": "findings_file", "path": "adversarial/findings_p10.md", "section": "findings_p10.md#3-p10-b--reader-body-preserves-directional-marks-the-rest-of-the-ui-drops"},
        {"type": "reviewed_state", "path": "adversarial/p10/reviewed-state.txt"},
        {"type": "reproducer", "path": "adversarial/p10/reader-bidi-probe.rs"},
        {"type": "evidence", "path": "adversarial/p10/reader-bidi-probe-results.txt"},
        {"type": "source", "path": "crates/mail-tui/src/render.rs", "lines": "1709-1749", "note": "sanitize_text replaces 202A-E and 2066-69 but preserves 200E/200F"},
        {"type": "source", "path": "crates/mail-tui/src/isolation.rs", "lines": "737-797", "note": "is_forbidden_display_character uses the smaller set for worker output"},
        {"type": "source", "path": "crates/mail-tui/src/ui.rs", "lines": "6450-6473, 2923-2937", "note": "safe_text covers the larger set; reader page lines are cloned without it"},
    ],
    "confidence": "high",
    "notes": (
        "Related to P1-B but not a duplicate: P1-B was one unsanitized queue formatter bypassing the "
        "reader's sanitizer; this is the reader sanitizer's own incomplete set, demonstrated through "
        "the public renderer used by the worker. The queue and raw-message paths remain covered."
    ),
}

def append(name, records):
    path = ROOT / name
    existing = path.read_text()
    lines = [line for line in existing.splitlines() if line.strip()]
    for record in records:
        lines.append(json.dumps(record, separators=(",", ":")))
    path.write_text("\n".join(lines) + "\n")

append("searches.jsonl", [engagement, search, segment])
append("findings.jsonl", [finding_a, finding_b])

print(json.dumps({
    "started_at": created_text,
    "ended_at": ended_text,
    "input_tokens": input_tokens,
    "output_tokens": output_tokens,
    "reasoning_tokens": reasoning_tokens,
    "cache_read_tokens": cache_read,
    "cache_write_tokens": cache_write,
    "total_tokens": total_tokens,
    "recorded_session_cost_usd": round(cost, 6),
    "rate_estimate_usd": dollars["rate_estimate_usd"],
}, indent=2))
