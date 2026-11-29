-- SQLite schema for the ModernPaint AI Assessment Agent (MVP).
-- "No evidence = no completion": every finding must trace back to a tool_run
-- and at least one evidence row before it can be marked Validated/Reproduced.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS tool_runs (
    run_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tool_name       TEXT NOT NULL,              -- must match a name in tools.yaml
    phase           TEXT NOT NULL,              -- e.g. 'phase_1_discovery'
    command         TEXT NOT NULL,              -- the fully-substituted command actually run
    params_json     TEXT,                       -- the params dict used to fill the template
    start_time      TEXT NOT NULL,              -- ISO-8601
    end_time        TEXT,
    exit_code       INTEGER,
    raw_output_path TEXT,                       -- path under 10_Tool_Outputs/
    approved_by     TEXT,                       -- who approved, if approval was required
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id          TEXT PRIMARY KEY,       -- e.g. 'MP-001'
    title               TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'Detected'
                        CHECK (status IN ('Detected','Validated','Reproduced','Not reproducible','False positive')),
    category            TEXT,                   -- e.g. 'Insecure DLL Loading', 'Hardcoded Secret'
    affected_location   TEXT,                   -- vulnerable file/path/registry key
    affected_path_port_url TEXT,
    affected_parameter  TEXT,
    cve                 TEXT DEFAULT 'N/A',
    cwe                 TEXT DEFAULT 'N/A',
    description         TEXT,
    poc_steps           TEXT,                   -- reproducible step-by-step verification procedure
    workaround          TEXT,                   -- remediation recommendation
    reviewer            TEXT,
    created_at          TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at          TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id      TEXT REFERENCES findings(finding_id) ON DELETE CASCADE,
    tool_run_id     INTEGER REFERENCES tool_runs(run_id) ON DELETE SET NULL,
    file_path       TEXT NOT NULL,              -- path under 09_POC_Screenshots/ or 10_Tool_Outputs/
    file_name       TEXT NOT NULL,              -- e.g. TLI-MP-2026-001_Evidence_01.png
    file_hash       TEXT,                       -- SHA-256 of the evidence file itself
    captured_at     TEXT NOT NULL,              -- exact date/time shown in the screenshot (mandatory per OFFPST rules)
    url_or_ip       TEXT NOT NULL DEFAULT 'N/A — Local Windows application vulnerability.',
    description     TEXT,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS cvss_scores (
    finding_id      TEXT PRIMARY KEY REFERENCES findings(finding_id) ON DELETE CASCADE,
    cvss_version    TEXT NOT NULL DEFAULT '4.0',
    base_score      REAL NOT NULL,
    vector_string   TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('Critical','High','Medium','Low','None')),
    epss_score      TEXT DEFAULT 'N/A',
    epss_checked_at TEXT,
    rationale       TEXT NOT NULL,              -- per-metric justification; never a bare number
    scored_at       TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Convenience view for the report generator: one row per confirmed finding,
-- joined with its score, ready to drop into the OFFPST Part 2 template.
CREATE VIEW IF NOT EXISTS report_ready_findings AS
SELECT
    f.finding_id,
    f.title,
    f.status,
    f.affected_location,
    f.affected_path_port_url,
    f.affected_parameter,
    f.cve,
    f.cwe,
    COALESCE(c.base_score, 0)      AS cvss_score,
    COALESCE(c.vector_string, 'N/A') AS cvss_vector,
    COALESCE(c.severity, 'N/A')    AS severity,
    COALESCE(c.epss_score, 'N/A')  AS epss_score,
    f.description,
    f.poc_steps,
    f.workaround,
    f.reviewer
FROM findings f
LEFT JOIN cvss_scores c ON c.finding_id = f.finding_id
WHERE f.status IN ('Validated', 'Reproduced')
ORDER BY c.base_score DESC;

-- Section 14 stage 3: gated tool calls persist here instead of aborting the run,
-- so a human (CLI now, a console POST later) approves or denies from one place.
-- Approving records the decision; the requesting phase re-run executes the tool once.
CREATE TABLE IF NOT EXISTS approvals (
    approval_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    tool_name     TEXT NOT NULL,              -- the gated tool (approval:true in tools.yaml)
    params_json   TEXT NOT NULL,              -- exact params the call would run with
    phase         TEXT,                       -- phase that requested it, for context
    status        TEXT NOT NULL DEFAULT 'Pending'
                  CHECK (status IN ('Pending','Approved','Denied')),
    requested_at  TEXT NOT NULL DEFAULT (datetime('now')),
    decided_at    TEXT,
    decided_by    TEXT,                        -- who approved/denied (never a default)
    tool_run_id   INTEGER REFERENCES tool_runs(run_id) ON DELETE SET NULL
);

-- Validation Agent (scoring/validation_agent.py): Claude's PROPOSED triage of a
-- Detected finding. A proposal never changes findings.status - only a named human
-- running validation_cli confirm/reject does (CLAUDE.md Sections 9, 15).
CREATE TABLE IF NOT EXISTS validation_proposals (
    proposal_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id            TEXT NOT NULL REFERENCES findings(finding_id) ON DELETE CASCADE,
    model                 TEXT NOT NULL,
    classification        TEXT NOT NULL
                          CHECK (classification IN ('Confirmed','Suspected','False positive','Informational')),
    evidence_demonstrates INTEGER NOT NULL,   -- 1 if the evidence shows it actually reproducing
    reasoning             TEXT NOT NULL,
    missing_evidence      TEXT,               -- what a human still has to capture/prove
    cvss_vector           TEXT,               -- proposed CVSS:4.0 vector, parsed OK, or NULL
    cvss_rationale        TEXT,
    created_at            TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Append-only audit log (PRODUCTION_HARDENING Stage C): every run start, approve/deny,
-- report draft, and settings change, with who/when/what. Immutable - the triggers below
-- reject UPDATE/DELETE, so the trail cannot be rewritten. A settings-change row records
-- only the field name that changed, NEVER the secret value.
CREATE TABLE IF NOT EXISTS audit_log (
    audit_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL DEFAULT (datetime('now')),
    actor       TEXT NOT NULL,              -- who (authenticated principal), never 'anonymous'
    action      TEXT NOT NULL,              -- run_start | approve | deny | report_draft | settings_update
    target_id   TEXT,                       -- the target this concerns, if any
    detail      TEXT                        -- JSON: tool/finding/approval id, field name - no secrets
);
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(FAIL, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(FAIL, 'audit_log is append-only'); END;
