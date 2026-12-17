-- Vulnerability intelligence: the CISA Known Exploited Vulnerabilities catalog
-- and FIRST EPSS scores, synced from their public feeds (or imported from a
-- file) and read by the agents through vuln_intel_lookup, by the findings API
-- and by the report. Each sync replaces a source's rows in one transaction.
CREATE TABLE IF NOT EXISTS kev_entries (
    cve_id             TEXT PRIMARY KEY,
    vendor_project     TEXT NOT NULL DEFAULT '',
    product            TEXT NOT NULL DEFAULT '',
    vulnerability_name TEXT NOT NULL DEFAULT '',
    short_description  TEXT NOT NULL DEFAULT '',
    required_action    TEXT NOT NULL DEFAULT '',
    notes              TEXT NOT NULL DEFAULT '',
    cwes               TEXT[] NOT NULL DEFAULT '{}',
    date_added         DATE,
    due_date           DATE,
    known_ransomware   BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS idx_kev_entries_date_added ON kev_entries(date_added DESC);

CREATE TABLE IF NOT EXISTS epss_scores (
    cve_id     TEXT PRIMARY KEY,
    epss       DOUBLE PRECISION NOT NULL,
    percentile DOUBLE PRECISION NOT NULL
);

-- One row per source ('kev', 'epss'): what is loaded and how the last sync went.
CREATE TABLE IF NOT EXISTS vuln_intel_sources (
    source          TEXT PRIMARY KEY CHECK (source IN ('kev', 'epss')),
    version         TEXT NOT NULL DEFAULT '',
    released_at     TIMESTAMPTZ,
    item_count      INTEGER NOT NULL DEFAULT 0,
    origin          TEXT NOT NULL DEFAULT '',
    last_success_at TIMESTAMPTZ,
    last_attempt_at TIMESTAMPTZ,
    last_error      TEXT NOT NULL DEFAULT ''
);
