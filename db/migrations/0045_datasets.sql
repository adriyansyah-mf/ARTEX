-- Datasets: large collections of short security Q&A entries (techniques,
-- payloads, detection patterns) that the agents search through dataset_search.
-- Entries come from three places, recorded in dataset_entries.author:
--   'import'   rows imported from a HuggingFace dataset or an uploaded JSONL file
--   'operator' rows written in the panel
--   'agent'    lessons an agent recorded with dataset_write during a task
-- Agent rows start 'unverified'; the operator approves or rejects them, and
-- search ranks approved and operator rows above unverified ones and never
-- returns rejected rows. Disabled datasets are kept but never searched.
CREATE TABLE IF NOT EXISTS datasets (
    id              BIGSERIAL PRIMARY KEY,
    slug            TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    category        TEXT NOT NULL DEFAULT '',
    license         TEXT NOT NULL DEFAULT '',
    source_url      TEXT NOT NULL DEFAULT '',
    -- kind: 'import' (filled by an importer), 'manual' (operator-curated) or
    -- 'agent' (the built-in collection agents write into).
    kind            TEXT NOT NULL DEFAULT 'manual' CHECK (kind IN ('import', 'manual', 'agent')),
    -- spec: the import recipe (an AIRecon-compatible meta.json), kept so the
    -- dataset can be re-imported.
    spec            JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled         BOOLEAN NOT NULL DEFAULT true,
    import_status   TEXT NOT NULL DEFAULT '' CHECK (import_status IN ('', 'running', 'ok', 'error')),
    import_progress INTEGER NOT NULL DEFAULT 0,
    import_error    TEXT NOT NULL DEFAULT '',
    last_import_at  TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_datasets_upd ON datasets;
CREATE TRIGGER trg_datasets_upd BEFORE UPDATE ON datasets
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS dataset_entries (
    id            BIGSERIAL PRIMARY KEY,
    dataset_id    BIGINT NOT NULL REFERENCES datasets(id) ON DELETE CASCADE,
    query         TEXT NOT NULL,
    answer        TEXT NOT NULL,
    context       TEXT NOT NULL DEFAULT '',
    tags          TEXT[] NOT NULL DEFAULT '{}',
    author        TEXT NOT NULL CHECK (author IN ('import', 'operator', 'agent')),
    status        TEXT NOT NULL DEFAULT 'approved' CHECK (status IN ('unverified', 'approved', 'rejected')),
    task_id       BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    finding_id    BIGINT REFERENCES findings(id) ON DELETE SET NULL,
    -- confirmations counts how many times agents recorded the same lesson.
    confirmations INTEGER NOT NULL DEFAULT 1,
    -- content_hash de-duplicates entries inside a dataset (normalized query+answer).
    content_hash  TEXT NOT NULL,
    search        TSVECTOR NOT NULL DEFAULT ''::tsvector,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (dataset_id, content_hash)
);
CREATE INDEX IF NOT EXISTS idx_dataset_entries_search ON dataset_entries USING GIN (search);
CREATE INDEX IF NOT EXISTS idx_dataset_entries_dataset ON dataset_entries(dataset_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_dataset_entries_review
    ON dataset_entries(status, updated_at DESC) WHERE author = 'agent';
CREATE INDEX IF NOT EXISTS idx_dataset_entries_task ON dataset_entries(task_id) WHERE task_id IS NOT NULL;

-- The search vector is kept by a trigger, not a generated column, because
-- array_to_string is not immutable. Query and tags weigh more than the body.
CREATE OR REPLACE FUNCTION dataset_entries_search_update() RETURNS trigger AS $$
BEGIN
    NEW.search :=
        setweight(to_tsvector('english', coalesce(NEW.query, '')), 'A') ||
        setweight(to_tsvector('english', array_to_string(NEW.tags, ' ')), 'B') ||
        setweight(to_tsvector('english', left(coalesce(NEW.answer, ''), 20000)), 'C') ||
        setweight(to_tsvector('english', left(coalesce(NEW.context, ''), 4000)), 'D');
    NEW.updated_at := now();
    RETURN NEW;
END
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_dataset_entries_search ON dataset_entries;
CREATE TRIGGER trg_dataset_entries_search BEFORE INSERT OR UPDATE ON dataset_entries
    FOR EACH ROW EXECUTE FUNCTION dataset_entries_search_update();

-- The collection agents write into. It cannot be deleted from the panel.
INSERT INTO datasets(slug, name, description, category, kind)
VALUES ('agent-lessons', 'Agent lessons',
        'Techniques, payloads and patterns the AI agents proved during tasks (dataset_write). Review and approve them in the panel.',
        'lessons', 'agent')
ON CONFLICT (slug) DO NOTHING;
