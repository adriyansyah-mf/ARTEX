-- Operator-maintained knowledge base. Entries are free-form notes (methodology,
-- target background, house rules, payload notes) that the planner, the workers
-- and the main agent can read through the knowledge_base_search tool. Disabled
-- entries are kept but never shown to an agent.
CREATE TABLE IF NOT EXISTS knowledge_base_entries (
    id         BIGSERIAL PRIMARY KEY,
    title      TEXT NOT NULL,
    nkey       TEXT NOT NULL UNIQUE,
    content    TEXT NOT NULL,
    tags       TEXT[] NOT NULL DEFAULT '{}',
    enabled    BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_knowledge_base_entries_updated
    ON knowledge_base_entries(updated_at DESC, id DESC);
DROP TRIGGER IF EXISTS trg_knowledge_base_entries_upd ON knowledge_base_entries;
CREATE TRIGGER trg_knowledge_base_entries_upd BEFORE UPDATE ON knowledge_base_entries
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
