-- Knowledge base authorship. Agents can now write their own notes into the
-- knowledge base (knowledge_base_write), so every entry records who wrote it:
-- 'operator' (the panel) or 'agent' (an AI agent, with the task it ran in).
-- Agents may only edit agent-written entries; operator entries stay read-only
-- to them. source_url keeps where an operator note came from (an article).
ALTER TABLE knowledge_base_entries
    ADD COLUMN IF NOT EXISTS author TEXT NOT NULL DEFAULT 'operator';
ALTER TABLE knowledge_base_entries
    DROP CONSTRAINT IF EXISTS knowledge_base_entries_author_check;
ALTER TABLE knowledge_base_entries
    ADD CONSTRAINT knowledge_base_entries_author_check CHECK (author IN ('operator', 'agent'));
ALTER TABLE knowledge_base_entries
    ADD COLUMN IF NOT EXISTS task_id BIGINT REFERENCES tasks(id) ON DELETE SET NULL;
ALTER TABLE knowledge_base_entries
    ADD COLUMN IF NOT EXISTS source_url TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_knowledge_base_entries_task
    ON knowledge_base_entries(task_id) WHERE task_id IS NOT NULL;
