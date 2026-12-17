package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Knowledge base limits. Content is capped so one entry stays a note, not a
// document dump: an agent reads an entry whole through knowledge_base_search.
const (
	MaxKnowledgeTitleRunes   = 200
	MaxKnowledgeContentRunes = 64000
	MaxKnowledgeTags         = 20
	MaxKnowledgeTagRunes     = 40
	MaxKnowledgeURLRunes     = 2000
	// MaxKnowledgeAgentContentRunes caps an agent-written entry, appends
	// included: agent notes are distilled lessons, not copied output.
	MaxKnowledgeAgentContentRunes = 16000
	// MaxKnowledgeAgentEntriesPerTask bounds how many entries the agents of one
	// task may create, so a looping agent cannot flood the shared base.
	MaxKnowledgeAgentEntriesPerTask = 30
	// knowledgeSearchScanCap bounds how many prefiltered rows a search scores.
	knowledgeSearchScanCap = 500
)

// Knowledge base entry authors.
const (
	KnowledgeAuthorOperator = "operator"
	KnowledgeAuthorAgent    = "agent"
)

var (
	ErrKnowledgeInvalid       = errors.New("invalid knowledge base entry")
	ErrKnowledgeTitleConflict = errors.New("knowledge base entry title already exists")
	ErrKnowledgeNotFound      = errors.New("knowledge base entry not found")
	ErrKnowledgeForbidden     = errors.New("knowledge base entry was written by the operator and is read-only to agents")
	ErrKnowledgeQuota         = errors.New("knowledge base entry quota reached for this task")
)

// KnowledgeEntry is one knowledge base note, written by the operator in the
// panel or by an agent through knowledge_base_write.
type KnowledgeEntry struct {
	ID        int64     `json:"id"`
	Title     string    `json:"title"`
	Content   string    `json:"content"`
	Tags      []string  `json:"tags"`
	Enabled   bool      `json:"enabled"`
	Author    string    `json:"author"`
	TaskID    *int64    `json:"task_id,omitempty"`
	SourceURL string    `json:"source_url"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// KnowledgeEntryInput is the operator create payload.
type KnowledgeEntryInput struct {
	Title     string
	Content   string
	Tags      []string
	Enabled   bool
	SourceURL string
}

// KnowledgeEntryPatch changes only the non-nil fields.
type KnowledgeEntryPatch struct {
	Title     *string
	Content   *string
	Tags      *[]string
	Enabled   *bool
	SourceURL *string
}

// AgentKnowledgeWrite is one knowledge_base_write call. ID 0 creates an entry;
// otherwise it edits that agent-written entry, replacing Content or, with
// Append, adding it after the existing content.
type AgentKnowledgeWrite struct {
	ID      int64
	Title   string
	Content string
	Tags    *[]string
	Append  bool
	TaskID  int64 // 0 outside a task
}

// KnowledgeIndexItem is the compact view an agent sees in its overview: enough
// to decide which entry to open, without the content.
type KnowledgeIndexItem struct {
	ID     int64    `json:"id"`
	Title  string   `json:"title"`
	Tags   []string `json:"tags,omitempty"`
	Author string   `json:"author"`
}

// Tags are read as JSON text and written as an array literal, as elsewhere in
// this package, so no driver array support is needed.
const knowledgeCols = `id, title, content, array_to_json(tags)::text, enabled, author, task_id, source_url, created_at, updated_at`

func scanKnowledgeEntry(row interface{ Scan(...any) error }) (KnowledgeEntry, error) {
	var e KnowledgeEntry
	var tagsJSON string
	var taskID sql.NullInt64
	if err := row.Scan(&e.ID, &e.Title, &e.Content, &tagsJSON, &e.Enabled, &e.Author, &taskID, &e.SourceURL, &e.CreatedAt, &e.UpdatedAt); err != nil {
		return e, err
	}
	if taskID.Valid {
		e.TaskID = &taskID.Int64
	}
	tags, err := decodeKnowledgeTags(tagsJSON)
	if err != nil {
		return e, err
	}
	e.Tags = tags
	return e, nil
}

// decodeKnowledgeTags parses array_to_json(tags)::text, never returning nil.
func decodeKnowledgeTags(raw string) ([]string, error) {
	tags := []string{}
	if raw == "" || raw == "null" {
		return tags, nil
	}
	if err := json.Unmarshal([]byte(raw), &tags); err != nil {
		return nil, fmt.Errorf("knowledge base tags: %w", err)
	}
	if tags == nil {
		tags = []string{}
	}
	return tags, nil
}

func knowledgeTitle(title string) string { return strings.Join(strings.Fields(title), " ") }

func knowledgeNKey(title string) string { return strings.ToLower(knowledgeTitle(title)) }

// NormalizeKnowledgeTags trims, lowercases, de-duplicates and validates tags.
// Inner whitespace becomes a hyphen so a tag stays one search token.
func NormalizeKnowledgeTags(tags []string) ([]string, error) {
	out := make([]string, 0, len(tags))
	seen := map[string]bool{}
	for _, raw := range tags {
		tag := strings.ToLower(strings.Join(strings.Fields(raw), "-"))
		if tag == "" || seen[tag] {
			continue
		}
		if utf8.RuneCountInString(tag) > MaxKnowledgeTagRunes {
			return nil, fmt.Errorf("%w: tag %q exceeds %d characters", ErrKnowledgeInvalid, tag, MaxKnowledgeTagRunes)
		}
		seen[tag] = true
		out = append(out, tag)
	}
	if len(out) > MaxKnowledgeTags {
		return nil, fmt.Errorf("%w: at most %d tags", ErrKnowledgeInvalid, MaxKnowledgeTags)
	}
	return out, nil
}

func validateKnowledgeTitle(title string) (string, error) {
	title = knowledgeTitle(title)
	switch {
	case title == "":
		return "", fmt.Errorf("%w: title is required", ErrKnowledgeInvalid)
	case utf8.RuneCountInString(title) > MaxKnowledgeTitleRunes:
		return "", fmt.Errorf("%w: title exceeds %d characters", ErrKnowledgeInvalid, MaxKnowledgeTitleRunes)
	}
	return title, nil
}

func validateKnowledgeContent(content string) (string, error) {
	content = strings.TrimSpace(content)
	switch {
	case content == "":
		return "", fmt.Errorf("%w: content is required", ErrKnowledgeInvalid)
	case utf8.RuneCountInString(content) > MaxKnowledgeContentRunes:
		return "", fmt.Errorf("%w: content exceeds %d characters", ErrKnowledgeInvalid, MaxKnowledgeContentRunes)
	}
	return content, nil
}

// validateKnowledgeSourceURL accepts an empty value or an absolute http(s) URL.
func validateKnowledgeSourceURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if utf8.RuneCountInString(raw) > MaxKnowledgeURLRunes {
		return "", fmt.Errorf("%w: source URL exceeds %d characters", ErrKnowledgeInvalid, MaxKnowledgeURLRunes)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || strings.ContainsAny(raw, " \t\r\n") {
		return "", fmt.Errorf("%w: source URL must be an absolute http(s) URL", ErrKnowledgeInvalid)
	}
	return raw, nil
}

// insertKnowledgeEntry inserts validated fields. Titles are unique
// case-insensitively across operator and agent entries.
func (d *DB) insertKnowledgeEntry(title, content string, tags []string, enabled bool, author string, taskID int64, sourceURL string) (*KnowledgeEntry, error) {
	var task any
	if taskID > 0 {
		task = taskID
	}
	e, err := scanKnowledgeEntry(d.QueryRow(`
INSERT INTO knowledge_base_entries(title, nkey, content, tags, enabled, author, task_id, source_url)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (nkey) DO NOTHING
RETURNING `+knowledgeCols, title, knowledgeNKey(title), content, marshalStringArray(tags), enabled, author, task, sourceURL))
	if err == sql.ErrNoRows {
		return nil, ErrKnowledgeTitleConflict
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// CreateKnowledgeEntry inserts one operator entry.
func (d *DB) CreateKnowledgeEntry(in KnowledgeEntryInput) (*KnowledgeEntry, error) {
	title, err := validateKnowledgeTitle(in.Title)
	if err != nil {
		return nil, err
	}
	content, err := validateKnowledgeContent(in.Content)
	if err != nil {
		return nil, err
	}
	tags, err := NormalizeKnowledgeTags(in.Tags)
	if err != nil {
		return nil, err
	}
	sourceURL, err := validateKnowledgeSourceURL(in.SourceURL)
	if err != nil {
		return nil, err
	}
	return d.insertKnowledgeEntry(title, content, tags, in.Enabled, KnowledgeAuthorOperator, 0, sourceURL)
}

// ListKnowledgeEntries returns every entry, most recently updated first.
func (d *DB) ListKnowledgeEntries() ([]*KnowledgeEntry, error) {
	rows, err := d.Query(`SELECT ` + knowledgeCols + ` FROM knowledge_base_entries ORDER BY updated_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*KnowledgeEntry{}
	for rows.Next() {
		e, err := scanKnowledgeEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

// GetKnowledgeEntry returns nil when id does not exist.
func (d *DB) GetKnowledgeEntry(id int64) (*KnowledgeEntry, error) {
	e, err := scanKnowledgeEntry(d.QueryRow(`SELECT `+knowledgeCols+` FROM knowledge_base_entries WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// PatchKnowledgeEntry changes only the supplied fields in one UPDATE, so two
// concurrent disjoint edits do not lose each other's changes. It is the
// operator path: any entry, agent-written ones included, can be edited.
func (d *DB) PatchKnowledgeEntry(id int64, patch KnowledgeEntryPatch) (*KnowledgeEntry, error) {
	if patch.Title == nil && patch.Content == nil && patch.Tags == nil && patch.Enabled == nil && patch.SourceURL == nil {
		return nil, fmt.Errorf("%w: no fields supplied", ErrKnowledgeInvalid)
	}
	var title, nkey, content, sourceURL *string
	if patch.Title != nil {
		t, err := validateKnowledgeTitle(*patch.Title)
		if err != nil {
			return nil, err
		}
		k := knowledgeNKey(t)
		title, nkey = &t, &k
	}
	if patch.Content != nil {
		c, err := validateKnowledgeContent(*patch.Content)
		if err != nil {
			return nil, err
		}
		content = &c
	}
	tagsArg := "{}"
	if patch.Tags != nil {
		tags, err := NormalizeKnowledgeTags(*patch.Tags)
		if err != nil {
			return nil, err
		}
		tagsArg = marshalStringArray(tags)
	}
	if patch.SourceURL != nil {
		u, err := validateKnowledgeSourceURL(*patch.SourceURL)
		if err != nil {
			return nil, err
		}
		sourceURL = &u
	}
	e, err := scanKnowledgeEntry(d.QueryRow(`UPDATE knowledge_base_entries
SET title=CASE WHEN $2 THEN $3::text ELSE title END,
    nkey=CASE WHEN $2 THEN $4::text ELSE nkey END,
    content=CASE WHEN $5 THEN $6::text ELSE content END,
    tags=CASE WHEN $7 THEN $8::text[] ELSE tags END,
    enabled=CASE WHEN $9 THEN $10::boolean ELSE enabled END,
    source_url=CASE WHEN $11 THEN $12::text ELSE source_url END
WHERE id=$1
RETURNING `+knowledgeCols,
		id,
		title != nil, title, nkey,
		content != nil, content,
		patch.Tags != nil, tagsArg,
		patch.Enabled != nil, patch.Enabled,
		sourceURL != nil, sourceURL,
	))
	if err == sql.ErrNoRows {
		return nil, ErrKnowledgeNotFound
	}
	if taskTemplateUniqueViolation(err) {
		return nil, ErrKnowledgeTitleConflict
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// DeleteKnowledgeEntry deletes one entry and reports whether it existed.
func (d *DB) DeleteKnowledgeEntry(id int64) (bool, error) {
	result, err := d.Exec(`DELETE FROM knowledge_base_entries WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n > 0, err
}

// KnowledgeIndex returns up to limit enabled entries (id, title, tags, author),
// most recently updated first, and the total number of enabled entries.
func (d *DB) KnowledgeIndex(limit int) ([]KnowledgeIndexItem, int, error) {
	if limit <= 0 {
		limit = 30
	}
	var total int
	if err := d.QueryRow(`SELECT count(*) FROM knowledge_base_entries WHERE enabled`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := d.Query(`SELECT id, title, array_to_json(tags)::text, author FROM knowledge_base_entries WHERE enabled
ORDER BY updated_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []KnowledgeIndexItem{}
	for rows.Next() {
		var it KnowledgeIndexItem
		var tagsJSON string
		if err := rows.Scan(&it.ID, &it.Title, &tagsJSON, &it.Author); err != nil {
			return nil, 0, err
		}
		if it.Tags, err = decodeKnowledgeTags(tagsJSON); err != nil {
			return nil, 0, err
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

// GetEnabledKnowledgeEntry returns an enabled entry, or nil when it does not
// exist or is disabled. Agents only ever see enabled entries.
func (d *DB) GetEnabledKnowledgeEntry(id int64) (*KnowledgeEntry, error) {
	e, err := d.GetKnowledgeEntry(id)
	if err != nil || e == nil || !e.Enabled {
		return nil, err
	}
	return e, nil
}

// SearchKnowledge returns up to limit enabled entries matching every keyword of
// query (case-insensitive, over title, tags and content), optionally restricted
// to one tag, and the number of matches before the limit. An empty query with
// a tag lists that tag. Ranking favours title and tag hits over content hits.
func (d *DB) SearchKnowledge(query, tag string, limit int) ([]KnowledgeEntry, int, error) {
	tokens := strings.Fields(strings.ToLower(query))
	tag = strings.ToLower(strings.Join(strings.Fields(tag), "-"))
	if len(tokens) == 0 && tag == "" {
		return nil, 0, fmt.Errorf("%w: query or tag is required", ErrKnowledgeInvalid)
	}
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}
	patterns := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		patterns = append(patterns, "%"+escapeLike(tok)+"%")
	}
	rows, err := d.Query(`SELECT `+knowledgeCols+` FROM knowledge_base_entries
WHERE enabled
  AND ($1::text = '' OR $1::text = ANY(tags))
  AND (cardinality($2::text[]) = 0
       OR lower(title || ' ' || array_to_string(tags, ' ') || ' ' || content) LIKE ALL($2::text[]))
ORDER BY updated_at DESC, id DESC
LIMIT $3`, tag, marshalStringArray(patterns), knowledgeSearchScanCap)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	type hit struct {
		e     KnowledgeEntry
		score int
	}
	var hits []hit
	for rows.Next() {
		e, err := scanKnowledgeEntry(rows)
		if err != nil {
			return nil, 0, err
		}
		hits = append(hits, hit{e: e, score: knowledgeScore(e, tokens)})
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].score > hits[j].score })
	total := len(hits)
	if len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]KnowledgeEntry, len(hits))
	for i := range hits {
		out[i] = hits[i].e
	}
	return out, total, nil
}

// knowledgeScore ranks a prefiltered entry: a token in the title is worth more
// than one in a tag, which is worth more than one in the content.
func knowledgeScore(e KnowledgeEntry, tokens []string) int {
	title := strings.ToLower(e.Title)
	tags := strings.ToLower(strings.Join(e.Tags, " "))
	content := strings.ToLower(e.Content)
	score := 0
	for _, tok := range tokens {
		if strings.Contains(title, tok) {
			score += 5
		}
		if strings.Contains(tags, tok) {
			score += 3
		}
		score += min(strings.Count(content, tok), 5)
	}
	return score
}

// escapeLike escapes the LIKE wildcards with the default backslash escape.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// validateAgentKnowledgeContent is validateKnowledgeContent with the tighter
// agent cap.
func validateAgentKnowledgeContent(content string) (string, error) {
	content, err := validateKnowledgeContent(content)
	if err != nil {
		return "", err
	}
	if utf8.RuneCountInString(content) > MaxKnowledgeAgentContentRunes {
		return "", fmt.Errorf("%w: an agent entry is capped at %d characters; distil it", ErrKnowledgeInvalid, MaxKnowledgeAgentContentRunes)
	}
	return content, nil
}

// AgentWriteKnowledge is the agent path (knowledge_base_write). With w.ID 0 it
// creates an enabled agent entry attributed to w.TaskID; otherwise it edits an
// enabled agent-written entry. Operator entries are never writable here
// (ErrKnowledgeForbidden) and disabled entries are invisible (ErrKnowledgeNotFound).
// created reports whether a new entry was inserted.
func (d *DB) AgentWriteKnowledge(w AgentKnowledgeWrite) (entry *KnowledgeEntry, created bool, err error) {
	var tags []string
	if w.Tags != nil {
		if tags, err = NormalizeKnowledgeTags(*w.Tags); err != nil {
			return nil, false, err
		}
	}
	if w.ID <= 0 {
		if w.Append {
			return nil, false, fmt.Errorf("%w: append needs the id of an existing entry", ErrKnowledgeInvalid)
		}
		title, err := validateKnowledgeTitle(w.Title)
		if err != nil {
			return nil, false, err
		}
		content, err := validateAgentKnowledgeContent(w.Content)
		if err != nil {
			return nil, false, err
		}
		if w.TaskID > 0 {
			var n int
			if err := d.QueryRow(`SELECT count(*) FROM knowledge_base_entries WHERE task_id=$1 AND author='agent'`, w.TaskID).Scan(&n); err != nil {
				return nil, false, err
			}
			if n >= MaxKnowledgeAgentEntriesPerTask {
				return nil, false, fmt.Errorf("%w (%d entries); update or append to an existing entry instead", ErrKnowledgeQuota, MaxKnowledgeAgentEntriesPerTask)
			}
		}
		if tags == nil {
			tags = []string{}
		}
		e, err := d.insertKnowledgeEntry(title, content, tags, true, KnowledgeAuthorAgent, w.TaskID, "")
		return e, err == nil, err
	}

	var title, nkey *string
	if strings.TrimSpace(w.Title) != "" {
		t, err := validateKnowledgeTitle(w.Title)
		if err != nil {
			return nil, false, err
		}
		k := knowledgeNKey(t)
		title, nkey = &t, &k
	}
	var content *string
	if strings.TrimSpace(w.Content) != "" {
		c, err := validateAgentKnowledgeContent(w.Content)
		if err != nil {
			return nil, false, err
		}
		content = &c
	} else if w.Append {
		return nil, false, fmt.Errorf("%w: append needs content", ErrKnowledgeInvalid)
	}
	if title == nil && content == nil && w.Tags == nil {
		return nil, false, fmt.Errorf("%w: nothing to change; supply title, content or tags", ErrKnowledgeInvalid)
	}
	tagsArg := "{}"
	if w.Tags != nil {
		tagsArg = marshalStringArray(tags)
	}
	// The length guard sits in the WHERE clause so an append is checked against
	// the content it is actually appended to.
	e, err := scanKnowledgeEntry(d.QueryRow(`UPDATE knowledge_base_entries
SET title=CASE WHEN $2 THEN $3::text ELSE title END,
    nkey=CASE WHEN $2 THEN $4::text ELSE nkey END,
    content=CASE WHEN NOT $5 THEN content WHEN $6 THEN content || E'\n\n' || $7::text ELSE $7::text END,
    tags=CASE WHEN $8 THEN $9::text[] ELSE tags END
WHERE id=$1 AND author='agent' AND enabled
  AND char_length(CASE WHEN NOT $5 THEN content WHEN $6 THEN content || E'\n\n' || $7::text ELSE $7::text END) <= $10
RETURNING `+knowledgeCols,
		w.ID,
		title != nil, title, nkey,
		content != nil, w.Append, content,
		w.Tags != nil, tagsArg,
		MaxKnowledgeAgentContentRunes,
	))
	if taskTemplateUniqueViolation(err) {
		return nil, false, ErrKnowledgeTitleConflict
	}
	if err == sql.ErrNoRows {
		cur, gerr := d.GetKnowledgeEntry(w.ID)
		switch {
		case gerr != nil:
			return nil, false, gerr
		case cur == nil || !cur.Enabled:
			return nil, false, ErrKnowledgeNotFound
		case cur.Author != KnowledgeAuthorAgent:
			return nil, false, ErrKnowledgeForbidden
		default:
			return nil, false, fmt.Errorf("%w: the entry would exceed %d characters; rewrite it condensed instead of appending", ErrKnowledgeInvalid, MaxKnowledgeAgentContentRunes)
		}
	}
	if err != nil {
		return nil, false, err
	}
	return &e, false, nil
}

// The knowledge base is global, so the exploration store (task-bound tool
// sets) and the asset store (the server-level tool set, for agents that run
// outside a task) both expose it to the agent tools.
func (s *ExplorationStore) KnowledgeIndex(limit int) ([]KnowledgeIndexItem, int, error) {
	return s.db.KnowledgeIndex(limit)
}

func (s *ExplorationStore) GetEnabledKnowledgeEntry(id int64) (*KnowledgeEntry, error) {
	return s.db.GetEnabledKnowledgeEntry(id)
}

func (s *ExplorationStore) SearchKnowledge(query, tag string, limit int) ([]KnowledgeEntry, int, error) {
	return s.db.SearchKnowledge(query, tag, limit)
}

func (s *ExplorationStore) AgentWriteKnowledge(w AgentKnowledgeWrite) (*KnowledgeEntry, bool, error) {
	return s.db.AgentWriteKnowledge(w)
}

func (s *AssetStore) KnowledgeIndex(limit int) ([]KnowledgeIndexItem, int, error) {
	return s.db.KnowledgeIndex(limit)
}

func (s *AssetStore) GetEnabledKnowledgeEntry(id int64) (*KnowledgeEntry, error) {
	return s.db.GetEnabledKnowledgeEntry(id)
}

func (s *AssetStore) SearchKnowledge(query, tag string, limit int) ([]KnowledgeEntry, int, error) {
	return s.db.SearchKnowledge(query, tag, limit)
}

func (s *AssetStore) AgentWriteKnowledge(w AgentKnowledgeWrite) (*KnowledgeEntry, bool, error) {
	return s.db.AgentWriteKnowledge(w)
}
