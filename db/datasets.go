package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Datasets are large collections of short Q&A entries (a question or
// situation, and the technique, payload or pattern that answers it) searched
// by the agents through dataset_search. See migrations/0045_datasets.sql.

// Dataset kinds.
const (
	DatasetKindImport = "import" // filled by an importer (HuggingFace or JSONL)
	DatasetKindManual = "manual" // curated by the operator in the panel
	DatasetKindAgent  = "agent"  // the built-in collection agents write into
)

// Dataset entry authors.
const (
	DatasetAuthorImport   = "import"
	DatasetAuthorOperator = "operator"
	DatasetAuthorAgent    = "agent"
)

// Dataset entry review statuses.
const (
	DatasetStatusUnverified = "unverified"
	DatasetStatusApproved   = "approved"
	DatasetStatusRejected   = "rejected"
)

// Dataset import states.
const (
	DatasetImportRunning = "running"
	DatasetImportOK      = "ok"
	DatasetImportError   = "error"
)

// AgentLessonsSlug is the dataset dataset_write records into.
const AgentLessonsSlug = "agent-lessons"

// Limits.
const (
	MaxDatasetSlugRunes        = 64
	MaxDatasetNameRunes        = 200
	MaxDatasetDescriptionRunes = 2000
	MaxDatasetQueryRunes       = 4000
	MaxDatasetAnswerRunes      = 32000
	MaxDatasetContextRunes     = 8000
	MaxDatasetTags             = 20
	// MaxDatasetAgentAnswerRunes caps an agent lesson: distilled, not dumped.
	MaxDatasetAgentAnswerRunes = 8000
	// MaxDatasetAgentEntriesPerTask bounds the new lessons the agents of one
	// task may record, so a looping agent cannot flood the collection.
	MaxDatasetAgentEntriesPerTask = 50
	// datasetImportBatch is the number of rows inserted per statement.
	datasetImportBatch = 500
	// datasetCountCap bounds the total counted for a ranked search.
	datasetCountCap = 1000
)

var (
	ErrDatasetInvalid   = errors.New("invalid dataset")
	ErrDatasetConflict  = errors.New("a dataset with this slug already exists")
	ErrDatasetNotFound  = errors.New("dataset not found")
	ErrDatasetForbidden = errors.New("dataset entry is read-only to agents")
	ErrDatasetQuota     = errors.New("dataset lesson quota reached for this task")
)

// Dataset is one collection, with its entry counts.
type Dataset struct {
	ID              int64           `json:"id"`
	Slug            string          `json:"slug"`
	Name            string          `json:"name"`
	Description     string          `json:"description"`
	Category        string          `json:"category"`
	License         string          `json:"license"`
	SourceURL       string          `json:"source_url"`
	Kind            string          `json:"kind"`
	Spec            json.RawMessage `json:"spec"`
	Enabled         bool            `json:"enabled"`
	ImportStatus    string          `json:"import_status"`
	ImportProgress  int             `json:"import_progress"`
	ImportError     string          `json:"import_error"`
	LastImportAt    *time.Time      `json:"last_import_at,omitempty"`
	EntryCount      int             `json:"entry_count"`
	UnverifiedCount int             `json:"unverified_count"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

// DatasetInput creates a dataset.
type DatasetInput struct {
	Slug        string
	Name        string
	Description string
	Category    string
	License     string
	SourceURL   string
	Kind        string // import or manual
	Spec        json.RawMessage
	Enabled     bool
}

// DatasetPatch changes only the non-nil fields.
type DatasetPatch struct {
	Name        *string
	Description *string
	Category    *string
	License     *string
	SourceURL   *string
	Enabled     *bool
	Spec        json.RawMessage // nil = unchanged
}

// DatasetEntry is one Q&A entry, with its dataset's labels.
type DatasetEntry struct {
	ID            int64     `json:"id"`
	DatasetID     int64     `json:"dataset_id"`
	DatasetSlug   string    `json:"dataset"`
	DatasetName   string    `json:"dataset_name"`
	License       string    `json:"license"`
	Category      string    `json:"category"`
	Query         string    `json:"query"`
	Answer        string    `json:"answer"`
	Context       string    `json:"context"`
	Tags          []string  `json:"tags"`
	Author        string    `json:"author"`
	Status        string    `json:"status"`
	TaskID        *int64    `json:"task_id,omitempty"`
	FindingID     *int64    `json:"finding_id,omitempty"`
	Confirmations int       `json:"confirmations"`
	Rank          float64   `json:"rank,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// DatasetRow is one entry to store: an imported row or an operator entry.
type DatasetRow struct {
	Query   string   `json:"query"`
	Answer  string   `json:"answer"`
	Context string   `json:"context,omitempty"`
	Tags    []string `json:"tags,omitempty"`
}

// DatasetEntryPatch is the operator edit of one entry.
type DatasetEntryPatch struct {
	Query   *string
	Answer  *string
	Context *string
	Tags    *[]string
	Status  *string
}

// DatasetSearch filters a search. Agent searches only see enabled datasets and
// never rejected entries.
type DatasetSearch struct {
	Query     string
	Dataset   string // slug
	DatasetID int64
	Category  string
	Status    string
	Author    string
	Tag       string
	Agent     bool
	Limit     int
	Offset    int
}

// AgentDatasetWrite is one dataset_write call. ID 0 records a lesson (or
// confirms an identical one); otherwise it edits that agent lesson.
type AgentDatasetWrite struct {
	ID        int64
	Query     string
	Answer    string
	Context   string
	Tags      *[]string
	FindingID int64
	TaskID    int64 // 0 outside a task
}

var datasetSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// NormalizeDatasetSlug lowercases and hyphenates a slug and validates it.
func NormalizeDatasetSlug(raw string) (string, error) {
	slug := strings.ToLower(strings.Join(strings.Fields(raw), "-"))
	slug = strings.ReplaceAll(slug, "/", "-")
	switch {
	case slug == "":
		return "", fmt.Errorf("%w: slug is required", ErrDatasetInvalid)
	case utf8.RuneCountInString(slug) > MaxDatasetSlugRunes:
		return "", fmt.Errorf("%w: slug exceeds %d characters", ErrDatasetInvalid, MaxDatasetSlugRunes)
	case !datasetSlugRe.MatchString(slug):
		return "", fmt.Errorf("%w: slug may only contain a-z, 0-9, '.', '_' and '-'", ErrDatasetInvalid)
	}
	return slug, nil
}

func capRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max])
}

func datasetText(field, s string, max int, required bool) (string, error) {
	s = strings.TrimSpace(strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), ""))
	switch {
	case s == "" && required:
		return "", fmt.Errorf("%w: %s is required", ErrDatasetInvalid, field)
	case utf8.RuneCountInString(s) > max:
		return "", fmt.Errorf("%w: %s exceeds %d characters", ErrDatasetInvalid, field, max)
	}
	return s, nil
}

// datasetContentHash identifies an entry inside its dataset regardless of
// case and whitespace.
func datasetContentHash(query, answer string) string {
	norm := func(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }
	sum := sha256.Sum256([]byte(norm(query) + "\x00" + norm(answer)))
	return hex.EncodeToString(sum[:])
}

func validDatasetStatus(s string) bool {
	return s == DatasetStatusUnverified || s == DatasetStatusApproved || s == DatasetStatusRejected
}

const datasetCols = `d.id, d.slug, d.name, d.description, d.category, d.license, d.source_url, d.kind, d.spec::text,
d.enabled, d.import_status, d.import_progress, d.import_error, d.last_import_at, d.created_at, d.updated_at,
COALESCE(c.total, 0), COALESCE(c.unverified, 0)`

const datasetFrom = ` FROM datasets d LEFT JOIN (
    SELECT dataset_id, count(*) AS total, count(*) FILTER (WHERE status = 'unverified') AS unverified
    FROM dataset_entries GROUP BY dataset_id) c ON c.dataset_id = d.id`

func scanDataset(row interface{ Scan(...any) error }) (Dataset, error) {
	var ds Dataset
	var spec string
	var last sql.NullTime
	err := row.Scan(&ds.ID, &ds.Slug, &ds.Name, &ds.Description, &ds.Category, &ds.License, &ds.SourceURL, &ds.Kind, &spec,
		&ds.Enabled, &ds.ImportStatus, &ds.ImportProgress, &ds.ImportError, &last, &ds.CreatedAt, &ds.UpdatedAt,
		&ds.EntryCount, &ds.UnverifiedCount)
	if err != nil {
		return ds, err
	}
	ds.Spec = json.RawMessage(spec)
	if last.Valid {
		ds.LastImportAt = &last.Time
	}
	return ds, nil
}

// ListDatasets returns every dataset, the agent collection first.
func (d *DB) ListDatasets() ([]*Dataset, error) {
	rows, err := d.Query(`SELECT ` + datasetCols + datasetFrom + ` ORDER BY (d.kind = 'agent') DESC, d.name, d.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Dataset{}
	for rows.Next() {
		ds, err := scanDataset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &ds)
	}
	return out, rows.Err()
}

// GetDataset returns nil when id does not exist.
func (d *DB) GetDataset(id int64) (*Dataset, error) {
	ds, err := scanDataset(d.QueryRow(`SELECT `+datasetCols+datasetFrom+` WHERE d.id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &ds, nil
}

// GetDatasetBySlug returns nil when slug does not exist.
func (d *DB) GetDatasetBySlug(slug string) (*Dataset, error) {
	ds, err := scanDataset(d.QueryRow(`SELECT `+datasetCols+datasetFrom+` WHERE d.slug=$1`, strings.ToLower(strings.TrimSpace(slug))))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &ds, nil
}

func normalizeDatasetMeta(name, description, category, license, sourceURL string) (string, string, string, string, string, error) {
	name, err := datasetText("name", strings.Join(strings.Fields(name), " "), MaxDatasetNameRunes, true)
	if err != nil {
		return "", "", "", "", "", err
	}
	description, err = datasetText("description", description, MaxDatasetDescriptionRunes, false)
	if err != nil {
		return "", "", "", "", "", err
	}
	category = strings.ToLower(strings.Join(strings.Fields(category), "-"))
	if utf8.RuneCountInString(category) > 40 {
		return "", "", "", "", "", fmt.Errorf("%w: category exceeds 40 characters", ErrDatasetInvalid)
	}
	license, err = datasetText("license", license, 100, false)
	if err != nil {
		return "", "", "", "", "", err
	}
	sourceURL, err = validateKnowledgeSourceURL(sourceURL)
	if err != nil {
		return "", "", "", "", "", fmt.Errorf("%w: source URL must be an absolute http(s) URL", ErrDatasetInvalid)
	}
	return name, description, category, license, sourceURL, nil
}

func datasetSpecArg(spec json.RawMessage) (string, error) {
	if len(spec) == 0 {
		return "{}", nil
	}
	var obj map[string]any
	if err := json.Unmarshal(spec, &obj); err != nil || obj == nil {
		return "", fmt.Errorf("%w: spec must be a JSON object", ErrDatasetInvalid)
	}
	return string(spec), nil
}

// CreateDataset inserts one import or manual dataset.
func (d *DB) CreateDataset(in DatasetInput) (*Dataset, error) {
	slug, err := NormalizeDatasetSlug(in.Slug)
	if err != nil {
		return nil, err
	}
	if in.Kind == "" {
		in.Kind = DatasetKindManual
	}
	if in.Kind != DatasetKindImport && in.Kind != DatasetKindManual {
		return nil, fmt.Errorf("%w: kind must be import or manual", ErrDatasetInvalid)
	}
	name, description, category, license, sourceURL, err := normalizeDatasetMeta(in.Name, in.Description, in.Category, in.License, in.SourceURL)
	if err != nil {
		return nil, err
	}
	spec, err := datasetSpecArg(in.Spec)
	if err != nil {
		return nil, err
	}
	var id int64
	err = d.QueryRow(`INSERT INTO datasets(slug, name, description, category, license, source_url, kind, spec, enabled)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9) ON CONFLICT (slug) DO NOTHING RETURNING id`,
		slug, name, description, category, license, sourceURL, in.Kind, spec, in.Enabled).Scan(&id)
	if err == sql.ErrNoRows {
		return nil, ErrDatasetConflict
	}
	if err != nil {
		return nil, err
	}
	return d.GetDataset(id)
}

// PatchDataset changes the supplied fields of one dataset.
func (d *DB) PatchDataset(id int64, p DatasetPatch) (*Dataset, error) {
	cur, err := d.GetDataset(id)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, ErrDatasetNotFound
	}
	pick := func(v *string, old string) string {
		if v != nil {
			return *v
		}
		return old
	}
	name, description, category, license, sourceURL, err := normalizeDatasetMeta(
		pick(p.Name, cur.Name), pick(p.Description, cur.Description), pick(p.Category, cur.Category),
		pick(p.License, cur.License), pick(p.SourceURL, cur.SourceURL))
	if err != nil {
		return nil, err
	}
	enabled := cur.Enabled
	if p.Enabled != nil {
		enabled = *p.Enabled
	}
	spec := string(cur.Spec)
	if p.Spec != nil {
		if spec, err = datasetSpecArg(p.Spec); err != nil {
			return nil, err
		}
	}
	if _, err := d.Exec(`UPDATE datasets SET name=$2, description=$3, category=$4, license=$5, source_url=$6, enabled=$7, spec=$8::jsonb WHERE id=$1`,
		id, name, description, category, license, sourceURL, enabled, spec); err != nil {
		return nil, err
	}
	return d.GetDataset(id)
}

// DeleteDataset deletes a dataset and its entries. The agent collection cannot
// be deleted (ErrDatasetForbidden).
func (d *DB) DeleteDataset(id int64) (bool, error) {
	var kind string
	err := d.QueryRow(`SELECT kind FROM datasets WHERE id=$1`, id).Scan(&kind)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if kind == DatasetKindAgent {
		return false, fmt.Errorf("%w: the agent lessons collection cannot be deleted", ErrDatasetForbidden)
	}
	res, err := d.Exec(`DELETE FROM datasets WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// SetDatasetImportState records an importer's progress. status "running"
// resets the error; "ok" stamps last_import_at.
func (d *DB) SetDatasetImportState(id int64, status string, progress int, errMsg string) error {
	_, err := d.Exec(`UPDATE datasets SET import_status=$2, import_progress=$3, import_error=$4,
    last_import_at = CASE WHEN $2 = 'ok' THEN now() ELSE last_import_at END
WHERE id=$1`, id, status, progress, capRunes(errMsg, 2000))
	return err
}

// ResetStaleDatasetImports marks imports left "running" by a restart as failed.
func (d *DB) ResetStaleDatasetImports() error {
	_, err := d.Exec(`UPDATE datasets SET import_status='error', import_error='interrupted by a server restart; import again'
WHERE import_status='running'`)
	return err
}

// ClearDatasetImportedEntries deletes a dataset's imported rows (before a
// re-import); operator and agent rows are kept.
func (d *DB) ClearDatasetImportedEntries(ctx context.Context, datasetID int64) error {
	_, err := d.ExecContext(ctx, `DELETE FROM dataset_entries WHERE dataset_id=$1 AND author='import'`, datasetID)
	return err
}

// normalizeDatasetRow validates and cleans one row. Imported rows that are too
// long are cut rather than refused, so one oversized row does not fail a whole
// import; an empty query or answer is refused.
func normalizeDatasetRow(r DatasetRow, truncate bool) (DatasetRow, error) {
	clean := func(s string, max int) string {
		s = strings.TrimSpace(strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), ""))
		if truncate {
			s = capRunes(s, max)
		}
		return s
	}
	out := DatasetRow{
		Query:   clean(r.Query, MaxDatasetQueryRunes),
		Answer:  clean(r.Answer, MaxDatasetAnswerRunes),
		Context: clean(r.Context, MaxDatasetContextRunes),
	}
	var err error
	if out.Query, err = datasetText("query", out.Query, MaxDatasetQueryRunes, true); err != nil {
		return out, err
	}
	if out.Answer, err = datasetText("answer", out.Answer, MaxDatasetAnswerRunes, true); err != nil {
		return out, err
	}
	if out.Context, err = datasetText("context", out.Context, MaxDatasetContextRunes, false); err != nil {
		return out, err
	}
	tags := r.Tags
	if truncate && len(tags) > MaxDatasetTags {
		tags = tags[:MaxDatasetTags]
	}
	if out.Tags, err = NormalizeKnowledgeTags(tags); err != nil {
		if !truncate {
			return out, fmt.Errorf("%w: %v", ErrDatasetInvalid, err)
		}
		out.Tags = []string{}
	}
	return out, nil
}

// InsertDatasetRows stores imported rows in batches, skipping invalid rows and
// rows already present. It returns how many rows were inserted and skipped.
func (d *DB) InsertDatasetRows(ctx context.Context, datasetID int64, rows []DatasetRow) (inserted, skipped int, err error) {
	for start := 0; start < len(rows); start += datasetImportBatch {
		end := min(start+datasetImportBatch, len(rows))
		var qs, as, cs, ts, hs []string
		seen := map[string]bool{}
		for _, r := range rows[start:end] {
			nr, verr := normalizeDatasetRow(r, true)
			if verr != nil {
				skipped++
				continue
			}
			h := datasetContentHash(nr.Query, nr.Answer)
			if seen[h] {
				skipped++
				continue
			}
			seen[h] = true
			qs, as, cs, hs = append(qs, nr.Query), append(as, nr.Answer), append(cs, nr.Context), append(hs, h)
			ts = append(ts, strings.Join(nr.Tags, "\x1f"))
		}
		if len(qs) == 0 {
			continue
		}
		res, err := d.ExecContext(ctx, `
INSERT INTO dataset_entries(dataset_id, query, answer, context, tags, author, status, content_hash)
SELECT $1, u.q, u.a, u.c, CASE WHEN u.t = '' THEN '{}'::text[] ELSE string_to_array(u.t, E'\x1f') END,
       'import', 'approved', u.h
FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[]) AS u(q, a, c, t, h)
ON CONFLICT (dataset_id, content_hash) DO NOTHING`,
			datasetID, marshalStringArray(qs), marshalStringArray(as), marshalStringArray(cs), marshalStringArray(ts), marshalStringArray(hs))
		if err != nil {
			return inserted, skipped, err
		}
		n, _ := res.RowsAffected()
		inserted += int(n)
		skipped += len(qs) - int(n)
	}
	return inserted, skipped, nil
}

const datasetEntryCols = `e.id, e.dataset_id, d.slug, d.name, d.license, d.category, e.query, e.answer, e.context,
array_to_json(e.tags)::text, e.author, e.status, e.task_id, e.finding_id, e.confirmations, e.created_at, e.updated_at`

func scanDatasetEntry(row interface{ Scan(...any) error }, withRank bool) (DatasetEntry, error) {
	var e DatasetEntry
	var tags string
	var task, finding sql.NullInt64
	dest := []any{&e.ID, &e.DatasetID, &e.DatasetSlug, &e.DatasetName, &e.License, &e.Category, &e.Query, &e.Answer, &e.Context,
		&tags, &e.Author, &e.Status, &task, &finding, &e.Confirmations, &e.CreatedAt, &e.UpdatedAt}
	if withRank {
		dest = append(dest, &e.Rank)
	}
	if err := row.Scan(dest...); err != nil {
		return e, err
	}
	if task.Valid {
		e.TaskID = &task.Int64
	}
	if finding.Valid {
		e.FindingID = &finding.Int64
	}
	var err error
	e.Tags, err = decodeKnowledgeTags(tags)
	return e, err
}

// GetDatasetEntry returns nil when id does not exist.
func (d *DB) GetDatasetEntry(id int64) (*DatasetEntry, error) {
	e, err := scanDatasetEntry(d.QueryRow(`SELECT `+datasetEntryCols+` FROM dataset_entries e JOIN datasets d ON d.id = e.dataset_id WHERE e.id=$1`, id), false)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// GetAgentVisibleDatasetEntry returns an entry an agent may read: in an
// enabled dataset and not rejected; nil otherwise.
func (d *DB) GetAgentVisibleDatasetEntry(id int64) (*DatasetEntry, error) {
	e, err := scanDatasetEntry(d.QueryRow(`SELECT `+datasetEntryCols+` FROM dataset_entries e JOIN datasets d ON d.id = e.dataset_id
WHERE e.id=$1 AND d.enabled AND e.status <> 'rejected'`, id), false)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// datasetRankBoost weighs a text match by trust: operator entries and
// approved lessons first, unverified lessons last, and lessons several agents
// confirmed above single ones.
const datasetRankBoost = `(CASE WHEN e.author = 'operator' OR (e.author = 'agent' AND e.status = 'approved') THEN 2.0
      WHEN e.status = 'unverified' THEN 0.7 ELSE 1.0 END) * (1 + LEAST(e.confirmations - 1, 4) * 0.1)`

// SearchDatasetEntries searches entries. With a query it ranks full-text
// matches (any of the words, the more and the rarer the better) by trust;
// without one it lists the newest entries. total is capped at 1000 for a
// ranked search.
func (d *DB) SearchDatasetEntries(s DatasetSearch) ([]DatasetEntry, int, error) {
	if s.Limit <= 0 {
		s.Limit = 10
	}
	if s.Limit > 200 {
		s.Limit = 200
	}
	if s.Offset < 0 {
		s.Offset = 0
	}
	where := []string{"true"}
	args := []any{}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if s.Agent {
		where = append(where, "d.enabled", "e.status <> 'rejected'")
	}
	if slug := strings.ToLower(strings.TrimSpace(s.Dataset)); slug != "" {
		where = append(where, "d.slug = "+arg(slug))
	}
	if s.DatasetID > 0 {
		where = append(where, "d.id = "+arg(s.DatasetID))
	}
	if c := strings.ToLower(strings.TrimSpace(s.Category)); c != "" {
		where = append(where, "d.category = "+arg(c))
	}
	if st := strings.TrimSpace(s.Status); st != "" {
		if !validDatasetStatus(st) {
			return nil, 0, fmt.Errorf("%w: unknown status %q", ErrDatasetInvalid, st)
		}
		where = append(where, "e.status = "+arg(st))
	}
	if a := strings.TrimSpace(s.Author); a != "" {
		where = append(where, "e.author = "+arg(a))
	}
	if tag := strings.ToLower(strings.TrimSpace(s.Tag)); tag != "" {
		where = append(where, arg(tag)+" = ANY(e.tags)")
	}
	q := strings.TrimSpace(s.Query)
	from := ` FROM dataset_entries e JOIN datasets d ON d.id = e.dataset_id`
	if q == "" {
		cond := strings.Join(where, " AND ")
		var total int
		if err := d.QueryRow(`SELECT count(*)`+from+` WHERE `+cond, args...).Scan(&total); err != nil {
			return nil, 0, err
		}
		limit, offset := arg(s.Limit), arg(s.Offset)
		rows, err := d.Query(`SELECT `+datasetEntryCols+`, 0::float8`+from+` WHERE `+cond+
			` ORDER BY e.updated_at DESC, e.id DESC LIMIT `+limit+` OFFSET `+offset, args...)
		if err != nil {
			return nil, 0, err
		}
		return collectDatasetEntries(rows, total)
	}
	// Any-word match: plainto_tsquery joins the stemmed words with &, which is
	// turned into |, so ts_rank_cd rewards entries that match more of them.
	tsq := "replace(plainto_tsquery('english', " + arg(q) + ")::text, ' & ', ' | ')::tsquery"
	from += `, LATERAL (SELECT ` + tsq + ` AS q) tq`
	where = append(where, "tq.q::text <> ''", "e.search @@ tq.q")
	cond := strings.Join(where, " AND ")
	var total int
	if err := d.QueryRow(`SELECT count(*) FROM (SELECT 1`+from+` WHERE `+cond+` LIMIT `+fmt.Sprint(datasetCountCap)+`) x`, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit, offset := arg(s.Limit), arg(s.Offset)
	rows, err := d.Query(`SELECT `+datasetEntryCols+`, (ts_rank_cd(e.search, tq.q, 32) * `+datasetRankBoost+`)::float8 AS rank`+from+` WHERE `+cond+
		` ORDER BY rank DESC, e.id DESC LIMIT `+limit+` OFFSET `+offset, args...)
	if err != nil {
		return nil, 0, err
	}
	return collectDatasetEntries(rows, total)
}

func collectDatasetEntries(rows *sql.Rows, total int) ([]DatasetEntry, int, error) {
	defer rows.Close()
	out := []DatasetEntry{}
	for rows.Next() {
		e, err := scanDatasetEntry(rows, true)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// CreateDatasetEntry inserts one operator entry (approved).
func (d *DB) CreateDatasetEntry(datasetID int64, r DatasetRow) (*DatasetEntry, error) {
	nr, err := normalizeDatasetRow(r, false)
	if err != nil {
		return nil, err
	}
	var id int64
	err = d.QueryRow(`INSERT INTO dataset_entries(dataset_id, query, answer, context, tags, author, status, content_hash)
SELECT id, $2, $3, $4, $5, 'operator', 'approved', $6 FROM datasets WHERE id=$1
ON CONFLICT (dataset_id, content_hash) DO NOTHING RETURNING id`,
		datasetID, nr.Query, nr.Answer, nr.Context, marshalStringArray(nr.Tags), datasetContentHash(nr.Query, nr.Answer)).Scan(&id)
	if err == sql.ErrNoRows {
		if ds, gerr := d.GetDataset(datasetID); gerr == nil && ds == nil {
			return nil, ErrDatasetNotFound
		}
		return nil, fmt.Errorf("%w: an identical entry already exists in this dataset", ErrDatasetInvalid)
	}
	if err != nil {
		return nil, err
	}
	return d.GetDatasetEntry(id)
}

// PatchDatasetEntry is the operator edit: any entry, any field, and the
// review status. Editing an entry's text makes it operator-maintained.
func (d *DB) PatchDatasetEntry(id int64, p DatasetEntryPatch) (*DatasetEntry, error) {
	cur, err := d.GetDatasetEntry(id)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, ErrDatasetNotFound
	}
	r := DatasetRow{Query: cur.Query, Answer: cur.Answer, Context: cur.Context, Tags: cur.Tags}
	textChanged := false
	if p.Query != nil {
		r.Query, textChanged = *p.Query, true
	}
	if p.Answer != nil {
		r.Answer, textChanged = *p.Answer, true
	}
	if p.Context != nil {
		r.Context, textChanged = *p.Context, true
	}
	if p.Tags != nil {
		r.Tags = *p.Tags
	}
	nr, err := normalizeDatasetRow(r, false)
	if err != nil {
		return nil, err
	}
	status := cur.Status
	if p.Status != nil {
		if !validDatasetStatus(*p.Status) {
			return nil, fmt.Errorf("%w: unknown status %q", ErrDatasetInvalid, *p.Status)
		}
		status = *p.Status
	}
	_, err = d.Exec(`UPDATE dataset_entries SET query=$2, answer=$3, context=$4, tags=$5, status=$6, content_hash=$7,
    author = CASE WHEN $8 AND author = 'import' THEN 'operator' ELSE author END
WHERE id=$1`, id, nr.Query, nr.Answer, nr.Context, marshalStringArray(nr.Tags), status, datasetContentHash(nr.Query, nr.Answer), textChanged)
	if taskTemplateUniqueViolation(err) {
		return nil, fmt.Errorf("%w: an identical entry already exists in this dataset", ErrDatasetInvalid)
	}
	if err != nil {
		return nil, err
	}
	return d.GetDatasetEntry(id)
}

// SetDatasetEntriesStatus sets the review status of several entries.
func (d *DB) SetDatasetEntriesStatus(ids []int64, status string) (int, error) {
	if !validDatasetStatus(status) {
		return 0, fmt.Errorf("%w: unknown status %q", ErrDatasetInvalid, status)
	}
	if len(ids) == 0 {
		return 0, nil
	}
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = fmt.Sprint(id)
	}
	res, err := d.Exec(`UPDATE dataset_entries SET status=$1 WHERE id = ANY($2::bigint[]) AND status <> $1`, status, "{"+strings.Join(parts, ",")+"}")
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// DeleteDatasetEntry deletes one entry and reports whether it existed.
func (d *DB) DeleteDatasetEntry(id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM dataset_entries WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DatasetCategories lists the categories of the enabled datasets, with their
// entry counts, for the agents' overview.
func (d *DB) DatasetSummary() (datasets []DatasetSummaryItem, total int, err error) {
	rows, err := d.Query(`SELECT d.slug, d.name, d.category, d.license, d.kind, count(e.id)
FROM datasets d LEFT JOIN dataset_entries e ON e.dataset_id = d.id AND e.status <> 'rejected'
WHERE d.enabled GROUP BY d.id ORDER BY (d.kind = 'agent') DESC, d.name`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []DatasetSummaryItem{}
	for rows.Next() {
		var it DatasetSummaryItem
		if err := rows.Scan(&it.Slug, &it.Name, &it.Category, &it.License, &it.Kind, &it.Entries); err != nil {
			return nil, 0, err
		}
		total += it.Entries
		out = append(out, it)
	}
	return out, total, rows.Err()
}

// DatasetSummaryItem is one enabled dataset in the agents' overview.
type DatasetSummaryItem struct {
	Slug     string `json:"dataset"`
	Name     string `json:"name"`
	Category string `json:"category,omitempty"`
	License  string `json:"license,omitempty"`
	Kind     string `json:"kind"`
	Entries  int    `json:"entries"`
}

// AgentWriteDataset is the dataset_write path. With w.ID 0 it records a new
// unverified lesson in the agent collection, or, when an identical lesson
// exists, confirms it (result "confirmed"). With w.ID it edits an agent lesson,
// which goes back to unverified for review. Imported and operator entries are
// never writable here, and rejected lessons cannot be edited.
func (d *DB) AgentWriteDataset(w AgentDatasetWrite) (*DatasetEntry, string, error) {
	var tags []string
	if w.Tags != nil {
		t, err := NormalizeKnowledgeTags(*w.Tags)
		if err != nil {
			return nil, "", fmt.Errorf("%w: %v", ErrDatasetInvalid, err)
		}
		tags = t
	}
	if w.FindingID > 0 {
		var ok bool
		if err := d.QueryRow(`SELECT EXISTS (SELECT 1 FROM findings WHERE id=$1 AND ($2 = 0 OR task_id = $2))`, w.FindingID, w.TaskID).Scan(&ok); err != nil {
			return nil, "", err
		}
		if !ok {
			return nil, "", fmt.Errorf("%w: finding %d does not exist in this task", ErrDatasetInvalid, w.FindingID)
		}
	}
	var task, finding any
	if w.TaskID > 0 {
		task = w.TaskID
	}
	if w.FindingID > 0 {
		finding = w.FindingID
	}

	if w.ID > 0 {
		cur, err := d.GetDatasetEntry(w.ID)
		if err != nil {
			return nil, "", err
		}
		if cur == nil {
			return nil, "", ErrDatasetNotFound
		}
		if cur.Author != DatasetAuthorAgent || cur.Status == DatasetStatusRejected {
			return nil, "", ErrDatasetForbidden
		}
		r := DatasetRow{Query: cur.Query, Answer: cur.Answer, Context: cur.Context, Tags: cur.Tags}
		if strings.TrimSpace(w.Query) != "" {
			r.Query = w.Query
		}
		if strings.TrimSpace(w.Answer) != "" {
			r.Answer = w.Answer
		}
		if strings.TrimSpace(w.Context) != "" {
			r.Context = w.Context
		}
		if w.Tags != nil {
			r.Tags = tags
		}
		nr, err := normalizeAgentDatasetRow(r)
		if err != nil {
			return nil, "", err
		}
		_, err = d.Exec(`UPDATE dataset_entries SET query=$2, answer=$3, context=$4, tags=$5, content_hash=$6, status='unverified',
    finding_id = COALESCE($7, finding_id)
WHERE id=$1 AND author='agent' AND status <> 'rejected'`,
			w.ID, nr.Query, nr.Answer, nr.Context, marshalStringArray(nr.Tags), datasetContentHash(nr.Query, nr.Answer), finding)
		if taskTemplateUniqueViolation(err) {
			return nil, "", fmt.Errorf("%w: an identical lesson already exists; record it without id to confirm it", ErrDatasetInvalid)
		}
		if err != nil {
			return nil, "", err
		}
		e, err := d.GetDatasetEntry(w.ID)
		return e, "updated", err
	}

	if tags == nil {
		tags = []string{}
	}
	nr, err := normalizeAgentDatasetRow(DatasetRow{Query: w.Query, Answer: w.Answer, Context: w.Context, Tags: tags})
	if err != nil {
		return nil, "", err
	}
	var datasetID int64
	if err := d.QueryRow(`SELECT id FROM datasets WHERE slug=$1`, AgentLessonsSlug).Scan(&datasetID); err != nil {
		if err == sql.ErrNoRows {
			return nil, "", fmt.Errorf("%w: the agent lessons collection is missing", ErrDatasetNotFound)
		}
		return nil, "", err
	}
	hash := datasetContentHash(nr.Query, nr.Answer)
	// An identical lesson is confirmed instead of duplicated; its tags grow.
	var id int64
	err = d.QueryRow(`UPDATE dataset_entries SET confirmations = confirmations + 1,
    tags = ARRAY(SELECT DISTINCT unnest(tags || $3::text[]) LIMIT 20),
    finding_id = COALESCE(finding_id, $4)
WHERE dataset_id=$1 AND content_hash=$2 RETURNING id`, datasetID, hash, marshalStringArray(nr.Tags), finding).Scan(&id)
	if err == nil {
		e, err := d.GetDatasetEntry(id)
		return e, "confirmed", err
	}
	if err != sql.ErrNoRows {
		return nil, "", err
	}
	if w.TaskID > 0 {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM dataset_entries WHERE task_id=$1 AND author='agent'`, w.TaskID).Scan(&n); err != nil {
			return nil, "", err
		}
		if n >= MaxDatasetAgentEntriesPerTask {
			return nil, "", fmt.Errorf("%w (%d lessons); update an existing lesson by id instead", ErrDatasetQuota, MaxDatasetAgentEntriesPerTask)
		}
	}
	err = d.QueryRow(`INSERT INTO dataset_entries(dataset_id, query, answer, context, tags, author, status, task_id, finding_id, content_hash)
VALUES ($1,$2,$3,$4,$5,'agent','unverified',$6,$7,$8)
ON CONFLICT (dataset_id, content_hash) DO UPDATE SET confirmations = dataset_entries.confirmations + 1
RETURNING id`, datasetID, nr.Query, nr.Answer, nr.Context, marshalStringArray(nr.Tags), task, finding, hash).Scan(&id)
	if err != nil {
		return nil, "", err
	}
	e, err := d.GetDatasetEntry(id)
	return e, "created", err
}

func normalizeAgentDatasetRow(r DatasetRow) (DatasetRow, error) {
	nr, err := normalizeDatasetRow(r, false)
	if err != nil {
		return nr, err
	}
	if utf8.RuneCountInString(nr.Answer) > MaxDatasetAgentAnswerRunes {
		return nr, fmt.Errorf("%w: answer exceeds %d characters; distil it", ErrDatasetInvalid, MaxDatasetAgentAnswerRunes)
	}
	return nr, nil
}

// Datasets are global: the exploration store (task tool sets) and the asset
// store (agents outside a task) both expose them to the agent tools.
func (s *ExplorationStore) SearchDatasetEntries(q DatasetSearch) ([]DatasetEntry, int, error) {
	return s.db.SearchDatasetEntries(q)
}

func (s *ExplorationStore) GetAgentVisibleDatasetEntry(id int64) (*DatasetEntry, error) {
	return s.db.GetAgentVisibleDatasetEntry(id)
}

func (s *ExplorationStore) DatasetSummary() ([]DatasetSummaryItem, int, error) {
	return s.db.DatasetSummary()
}

func (s *ExplorationStore) AgentWriteDataset(w AgentDatasetWrite) (*DatasetEntry, string, error) {
	return s.db.AgentWriteDataset(w)
}

func (s *AssetStore) SearchDatasetEntries(q DatasetSearch) ([]DatasetEntry, int, error) {
	return s.db.SearchDatasetEntries(q)
}

func (s *AssetStore) GetAgentVisibleDatasetEntry(id int64) (*DatasetEntry, error) {
	return s.db.GetAgentVisibleDatasetEntry(id)
}

func (s *AssetStore) DatasetSummary() ([]DatasetSummaryItem, int, error) {
	return s.db.DatasetSummary()
}

func (s *AssetStore) AgentWriteDataset(w AgentDatasetWrite) (*DatasetEntry, string, error) {
	return s.db.AgentWriteDataset(w)
}
