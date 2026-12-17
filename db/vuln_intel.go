package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Vulnerability intelligence sources.
const (
	VulnIntelKEV  = "kev"
	VulnIntelEPSS = "epss"
)

// MaxVulnIntelLookup caps how many CVE ids one lookup resolves.
const MaxVulnIntelLookup = 200

// epssBatchRows is how many EPSS rows one INSERT carries.
const epssBatchRows = 10000

var ErrVulnIntelInvalid = errors.New("invalid vulnerability intel data")

// cveIDRE matches a CVE id anywhere in free text, case-insensitively.
var cveIDRE = regexp.MustCompile(`(?i)\bCVE-(\d{4})-(\d{4,7})\b`)

// NormalizeCVE returns the canonical upper-case CVE id, or "" when s is not one.
func NormalizeCVE(s string) string {
	m := cveIDRE.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil || len(m[0]) != len(strings.TrimSpace(s)) {
		return ""
	}
	return "CVE-" + m[1] + "-" + m[2]
}

// ExtractCVEs returns the distinct CVE ids mentioned in texts, upper-cased, in
// first-seen order.
func ExtractCVEs(texts ...string) []string {
	var out []string
	seen := map[string]bool{}
	for _, t := range texts {
		for _, m := range cveIDRE.FindAllStringSubmatch(t, -1) {
			id := "CVE-" + m[1] + "-" + m[2]
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}

// KEVEntry is one CISA Known Exploited Vulnerabilities catalog entry.
type KEVEntry struct {
	CVEID             string   `json:"cve_id"`
	VendorProject     string   `json:"vendor_project"`
	Product           string   `json:"product"`
	VulnerabilityName string   `json:"vulnerability_name"`
	ShortDescription  string   `json:"short_description"`
	RequiredAction    string   `json:"required_action"`
	Notes             string   `json:"notes,omitempty"`
	CWEs              []string `json:"cwes"`
	DateAdded         string   `json:"date_added,omitempty"` // YYYY-MM-DD
	DueDate           string   `json:"due_date,omitempty"`   // YYYY-MM-DD
	KnownRansomware   bool     `json:"known_ransomware"`
}

// EPSSScore is one FIRST EPSS score: the probability of exploitation activity
// in the next 30 days, and its percentile among all scored CVEs.
type EPSSScore struct {
	CVEID      string  `json:"cve_id"`
	EPSS       float64 `json:"epss"`
	Percentile float64 `json:"percentile"`
}

// VulnIntelMatch is everything known about one CVE id. KEV and EPSS are nil
// when the CVE is not in that source.
type VulnIntelMatch struct {
	CVEID string     `json:"cve_id"`
	KEV   *KEVEntry  `json:"kev,omitempty"`
	EPSS  *EPSSScore `json:"epss,omitempty"`
}

// KEVSearchHit is a KEV entry with its EPSS score, when known.
type KEVSearchHit struct {
	KEVEntry
	EPSS *EPSSScore `json:"epss,omitempty"`
}

// VulnIntelSource is the load and sync state of one source.
type VulnIntelSource struct {
	Source        string     `json:"source"`
	Version       string     `json:"version"`
	ReleasedAt    *time.Time `json:"released_at,omitempty"`
	ItemCount     int        `json:"item_count"`
	Origin        string     `json:"origin"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
	LastAttemptAt *time.Time `json:"last_attempt_at,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
}

// VulnIntelLoad describes a full replacement of one source's rows.
type VulnIntelLoad struct {
	Version    string
	ReleasedAt *time.Time
	Origin     string // feed URL, or "import:<file>"
}

func validDate(s string) string {
	s = strings.TrimSpace(s)
	if _, err := time.Parse("2006-01-02", s); err != nil {
		return ""
	}
	return s
}

// ReplaceKEV replaces the whole KEV catalog in one transaction and records the
// load. Entries without a valid CVE id are an error, so a malformed feed never
// half-replaces the catalog.
func (d *DB) ReplaceKEV(ctx context.Context, entries []KEVEntry, load VulnIntelLoad) error {
	if len(entries) == 0 {
		return fmt.Errorf("%w: the KEV catalog is empty", ErrVulnIntelInvalid)
	}
	n := len(entries)
	cols := make([][]string, 10)
	for i := range cols {
		cols[i] = make([]string, 0, n)
	}
	ransomware := make([]string, 0, n)
	seen := map[string]bool{}
	for _, e := range entries {
		id := NormalizeCVE(e.CVEID)
		if id == "" {
			return fmt.Errorf("%w: bad KEV cve id %q", ErrVulnIntelInvalid, e.CVEID)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		cwes := make([]string, 0, len(e.CWEs))
		for _, c := range e.CWEs {
			if c = strings.TrimSpace(c); c != "" && !strings.Contains(c, ",") {
				cwes = append(cwes, c)
			}
		}
		for i, v := range []string{id, e.VendorProject, e.Product, e.VulnerabilityName, e.ShortDescription,
			e.RequiredAction, e.Notes, strings.Join(cwes, ","), validDate(e.DateAdded), validDate(e.DueDate)} {
			cols[i] = append(cols[i], strings.TrimSpace(v))
		}
		ransomware = append(ransomware, strconv.FormatBool(e.KnownRansomware))
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if _, err := tx.ExecContext(ctx, `DELETE FROM kev_entries`); err != nil {
		return err
	}
	args := make([]any, 0, 11)
	for _, c := range cols {
		args = append(args, marshalStringArray(c))
	}
	args = append(args, "{"+strings.Join(ransomware, ",")+"}")
	if _, err := tx.ExecContext(ctx, `
INSERT INTO kev_entries(cve_id, vendor_project, product, vulnerability_name, short_description,
    required_action, notes, cwes, date_added, due_date, known_ransomware)
SELECT u.id, u.vendor, u.product, u.name, u.descr, u.action, u.notes,
       CASE WHEN u.cwes = '' THEN '{}'::text[] ELSE string_to_array(u.cwes, ',') END,
       NULLIF(u.added, '')::date, NULLIF(u.due, '')::date, u.ransom
FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[],
            $8::text[], $9::text[], $10::text[], $11::boolean[])
     AS u(id, vendor, product, name, descr, action, notes, cwes, added, due, ransom)`, args...); err != nil {
		return err
	}
	if err := recordVulnIntelLoad(ctx, tx, VulnIntelKEV, len(seen), load); err != nil {
		return err
	}
	return tx.Commit()
}

// ReplaceEPSS replaces every EPSS score in one transaction and records the load.
func (d *DB) ReplaceEPSS(ctx context.Context, scores []EPSSScore, load VulnIntelLoad) error {
	if len(scores) == 0 {
		return fmt.Errorf("%w: the EPSS file has no scores", ErrVulnIntelInvalid)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if _, err := tx.ExecContext(ctx, `DELETE FROM epss_scores`); err != nil {
		return err
	}
	seen := make(map[string]bool, len(scores))
	ids := make([]string, 0, epssBatchRows)
	var probs, pcts []string
	flush := func() error {
		if len(ids) == 0 {
			return nil
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO epss_scores(cve_id, epss, percentile)
SELECT * FROM unnest($1::text[], $2::float8[], $3::float8[])`,
			marshalStringArray(ids), "{"+strings.Join(probs, ",")+"}", "{"+strings.Join(pcts, ",")+"}")
		ids, probs, pcts = ids[:0], probs[:0], pcts[:0]
		return err
	}
	for _, s := range scores {
		id := NormalizeCVE(s.CVEID)
		if id == "" || s.EPSS < 0 || s.EPSS > 1 || s.Percentile < 0 || s.Percentile > 1 {
			return fmt.Errorf("%w: bad EPSS row %q", ErrVulnIntelInvalid, s.CVEID)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
		probs = append(probs, strconv.FormatFloat(s.EPSS, 'g', -1, 64))
		pcts = append(pcts, strconv.FormatFloat(s.Percentile, 'g', -1, 64))
		if len(ids) == epssBatchRows {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := flush(); err != nil {
		return err
	}
	if err := recordVulnIntelLoad(ctx, tx, VulnIntelEPSS, len(seen), load); err != nil {
		return err
	}
	return tx.Commit()
}

func recordVulnIntelLoad(ctx context.Context, tx *sql.Tx, source string, count int, load VulnIntelLoad) error {
	_, err := tx.ExecContext(ctx, `
INSERT INTO vuln_intel_sources(source, version, released_at, item_count, origin, last_success_at, last_attempt_at, last_error)
VALUES ($1, $2, $3, $4, $5, now(), now(), '')
ON CONFLICT (source) DO UPDATE SET version=EXCLUDED.version, released_at=EXCLUDED.released_at,
    item_count=EXCLUDED.item_count, origin=EXCLUDED.origin, last_success_at=now(),
    last_attempt_at=now(), last_error=''`, source, load.Version, load.ReleasedAt, count, load.Origin)
	return err
}

// RecordVulnIntelFailure stamps a failed sync attempt; the loaded rows stay.
func (d *DB) RecordVulnIntelFailure(source, msg string) error {
	if len(msg) > 2000 {
		msg = msg[:2000]
	}
	_, err := d.Exec(`
INSERT INTO vuln_intel_sources(source, last_attempt_at, last_error) VALUES ($1, now(), $2)
ON CONFLICT (source) DO UPDATE SET last_attempt_at=now(), last_error=EXCLUDED.last_error`, source, msg)
	return err
}

// VulnIntelStatus returns the state of both sources, KEV first; a source never
// loaded is returned with zero values.
func (d *DB) VulnIntelStatus() ([]VulnIntelSource, error) {
	rows, err := d.Query(`SELECT source, version, released_at, item_count, origin, last_success_at, last_attempt_at, last_error
FROM vuln_intel_sources`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	got := map[string]VulnIntelSource{}
	for rows.Next() {
		var s VulnIntelSource
		var released, success, attempt sql.NullTime
		if err := rows.Scan(&s.Source, &s.Version, &released, &s.ItemCount, &s.Origin, &success, &attempt, &s.LastError); err != nil {
			return nil, err
		}
		s.ReleasedAt, s.LastSuccessAt, s.LastAttemptAt = nullTimePtr(released), nullTimePtr(success), nullTimePtr(attempt)
		got[s.Source] = s
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]VulnIntelSource, 0, 2)
	for _, src := range []string{VulnIntelKEV, VulnIntelEPSS} {
		s, ok := got[src]
		if !ok {
			s = VulnIntelSource{Source: src}
		}
		out = append(out, s)
	}
	return out, nil
}

const kevCols = `k.cve_id, k.vendor_project, k.product, k.vulnerability_name, k.short_description, k.required_action,
k.notes, array_to_json(k.cwes)::text, COALESCE(to_char(k.date_added, 'YYYY-MM-DD'), ''),
COALESCE(to_char(k.due_date, 'YYYY-MM-DD'), ''), k.known_ransomware`

func scanKEV(row interface{ Scan(...any) error }, extra ...any) (KEVEntry, error) {
	var e KEVEntry
	var cwes string
	dest := append([]any{&e.CVEID, &e.VendorProject, &e.Product, &e.VulnerabilityName, &e.ShortDescription,
		&e.RequiredAction, &e.Notes, &cwes, &e.DateAdded, &e.DueDate, &e.KnownRansomware}, extra...)
	if err := row.Scan(dest...); err != nil {
		return e, err
	}
	e.CWEs = []string{}
	if cwes != "" && cwes != "null" {
		if err := json.Unmarshal([]byte(cwes), &e.CWEs); err != nil {
			return e, err
		}
	}
	return e, nil
}

func epssPtr(cve string, p, pct sql.NullFloat64) *EPSSScore {
	if !p.Valid {
		return nil
	}
	return &EPSSScore{CVEID: cve, EPSS: p.Float64, Percentile: pct.Float64}
}

// LookupVulnIntel resolves CVE ids (normalized, de-duplicated, at most
// MaxVulnIntelLookup) against KEV and EPSS. Every valid id gets an entry, in
// input order; ids in neither source have nil KEV and EPSS.
func (d *DB) LookupVulnIntel(cves []string) ([]VulnIntelMatch, error) {
	var ids []string
	seen := map[string]bool{}
	for _, c := range cves {
		if id := NormalizeCVE(c); id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return []VulnIntelMatch{}, nil
	}
	if len(ids) > MaxVulnIntelLookup {
		return nil, fmt.Errorf("%w: at most %d CVE ids per lookup", ErrVulnIntelInvalid, MaxVulnIntelLookup)
	}
	byID := make(map[string]*VulnIntelMatch, len(ids))
	out := make([]VulnIntelMatch, len(ids))
	for i, id := range ids {
		out[i].CVEID = id
		byID[id] = &out[i]
	}
	idArr := marshalStringArray(ids)
	rows, err := d.Query(`SELECT `+kevCols+` FROM kev_entries k WHERE k.cve_id = ANY($1::text[])`, idArr)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		e, err := scanKEV(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		byID[e.CVEID].KEV = &e
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = d.Query(`SELECT cve_id, epss, percentile FROM epss_scores WHERE cve_id = ANY($1::text[])`, idArr)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var s EPSSScore
		if err := rows.Scan(&s.CVEID, &s.EPSS, &s.Percentile); err != nil {
			return nil, err
		}
		byID[s.CVEID].EPSS = &s
	}
	return out, rows.Err()
}

// KEVSearch filters the KEV catalog.
type KEVSearch struct {
	Query          string // keywords, all must match vendor, product, name, description or CVE id
	RansomwareOnly bool
	AddedSince     string // YYYY-MM-DD, optional
	Sort           string // "date_added" (default, newest first) or "epss" (highest first)
	Limit          int    // default 20, max 200
	Offset         int
}

// SearchKEV returns one page of matching KEV entries with their EPSS scores
// and the number of matches.
func (d *DB) SearchKEV(q KEVSearch) ([]KEVSearchHit, int, error) {
	if q.Limit <= 0 {
		q.Limit = 20
	}
	if q.Limit > 200 {
		q.Limit = 200
	}
	if q.Offset < 0 {
		q.Offset = 0
	}
	patterns := []string{}
	for _, tok := range strings.Fields(strings.ToLower(q.Query)) {
		patterns = append(patterns, "%"+escapeLike(tok)+"%")
	}
	order := `k.date_added DESC NULLS LAST, k.cve_id DESC`
	if q.Sort == "epss" {
		order = `e.epss DESC NULLS LAST, k.date_added DESC NULLS LAST, k.cve_id DESC`
	}
	where := `
WHERE (cardinality($1::text[]) = 0
       OR lower(k.cve_id || ' ' || k.vendor_project || ' ' || k.product || ' ' || k.vulnerability_name || ' ' || k.short_description)
          LIKE ALL($1::text[]))
  AND (NOT $2 OR k.known_ransomware)
  AND ($3::text = '' OR k.date_added >= NULLIF($3::text, '')::date)`
	args := []any{marshalStringArray(patterns), q.RansomwareOnly, validDate(q.AddedSince)}
	var total int
	if err := d.QueryRow(`SELECT count(*) FROM kev_entries k`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := d.Query(`SELECT `+kevCols+`, e.epss, e.percentile
FROM kev_entries k LEFT JOIN epss_scores e ON e.cve_id = k.cve_id`+where+`
ORDER BY `+order+` LIMIT $4 OFFSET $5`, append(args, q.Limit, q.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []KEVSearchHit{}
	for rows.Next() {
		var p, pct sql.NullFloat64
		e, err := scanKEV(rows, &p, &pct)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, KEVSearchHit{KEVEntry: e, EPSS: epssPtr(e.CVEID, p, pct)})
	}
	return out, total, rows.Err()
}

// VulnIntelForTexts extracts the CVE ids mentioned in each text group and
// resolves them in one lookup. The result is keyed by group index and holds
// only CVEs found in KEV or EPSS, KEV entries first, then by EPSS descending.
func (d *DB) VulnIntelForTexts(groups [][]string) (map[int][]VulnIntelMatch, error) {
	perGroup := make([][]string, len(groups))
	var all []string
	seen := map[string]bool{}
	for i, g := range groups {
		perGroup[i] = ExtractCVEs(g...)
		for _, id := range perGroup[i] {
			if !seen[id] && len(all) < MaxVulnIntelLookup {
				seen[id] = true
				all = append(all, id)
			}
		}
	}
	out := map[int][]VulnIntelMatch{}
	if len(all) == 0 {
		return out, nil
	}
	matches, err := d.LookupVulnIntel(all)
	if err != nil {
		return nil, err
	}
	byID := map[string]VulnIntelMatch{}
	for _, m := range matches {
		if m.KEV != nil || m.EPSS != nil {
			byID[m.CVEID] = m
		}
	}
	for i, ids := range perGroup {
		var ms []VulnIntelMatch
		for _, id := range ids {
			if m, ok := byID[id]; ok {
				ms = append(ms, m)
			}
		}
		if len(ms) > 0 {
			SortVulnIntel(ms)
			out[i] = ms
		}
	}
	return out, nil
}

// SortVulnIntel orders matches by exploitation evidence: KEV entries first,
// then by EPSS descending.
func SortVulnIntel(ms []VulnIntelMatch) {
	score := func(m VulnIntelMatch) float64 {
		if m.EPSS == nil {
			return -1
		}
		return m.EPSS.EPSS
	}
	sort.SliceStable(ms, func(i, j int) bool {
		if (ms[i].KEV != nil) != (ms[j].KEV != nil) {
			return ms[i].KEV != nil
		}
		return score(ms[i]) > score(ms[j])
	})
}

// The exploration store (task-bound tool sets) and the asset store (the
// server-level tool set) both expose the global vulnerability intel.
func (s *ExplorationStore) LookupVulnIntel(cves []string) ([]VulnIntelMatch, error) {
	return s.db.LookupVulnIntel(cves)
}

func (s *ExplorationStore) SearchKEV(q KEVSearch) ([]KEVSearchHit, int, error) {
	return s.db.SearchKEV(q)
}

func (s *ExplorationStore) VulnIntelStatus() ([]VulnIntelSource, error) {
	return s.db.VulnIntelStatus()
}

func (s *AssetStore) LookupVulnIntel(cves []string) ([]VulnIntelMatch, error) {
	return s.db.LookupVulnIntel(cves)
}

func (s *AssetStore) SearchKEV(q KEVSearch) ([]KEVSearchHit, int, error) {
	return s.db.SearchKEV(q)
}

func (s *AssetStore) VulnIntelStatus() ([]VulnIntelSource, error) {
	return s.db.VulnIntelStatus()
}
