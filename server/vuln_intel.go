package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vulnintel"
)

// Vulnerability intelligence (CISA KEV + FIRST EPSS). The feeds are public
// and downloaded only when the operator asks: "Sync now" on the page, or the
// daily automatic sync, which is off until enabled (settingVulnIntelAutoSync).
// Air-gapped installs import the files instead.
const (
	settingVulnIntelAutoSync = "vuln_intel_auto_sync"
	vulnIntelSyncInterval    = 24 * time.Hour
	vulnIntelCheckInterval   = time.Hour
	vulnIntelStartupDelay    = 2 * time.Minute
	maxVulnIntelImportBytes  = 64 << 20
)

// vulnIntelSyncMu lets one sync run at a time, across the loop and the API.
var vulnIntelSyncMu sync.Mutex

// vulnIntelFetcher is replaced in tests.
var vulnIntelFetcher = vulnintel.Fetcher{}

type vulnIntelSyncResult struct {
	Source string `json:"source"`
	Count  int    `json:"count,omitempty"`
	Origin string `json:"origin,omitempty"`
	Error  string `json:"error,omitempty"`
}

// syncVulnIntelSource downloads one source and replaces its rows. A failure is
// recorded on the source and the loaded rows are kept.
func syncVulnIntelSource(ctx context.Context, pg *db.DB, source string) vulnIntelSyncResult {
	res := vulnIntelSyncResult{Source: source}
	var err error
	switch source {
	case db.VulnIntelKEV:
		var cat *vulnintel.KEVCatalog
		if cat, res.Origin, err = vulnIntelFetcher.FetchKEV(ctx, vulnintel.KEVURLs()); err == nil {
			err = pg.ReplaceKEV(ctx, cat.Entries, db.VulnIntelLoad{Version: cat.Version, ReleasedAt: cat.ReleasedAt, Origin: res.Origin})
			res.Count = len(cat.Entries)
		}
	case db.VulnIntelEPSS:
		var f *vulnintel.EPSSFile
		if f, res.Origin, err = vulnIntelFetcher.FetchEPSS(ctx, vulnintel.EPSSURLs()); err == nil {
			err = pg.ReplaceEPSS(ctx, f.Scores, db.VulnIntelLoad{Version: f.ModelVersion, ReleasedAt: f.ScoreDate, Origin: res.Origin})
			res.Count = len(f.Scores)
		}
	default:
		err = fmt.Errorf("unknown source %q", source)
	}
	if err != nil {
		res.Count = 0
		res.Error = err.Error()
		if rerr := pg.RecordVulnIntelFailure(source, res.Error); rerr != nil {
			log.Printf("[vuln-intel] record failure: %v", rerr)
		}
		log.Printf("[vuln-intel] sync %s failed: %v", source, err)
		return res
	}
	log.Printf("[vuln-intel] synced %s: %d entries from %s", source, res.Count, res.Origin)
	return res
}

// runVulnIntelSync syncs each source once a day while automatic sync is on.
func (s *Server) runVulnIntelSync(ctx context.Context) {
	timer := time.NewTimer(vulnIntelStartupDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		s.autoSyncVulnIntel(ctx, time.Now())
		timer.Reset(vulnIntelCheckInterval)
	}
}

func (s *Server) autoSyncVulnIntel(ctx context.Context, now time.Time) {
	pg := s.m.pg
	if pg == nil || !pg.GetBool(settingVulnIntelAutoSync, false) {
		return
	}
	status, err := pg.VulnIntelStatus()
	if err != nil {
		return
	}
	if !vulnIntelSyncMu.TryLock() {
		return
	}
	defer vulnIntelSyncMu.Unlock()
	for _, st := range status {
		if vulnIntelDue(st, now) {
			syncVulnIntelSource(ctx, pg, st.Source)
		}
	}
}

// vulnIntelDue reports whether a source should be synced now: never loaded, or
// last loaded a day ago; a failed attempt is retried after the check interval
// at the earliest.
func vulnIntelDue(st db.VulnIntelSource, now time.Time) bool {
	if st.LastAttemptAt != nil && now.Sub(*st.LastAttemptAt) < vulnIntelCheckInterval {
		return false
	}
	return st.LastSuccessAt == nil || now.Sub(*st.LastSuccessAt) >= vulnIntelSyncInterval
}

func (s *Server) vulnIntelStatusPayload(pg *db.DB) (map[string]any, error) {
	status, err := pg.VulnIntelStatus()
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"sources":   status,
		"auto_sync": pg.GetBool(settingVulnIntelAutoSync, false),
		"feeds":     map[string][]string{db.VulnIntelKEV: vulnintel.KEVURLs(), db.VulnIntelEPSS: vulnintel.EPSSURLs()},
	}, nil
}

func (s *Server) getVulnIntelStatus(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	out, err := s.vulnIntelStatusPayload(pg)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) putVulnIntelSettings(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		AutoSync *bool `json:"auto_sync"`
	}
	if !decodeVulnIntelJSON(w, r, &req) {
		return
	}
	if req.AutoSync == nil {
		writeErr(w, http.StatusBadRequest, "auto_sync is required")
		return
	}
	if err := pg.SetBool(settingVulnIntelAutoSync, *req.AutoSync); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out, err := s.vulnIntelStatusPayload(pg)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// postVulnIntelSync downloads the requested sources now (default: both).
func (s *Server) postVulnIntelSync(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Sources []string `json:"sources"`
	}
	if r.ContentLength != 0 && !decodeVulnIntelJSON(w, r, &req) {
		return
	}
	sources, err := vulnIntelSources(req.Sources)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !vulnIntelSyncMu.TryLock() {
		writeErr(w, http.StatusConflict, "a vulnerability intel sync is already running")
		return
	}
	defer vulnIntelSyncMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	results := make([]vulnIntelSyncResult, 0, len(sources))
	for _, src := range sources {
		results = append(results, syncVulnIntelSource(ctx, pg, src))
	}
	out, err := s.vulnIntelStatusPayload(pg)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out["results"] = results
	writeJSON(w, http.StatusOK, out)
}

func vulnIntelSources(in []string) ([]string, error) {
	if len(in) == 0 {
		return []string{db.VulnIntelKEV, db.VulnIntelEPSS}, nil
	}
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != db.VulnIntelKEV && s != db.VulnIntelEPSS {
			return nil, fmt.Errorf("unknown source %q (want kev or epss)", s)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, nil
}

// postVulnIntelImport loads a feed file uploaded as the raw request body:
// ?source=kev takes the KEV JSON, ?source=epss the EPSS CSV (gzip or plain).
func (s *Server) postVulnIntelImport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	source := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("source")))
	if source != db.VulnIntelKEV && source != db.VulnIntelEPSS {
		writeErr(w, http.StatusBadRequest, "source must be kev or epss")
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if len(name) > 200 {
		name = name[:200]
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxVulnIntelImportBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "file too large")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if !vulnIntelSyncMu.TryLock() {
		writeErr(w, http.StatusConflict, "a vulnerability intel sync is already running")
		return
	}
	defer vulnIntelSyncMu.Unlock()
	origin := "import"
	if name != "" {
		origin = "import:" + name
	}
	var count int
	var store func() error
	switch source {
	case db.VulnIntelKEV:
		cat, perr := vulnintel.ParseKEV(bytes.NewReader(body))
		if perr != nil {
			writeErr(w, http.StatusBadRequest, perr.Error())
			return
		}
		count = len(cat.Entries)
		store = func() error {
			return pg.ReplaceKEV(r.Context(), cat.Entries, db.VulnIntelLoad{Version: cat.Version, ReleasedAt: cat.ReleasedAt, Origin: origin})
		}
	case db.VulnIntelEPSS:
		f, perr := vulnintel.ParseEPSS(bytes.NewReader(body))
		if perr != nil {
			writeErr(w, http.StatusBadRequest, perr.Error())
			return
		}
		count = len(f.Scores)
		store = func() error {
			return pg.ReplaceEPSS(r.Context(), f.Scores, db.VulnIntelLoad{Version: f.ModelVersion, ReleasedAt: f.ScoreDate, Origin: origin})
		}
	}
	if err := store(); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, db.ErrVulnIntelInvalid) {
			status = http.StatusBadRequest
		}
		writeErr(w, status, err.Error())
		return
	}
	out, err := s.vulnIntelStatusPayload(pg)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out["results"] = []vulnIntelSyncResult{{Source: source, Count: count, Origin: origin}}
	writeJSON(w, http.StatusOK, out)
}

// getVulnIntelKEV searches the KEV catalog: ?q=&ransomware=1&since=&sort=&page=&page_size=.
func (s *Server) getVulnIntelKEV(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	page := queryInt(r, "page", 1)
	size := queryInt(r, "page_size", 50)
	if size > 200 {
		size = 200
	}
	hits, total, err := pg.SearchKEV(db.KEVSearch{
		Query:          q.Get("q"),
		RansomwareOnly: q.Get("ransomware") == "1" || q.Get("ransomware") == "true",
		AddedSince:     q.Get("since"),
		Sort:           q.Get("sort"),
		Limit:          size,
		Offset:         (page - 1) * size,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": hits, "total": total, "page": page, "page_size": size})
}

// getVulnIntelLookup resolves ?cve=CVE-1,CVE-2 against KEV and EPSS.
func (s *Server) getVulnIntelLookup(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var ids []string
	for _, v := range r.URL.Query()["cve"] {
		ids = append(ids, strings.FieldsFunc(v, func(c rune) bool { return c == ',' || c == ' ' })...)
	}
	matches, err := pg.LookupVulnIntel(ids)
	if errors.Is(err, db.ErrVulnIntelInvalid) {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": matches})
}

// attachFindingVulnIntel annotates findings with the KEV/EPSS data of the CVE
// ids their name, class, summary and evidence mention. Best effort: a lookup
// error leaves the findings as they are.
func attachFindingVulnIntel(pg *db.DB, fs []FindingDTO) {
	if pg == nil || len(fs) == 0 {
		return
	}
	groups := make([][]string, len(fs))
	for i, f := range fs {
		groups[i] = []string{f.Name, f.VulnClass, f.Summary, f.Evidence, f.Report}
	}
	intel, err := pg.VulnIntelForTexts(groups)
	if err != nil {
		log.Printf("[vuln-intel] findings lookup: %v", err)
		return
	}
	for i, ms := range intel {
		fs[i].VulnIntel = ms
	}
}

// attachDBFindingVulnIntel is attachFindingVulnIntel for export rows.
func attachDBFindingVulnIntel(pg *db.DB, fs []*db.DBFinding) {
	if pg == nil || len(fs) == 0 {
		return
	}
	groups := make([][]string, len(fs))
	for i, f := range fs {
		groups[i] = []string{f.Name, f.VulnClass, f.Summary, f.Evidence, f.Report}
	}
	intel, err := pg.VulnIntelForTexts(groups)
	if err != nil {
		log.Printf("[vuln-intel] export lookup: %v", err)
		return
	}
	for i, ms := range intel {
		fs[i].VulnIntel = ms
	}
}

// decodeVulnIntelJSON decodes a small JSON request body, writing the error.
func decodeVulnIntelJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}
