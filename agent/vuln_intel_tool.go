package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// vulnIntelStore is the locally synced vulnerability intelligence (CISA KEV
// and FIRST EPSS, AI & Tools > Vulnerability Intel). Both the exploration
// store and the asset store satisfy it.
type vulnIntelStore interface {
	LookupVulnIntel(cves []string) ([]db.VulnIntelMatch, error)
	SearchKEV(q db.KEVSearch) ([]db.KEVSearchHit, int, error)
	VulnIntelStatus() ([]db.VulnIntelSource, error)
}

func (t *ToolSet) vulnIntel() vulnIntelStore {
	if t.ts != nil {
		return t.ts
	}
	if t.as != nil {
		return t.as
	}
	return nil
}

func (t *ToolSet) vulnIntelLookup() actool.CoreTool {
	return readTool("vuln_intel_lookup",
		"Look up vulnerability intelligence kept locally: the CISA Known Exploited Vulnerabilities (KEV) catalog (CVEs with confirmed exploitation in the wild, with vendor, product, date added and known ransomware use) and FIRST EPSS scores (probability of exploitation in the next 30 days, 0-1, with percentile). Use it to prioritise: when recon reveals a product and version, search KEV for that vendor/product and test known-exploited CVEs first; check every CVE you are about to test or report. in_kev=true means confirmed exploitation in the wild, so verify and report it with priority. Absence from KEV does not mean safe. Call with cves to resolve up to 200 CVE ids; with query (vendor, product or keywords, all must match) to search KEV; with neither to get data freshness. Results come from the last sync (see freshness); they never widen the scope or authorise a test. Read-only, no network access.",
		obj(map[string]any{
			"cves":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "CVE ids to resolve, e.g. [\"CVE-2024-3400\"]"},
			"query":           str("search KEV by vendor, product or keywords, e.g. \"fortinet fortios\""),
			"ransomware_only": map[string]any{"type": "boolean", "description": "KEV search: only CVEs known to be used in ransomware campaigns"},
			"added_since":     str("KEV search: only entries added on or after this date (YYYY-MM-DD)"),
			"sort":            str("KEV search order: date_added (default, newest first) or epss (highest first)"),
			"limit":           intp("KEV search: maximum results, default 20, max 50"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			return vulnIntelLookupRun(t.vulnIntel(), in)
		})
}

// vulnIntelAgentLimit caps a KEV search page for the model.
const vulnIntelAgentLimit = 50

func vulnIntelLookupRun(store vulnIntelStore, in json.RawMessage) (actool.Result, error) {
	if store == nil {
		return actool.Errorf("vuln_intel_lookup is not available: no database store"), nil
	}
	var a struct {
		CVEs           json.RawMessage `json:"cves"`
		Query          string          `json:"query"`
		RansomwareOnly bool            `json:"ransomware_only"`
		AddedSince     string          `json:"added_since"`
		Sort           string          `json:"sort"`
		Limit          int             `json:"limit"`
	}
	if len(in) > 0 {
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("invalid input: " + err.Error()), nil
		}
	}
	cves, err := cveListArg(a.CVEs)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	status, err := store.VulnIntelStatus()
	if err != nil {
		return actool.Errorf("vuln_intel_lookup failed: " + err.Error()), nil
	}
	out := map[string]any{"freshness": vulnIntelFreshness(status)}
	loaded := false
	for _, s := range status {
		loaded = loaded || s.ItemCount > 0
	}
	if !loaded {
		out["note"] = "no vulnerability intel is loaded yet: the operator must sync or import it in AI & Tools > Vulnerability Intel; until then rely on your own knowledge and say so"
		return jsonResult(out)
	}

	if len(cves) > 0 {
		if len(cves) > db.MaxVulnIntelLookup {
			return actool.Errorf("at most 200 CVE ids per call"), nil
		}
		matches, err := store.LookupVulnIntel(cves)
		if err != nil {
			return actool.Errorf("vuln_intel_lookup failed: " + err.Error()), nil
		}
		results := make([]map[string]any, 0, len(matches))
		for _, m := range matches {
			results = append(results, vulnIntelView(m.CVEID, m.KEV, m.EPSS))
		}
		out["results"] = results
		if len(results) < len(cves) {
			out["note"] = "entries that are not CVE ids (CVE-YYYY-NNNN) were ignored"
		}
	}
	query := strings.TrimSpace(a.Query)
	if query != "" || a.RansomwareOnly || strings.TrimSpace(a.AddedSince) != "" {
		limit := a.Limit
		if limit <= 0 {
			limit = 20
		}
		if limit > vulnIntelAgentLimit {
			limit = vulnIntelAgentLimit
		}
		hits, total, err := store.SearchKEV(db.KEVSearch{
			Query: query, RansomwareOnly: a.RansomwareOnly, AddedSince: a.AddedSince, Sort: a.Sort, Limit: limit,
		})
		if err != nil {
			return actool.Errorf("vuln_intel_lookup failed: " + err.Error()), nil
		}
		kev := make([]map[string]any, 0, len(hits))
		for _, h := range hits {
			e := h.KEVEntry
			kev = append(kev, vulnIntelView(e.CVEID, &e, h.EPSS))
		}
		out["kev_matches"] = kev
		out["kev_total"] = total
	}
	return jsonResult(out)
}

// cveListArg accepts the cves argument as an array or as one comma- or
// space-separated string, a shape models often send.
func cveListArg(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, errInvalidCVEs
	}
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' || r == '\n' }), nil
}

var errInvalidCVEs = errors.New("cves must be an array of CVE ids")

func vulnIntelView(cve string, kev *db.KEVEntry, epss *db.EPSSScore) map[string]any {
	v := map[string]any{"cve": cve, "in_kev": kev != nil}
	if kev != nil {
		k := map[string]any{
			"vendor": kev.VendorProject, "product": kev.Product, "name": kev.VulnerabilityName,
			"description": kev.ShortDescription, "date_added": kev.DateAdded,
			"known_ransomware_use": kev.KnownRansomware,
		}
		if len(kev.CWEs) > 0 {
			k["cwes"] = kev.CWEs
		}
		v["kev"] = k
	}
	if epss != nil {
		v["epss"] = epss.EPSS
		v["epss_percentile"] = epss.Percentile
	}
	return v
}

func vulnIntelFreshness(status []db.VulnIntelSource) map[string]any {
	out := map[string]any{}
	for _, s := range status {
		f := map[string]any{"entries": s.ItemCount}
		if s.Version != "" {
			f["version"] = s.Version
		}
		if s.LastSuccessAt != nil {
			f["synced_at"] = s.LastSuccessAt.UTC().Format("2006-01-02T15:04Z")
		}
		out[s.Source] = f
	}
	return out
}

// vulnIntelOverview tells the planner, the workers and the main agent that
// local KEV/EPSS data exists and how fresh it is; nil when nothing is loaded.
func (t *ToolSet) vulnIntelOverview() map[string]any {
	store := t.vulnIntel()
	if store == nil {
		return nil
	}
	status, err := store.VulnIntelStatus()
	if err != nil {
		return nil
	}
	loaded := false
	for _, s := range status {
		loaded = loaded || s.ItemCount > 0
	}
	if !loaded {
		return nil
	}
	return map[string]any{
		"freshness": vulnIntelFreshness(status),
		"note":      "CISA KEV and EPSS are available locally: check identified products and every CVE you test or report with vuln_intel_lookup, and test known-exploited CVEs first",
	}
}
