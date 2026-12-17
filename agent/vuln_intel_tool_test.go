package agent

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type fakeVulnIntel struct {
	status     []db.VulnIntelSource
	statusErr  error
	lastLookup []string
	lastSearch db.KEVSearch
	searched   bool
}

func (f *fakeVulnIntel) LookupVulnIntel(cves []string) ([]db.VulnIntelMatch, error) {
	f.lastLookup = cves
	var out []db.VulnIntelMatch
	for _, c := range cves {
		id := db.NormalizeCVE(c)
		if id == "" {
			continue
		}
		m := db.VulnIntelMatch{CVEID: id}
		if id == "CVE-2024-3400" {
			m.KEV = &db.KEVEntry{CVEID: id, VendorProject: "Palo Alto Networks", Product: "PAN-OS", DateAdded: "2024-04-12", KnownRansomware: true}
			m.EPSS = &db.EPSSScore{CVEID: id, EPSS: 0.96, Percentile: 0.999}
		}
		out = append(out, m)
	}
	return out, nil
}

func (f *fakeVulnIntel) SearchKEV(q db.KEVSearch) ([]db.KEVSearchHit, int, error) {
	f.lastSearch, f.searched = q, true
	return []db.KEVSearchHit{{KEVEntry: db.KEVEntry{CVEID: "CVE-2024-3400", Product: "PAN-OS"}}}, 7, nil
}

func (f *fakeVulnIntel) VulnIntelStatus() ([]db.VulnIntelSource, error) {
	return f.status, f.statusErr
}

func loadedIntel() *fakeVulnIntel {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	return &fakeVulnIntel{status: []db.VulnIntelSource{
		{Source: db.VulnIntelKEV, ItemCount: 1400, Version: "2026.12.16", LastSuccessAt: &now},
		{Source: db.VulnIntelEPSS, ItemCount: 300000},
	}}
}

func runVI(t *testing.T, store vulnIntelStore, in string) (map[string]any, string, bool) {
	t.Helper()
	res, err := vulnIntelLookupRun(store, json.RawMessage(in))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	text := res.Flatten()
	var out map[string]any
	if !res.IsError {
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatalf("decode %s: %v", text, err)
		}
	}
	return out, text, res.IsError
}

func TestVulnIntelLookupResolvesCVEs(t *testing.T) {
	store := loadedIntel()
	out, text, isErr := runVI(t, store, `{"cves":["cve-2024-3400","CVE-2020-0001","nonsense"]}`)
	if isErr {
		t.Fatalf("error: %s", text)
	}
	if store.searched {
		t.Fatal("a CVE lookup must not run a KEV search")
	}
	results := out["results"].([]any)
	first := results[0].(map[string]any)
	if len(results) != 2 || first["in_kev"] != true || first["epss"] != 0.96 || results[1].(map[string]any)["in_kev"] != false {
		t.Fatalf("results = %s", text)
	}
	if !strings.Contains(text, "known_ransomware_use") || !strings.Contains(text, `"synced_at":"2026-12-16T10:00Z"`) || out["note"] == nil {
		t.Fatalf("output = %s", text)
	}
}

func TestVulnIntelLookupAcceptsStringCVEs(t *testing.T) {
	store := loadedIntel()
	if _, text, isErr := runVI(t, store, `{"cves":"CVE-2024-3400, CVE-2021-44228"}`); isErr || len(store.lastLookup) != 2 {
		t.Fatalf("string cves = %s, %v", text, store.lastLookup)
	}
	if _, _, isErr := runVI(t, store, `{"cves":42}`); !isErr {
		t.Fatal("a numeric cves must be refused")
	}
}

func TestVulnIntelLookupSearchesKEV(t *testing.T) {
	store := loadedIntel()
	out, text, isErr := runVI(t, store, `{"query":" palo alto ","ransomware_only":true,"sort":"epss","limit":500}`)
	if isErr || !store.searched {
		t.Fatalf("search = %s", text)
	}
	if store.lastSearch.Query != "palo alto" || !store.lastSearch.RansomwareOnly || store.lastSearch.Limit != vulnIntelAgentLimit || store.lastSearch.Sort != "epss" {
		t.Fatalf("search args = %+v", store.lastSearch)
	}
	if out["kev_total"] != float64(7) || len(out["kev_matches"].([]any)) != 1 {
		t.Fatalf("search out = %s", text)
	}
}

func TestVulnIntelLookupNotLoaded(t *testing.T) {
	store := &fakeVulnIntel{status: []db.VulnIntelSource{{Source: db.VulnIntelKEV}, {Source: db.VulnIntelEPSS}}}
	out, text, isErr := runVI(t, store, `{"cves":["CVE-2024-3400"]}`)
	if isErr || !strings.Contains(text, "Vulnerability Intel") || out["results"] != nil || store.lastLookup != nil {
		t.Fatalf("not loaded = %s", text)
	}
	if _, _, isErr := runVI(t, nil, `{}`); !isErr {
		t.Fatal("nil store must be a tool error")
	}
	if _, _, isErr := runVI(t, &fakeVulnIntel{statusErr: errors.New("boom")}, `{}`); !isErr {
		t.Fatal("status error must be a tool error")
	}
}

func TestVulnIntelOverviewAndBinding(t *testing.T) {
	ts := NewToolSet(nil, "")
	if ts.vulnIntelOverview() != nil {
		t.Fatal("overview without a store must be nil")
	}
	for name, tools := range map[string][]string{
		"planner": toolNames(ts.PlannerTools()), "worker": toolNames(ts.WorkerTools()), "mainagent": toolNames(ts.MainAgentTools()),
	} {
		if !strings.Contains(","+strings.Join(tools, ",")+",", ",vuln_intel_lookup,") {
			t.Errorf("%s tools do not include vuln_intel_lookup", name)
		}
	}
}
