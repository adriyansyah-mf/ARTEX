package db

import (
	"context"
	"strings"
	"testing"
)

func TestNormalizeAndExtractCVEs(t *testing.T) {
	for in, want := range map[string]string{
		"cve-2024-3400": "CVE-2024-3400", " CVE-2021-44228 ": "CVE-2021-44228",
		"CVE-2024-123": "", "xCVE-2024-3400": "", "CVE-2024-3400x": "", "": "",
	} {
		if got := NormalizeCVE(in); got != want {
			t.Errorf("NormalizeCVE(%q) = %q, want %q", in, got, want)
		}
	}
	got := ExtractCVEs("Log4Shell (cve-2021-44228) and CVE-2021-45046;", "again CVE-2021-44228, CVE-2024-1234567")
	if strings.Join(got, ",") != "CVE-2021-44228,CVE-2021-45046,CVE-2024-1234567" {
		t.Fatalf("ExtractCVEs = %v", got)
	}
}

func TestSortVulnIntel(t *testing.T) {
	ms := []VulnIntelMatch{
		{CVEID: "A", EPSS: &EPSSScore{EPSS: 0.9}},
		{CVEID: "B", KEV: &KEVEntry{}, EPSS: &EPSSScore{EPSS: 0.1}},
		{CVEID: "C"},
		{CVEID: "D", KEV: &KEVEntry{}},
		{CVEID: "E", EPSS: &EPSSScore{EPSS: 0.95}},
	}
	SortVulnIntel(ms)
	var ids []string
	for _, m := range ms {
		ids = append(ids, m.CVEID)
	}
	if strings.Join(ids, "") != "BDEAC" {
		t.Fatalf("order = %v", ids)
	}
}

func TestVulnIntelReplaceLookupSearch(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	ctx := context.Background()
	// The intel tables are global and every load replaces them, so the test
	// only runs on a database that has none loaded.
	if st, err := d.VulnIntelStatus(); err != nil || st[0].ItemCount > 0 || st[1].ItemCount > 0 {
		t.Skip("vulnerability intel already loaded in this database; not overwriting it")
	}
	t.Cleanup(func() {
		for _, table := range []string{"kev_entries", "epss_scores", "vuln_intel_sources"} {
			_, err := d.Exec(`DELETE FROM ` + table)
			cleanupErr(t, table, err)
		}
	})

	if err := d.ReplaceKEV(ctx, []KEVEntry{{CVEID: "bad"}}, VulnIntelLoad{}); err == nil {
		t.Fatal("a bad cve id must be refused")
	}
	kev := []KEVEntry{
		{CVEID: "cve-2024-3400", VendorProject: "Palo Alto Networks", Product: "PAN-OS", VulnerabilityName: "PAN-OS command injection",
			CWEs: []string{"CWE-77"}, DateAdded: "2024-04-12", DueDate: "2024-04-19", KnownRansomware: true},
		{CVEID: "CVE-2021-44228", VendorProject: "Apache", Product: "Log4j2", VulnerabilityName: "Log4j2 RCE", DateAdded: "2021-12-10", DueDate: "bogus"},
	}
	if err := d.ReplaceKEV(ctx, kev, VulnIntelLoad{Version: "2026.12.16", Origin: "test"}); err != nil {
		t.Fatal(err)
	}
	if err := d.ReplaceEPSS(ctx, []EPSSScore{{CVEID: "CVE-2021-44228", EPSS: 0.94, Percentile: 0.999}, {CVEID: "CVE-2020-0001", EPSS: 0.01, Percentile: 0.2}}, VulnIntelLoad{Version: "v1"}); err != nil {
		t.Fatal(err)
	}
	st, err := d.VulnIntelStatus()
	if err != nil || st[0].Source != VulnIntelKEV || st[0].ItemCount != 2 || st[0].Version != "2026.12.16" || st[1].ItemCount != 2 || st[0].LastSuccessAt == nil {
		t.Fatalf("status = %+v, %v", st, err)
	}

	got, err := d.LookupVulnIntel([]string{"cve-2024-3400", "CVE-2021-44228", "CVE-2020-0001", "CVE-1999-0001", "junk"})
	if err != nil || len(got) != 4 {
		t.Fatalf("lookup = %+v, %v", got, err)
	}
	if got[0].KEV == nil || !got[0].KEV.KnownRansomware || got[0].KEV.DateAdded != "2024-04-12" || got[0].EPSS != nil {
		t.Fatalf("PAN-OS = %+v", got[0])
	}
	if got[1].KEV == nil || got[1].KEV.DueDate != "" || got[1].EPSS == nil || got[1].EPSS.EPSS != 0.94 {
		t.Fatalf("log4j = %+v", got[1])
	}
	if got[2].KEV != nil || got[2].EPSS == nil || got[3].KEV != nil || got[3].EPSS != nil {
		t.Fatalf("non-KEV = %+v %+v", got[2], got[3])
	}

	hits, total, err := d.SearchKEV(KEVSearch{Query: "pan-os injection"})
	if err != nil || total != 1 || hits[0].CVEID != "CVE-2024-3400" {
		t.Fatalf("search = %+v %d %v", hits, total, err)
	}
	if _, total, _ := d.SearchKEV(KEVSearch{RansomwareOnly: true}); total != 1 {
		t.Fatalf("ransomware-only total = %d", total)
	}
	if hits, _, _ := d.SearchKEV(KEVSearch{Sort: "epss"}); len(hits) != 2 || hits[0].CVEID != "CVE-2021-44228" || hits[0].EPSS == nil {
		t.Fatalf("epss sort = %+v", hits)
	}
	if _, total, _ := d.SearchKEV(KEVSearch{AddedSince: "2024-01-01"}); total != 1 {
		t.Fatalf("added-since total = %d", total)
	}

	groups, err := d.VulnIntelForTexts([][]string{{"Log4Shell CVE-2021-44228 and CVE-2024-3400"}, {"nothing"}, {"CVE-1999-0001"}})
	if err != nil || len(groups) != 1 || len(groups[0]) != 2 || groups[0][0].CVEID != "CVE-2021-44228" {
		t.Fatalf("for texts = %+v, %v", groups, err)
	}

	if err := d.RecordVulnIntelFailure(VulnIntelKEV, "HTTP 403"); err != nil {
		t.Fatal(err)
	}
	st, _ = d.VulnIntelStatus()
	if st[0].LastError != "HTTP 403" || st[0].ItemCount != 2 {
		t.Fatalf("a failure must keep the loaded catalog: %+v", st[0])
	}
}
