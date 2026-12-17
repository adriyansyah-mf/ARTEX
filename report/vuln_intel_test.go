package report

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func kevMatch(cve string, ransomware bool, epss float64) db.VulnIntelMatch {
	return db.VulnIntelMatch{CVEID: cve,
		KEV:  &db.KEVEntry{CVEID: cve, DateAdded: "2024-04-12", KnownRansomware: ransomware},
		EPSS: &db.EPSSScore{CVEID: cve, EPSS: epss, Percentile: 0.999}}
}

func TestMarkdownPrioritisesKnownExploitedFindings(t *testing.T) {
	nodes := []*db.Node{
		{ID: 1, Kind: db.KindFinding, Payload: []byte(`{"name":"Plain XSS","severity":"high","summary":"reflected"}`)},
		{ID: 2, Kind: db.KindFinding, Payload: []byte(`{"name":"PAN-OS RCE","severity":"high","summary":"CVE-2024-3400 command injection"}`)},
	}
	var asked [][]string
	md := Markdown(Input{Title: "t", Findings: nodes, Quality: map[int64]db.FindingQuality{},
		VulnIntel: func(groups [][]string) (map[int][]db.VulnIntelMatch, error) {
			asked = groups
			return map[int][]db.VulnIntelMatch{1: {kevMatch("CVE-2024-3400", true, 0.96)}}, nil
		}})
	if len(asked) != 2 || !strings.Contains(strings.Join(asked[1], " "), "CVE-2024-3400") {
		t.Fatalf("lookup groups = %v", asked)
	}
	if !strings.Contains(md, "Findings with a known-exploited CVE (CISA KEV): **1**") {
		t.Fatalf("summary missing KEV count:\n%s", md)
	}
	if strings.Index(md, "PAN-OS RCE") > strings.Index(md, "Plain XSS") {
		t.Fatalf("the KEV finding must come first within its severity:\n%s", md)
	}
	if !strings.Contains(md, "**Known exploited (CISA KEV)**: CVE-2024-3400: in the catalog since 2024-04-12, used in ransomware campaigns, EPSS 96% (percentile 99.9%)") {
		t.Fatalf("KEV line missing:\n%s", md)
	}

	failing := Markdown(Input{Title: "t", Findings: nodes, Quality: map[int64]db.FindingQuality{},
		VulnIntel: func([][]string) (map[int][]db.VulnIntelMatch, error) { return nil, errors.New("down") }})
	if strings.Contains(failing, "CISA KEV") {
		t.Fatal("a failing lookup must leave the report without intel")
	}
}

func TestFindingsExportCarriesVulnIntel(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	plain := &db.DBFinding{ID: 1, Name: "Plain", Severity: "high", CreatedAt: at.Add(time.Hour)}
	kev := &db.DBFinding{ID: 2, Name: "Log4Shell", Severity: "high", CreatedAt: at,
		VulnIntel: []db.VulnIntelMatch{kevMatch("CVE-2021-44228", false, 0.94), {CVEID: "CVE-2021-45046", EPSS: &db.EPSSScore{EPSS: 0.5, Percentile: 0.98}}}}
	md := FindingsMarkdown([]*db.DBFinding{plain, kev}, at)
	if strings.Index(md, "Log4Shell") > strings.Index(md, "Plain") {
		t.Fatalf("the KEV finding must come first within its severity:\n%s", md)
	}
	for _, want := range []string{
		"**Findings with a known-exploited CVE (CISA KEV)**: 1",
		"**Known exploited (CISA KEV)**: CVE-2021-44228",
		"**EPSS (exploitation probability, 30 days)**: CVE-2021-45046 50% (percentile 98%)",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("missing %q:\n%s", want, md)
		}
	}
	records, err := csv.NewReader(bytes.NewReader(FindingsCSV([]*db.DBFinding{plain, kev})[3:])).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	header, first := records[0], records[1]
	if header[len(header)-2] != "CISA KEV" || first[len(first)-2] != "CVE-2021-44228" || first[len(first)-1] != fmt.Sprintf("%.4f", 0.94) {
		t.Fatalf("csv = %v", records)
	}
	if records[2][len(header)-2] != "" || records[2][len(header)-1] != "" {
		t.Fatalf("plain finding csv = %v", records[2])
	}
}
