package vulnintel

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func kevJSON(n int) string {
	var b strings.Builder
	b.WriteString(`{"title":"CISA Catalog","catalogVersion":"2026.12.16","dateReleased":"2026-12-16T15:00:00.000Z","count":`)
	fmt.Fprintf(&b, "%d", n)
	b.WriteString(`,"vulnerabilities":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		ransom := "Unknown"
		if i == 0 {
			ransom = "Known"
		}
		fmt.Fprintf(&b, `{"cveID":"cve-2024-%04d","vendorProject":"Acme","product":"Gateway","vulnerabilityName":"Acme Gateway RCE","dateAdded":"2024-01-02","shortDescription":"d","requiredAction":"patch","dueDate":"2024-01-23","knownRansomwareCampaignUse":"%s","notes":"","cwes":["CWE-78"]}`, 1000+i, ransom)
	}
	b.WriteString("]}")
	return b.String()
}

func TestParseKEV(t *testing.T) {
	cat, err := ParseKEV(strings.NewReader(kevJSON(2)))
	if err != nil {
		t.Fatal(err)
	}
	if cat.Version != "2026.12.16" || cat.ReleasedAt == nil || len(cat.Entries) != 2 {
		t.Fatalf("catalog = %+v", cat)
	}
	e := cat.Entries[0]
	if e.CVEID != "CVE-2024-1000" || !e.KnownRansomware || cat.Entries[1].KnownRansomware || e.CWEs[0] != "CWE-78" {
		t.Fatalf("entry = %+v", e)
	}
	for _, bad := range []string{`not json`, `{"vulnerabilities":[]}`, `{"vulnerabilities":[{"cveID":"nope"}]}`} {
		if _, err := ParseKEV(strings.NewReader(bad)); err == nil {
			t.Errorf("ParseKEV(%q) accepted", bad)
		}
	}
}

const epssCSV = "#model_version:v2025.03.14,score_date:2026-12-16T12:55:00Z\ncve,epss,percentile\nCVE-2024-1000,0.97,0.999\ncve-2023-0001,0.00043,0.1\n"

func TestParseEPSSPlainAndGzip(t *testing.T) {
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, _ = w.Write([]byte(epssCSV))
	_ = w.Close()
	for name, in := range map[string][]byte{"plain": []byte(epssCSV), "gzip": gz.Bytes()} {
		f, err := ParseEPSS(bytes.NewReader(in))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if f.ModelVersion != "v2025.03.14" || f.ScoreDate == nil || len(f.Scores) != 2 ||
			f.Scores[1].CVEID != "CVE-2023-0001" || f.Scores[0].EPSS != 0.97 {
			t.Fatalf("%s: %+v", name, f)
		}
	}
	for _, bad := range []string{
		"cve,epss,percentile\n",
		"id,score,pct\nCVE-2024-1,0.1,0.1\n",
		"cve,epss,percentile\nCVE-2024-1000,1.5,0.1\n",
		"cve,epss,percentile\nCVE-2024-1000,NaN,0.1\n",
		"cve,epss,percentile\nfoo,0.1,0.1\n",
	} {
		if _, err := ParseEPSS(strings.NewReader(bad)); err == nil {
			t.Errorf("ParseEPSS(%q) accepted", bad)
		}
	}
}

func TestFetchKEVFallsBackToMirror(t *testing.T) {
	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.UserAgent()
		switch r.URL.Path {
		case "/blocked":
			http.Error(w, "forbidden", http.StatusForbidden)
		case "/small":
			_, _ = w.Write([]byte(kevJSON(3)))
		default:
			_, _ = w.Write([]byte(kevJSON(minPlausibleKEVCount)))
		}
	}))
	defer srv.Close()
	f := Fetcher{Client: srv.Client()}
	cat, from, err := f.FetchKEV(context.Background(), []string{srv.URL + "/blocked", srv.URL + "/small", srv.URL + "/ok"})
	if err != nil || from != srv.URL+"/ok" || len(cat.Entries) != minPlausibleKEVCount {
		t.Fatalf("FetchKEV = %v from %q: %v", cat != nil, from, err)
	}
	if gotUA != userAgent {
		t.Fatalf("user agent = %q", gotUA)
	}
	_, _, err = f.FetchKEV(context.Background(), []string{srv.URL + "/blocked"})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("blocked error = %v", err)
	}
}

func TestFetchEPSS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/current" {
			http.Redirect(w, r, "dated.csv", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(epssCSV))
	}))
	defer srv.Close()
	f, from, err := Fetcher{Client: srv.Client()}.FetchEPSS(context.Background(), []string{srv.URL + "/current"})
	if err != nil || len(f.Scores) != 2 || from != srv.URL+"/current" {
		t.Fatalf("FetchEPSS = %+v %q %v", f, from, err)
	}
}

func TestURLOverrides(t *testing.T) {
	t.Setenv("ARTEX_KEV_URL", "https://mirror.internal/kev.json")
	t.Setenv("ARTEX_EPSS_URL", "")
	if got := KEVURLs(); len(got) != 1 || got[0] != "https://mirror.internal/kev.json" {
		t.Fatalf("KEVURLs = %v", got)
	}
	if got := EPSSURLs(); len(got) != 1 || got[0] != DefaultEPSSURL {
		t.Fatalf("EPSSURLs = %v", got)
	}
}
