// Package vulnintel fetches and parses the public vulnerability intelligence
// feeds ARTEX keeps locally: the CISA Known Exploited Vulnerabilities (KEV)
// catalog and the FIRST EPSS scores. It does no database work; the server
// stores what it returns (db.ReplaceKEV, db.ReplaceEPSS).
package vulnintel

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Feed locations. CISA publishes the catalog on cisa.gov and mirrors it in the
// cisagov/kev-data repository; the mirror is tried when the primary fails.
// ARTEX_KEV_URL and ARTEX_EPSS_URL replace the defaults (an internal mirror,
// for example); an override has no fallback.
const (
	DefaultKEVURL       = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultKEVMirrorURL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
	DefaultEPSSURL      = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

// Size caps. The KEV catalog is a few MB; the EPSS file is a few MB
// compressed and tens of MB uncompressed.
const (
	MaxKEVBytes          = 64 << 20
	MaxEPSSBytes         = 64 << 20
	MaxEPSSDecodedBytes  = 512 << 20
	userAgent            = "artex-vuln-intel"
	defaultFetchTimeout  = 3 * time.Minute
	minPlausibleKEVCount = 100
)

// KEVURLs returns the URLs to try for the KEV catalog, in order.
func KEVURLs() []string {
	if u := strings.TrimSpace(os.Getenv("ARTEX_KEV_URL")); u != "" {
		return []string{u}
	}
	return []string{DefaultKEVURL, DefaultKEVMirrorURL}
}

// EPSSURLs returns the URLs to try for the EPSS scores, in order.
func EPSSURLs() []string {
	if u := strings.TrimSpace(os.Getenv("ARTEX_EPSS_URL")); u != "" {
		return []string{u}
	}
	return []string{DefaultEPSSURL}
}

// KEVCatalog is a parsed KEV feed.
type KEVCatalog struct {
	Version    string
	ReleasedAt *time.Time
	Entries    []db.KEVEntry
}

// EPSSFile is a parsed EPSS scores file.
type EPSSFile struct {
	ModelVersion string
	ScoreDate    *time.Time
	Scores       []db.EPSSScore
}

// ParseKEV parses the CISA KEV JSON feed.
func ParseKEV(r io.Reader) (*KEVCatalog, error) {
	var raw struct {
		CatalogVersion  string `json:"catalogVersion"`
		DateReleased    string `json:"dateReleased"`
		Vulnerabilities []struct {
			CVEID                      string   `json:"cveID"`
			VendorProject              string   `json:"vendorProject"`
			Product                    string   `json:"product"`
			VulnerabilityName          string   `json:"vulnerabilityName"`
			DateAdded                  string   `json:"dateAdded"`
			ShortDescription           string   `json:"shortDescription"`
			RequiredAction             string   `json:"requiredAction"`
			DueDate                    string   `json:"dueDate"`
			KnownRansomwareCampaignUse string   `json:"knownRansomwareCampaignUse"`
			Notes                      string   `json:"notes"`
			CWEs                       []string `json:"cwes"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(r).Decode(&raw); err != nil {
		return nil, fmt.Errorf("KEV feed is not valid JSON: %w", err)
	}
	if len(raw.Vulnerabilities) == 0 {
		return nil, errors.New("KEV feed has no vulnerabilities")
	}
	cat := &KEVCatalog{Version: strings.TrimSpace(raw.CatalogVersion)}
	if t, err := time.Parse(time.RFC3339, strings.TrimSpace(raw.DateReleased)); err == nil {
		cat.ReleasedAt = &t
	}
	for _, v := range raw.Vulnerabilities {
		if db.NormalizeCVE(v.CVEID) == "" {
			return nil, fmt.Errorf("KEV feed has a bad cveID %q", v.CVEID)
		}
		cat.Entries = append(cat.Entries, db.KEVEntry{
			CVEID: db.NormalizeCVE(v.CVEID), VendorProject: v.VendorProject, Product: v.Product,
			VulnerabilityName: v.VulnerabilityName, ShortDescription: v.ShortDescription,
			RequiredAction: v.RequiredAction, Notes: v.Notes, CWEs: v.CWEs,
			DateAdded: v.DateAdded, DueDate: v.DueDate,
			KnownRansomware: strings.EqualFold(strings.TrimSpace(v.KnownRansomwareCampaignUse), "known"),
		})
	}
	return cat, nil
}

// ParseEPSS parses an EPSS scores CSV, gzip-compressed or not: an optional
// "#model_version:...,score_date:..." comment line, a "cve,epss,percentile"
// header, then one row per CVE.
func ParseEPSS(r io.Reader) (*EPSSFile, error) {
	br := bufio.NewReader(r)
	if magic, err := br.Peek(2); err == nil && bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("EPSS file: %w", err)
		}
		defer gz.Close()
		br = bufio.NewReader(io.LimitReader(gz, MaxEPSSDecodedBytes))
	}
	out := &EPSSFile{}
	if b, err := br.Peek(1); err == nil && b[0] == '#' {
		line, err := br.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		for _, kv := range strings.Split(strings.TrimSpace(strings.TrimPrefix(line, "#")), ",") {
			k, v, ok := strings.Cut(kv, ":")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "model_version":
				out.ModelVersion = strings.TrimSpace(v)
			case "score_date":
				if t, err := time.Parse(time.RFC3339, strings.TrimSpace(v)); err == nil {
					out.ScoreDate = &t
				}
			}
		}
	}
	cr := csv.NewReader(br)
	cr.FieldsPerRecord = 3
	cr.ReuseRecord = true
	header, err := cr.Read()
	if err != nil {
		return nil, fmt.Errorf("EPSS file has no header: %w", err)
	}
	if strings.ToLower(strings.TrimSpace(header[0])) != "cve" || strings.ToLower(strings.TrimSpace(header[1])) != "epss" ||
		strings.ToLower(strings.TrimSpace(header[2])) != "percentile" {
		return nil, fmt.Errorf("EPSS file header is %q, want cve,epss,percentile", strings.Join(header, ","))
	}
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("EPSS file: %w", err)
		}
		id := db.NormalizeCVE(rec[0])
		p, perr := strconv.ParseFloat(strings.TrimSpace(rec[1]), 64)
		pct, pcterr := strconv.ParseFloat(strings.TrimSpace(rec[2]), 64)
		if id == "" || perr != nil || pcterr != nil || !unit(p) || !unit(pct) {
			return nil, fmt.Errorf("EPSS file has a bad row %q", strings.Join(rec, ","))
		}
		out.Scores = append(out.Scores, db.EPSSScore{CVEID: id, EPSS: p, Percentile: pct})
	}
	if len(out.Scores) == 0 {
		return nil, errors.New("EPSS file has no scores")
	}
	return out, nil
}

func unit(f float64) bool { return !math.IsNaN(f) && f >= 0 && f <= 1 }

// Fetcher downloads the feeds. Requests carry only a generic User-Agent.
type Fetcher struct {
	Client *http.Client
}

func (f Fetcher) client() *http.Client {
	if f.Client != nil {
		return f.Client
	}
	return &http.Client{Timeout: defaultFetchTimeout}
}

// get downloads url, failing above maxBytes.
func (f Fetcher) get(ctx context.Context, url string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := f.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %s", url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("%s: response exceeds %d bytes", url, maxBytes)
	}
	return body, nil
}

// FetchKEV downloads and parses the KEV catalog, trying each URL in turn. It
// returns the URL the catalog came from.
func (f Fetcher) FetchKEV(ctx context.Context, urls []string) (*KEVCatalog, string, error) {
	var errs []error
	for _, u := range urls {
		body, err := f.get(ctx, u, MaxKEVBytes)
		if err == nil {
			var cat *KEVCatalog
			if cat, err = ParseKEV(bytes.NewReader(body)); err == nil {
				if len(cat.Entries) < minPlausibleKEVCount {
					err = fmt.Errorf("%s: only %d entries, refusing a truncated catalog", u, len(cat.Entries))
				} else {
					return cat, u, nil
				}
			}
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, "", errors.Join(errs...)
}

// FetchEPSS downloads and parses the EPSS scores, trying each URL in turn.
func (f Fetcher) FetchEPSS(ctx context.Context, urls []string) (*EPSSFile, string, error) {
	var errs []error
	for _, u := range urls {
		body, err := f.get(ctx, u, MaxEPSSBytes)
		if err == nil {
			var file *EPSSFile
			if file, err = ParseEPSS(bytes.NewReader(body)); err == nil {
				return file, u, nil
			}
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, "", errors.Join(errs...)
}
