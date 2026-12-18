package datasets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// HuggingFace access goes through the public dataset viewer API
// (datasets-server), which serves any viewer-enabled dataset as JSON rows, so
// no parquet reader is needed. ARTEX_HF_DATASETS_URL replaces the endpoint (an
// internal mirror, for example).
const (
	defaultHFEndpoint = "https://datasets-server.huggingface.co"
	hfPageRows        = 100
	hfMaxResponse     = 64 << 20
	hfRequestTimeout  = 60 * time.Second
	hfMaxRetries      = 5
	userAgent         = "artex-datasets/1"
)

// HFEndpoint is the dataset viewer API base URL.
func HFEndpoint() string {
	if v := strings.TrimRight(strings.TrimSpace(os.Getenv("ARTEX_HF_DATASETS_URL")), "/"); v != "" {
		return v
	}
	return defaultHFEndpoint
}

// HFClient reads HuggingFace datasets. Token is optional (gated datasets).
type HFClient struct {
	Client   *http.Client
	Endpoint string
	Token    string
	// Sleep waits between retries; replaced in tests.
	Sleep func(context.Context, time.Duration) error
}

func (c HFClient) endpoint() string {
	if c.Endpoint != "" {
		return strings.TrimRight(c.Endpoint, "/")
	}
	return HFEndpoint()
}

func (c HFClient) client() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return &http.Client{Timeout: hfRequestTimeout}
}

func (c HFClient) sleep(ctx context.Context, d time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// getJSON fetches path?query into v, retrying rate limits and server errors.
func (c HFClient) getJSON(ctx context.Context, path string, q url.Values, v any) error {
	u := c.endpoint() + path + "?" + q.Encode()
	var lastErr error
	for attempt := 0; attempt < hfMaxRetries; attempt++ {
		if attempt > 0 {
			if err := c.sleep(ctx, time.Duration(1<<attempt)*time.Second); err != nil {
				return err
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", userAgent)
		if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		}
		resp, err := c.client().Do(req)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, hfMaxResponse+1))
		resp.Body.Close()
		switch {
		case rerr != nil:
			lastErr = rerr
			continue
		case len(body) > hfMaxResponse:
			return fmt.Errorf("%s: response too large", path)
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			lastErr = fmt.Errorf("%s: HTTP %s", path, resp.Status)
			continue
		case resp.StatusCode != http.StatusOK:
			return fmt.Errorf("%s: HTTP %s: %s", path, resp.Status, hfErrorText(body))
		}
		if err := json.Unmarshal(body, v); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		return nil
	}
	return lastErr
}

func hfErrorText(body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return e.Error
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// HFSplit is one config/split pair of a dataset.
type HFSplit struct {
	Config string `json:"config"`
	Split  string `json:"split"`
}

// Splits lists a dataset's config/split pairs.
func (c HFClient) Splits(ctx context.Context, hfPath string) ([]HFSplit, error) {
	var resp struct {
		Splits []HFSplit `json:"splits"`
	}
	if err := c.getJSON(ctx, "/splits", url.Values{"dataset": {hfPath}}, &resp); err != nil {
		return nil, err
	}
	if len(resp.Splits) == 0 {
		return nil, fmt.Errorf("%s: the dataset viewer lists no splits (is the dataset viewer enabled?)", hfPath)
	}
	return resp.Splits, nil
}

// ResolveSplit picks the config/split a spec means. AIRecon's "split" is
// sometimes a config name (pikpikcu/airecon-datasets), so it is matched
// against both; "default" or empty means the first pair, preferring train.
func ResolveSplit(splits []HFSplit, config, split string) (HFSplit, error) {
	match := func(ok func(HFSplit) bool) (HFSplit, bool) {
		var found []HFSplit
		for _, s := range splits {
			if ok(s) {
				found = append(found, s)
			}
		}
		for _, s := range found {
			if s.Split == "train" {
				return s, true
			}
		}
		if len(found) > 0 {
			return found[0], true
		}
		return HFSplit{}, false
	}
	generic := split == "" || split == "default"
	if config != "" {
		if s, ok := match(func(s HFSplit) bool { return s.Config == config && (generic || s.Split == split) }); ok {
			return s, nil
		}
		return HFSplit{}, fmt.Errorf("config %q split %q not found", config, split)
	}
	if !generic {
		if s, ok := match(func(s HFSplit) bool { return s.Split == split }); ok {
			return s, nil
		}
		if s, ok := match(func(s HFSplit) bool { return s.Config == split }); ok {
			return s, nil
		}
		return HFSplit{}, fmt.Errorf("split %q not found", split)
	}
	if s, ok := match(func(s HFSplit) bool { return s.Config == "default" }); ok {
		return s, nil
	}
	s, _ := match(func(HFSplit) bool { return true })
	return s, nil
}

// Rows fetches one page of rows.
func (c HFClient) Rows(ctx context.Context, hfPath string, sp HFSplit, offset, length int) (rows []map[string]any, total int, err error) {
	var resp struct {
		Rows []struct {
			Row map[string]any `json:"row"`
		} `json:"rows"`
		Total int `json:"num_rows_total"`
	}
	q := url.Values{
		"dataset": {hfPath}, "config": {sp.Config}, "split": {sp.Split},
		"offset": {strconv.Itoa(offset)}, "length": {strconv.Itoa(length)},
	}
	if err := c.getJSON(ctx, "/rows", q, &resp); err != nil {
		return nil, 0, err
	}
	rows = make([]map[string]any, 0, len(resp.Rows))
	for _, r := range resp.Rows {
		rows = append(rows, r.Row)
	}
	return rows, resp.Total, nil
}

// Progress reports an import's progress: rows read so far and the expected
// total (0 when unknown).
type Progress func(read, total int)

// ImportHF reads a HuggingFace dataset page by page, maps the rows with the
// spec, and hands each page's entries to sink. It stops at the spec's row
// limit. It returns the entries read and the rows skipped as unusable.
func (c HFClient) ImportHF(ctx context.Context, spec *Spec, sink func([]db.DatasetRow) error, progress Progress) (read, skipped int, err error) {
	if spec.HFPath == "" {
		return 0, 0, fmt.Errorf("%w: hf_path is required for a HuggingFace import", ErrInvalidSpec)
	}
	splits, err := c.Splits(ctx, spec.HFPath)
	if err != nil {
		return 0, 0, err
	}
	sp, err := ResolveSplit(splits, spec.Config, spec.Split)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w", spec.HFPath, err)
	}
	limit := spec.RowLimit()
	offset := 0
	total := 0
	for read < limit {
		rows, t, err := c.Rows(ctx, spec.HFPath, sp, offset, hfPageRows)
		if err != nil {
			return read, skipped, fmt.Errorf("rows %d-%d: %w", offset, offset+hfPageRows, err)
		}
		if t > 0 {
			total = min(t, limit)
		}
		if len(rows) == 0 {
			break
		}
		batch := make([]db.DatasetRow, 0, len(rows))
		for _, r := range rows {
			if read+len(batch) >= limit {
				break
			}
			if row, ok := spec.MapRow(r); ok {
				batch = append(batch, row)
			} else {
				skipped++
			}
		}
		if len(batch) > 0 {
			if err := sink(batch); err != nil {
				return read, skipped, err
			}
			read += len(batch)
		}
		offset += len(rows)
		if progress != nil {
			progress(read, total)
		}
		if (t > 0 && offset >= t) || len(rows) < hfPageRows {
			break
		}
	}
	if read == 0 {
		if skipped > 0 {
			return 0, skipped, errors.New("no row matched the field mapping; check fields.query/answer (or conversations_field / text_field) against the dataset's columns")
		}
		return 0, 0, errors.New("the dataset returned no rows")
	}
	return read, skipped, nil
}
