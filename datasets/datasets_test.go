package datasets

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestParseSpecAIReconMeta(t *testing.T) {
	s, err := ParseSpec([]byte(`{"id":"sql-injection-qa","name":"SQLi","hf_path":"Kaveny/sql-injection","split":"train",
		"license":"apache-2.0","fields":{"query":null,"answer":null,"conversations_field":"conversations"},"sample_queries":["x"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.Fields.ConversationsField != "conversations" || s.Fields.Query != "" || s.Slug() != "sql-injection-qa" || s.RowLimit() != DefaultMaxRows {
		t.Fatalf("spec = %+v", s)
	}
	if _, err := ParseSpec([]byte(`{"hf_path":"not a path"}`)); err == nil {
		t.Fatal("a bad hf_path must fail")
	}
	s, _ = ParseSpec([]byte(`{"hf_path":"https://huggingface.co/datasets/Owner/Name","config":"Web Vulns","max_rows":9999999}`))
	if s.HFPath != "Owner/Name" || s.Slug() != "owner-name-web-vulns" || s.RowLimit() != HardMaxRows || s.Name != "Owner/Name" {
		t.Fatalf("normalised spec = %+v slug %s", s, s.Slug())
	}
}

func TestMapRowFlatWithExtraFields(t *testing.T) {
	s := CatalogSpec("bug-bounty-pentest")
	row, ok := s.MapRow(map[string]any{
		"question": "How to bypass SSRF filters?", "answer": "Use alternate IP encodings.",
		"payload_examples": []any{"http://2130706433/", "http://0x7f.1/"}, "remediation": "", "category": "ssrf",
	})
	if !ok || row.Query != "How to bypass SSRF filters?" {
		t.Fatalf("row = %+v", row)
	}
	if !strings.Contains(row.Answer, "payload examples: - http://2130706433/\n- http://0x7f.1/") || strings.Contains(row.Answer, "remediation") {
		t.Fatalf("answer = %q", row.Answer)
	}
	if len(row.Tags) != 1 || row.Tags[0] != "ssrf" {
		t.Fatalf("tags = %v", row.Tags)
	}
}

func TestMapRowConversation(t *testing.T) {
	s := &Spec{Fields: Fields{ConversationsField: "messages"}}
	row, ok := s.MapRow(map[string]any{"messages": []any{
		map[string]any{"role": "system", "content": "You are a pentester."},
		map[string]any{"role": "user", "content": "Blind SQLi?"},
		map[string]any{"role": "assistant", "content": "Use time delays."},
		map[string]any{"role": "user", "content": "On MySQL?"},
		map[string]any{"role": "assistant", "content": "SLEEP(5)."},
	}})
	if !ok || row.Query != "Blind SQLi?" || row.Context != "You are a pentester." ||
		row.Answer != "Use time delays.\n\nUser: On MySQL?\n\nSLEEP(5)." {
		t.Fatalf("row = %+v", row)
	}
	// ShareGPT keys, and a JSON-encoded transcript.
	row, ok = (&Spec{Fields: Fields{ConversationsField: "conversations"}}).MapRow(map[string]any{
		"conversations": `[{"from":"human","value":"q"},{"from":"gpt","value":"a"}]`,
	})
	if !ok || row.Query != "q" || row.Answer != "a" {
		t.Fatalf("sharegpt row = %+v", row)
	}
}

func TestMapRowText(t *testing.T) {
	s := &Spec{Fields: Fields{TextField: "text"}}
	row, ok := s.MapRow(map[string]any{"text": "<s>[INST] <<SYS>>be brief<</SYS>> What is CVE-2021-44228? [/INST] Log4Shell, a JNDI RCE. </s>"})
	if !ok || row.Query != "What is CVE-2021-44228?" || row.Answer != "Log4Shell, a JNDI RCE." || row.Context != "be brief" {
		t.Fatalf("llama row = %+v", row)
	}
	row, ok = s.MapRow(map[string]any{"text": "### Instruction:\nScan ports\n### Input:\nhost A\n### Response:\nnmap -sV A"})
	if !ok || row.Query != "Scan ports" || row.Context != "host A" || row.Answer != "nmap -sV A" {
		t.Fatalf("alpaca row = %+v", row)
	}
}

func TestMapRowAutoDetect(t *testing.T) {
	s := &Spec{}
	row, ok := s.MapRow(map[string]any{"instruction": "Find IDOR", "input": "REST API", "output": "Swap ids."})
	if !ok || row.Query != "Find IDOR" || row.Answer != "Swap ids." {
		t.Fatalf("row = %+v", row)
	}
	if _, ok := s.MapRow(map[string]any{"foo": "bar"}); ok {
		t.Fatal("a row without known columns must be skipped")
	}
}

func TestReadRowsJSONLAndArray(t *testing.T) {
	s := &Spec{MaxRows: 3}
	var got []db.DatasetRow
	sink := func(rows []db.DatasetRow) error { got = append(got, rows...); return nil }
	in := "\xEF\xBB\xBF{\"query\":\"a\",\"answer\":\"1\"}\n\n{\"nothing\":1}\n{\"question\":\"b\",\"response\":\"2\",\"tags\":\"x, y\"}\n{\"query\":\"c\",\"answer\":\"3\"}\n{\"query\":\"d\",\"answer\":\"4\"}\n"
	read, skipped, err := s.ReadRows(strings.NewReader(in), 2, sink)
	if err != nil || read != 3 || skipped != 1 || len(got) != 3 || got[1].Query != "b" || len(got[1].Tags) != 2 {
		t.Fatalf("read=%d skipped=%d err=%v got=%+v", read, skipped, err, got)
	}
	got = nil
	read, _, err = (&Spec{}).ReadRows(strings.NewReader(` [{"query":"a","answer":"1"},{"prompt":"b","completion":"2"}]`), 10, sink)
	if err != nil || read != 2 || got[1].Answer != "2" {
		t.Fatalf("array read=%d err=%v got=%+v", read, err, got)
	}
	if _, _, err := (&Spec{}).ReadRows(strings.NewReader("{\"query\":\"a\",\"answer\":\"1\"}\nnot json\n"), 10, sink); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("malformed line: %v", err)
	}
	if _, _, err := (&Spec{}).ReadRows(strings.NewReader("  \n"), 10, sink); err == nil {
		t.Fatal("an empty file must fail")
	}
}

func TestResolveSplit(t *testing.T) {
	airecon := []HFSplit{{"api-security", "train"}, {"web-vuln-patterns", "train"}}
	for _, tc := range []struct {
		splits        []HFSplit
		config, split string
		want          HFSplit
		fail          bool
	}{
		{airecon, "", "web-vuln-patterns", HFSplit{"web-vuln-patterns", "train"}, false},
		{airecon, "api-security", "", HFSplit{"api-security", "train"}, false},
		{[]HFSplit{{"default", "test"}, {"default", "train"}}, "", "default", HFSplit{"default", "train"}, false},
		{[]HFSplit{{"default", "train"}}, "", "validation", HFSplit{}, true},
		{[]HFSplit{{"en", "train"}, {"fr", "train"}}, "", "", HFSplit{"en", "train"}, false},
	} {
		got, err := ResolveSplit(tc.splits, tc.config, tc.split)
		if (err != nil) != tc.fail || got != tc.want {
			t.Errorf("ResolveSplit(%v, %q, %q) = %v, %v", tc.splits, tc.config, tc.split, got, err)
		}
	}
}

func TestImportHF(t *testing.T) {
	const total = 250
	var calls, throttled atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("missing token header")
		}
		switch r.URL.Path {
		case "/splits":
			fmt.Fprint(w, `{"splits":[{"dataset":"o/n","config":"default","split":"train"}]}`)
		case "/rows":
			if throttled.Add(1) == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			off, _ := strconv.Atoi(r.URL.Query().Get("offset"))
			n, _ := strconv.Atoi(r.URL.Query().Get("length"))
			var rows []map[string]any
			for i := off; i < min(off+n, total); i++ {
				row := map[string]any{"instruction": fmt.Sprintf("q%d", i), "response": fmt.Sprintf("a%d", i)}
				if i%50 == 0 {
					row = map[string]any{"junk": true}
				}
				rows = append(rows, map[string]any{"row_idx": i, "row": row})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"rows": rows, "num_rows_total": total})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := HFClient{Endpoint: srv.URL, Token: "tok", Sleep: func(context.Context, time.Duration) error { return nil }}
	spec := &Spec{HFPath: "o/n", Fields: Fields{Query: "instruction", Answer: "response"}}
	var got int
	var lastProgress int
	read, skipped, err := c.ImportHF(context.Background(), spec, func(rows []db.DatasetRow) error {
		got += len(rows)
		return nil
	}, func(r, _ int) { lastProgress = r })
	if err != nil || read != 245 || skipped != 5 || got != 245 || lastProgress != 245 {
		t.Fatalf("read=%d skipped=%d got=%d progress=%d err=%v", read, skipped, got, lastProgress, err)
	}
	spec.MaxRows = 120
	read, _, err = c.ImportHF(context.Background(), spec, func([]db.DatasetRow) error { return nil }, nil)
	if err != nil || read != 120 {
		t.Fatalf("limited read=%d err=%v", read, err)
	}
	bad := &Spec{HFPath: "o/n", Fields: Fields{Query: "nope", Answer: "nope"}}
	if _, _, err := c.ImportHF(context.Background(), bad, func([]db.DatasetRow) error { return nil }, nil); err == nil || !strings.Contains(err.Error(), "field mapping") {
		t.Fatalf("bad mapping: %v", err)
	}
}

func TestCatalogSpecsValid(t *testing.T) {
	seen := map[string]bool{}
	for _, it := range Catalog() {
		s := it.Spec
		if err := s.Normalize(); err != nil || s.HFPath == "" || s.Name == "" || s.License == "" {
			t.Errorf("catalog %s: %+v %v", it.ID, s, err)
		}
		if seen[s.Slug()] {
			t.Errorf("duplicate slug %s", s.Slug())
		}
		seen[s.Slug()] = true
		if _, err := db.NormalizeDatasetSlug(s.Slug()); err != nil {
			t.Errorf("catalog %s slug: %v", it.ID, err)
		}
	}
}
