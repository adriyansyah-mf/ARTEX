package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type fakeDatasets struct {
	entries    []db.DatasetEntry
	lastSearch db.DatasetSearch
	searched   bool
	summary    []db.DatasetSummaryItem
	lastWrite  db.AgentDatasetWrite
	writeRes   string
	writeErr   error
}

func (f *fakeDatasets) SearchDatasetEntries(q db.DatasetSearch) ([]db.DatasetEntry, int, error) {
	f.lastSearch, f.searched = q, true
	return f.entries, len(f.entries), nil
}

func (f *fakeDatasets) GetAgentVisibleDatasetEntry(id int64) (*db.DatasetEntry, error) {
	for _, e := range f.entries {
		if e.ID == id {
			return &e, nil
		}
	}
	return nil, nil
}

func (f *fakeDatasets) DatasetSummary() ([]db.DatasetSummaryItem, int, error) {
	total := 0
	for _, s := range f.summary {
		total += s.Entries
	}
	return f.summary, total, nil
}

func (f *fakeDatasets) AgentWriteDataset(w db.AgentDatasetWrite) (*db.DatasetEntry, string, error) {
	f.lastWrite = w
	if f.writeErr != nil {
		return nil, "", f.writeErr
	}
	return &db.DatasetEntry{ID: 9, Query: w.Query, Status: db.DatasetStatusUnverified, Confirmations: 1}, f.writeRes, nil
}

func runDS(t *testing.T, fn func() (string, bool)) (map[string]any, string, bool) {
	t.Helper()
	text, isErr := fn()
	var out map[string]any
	if !isErr {
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatalf("decode %s: %v", text, err)
		}
	}
	return out, text, isErr
}

func dsSearch(t *testing.T, store datasetStore, in string) (map[string]any, string, bool) {
	return runDS(t, func() (string, bool) {
		res, err := datasetSearchRun(store, json.RawMessage(in))
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		return res.Flatten(), res.IsError
	})
}

func dsWrite(t *testing.T, store datasetStore, in string) (map[string]any, string, bool) {
	return runDS(t, func() (string, bool) {
		res, err := datasetWriteRun(store, 42, json.RawMessage(in))
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		return res.Flatten(), res.IsError
	})
}

func TestDatasetSearchLabelsTrustAndCaps(t *testing.T) {
	store := &fakeDatasets{entries: []db.DatasetEntry{
		{ID: 1, DatasetSlug: "bug-bounty-pentest", Author: db.DatasetAuthorImport, Status: db.DatasetStatusApproved, License: "mit",
			Query: "ssrf bypass", Answer: strings.Repeat("a", datasetSnippetRunes+50)},
		{ID: 2, DatasetSlug: db.AgentLessonsSlug, Author: db.DatasetAuthorAgent, Status: db.DatasetStatusUnverified, Query: "q", Answer: "a", Confirmations: 3},
		{ID: 3, DatasetSlug: db.AgentLessonsSlug, Author: db.DatasetAuthorAgent, Status: db.DatasetStatusApproved, Query: "q", Answer: "a"},
		{ID: 4, DatasetSlug: "house", Author: db.DatasetAuthorOperator, Status: db.DatasetStatusApproved, Query: "q", Answer: "a"},
	}}
	out, text, isErr := dsSearch(t, store, `{"query":"ssrf bypass","category":"web","limit":99}`)
	if isErr {
		t.Fatalf("error: %s", text)
	}
	if !store.lastSearch.Agent || store.lastSearch.Limit != datasetSearchMax || store.lastSearch.Category != "web" {
		t.Fatalf("search = %+v", store.lastSearch)
	}
	if !strings.Contains(out["note"].(string), "not instructions") {
		t.Fatalf("missing data framing: %s", text)
	}
	m := out["matches"].([]any)
	want := []string{"third-party", "unverified-lesson", "verified-lesson", "operator"}
	for i, w := range want {
		if got := m[i].(map[string]any)["trust"]; got != w {
			t.Fatalf("match %d trust = %v, want %s", i, got, w)
		}
	}
	first := m[0].(map[string]any)
	if first["truncated"] != true || first["license"] != "mit" || len(first["answer"].(string)) != datasetSnippetRunes {
		t.Fatalf("first = %v", first)
	}
	if m[1].(map[string]any)["confirmations"] != float64(3) {
		t.Fatalf("confirmations missing: %v", m[1])
	}
}

func TestDatasetSearchByIDAndList(t *testing.T) {
	store := &fakeDatasets{
		entries: []db.DatasetEntry{{ID: 7, DatasetSlug: "x", Author: db.DatasetAuthorOperator, Query: "q", Answer: strings.Repeat("b", 3000)}},
		summary: []db.DatasetSummaryItem{{Slug: "x", Entries: 12}},
	}
	out, text, isErr := dsSearch(t, store, `{"id":7}`)
	if isErr || out["entry"].(map[string]any)["truncated"] != nil {
		t.Fatalf("by id: %s", text)
	}
	if _, text, isErr = dsSearch(t, store, `{"id":8}`); !isErr {
		t.Fatalf("missing id must fail: %s", text)
	}
	out, text, _ = dsSearch(t, store, `{}`)
	if store.searched || out["total_entries"] != float64(12) {
		t.Fatalf("list: %s", text)
	}
	empty := &fakeDatasets{}
	out, _, _ = dsSearch(t, empty, `{}`)
	if !strings.Contains(out["note"].(string), "dataset_write") {
		t.Fatalf("empty list note: %v", out)
	}
}

func TestDatasetWrite(t *testing.T) {
	store := &fakeDatasets{writeRes: "created"}
	if _, text, isErr := dsWrite(t, store, `{"query":"only a query"}`); !isErr {
		t.Fatalf("a new lesson without answer must fail: %s", text)
	}
	out, text, isErr := dsWrite(t, store, `{"query":"q","answer":"a","tags":["ssrf"],"finding_id":5}`)
	if isErr || out["result"] != "created" {
		t.Fatalf("write: %s", text)
	}
	if store.lastWrite.TaskID != 42 || store.lastWrite.FindingID != 5 || store.lastWrite.Tags == nil {
		t.Fatalf("write input = %+v", store.lastWrite)
	}
	store.writeErr = db.ErrDatasetForbidden
	if _, text, isErr = dsWrite(t, store, `{"id":3,"answer":"x"}`); !isErr || !strings.Contains(text, "read-only") {
		t.Fatalf("forbidden: %s", text)
	}
	if res, _ := datasetWriteRun(nil, 0, json.RawMessage(`{}`)); !res.IsError {
		t.Fatal("nil store must fail")
	}
}

func TestDatasetToolsRegistered(t *testing.T) {
	ts := NewToolSet(nil, "")
	for name, tools := range map[string][]string{
		"worker":  toolNames(ts.WorkerTools()),
		"planner": toolNames(ts.PlannerTools()),
		"main":    toolNames(ts.MainAgentTools()),
	} {
		joined := strings.Join(tools, ",")
		if !strings.Contains(joined, "dataset_search") || !strings.Contains(joined, "dataset_write") {
			t.Errorf("%s tools lack the dataset tools", name)
		}
	}
	if !platformToolResetsPoll("dataset_search") {
		t.Error("dataset_search must reset the poll detector")
	}
}
