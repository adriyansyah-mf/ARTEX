package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNormalizeDatasetSlugAndHash(t *testing.T) {
	for in, want := range map[string]string{
		"Bug Bounty": "bug-bounty", "owner/name": "owner-name", "a.b_c-1": "a.b_c-1",
	} {
		if got, err := NormalizeDatasetSlug(in); err != nil || got != want {
			t.Errorf("NormalizeDatasetSlug(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "-x", "a$b", strings.Repeat("a", MaxDatasetSlugRunes+1)} {
		if _, err := NormalizeDatasetSlug(bad); err == nil {
			t.Errorf("NormalizeDatasetSlug(%q) accepted", bad)
		}
	}
	if datasetContentHash("SQL  Injection", "Use ' OR 1=1") != datasetContentHash("sql injection", "use ' or 1=1") {
		t.Fatal("hash must ignore case and whitespace")
	}
	if datasetContentHash("a", "bc") == datasetContentHash("ab", "c") {
		t.Fatal("hash must separate query and answer")
	}
}

func TestNormalizeDatasetRow(t *testing.T) {
	long := strings.Repeat("x", MaxDatasetAnswerRunes+10)
	if _, err := normalizeDatasetRow(DatasetRow{Query: "q", Answer: long}, false); err == nil {
		t.Fatal("an oversized operator row must fail")
	}
	r, err := normalizeDatasetRow(DatasetRow{Query: " q\x00 ", Answer: long, Tags: []string{"A B", "a-b"}}, true)
	if err != nil || r.Query != "q" || len([]rune(r.Answer)) != MaxDatasetAnswerRunes || len(r.Tags) != 1 || r.Tags[0] != "a-b" {
		t.Fatalf("imported row = %+v, %v", r, err)
	}
	if _, err := normalizeDatasetRow(DatasetRow{Query: "q"}, true); err == nil {
		t.Fatal("a row without answer must fail")
	}
}

// TestDatasetsLifecycle exercises the dataset store against the live dev PG.
func TestDatasetsLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	ctx := context.Background()
	slug := fmt.Sprintf("test-ds-%d", time.Now().UnixNano())

	ds, err := d.CreateDataset(DatasetInput{Slug: slug, Name: "Test DS", Category: "Web", License: "mit", Kind: DatasetKindImport, Enabled: true,
		Spec: []byte(`{"hf_path":"o/n"}`)})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteDataset(ds.ID) //nolint:errcheck
	if ds.Category != "web" || ds.Kind != DatasetKindImport {
		t.Fatalf("dataset = %+v", ds)
	}
	if _, err := d.CreateDataset(DatasetInput{Slug: slug, Name: "dup"}); !errors.Is(err, ErrDatasetConflict) {
		t.Fatalf("duplicate slug: %v", err)
	}

	rows := []DatasetRow{
		{Query: "How to bypass an SSRF filter on cloud metadata?", Answer: "Use decimal IP 2130706433 or IPv6 mapped addresses.", Tags: []string{"ssrf"}},
		{Query: "Blind SQL injection detection", Answer: "Compare response timing with SLEEP(5) payloads.", Tags: []string{"sqli"}},
		{Query: "blind sql injection DETECTION", Answer: "compare response timing with sleep(5) payloads."}, // duplicate
		{Query: "", Answer: "no query"}, // invalid
	}
	inserted, skipped, err := d.InsertDatasetRows(ctx, ds.ID, rows)
	if err != nil || inserted != 2 || skipped != 2 {
		t.Fatalf("insert: %d %d %v", inserted, skipped, err)
	}
	if inserted, _, _ = d.InsertDatasetRows(ctx, ds.ID, rows[:1]); inserted != 0 {
		t.Fatal("re-importing a row must not duplicate it")
	}

	hits, total, err := d.SearchDatasetEntries(DatasetSearch{Query: "ssrf metadata bypass", Dataset: slug, Agent: true})
	if err != nil || total != 1 || len(hits) != 1 || !strings.Contains(hits[0].Answer, "2130706433") || hits[0].Rank <= 0 {
		t.Fatalf("search: %+v %d %v", hits, total, err)
	}
	if hits, _, _ = d.SearchDatasetEntries(DatasetSearch{Query: "injections detected", DatasetID: ds.ID}); len(hits) != 1 || hits[0].Tags[0] != "sqli" {
		t.Fatalf("stemmed search: %+v", hits)
	}
	if hits, _, _ = d.SearchDatasetEntries(DatasetSearch{Query: "the of", DatasetID: ds.ID}); len(hits) != 0 {
		t.Fatalf("stop words alone must match nothing: %+v", hits)
	}
	if _, total, _ = d.SearchDatasetEntries(DatasetSearch{DatasetID: ds.ID, Tag: "ssrf"}); total != 1 {
		t.Fatalf("tag filter total = %d", total)
	}

	// Operator entries rank above imported ones for the same words.
	op, err := d.CreateDatasetEntry(ds.ID, DatasetRow{Query: "SSRF metadata bypass checklist", Answer: "Try redirects, DNS rebinding and decimal IPs."})
	if err != nil || op.Author != DatasetAuthorOperator {
		t.Fatalf("operator entry: %+v %v", op, err)
	}
	hits, _, _ = d.SearchDatasetEntries(DatasetSearch{Query: "ssrf metadata bypass", DatasetID: ds.ID, Agent: true})
	if len(hits) != 2 || hits[0].ID != op.ID {
		t.Fatalf("operator entry should rank first: %+v", hits)
	}

	// Disabled datasets are invisible to agents.
	off := false
	if _, err := d.PatchDataset(ds.ID, DatasetPatch{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	if hits, _, _ = d.SearchDatasetEntries(DatasetSearch{Query: "ssrf", DatasetID: ds.ID, Agent: true}); len(hits) != 0 {
		t.Fatalf("disabled dataset searched: %+v", hits)
	}
	if e, _ := d.GetAgentVisibleDatasetEntry(op.ID); e != nil {
		t.Fatal("entry of a disabled dataset visible to agents")
	}

	// Agent lessons: create, confirm, edit, review, forbidden edits.
	lesson, res, err := d.AgentWriteDataset(AgentDatasetWrite{Query: slug + " jwt kid injection", Answer: "Point kid at /dev/null and sign with an empty key.", Tags: &[]string{"jwt"}})
	if err != nil || res != "created" || lesson.Status != DatasetStatusUnverified || lesson.DatasetSlug != AgentLessonsSlug {
		t.Fatalf("lesson: %+v %s %v", lesson, res, err)
	}
	defer d.DeleteDatasetEntry(lesson.ID) //nolint:errcheck
	again, res, err := d.AgentWriteDataset(AgentDatasetWrite{Query: strings.ToUpper(slug) + " JWT KID INJECTION", Answer: "point kid at /dev/null and sign with an empty key.", Tags: &[]string{"auth"}})
	if err != nil || res != "confirmed" || again.ID != lesson.ID || again.Confirmations != 2 || len(again.Tags) != 2 {
		t.Fatalf("confirm: %+v %s %v", again, res, err)
	}
	if _, n, _ := d.SearchDatasetEntries(DatasetSearch{Query: slug, Dataset: AgentLessonsSlug, Status: DatasetStatusUnverified}); n != 1 {
		t.Fatalf("review queue count = %d", n)
	}
	if n, err := d.SetDatasetEntriesStatus([]int64{lesson.ID}, DatasetStatusApproved); err != nil || n != 1 {
		t.Fatalf("approve: %d %v", n, err)
	}
	edited, res, err := d.AgentWriteDataset(AgentDatasetWrite{ID: lesson.ID, Context: "PyJWT < 2.4"})
	if err != nil || res != "updated" || edited.Status != DatasetStatusUnverified || edited.Context != "PyJWT < 2.4" {
		t.Fatalf("edit: %+v %s %v", edited, res, err)
	}
	if _, _, err := d.AgentWriteDataset(AgentDatasetWrite{ID: op.ID, Answer: "x"}); !errors.Is(err, ErrDatasetForbidden) {
		t.Fatalf("editing an operator entry: %v", err)
	}
	if _, err := d.SetDatasetEntriesStatus([]int64{lesson.ID}, DatasetStatusRejected); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.AgentWriteDataset(AgentDatasetWrite{ID: lesson.ID, Answer: "x"}); !errors.Is(err, ErrDatasetForbidden) {
		t.Fatalf("editing a rejected lesson: %v", err)
	}
	if hits, _, _ = d.SearchDatasetEntries(DatasetSearch{Query: slug, Agent: true}); len(hits) != 0 {
		t.Fatalf("rejected lesson visible to agents: %+v", hits)
	}
	if _, _, err := d.AgentWriteDataset(AgentDatasetWrite{Query: "q", Answer: strings.Repeat("y", MaxDatasetAgentAnswerRunes+1)}); !errors.Is(err, ErrDatasetInvalid) {
		t.Fatalf("oversized lesson: %v", err)
	}
	if _, _, err := d.AgentWriteDataset(AgentDatasetWrite{Query: "q", Answer: "a", FindingID: 1 << 60}); !errors.Is(err, ErrDatasetInvalid) {
		t.Fatalf("unknown finding: %v", err)
	}

	// Operator edits of imported text make the entry operator-maintained.
	imported, _, _ := d.SearchDatasetEntries(DatasetSearch{DatasetID: ds.ID, Author: DatasetAuthorImport, Tag: "sqli"})
	if len(imported) != 1 {
		t.Fatalf("imported sqli entry: %+v", imported)
	}
	newAnswer := "Use SLEEP(5) and BENCHMARK; compare against a baseline."
	patched, err := d.PatchDatasetEntry(imported[0].ID, DatasetEntryPatch{Answer: &newAnswer})
	if err != nil || patched.Author != DatasetAuthorOperator || patched.Answer != newAnswer {
		t.Fatalf("patch: %+v %v", patched, err)
	}

	// Re-import clears imported rows only; the agent collection cannot be deleted.
	if err := d.ClearDatasetImportedEntries(ctx, ds.ID); err != nil {
		t.Fatal(err)
	}
	if _, total, _ = d.SearchDatasetEntries(DatasetSearch{DatasetID: ds.ID}); total != 2 {
		t.Fatalf("after clear total = %d, want the 2 operator entries", total)
	}
	if err := d.SetDatasetImportState(ds.ID, DatasetImportOK, 2, ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.GetDataset(ds.ID); got.ImportStatus != DatasetImportOK || got.LastImportAt == nil || got.EntryCount != 2 {
		t.Fatalf("dataset after import = %+v", got)
	}
	agentDS, err := d.GetDatasetBySlug(AgentLessonsSlug)
	if err != nil || agentDS == nil {
		t.Fatalf("agent collection: %v", err)
	}
	if _, err := d.DeleteDataset(agentDS.ID); !errors.Is(err, ErrDatasetForbidden) {
		t.Fatalf("deleting the agent collection: %v", err)
	}
	if items, _, err := d.DatasetSummary(); err != nil || len(items) == 0 || items[0].Slug != AgentLessonsSlug {
		t.Fatalf("summary: %+v %v", items, err)
	}
}
