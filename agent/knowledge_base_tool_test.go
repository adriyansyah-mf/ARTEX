package agent

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeKnowledgeBase struct {
	entries   []db.KnowledgeEntry
	err       error
	lastQuery string
	lastTag   string
	lastLimit int
	lastWrite db.AgentKnowledgeWrite
	writeErr  error
}

func (f *fakeKnowledgeBase) KnowledgeIndex(limit int) ([]db.KnowledgeIndexItem, int, error) {
	if f.err != nil {
		return nil, 0, f.err
	}
	var out []db.KnowledgeIndexItem
	for _, e := range f.entries {
		if e.Enabled && len(out) < limit {
			out = append(out, db.KnowledgeIndexItem{ID: e.ID, Title: e.Title, Tags: e.Tags})
		}
	}
	total := 0
	for _, e := range f.entries {
		if e.Enabled {
			total++
		}
	}
	return out, total, nil
}

func (f *fakeKnowledgeBase) GetEnabledKnowledgeEntry(id int64) (*db.KnowledgeEntry, error) {
	if f.err != nil {
		return nil, f.err
	}
	for _, e := range f.entries {
		if e.ID == id && e.Enabled {
			return &e, nil
		}
	}
	return nil, nil
}

func (f *fakeKnowledgeBase) SearchKnowledge(query, tag string, limit int) ([]db.KnowledgeEntry, int, error) {
	f.lastQuery, f.lastTag, f.lastLimit = query, tag, limit
	if f.err != nil {
		return nil, 0, f.err
	}
	var out []db.KnowledgeEntry
	for _, e := range f.entries {
		if e.Enabled && strings.Contains(strings.ToLower(e.Title+" "+e.Content), strings.ToLower(query)) {
			out = append(out, e)
		}
	}
	return out, len(out), nil
}

func runKB(t *testing.T, kb knowledgeBaseStore, in string) (string, bool) {
	t.Helper()
	res, err := knowledgeBaseSearchRun(kb, json.RawMessage(in))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return res.Flatten(), res.IsError
}

func sampleKB() *fakeKnowledgeBase {
	return &fakeKnowledgeBase{entries: []db.KnowledgeEntry{
		{ID: 1, Title: "Login rate limits", Content: "Never exceed 5 login attempts per minute.", Tags: []string{"rules"}, Enabled: true},
		{ID: 2, Title: "Disabled note", Content: "hidden", Enabled: false},
		{ID: 3, Title: "Long note", Content: strings.Repeat("é", knowledgeSnippetRunes+10), Enabled: true},
	}}
}

func TestKnowledgeBaseSearchListsIndexWithoutArguments(t *testing.T) {
	out, isErr := runKB(t, sampleKB(), `{}`)
	if isErr {
		t.Fatalf("unexpected error: %s", out)
	}
	if !strings.Contains(out, "Login rate limits") || strings.Contains(out, "Disabled note") {
		t.Fatalf("index should list enabled entries only: %s", out)
	}
	if strings.Contains(out, "Never exceed") {
		t.Fatalf("index must not carry content: %s", out)
	}
}

func TestKnowledgeBaseSearchReadsEntryByID(t *testing.T) {
	out, isErr := runKB(t, sampleKB(), `{"id":1}`)
	if isErr || !strings.Contains(out, "Never exceed 5 login attempts") {
		t.Fatalf("read by id = %s (error=%v)", out, isErr)
	}
	if out, isErr := runKB(t, sampleKB(), `{"id":2}`); !isErr {
		t.Fatalf("disabled entry must not be readable: %s", out)
	}
	// A full read is not truncated.
	out, _ = runKB(t, sampleKB(), `{"id":3}`)
	if strings.Contains(out, `"truncated"`) {
		t.Fatalf("read by id must return the full content")
	}
}

func TestKnowledgeBaseSearchCapsContentInResults(t *testing.T) {
	kb := sampleKB()
	out, isErr := runKB(t, kb, `{"query":"long","tag":" rules ","limit":3}`)
	if isErr {
		t.Fatalf("unexpected error: %s", out)
	}
	if kb.lastQuery != "long" || kb.lastTag != "rules" || kb.lastLimit != 3 {
		t.Fatalf("search args = %q %q %d", kb.lastQuery, kb.lastTag, kb.lastLimit)
	}
	var res struct {
		Matches []struct {
			Content   string `json:"content"`
			Truncated bool   `json:"truncated"`
		} `json:"matches"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode: %v: %s", err, out)
	}
	if len(res.Matches) != 1 || !res.Matches[0].Truncated || len([]rune(res.Matches[0].Content)) != knowledgeSnippetRunes {
		t.Fatalf("search result was not capped: %+v", res.Matches)
	}
}

func TestKnowledgeBaseSearchErrors(t *testing.T) {
	if out, isErr := runKB(t, nil, `{}`); !isErr {
		t.Fatalf("nil store must be a tool error: %s", out)
	}
	if out, isErr := runKB(t, &fakeKnowledgeBase{err: errors.New("boom")}, `{"query":"x"}`); !isErr || !strings.Contains(out, "boom") {
		t.Fatalf("store error = %s (error=%v)", out, isErr)
	}
}

func TestKnowledgeBaseOverview(t *testing.T) {
	ts := NewToolSet(nil, "")
	if ts.knowledgeBaseOverview() != nil {
		t.Fatal("overview without a store must be nil")
	}
	if ts.knowledgeBase() != nil {
		t.Fatal("knowledgeBase() must be an untyped nil without a store")
	}
}

func TestKnowledgeBaseSearchIsOnEveryAgent(t *testing.T) {
	ts := NewToolSet(nil, "")
	for name, tools := range map[string][]string{
		"planner":   toolNames(ts.PlannerTools()),
		"worker":    toolNames(ts.WorkerTools()),
		"mainagent": toolNames(ts.MainAgentTools()),
	} {
		found := false
		for _, n := range tools {
			if n == "knowledge_base_search" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s tools do not include knowledge_base_search", name)
		}
	}
}

func toolNames(tools []actool.CoreTool) []string {
	out := make([]string, len(tools))
	for i, t := range tools {
		out[i] = t.Name()
	}
	return out
}

func (f *fakeKnowledgeBase) AgentWriteKnowledge(w db.AgentKnowledgeWrite) (*db.KnowledgeEntry, bool, error) {
	f.lastWrite = w
	if f.writeErr != nil {
		return nil, false, f.writeErr
	}
	tags := []string{}
	if w.Tags != nil {
		tags = *w.Tags
	}
	id := w.ID
	if id == 0 {
		id = 99
	}
	return &db.KnowledgeEntry{ID: id, Title: w.Title, Content: w.Content, Tags: tags, Author: db.KnowledgeAuthorAgent, Enabled: true}, w.ID == 0, nil
}

func runKBWrite(t *testing.T, kb knowledgeBaseStore, taskID int64, in string) (string, bool) {
	t.Helper()
	res, err := knowledgeBaseWriteRun(kb, taskID, json.RawMessage(in))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return res.Flatten(), res.IsError
}

func TestKnowledgeBaseWriteCreatesAndUpdates(t *testing.T) {
	kb := sampleKB()
	out, isErr := runKBWrite(t, kb, 42, `{"title":"WAF bypass via chunked encoding","content":"Works when ...","tags":["waf-bypass"]}`)
	if isErr || !strings.Contains(out, `"created"`) || !strings.Contains(out, `"author":"agent"`) {
		t.Fatalf("create = %s (error=%v)", out, isErr)
	}
	if kb.lastWrite.TaskID != 42 || kb.lastWrite.ID != 0 || kb.lastWrite.Tags == nil || (*kb.lastWrite.Tags)[0] != "waf-bypass" {
		t.Fatalf("write args = %+v", kb.lastWrite)
	}
	out, isErr = runKBWrite(t, kb, 42, `{"id":7,"content":"Also on nginx.","append":true}`)
	if isErr || !strings.Contains(out, `"updated"`) || !kb.lastWrite.Append || kb.lastWrite.Tags != nil {
		t.Fatalf("append = %s (error=%v), args %+v", out, isErr, kb.lastWrite)
	}
}

func TestKnowledgeBaseWriteErrors(t *testing.T) {
	if out, isErr := runKBWrite(t, nil, 0, `{"title":"x","content":"y"}`); !isErr {
		t.Fatalf("nil store must be a tool error: %s", out)
	}
	for err, want := range map[error]string{
		db.ErrKnowledgeForbidden:     "read-only",
		db.ErrKnowledgeTitleConflict: "already exists",
		db.ErrKnowledgeNotFound:      "not found",
		db.ErrKnowledgeQuota:         "quota",
	} {
		out, isErr := runKBWrite(t, &fakeKnowledgeBase{writeErr: err}, 1, `{"id":1,"content":"x"}`)
		if !isErr || !strings.Contains(out, want) {
			t.Errorf("%v: got %s (error=%v), want %q", err, out, isErr, want)
		}
	}
	if out, isErr := runKBWrite(t, sampleKB(), 1, `not json`); !isErr {
		t.Fatalf("bad input must be a tool error: %s", out)
	}
}

func TestKnowledgeBaseWriteIsOnEveryAgent(t *testing.T) {
	ts := NewToolSet(nil, "")
	for name, tools := range map[string][]string{
		"planner":   toolNames(ts.PlannerTools()),
		"worker":    toolNames(ts.WorkerTools()),
		"mainagent": toolNames(ts.MainAgentTools()),
	} {
		if !strings.Contains(","+strings.Join(tools, ",")+",", ",knowledge_base_write,") {
			t.Errorf("%s tools do not include knowledge_base_write", name)
		}
	}
	if tool := ts.knowledgeBaseWrite(); tool.IsReadOnly(nil) {
		t.Error("knowledge_base_write must not be a read-only tool")
	}
}
