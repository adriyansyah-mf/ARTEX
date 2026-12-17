package db

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNormalizeKnowledgeTags(t *testing.T) {
	got, err := NormalizeKnowledgeTags([]string{" Rules ", "rules", "", "Login  Flow"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "rules,login-flow" {
		t.Fatalf("tags = %v", got)
	}
	if _, err := NormalizeKnowledgeTags([]string{strings.Repeat("x", MaxKnowledgeTagRunes+1)}); !errors.Is(err, ErrKnowledgeInvalid) {
		t.Fatalf("long tag error = %v", err)
	}
	many := make([]string, MaxKnowledgeTags+1)
	for i := range many {
		many[i] = fmt.Sprintf("t%d", i)
	}
	if _, err := NormalizeKnowledgeTags(many); !errors.Is(err, ErrKnowledgeInvalid) {
		t.Fatalf("too many tags error = %v", err)
	}
}

func TestKnowledgeScoreAndEscape(t *testing.T) {
	e := KnowledgeEntry{Title: "Login rules", Tags: []string{"auth"}, Content: "rate limit login"}
	if knowledgeScore(e, []string{"login"}) <= knowledgeScore(e, []string{"rate"}) {
		t.Fatal("a title hit must outrank a content-only hit")
	}
	if got := escapeLike(`50%_a\b`); got != `50\%\_a\\b` {
		t.Fatalf("escapeLike = %q", got)
	}
}

func TestKnowledgeEntryCRUDAndSearch(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	suffix := time.Now().UnixNano()
	title := fmt.Sprintf("KB rules %d", suffix)
	marker := fmt.Sprintf("zq%dmarker", suffix)
	created, err := d.CreateKnowledgeEntry(KnowledgeEntryInput{
		Title: "  " + title + "  ", Content: "  Never brute force " + marker + "  ",
		Tags: []string{"Rules", "rules"}, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := d.DeleteKnowledgeEntry(created.ID)
		cleanupErr(t, "knowledge entry", err)
	})
	if created.Title != title || created.Content != "Never brute force "+marker || strings.Join(created.Tags, ",") != "rules" {
		t.Fatalf("entry was not normalized: %+v", created)
	}
	if _, err := d.CreateKnowledgeEntry(KnowledgeEntryInput{Title: strings.ToUpper(title), Content: "dup"}); !errors.Is(err, ErrKnowledgeTitleConflict) {
		t.Fatalf("duplicate title error = %v", err)
	}

	got, total, err := d.SearchKnowledge(marker+" brute", "", 5)
	if err != nil || total != 1 || len(got) != 1 || got[0].ID != created.ID {
		t.Fatalf("search = %+v, %d, %v", got, total, err)
	}
	if got, _, err := d.SearchKnowledge(marker, "other-tag", 5); err != nil || len(got) != 0 {
		t.Fatalf("tag filter = %+v, %v", got, err)
	}
	if got, _, err := d.SearchKnowledge(marker+"%", "", 5); err != nil || len(got) != 0 {
		t.Fatalf("a LIKE wildcard must be literal: %+v, %v", got, err)
	}

	disabled := false
	if _, err := d.PatchKnowledgeEntry(created.ID, KnowledgeEntryPatch{Enabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := d.SearchKnowledge(marker, "", 5); len(got) != 0 {
		t.Fatalf("a disabled entry must not be searchable: %+v", got)
	}
	if e, err := d.GetEnabledKnowledgeEntry(created.ID); err != nil || e != nil {
		t.Fatalf("a disabled entry must not be readable by agents: %+v, %v", e, err)
	}
	newTags := []string{"auth"}
	patched, err := d.PatchKnowledgeEntry(created.ID, KnowledgeEntryPatch{Tags: &newTags})
	if err != nil || patched.Enabled || strings.Join(patched.Tags, ",") != "auth" || patched.Title != title {
		t.Fatalf("patch = %+v, %v", patched, err)
	}
	if _, err := d.PatchKnowledgeEntry(created.ID, KnowledgeEntryPatch{}); !errors.Is(err, ErrKnowledgeInvalid) {
		t.Fatalf("empty patch error = %v", err)
	}
	if _, err := d.PatchKnowledgeEntry(-1, KnowledgeEntryPatch{Enabled: &disabled}); !errors.Is(err, ErrKnowledgeNotFound) {
		t.Fatalf("missing entry error = %v", err)
	}
}

func TestAgentWriteKnowledge(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	suffix := time.Now().UnixNano()
	op, err := d.CreateKnowledgeEntry(KnowledgeEntryInput{
		Title: fmt.Sprintf("Operator note %d", suffix), Content: "house rules", Enabled: true,
		SourceURL: "https://medium.com/@someone/a-write-up",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := d.DeleteKnowledgeEntry(op.ID)
		cleanupErr(t, "knowledge entry", err)
	})
	if op.Author != KnowledgeAuthorOperator || op.SourceURL == "" || op.TaskID != nil {
		t.Fatalf("operator entry = %+v", op)
	}
	if _, err := d.CreateKnowledgeEntry(KnowledgeEntryInput{Title: fmt.Sprintf("Bad url %d", suffix), Content: "x", SourceURL: "javascript:alert(1)"}); !errors.Is(err, ErrKnowledgeInvalid) {
		t.Fatalf("bad source url error = %v", err)
	}

	tags := []string{"WAF Bypass"}
	note, created, err := d.AgentWriteKnowledge(AgentKnowledgeWrite{
		Title: fmt.Sprintf("Agent lesson %d", suffix), Content: "chunked encoding slips past the WAF", Tags: &tags,
	})
	if err != nil || !created {
		t.Fatalf("agent create = %+v, %v, %v", note, created, err)
	}
	t.Cleanup(func() {
		_, err := d.DeleteKnowledgeEntry(note.ID)
		cleanupErr(t, "knowledge entry", err)
	})
	if note.Author != KnowledgeAuthorAgent || !note.Enabled || strings.Join(note.Tags, ",") != "waf-bypass" {
		t.Fatalf("agent entry = %+v", note)
	}

	updated, created, err := d.AgentWriteKnowledge(AgentKnowledgeWrite{ID: note.ID, Content: "also on nginx", Append: true})
	if err != nil || created || updated.Content != "chunked encoding slips past the WAF\n\nalso on nginx" || strings.Join(updated.Tags, ",") != "waf-bypass" {
		t.Fatalf("append = %+v, %v, %v", updated, created, err)
	}
	if _, _, err := d.AgentWriteKnowledge(AgentKnowledgeWrite{ID: note.ID, Content: strings.Repeat("x", MaxKnowledgeAgentContentRunes-10), Append: true}); !errors.Is(err, ErrKnowledgeInvalid) {
		t.Fatalf("over-long append error = %v", err)
	}
	if _, _, err := d.AgentWriteKnowledge(AgentKnowledgeWrite{ID: op.ID, Content: "overwrite"}); !errors.Is(err, ErrKnowledgeForbidden) {
		t.Fatalf("operator entry must be read-only to agents: %v", err)
	}
	if _, _, err := d.AgentWriteKnowledge(AgentKnowledgeWrite{Title: strings.ToUpper(op.Title), Content: "dup"}); !errors.Is(err, ErrKnowledgeTitleConflict) {
		t.Fatalf("duplicate title error = %v", err)
	}
	disabled := false
	if _, err := d.PatchKnowledgeEntry(note.ID, KnowledgeEntryPatch{Enabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.AgentWriteKnowledge(AgentKnowledgeWrite{ID: note.ID, Content: "again"}); !errors.Is(err, ErrKnowledgeNotFound) {
		t.Fatalf("a disabled entry must be invisible to agents: %v", err)
	}
}
