package db

import (
	"slices"
	"testing"
)

// SeedAgentSkills is reapplied on every start for the preset agents, so it must
// add a missing binding, keep an operator's toggle-off, and ignore an agent that
// does not exist (deleted by the operator).
func TestSeedAgentSkillsIsInsertIfAbsent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	const key = "zz_seed_skills_test"
	_ = d.DeleteAgent(key)
	a, err := d.CreateAgent(key, "Seed skills test", "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.SetAgentSkillVisibility(a.ID, nil)
		_, _ = d.Exec(`DELETE FROM agent_skill_visibility WHERE agent_id=$1`, a.ID)
		_ = d.DeleteAgent(key)
	})

	if err := d.SeedAgentSkills(key, []string{"skill-a", "skill-b"}); err != nil {
		t.Fatal(err)
	}
	if names, _ := d.AgentSkillNames(a.ID); !slices.Equal(names, []string{"skill-a", "skill-b"}) {
		t.Fatalf("after first seed: %v", names)
	}
	if err := d.ToggleSkillVisibility(a.ID, "skill-a", false); err != nil {
		t.Fatal(err)
	}
	if err := d.SeedAgentSkills(key, []string{"skill-a", "skill-b", "skill-c"}); err != nil {
		t.Fatal(err)
	}
	if names, _ := d.AgentSkillNames(a.ID); !slices.Equal(names, []string{"skill-b", "skill-c"}) {
		t.Fatalf("reseed must keep the toggle-off and add the new skill: %v", names)
	}
	if err := d.SeedAgentSkills("zz_no_such_agent", []string{"skill-a"}); err != nil {
		t.Fatalf("missing agent must be a no-op: %v", err)
	}
}
