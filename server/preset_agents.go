package server

import (
	"log"
	"slices"

	"github.com/Autumn-27/artex/agent"
)

// seedPresetAgents creates the ready-made agents (agent.PresetAgents) once each,
// guarded by a per-agent settings flag: after seeding, the operator's edits,
// rebinding and deletion survive restarts, and a key the operator already uses
// is left alone. Runs after every tool row exists, so the bindings land.
func (s *Server) seedPresetAgents() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	for _, p := range agent.PresetAgents {
		s.seedPresetAgent(p)
		// Skill bindings are insert-if-absent and reapplied on every start, so a
		// skill added in a later release reaches an agent seeded earlier, an
		// operator's toggle-off is kept, and a deleted agent is a no-op.
		if len(p.Skills) > 0 {
			if err := pg.SeedAgentSkills(p.Key, p.Skills); err != nil {
				log.Printf("[agents] preset %s skills: %v", p.Key, err)
			}
		}
	}
	// Source Audit runs as an ordinary task, so the task engine's own agents need
	// the white-box skills too. Same insert-if-absent rule: a toggle-off is kept.
	for _, key := range []string{"worker", "mainagent"} {
		if err := pg.SeedAgentSkills(key, sourceAuditSkills); err != nil {
			log.Printf("[agents] %s source-audit skills: %v", key, err)
		}
	}
	s.backfillPresetDatasetTools()
}

// sourceAuditSkills are the skills a Source Audit task's workers load.
var sourceAuditSkills = []string{"codeaudit", "third-party-code-review", "gsc-sast"}

// backfillPresetDatasetTools binds dataset_search and dataset_write, added in a
// later release, to the preset agents seeded before them. It runs once; an
// operator who unbinds them afterwards keeps that choice.
func (s *Server) backfillPresetDatasetTools() {
	pg := s.m.pg
	const flag = "preset_agents_dataset_tools_v1"
	if v, _, _ := pg.GetSetting(flag); v == "true" {
		return
	}
	for _, p := range agent.PresetAgents {
		if !slices.Contains(p.Tools, "dataset_search") {
			continue
		}
		existing, err := pg.GetAgentByKey(p.Key)
		if err != nil {
			log.Printf("[agents] preset %s dataset tools: %v", p.Key, err)
			return // retry next start
		}
		if existing == nil {
			continue
		}
		if err := pg.AddAgentToToolBinding(p.Key, []string{"dataset_search", "dataset_write"}); err != nil {
			log.Printf("[agents] preset %s dataset tools: %v", p.Key, err)
			return
		}
	}
	_ = pg.SetSetting(flag, "true")
}

// seedPresetAgent creates one preset agent unless its seed flag is set.
func (s *Server) seedPresetAgent(p agent.PresetAgent) {
	pg := s.m.pg
	flag := "preset_agent_" + p.Key + "_v1"
	if v, _, _ := pg.GetSetting(flag); v == "true" {
		return
	}
	if existing, err := pg.GetAgentByKey(p.Key); err != nil {
		log.Printf("[agents] preset %s: %v", p.Key, err)
		return // retry next start
	} else if existing != nil {
		_ = pg.SetSetting(flag, "true")
		return
	}
	a, err := pg.CreateAgent(p.Key, p.Name, p.Description)
	if err != nil {
		log.Printf("[agents] create preset %s: %v", p.Key, err)
		return
	}
	if err := pg.SeedPromptIfEmpty(a.ID, p.Prompt); err != nil {
		log.Printf("[agents] preset %s prompt: %v", p.Key, err)
	}
	if err := pg.AddAgentToToolBinding(p.Key, p.Tools); err != nil {
		log.Printf("[agents] preset %s tools: %v", p.Key, err)
	}
	if p.WebSearch {
		if err := pg.SetAgentWebSearch(p.Key, true); err != nil {
			log.Printf("[agents] preset %s web search: %v", p.Key, err)
		}
	}
	if p.RunSeconds > 0 {
		if err := pg.SetAgentRunSeconds(p.Key, p.RunSeconds); err != nil {
			log.Printf("[agents] preset %s run seconds: %v", p.Key, err)
		}
	}
	_ = pg.SetSetting(flag, "true")
	log.Printf("[agents] seeded preset agent %q", p.Name)
}
