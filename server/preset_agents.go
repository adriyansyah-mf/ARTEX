package server

import (
	"log"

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
		flag := "preset_agent_" + p.Key + "_v1"
		if v, _, _ := pg.GetSetting(flag); v == "true" {
			continue
		}
		if existing, err := pg.GetAgentByKey(p.Key); err != nil {
			log.Printf("[agents] preset %s: %v", p.Key, err)
			continue // retry next start
		} else if existing != nil {
			_ = pg.SetSetting(flag, "true")
			continue
		}
		a, err := pg.CreateAgent(p.Key, p.Name, p.Description)
		if err != nil {
			log.Printf("[agents] create preset %s: %v", p.Key, err)
			continue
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
}
