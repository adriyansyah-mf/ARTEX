package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/traffic"
)

// Every tool a preset agent binds must be a real tool, or the binding is a
// silent no-op and the agent misses a capability its prompt relies on.
func TestPresetAgentToolsExist(t *testing.T) {
	s := &Server{}
	known := map[string]bool{}
	for _, tool := range agent.NewToolSet(nil, "").AllDomainTools() {
		known[tool.Name()] = true
	}
	for _, tool := range append(append(s.orchestrationTools(), s.platformTools()...), traffic.SeedToolMetas()...) {
		known[tool.Name()] = true
	}
	for _, p := range agent.PresetAgents {
		for _, name := range p.Tools {
			if !known[name] {
				t.Errorf("preset %s binds unknown tool %q", p.Key, name)
			}
		}
	}
}
