package agent

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestPresetAgentsAreWellFormed(t *testing.T) {
	keyRE := regexp.MustCompile(`^[a-z][a-z0-9_]*$`) // agents.key CHECK constraint
	reserved := map[string]bool{"goals": true, "planner": true, "mainagent": true, "worker": true, "auto": true, "pentest": true, "reporter": true, "retester": true}
	seen := map[string]bool{}
	for _, p := range PresetAgents {
		if !keyRE.MatchString(p.Key) || reserved[p.Key] || seen[p.Key] {
			t.Errorf("bad or duplicate key %q", p.Key)
		}
		seen[p.Key] = true
		if p.Name == "" || p.Description == "" || len(p.Tools) == 0 {
			t.Errorf("%s: name, description and tools are required", p.Key)
		}
		// The prompt is a Go template rendered with chatVars; it must render
		// as-is, or chatSystem would fall back to the generic assistant prompt.
		out, err := renderTmpl(p.Prompt, chatVars{DataDir: "/data", Now: "now"})
		if err != nil || out != p.Prompt {
			t.Errorf("%s: prompt does not render verbatim: %v", p.Key, err)
		}
		if !strings.Contains(p.Prompt, "Engagement rules") || !strings.Contains(p.Prompt, "knowledge_base_write") {
			t.Errorf("%s: prompt lacks the shared engagement rules", p.Key)
		}
		skills := map[string]bool{}
		for _, sk := range p.Skills {
			if skills[sk] {
				t.Errorf("%s: skill %s listed twice", p.Key, sk)
			}
			skills[sk] = true
			// A binding to a skill that does not ship is a silent no-op, and the
			// visibility rows match on the directory name.
			b, err := os.ReadFile(filepath.Join("..", "skills", sk, "SKILL.md"))
			if err != nil {
				t.Errorf("%s: skill %s does not ship: %v", p.Key, sk, err)
				continue
			}
			named := false
			sc := bufio.NewScanner(bytes.NewReader(b))
			for sc.Scan() {
				if strings.TrimSpace(sc.Text()) == "name: "+sk {
					named = true
					break
				}
			}
			if !named {
				t.Errorf("%s: skills/%s/SKILL.md frontmatter name does not match its directory", p.Key, sk)
			}
		}
		tools := map[string]bool{}
		for _, name := range p.Tools {
			if tools[name] {
				t.Errorf("%s: tool %s listed twice", p.Key, name)
			}
			tools[name] = true
		}
	}
	if PresetAgentByKey("cve_hunter") == nil || PresetAgentByKey("nope") != nil {
		t.Fatal("PresetAgentByKey")
	}
}
