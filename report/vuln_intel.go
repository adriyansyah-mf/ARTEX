package report

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// VulnIntelLookup resolves the CVE ids mentioned in each text group against
// the local CISA KEV and EPSS data (db.DB.VulnIntelForTexts).
type VulnIntelLookup func(groups [][]string) (map[int][]db.VulnIntelMatch, error)

// hasKEV reports whether any matched CVE is in the CISA KEV catalog.
func hasKEV(ms []db.VulnIntelMatch) bool {
	for _, m := range ms {
		if m.KEV != nil {
			return true
		}
	}
	return false
}

func pct(f float64) string {
	s := fmt.Sprintf("%.1f", f*100)
	return strings.TrimSuffix(s, ".0") + "%"
}

// writeVulnIntel renders the KEV / EPSS lines of one finding: one line per CVE
// in KEV, then one line with the EPSS scores of the others.
func writeVulnIntel(b *strings.Builder, ms []db.VulnIntelMatch) {
	if len(ms) == 0 {
		return
	}
	var other []string
	for _, m := range ms {
		if m.KEV == nil {
			if m.EPSS != nil {
				other = append(other, fmt.Sprintf("%s %s (percentile %s)", m.CVEID, pct(m.EPSS.EPSS), pct(m.EPSS.Percentile)))
			}
			continue
		}
		line := fmt.Sprintf("- **Known exploited (CISA KEV)**: %s", m.CVEID)
		var facts []string
		if m.KEV.DateAdded != "" {
			facts = append(facts, "in the catalog since "+m.KEV.DateAdded)
		}
		if m.KEV.KnownRansomware {
			facts = append(facts, "used in ransomware campaigns")
		}
		if m.EPSS != nil {
			facts = append(facts, fmt.Sprintf("EPSS %s (percentile %s)", pct(m.EPSS.EPSS), pct(m.EPSS.Percentile)))
		}
		if len(facts) > 0 {
			line += ": " + strings.Join(facts, ", ")
		}
		b.WriteString(line + "\n")
	}
	if len(other) > 0 {
		fmt.Fprintf(b, "- **EPSS (exploitation probability, 30 days)**: %s\n", strings.Join(other, "; "))
	}
	b.WriteString("\n")
}

// csvKEV lists the matched CVEs in KEV; csvEPSS gives the highest EPSS score.
func csvKEV(ms []db.VulnIntelMatch) string {
	var ids []string
	for _, m := range ms {
		if m.KEV != nil {
			ids = append(ids, m.CVEID)
		}
	}
	return strings.Join(ids, " ")
}

func csvEPSS(ms []db.VulnIntelMatch) string {
	best := -1.0
	for _, m := range ms {
		if m.EPSS != nil && m.EPSS.EPSS > best {
			best = m.EPSS.EPSS
		}
	}
	if best < 0 {
		return ""
	}
	return fmt.Sprintf("%.4f", best)
}
