package server

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestVulnIntelDue(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) *time.Time { v := now.Add(-d); return &v }
	cases := []struct {
		name string
		st   db.VulnIntelSource
		want bool
	}{
		{"never loaded", db.VulnIntelSource{}, true},
		{"fresh", db.VulnIntelSource{LastSuccessAt: ago(2 * time.Hour), LastAttemptAt: ago(2 * time.Hour)}, false},
		{"a day old", db.VulnIntelSource{LastSuccessAt: ago(25 * time.Hour), LastAttemptAt: ago(25 * time.Hour)}, true},
		{"just failed", db.VulnIntelSource{LastAttemptAt: ago(10 * time.Minute)}, false},
		{"failed an hour ago", db.VulnIntelSource{LastAttemptAt: ago(61 * time.Minute)}, true},
	}
	for _, c := range cases {
		if got := vulnIntelDue(c.st, now); got != c.want {
			t.Errorf("%s: due = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestVulnIntelSources(t *testing.T) {
	if got, err := vulnIntelSources(nil); err != nil || strings.Join(got, ",") != "kev,epss" {
		t.Fatalf("default = %v, %v", got, err)
	}
	if got, err := vulnIntelSources([]string{" EPSS ", "epss"}); err != nil || strings.Join(got, ",") != "epss" {
		t.Fatalf("epss = %v, %v", got, err)
	}
	if _, err := vulnIntelSources([]string{"nvd"}); err == nil {
		t.Fatal("an unknown source must be refused")
	}
}
