package db

import (
	"database/sql"
	"reflect"
	"strings"
	"testing"
	"time"
)

// shellScanTargets builds the exact argument list shellWithCounts passes to
// row.Scan, in order, so tests can line it up against the SELECT list.
func shellScanTargets(s *WebShell, last any) []any {
	return []any{
		&s.ID, &s.TaskID, &s.Name, &s.Kind, &s.Filename, &s.Localization, &s.ShellKey, &s.URL,
		&s.FilePath, &s.Payload, &s.PayloadSHA256, &s.PayloadBytes, &s.Owner, &s.Status,
		&s.CreatedAt, &s.UpdatedAt, &s.LastVerifiedAt, &s.LastVerifyOK,
		&s.CommandCount, last,
	}
}

// TestShellScanOrderMatchesSelect is the mechanical guard for the class of
// bug that broke the Web Shell Manager page: SELECT shellCols + shellCountCols
// (times at 14/15, verify at 16/17, count/last at 18/19) scanned into the
// wrong struct fields.
func TestShellScanOrderMatchesSelect(t *testing.T) {
	split := func(s string) []string {
		// Strip the leading comma, then split on top-level commas (a function
		// call argument list like coalesce(c.n,0) contains a comma too).
		s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), ","))
		var out []string
		depth, start := 0, 0
		for i, r := range s {
			switch r {
			case '(':
				depth++
			case ')':
				depth--
			case ',':
				if depth == 0 {
					if p := strings.TrimSpace(s[start:i]); p != "" {
						out = append(out, p)
					}
					start = i + 1
				}
			}
		}
		if p := strings.TrimSpace(s[start:]); p != "" {
			out = append(out, p)
		}
		return out
	}
	cols := split(shellCols)
	countCols := split(shellCountCols)
	total := append(append([]string{}, cols...), countCols...)
	if len(cols) != 18 || len(countCols) != 2 {
		t.Fatalf("shellCols=%d shellCountCols=%d, want 18 and 2", len(cols), len(countCols))
	}

	var s WebShell
	var last sql.NullTime
	targets := shellScanTargets(&s, &last)
	if len(targets) != len(total) {
		t.Fatalf("scan has %d targets, select has %d columns", len(targets), len(total))
	}
	// Map each column (base name) to the Go type of the scan target.
	wantType := func(col string) string {
		col = strings.TrimSpace(col)
		switch col {
		case "s.created_at", "s.updated_at", "s.last_verified_at", "c.last_at":
			return "time.Time"
		case "s.payload_bytes", "s.id", "s.task_id", "coalesce(c.n,0)":
			return "int64"
		case "s.last_verify_ok":
			return "bool"
		}
		return ""
	}
	for i, col := range total {
		want := wantType(col)
		if want == "" {
			continue
		}
		tv := reflect.TypeOf(targets[i])
		if tv == nil {
			t.Fatalf("column %d (%s): nil scan target", i, strings.TrimSpace(col))
		}
		got := tv
		if got.Kind() == reflect.Ptr {
			got = got.Elem()
		}
		if got.Kind() == reflect.Ptr {
			got = got.Elem() // *time.Time, *bool fields
		}
		if got.Name() == "NullTime" {
			got = reflect.TypeOf(time.Time{})
		}
		if want == "time.Time" && got.String() == "time.Time" {
			continue // *time.Time / time.Time both fine
		}
		if got.String() != want {
			t.Errorf("column %d (%s): scanned into %s, want %s", i, strings.TrimSpace(col), got, want)
		}
	}
	// The exact failure from the bug report: index 14 is created_at and must
	// not be scanned into the int64 command counter.
	if targets[14] != &s.CreatedAt {
		t.Errorf("target[14] is not &s.CreatedAt: %T", targets[14])
	}
	if targets[18] != &s.CommandCount {
		t.Errorf("target[18] is not &s.CommandCount: %T", targets[18])
	}
}
