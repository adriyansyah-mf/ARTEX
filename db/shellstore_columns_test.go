package db

import (
	"strings"
	"testing"
)

// The shell list/get query selects shellCols then shellCountCols; the scan in
// shellWithCounts must consume them in that exact order. A mismatch surfaces
// at runtime as "converting driver.Value type time.Time ... to a int64".
func TestShellColumnsMatchScanOrder(t *testing.T) {
	cols := strings.Split(shellCols, ",")
	// shellCols: 18 columns (16 base + last_verified_at + last_verify_ok)
	if len(cols) != 18 {
		t.Fatalf("shellCols has %d columns, want 18: %s", len(cols), shellCols)
	}
	if !strings.HasSuffix(strings.TrimSpace(cols[14]), "created_at") {
		t.Errorf("column 14 = %q, want created_at", cols[14])
	}
	if !strings.HasSuffix(strings.TrimSpace(cols[15]), "updated_at") {
		t.Errorf("column 15 = %q, want updated_at", cols[15])
	}
	if !strings.HasSuffix(strings.TrimSpace(cols[16]), "last_verified_at") {
		t.Errorf("column 16 = %q, want last_verified_at", cols[16])
	}
	if !strings.HasSuffix(strings.TrimSpace(cols[17]), "last_verify_ok") {
		t.Errorf("column 17 = %q, want last_verify_ok", cols[17])
	}
	// The count columns come after the 18 base columns.
	if !strings.HasPrefix(strings.TrimSpace(shellCountCols), ", coalesce(c.n,0), c.last_at") {
		t.Errorf("shellCountCols = %q", shellCountCols)
	}
}

// The implant scan must match implantCols column-for-column (the struct order
// follows the column list; a new column at the end must be added to both).
func TestImplantColumnsMatchScan(t *testing.T) {
	cols := strings.Split(implantCols, ",")
	if len(cols) != 32 {
		t.Fatalf("implantCols has %d columns, want 32", len(cols))
	}
	want := []string{"i.created_at", "i.updated_at", "i.jitter_seconds", "i.user_agent", "i.expires_at", "i.fallback_url"}
	for i, w := range want {
		at := len(cols) - len(want) + i
		if strings.TrimSpace(cols[at]) != w {
			t.Errorf("column %d = %q, want %q", at, strings.TrimSpace(cols[at]), w)
		}
	}
}
