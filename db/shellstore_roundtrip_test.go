package db

import (
	"testing"
	"time"
)

// A web shell must survive the full create → list → get → command roundtrip:
// every select must scan created_at/updated_at (and the nullable verify
// columns) into their own fields, not into the int64 command counter.
func TestWebShellRoundtripPG(t *testing.T) {
	dsn := scratchDSN(t, "webshell_roundtrip")
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("PG unavailable: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	shell, err := d.CreateWebShell(ShellInput{
		Name: "roundtrip shell", Kind: "php", Filename: "shell.php",
		Localization: "/var/www/html/shell.php", ShellKey: "k1",
		URL: "https://target.example.com/shell.php", Payload: "<?php echo 1; ?>",
		Owner: "operator", Status: ShellStatusDeployed,
	})
	if err != nil {
		t.Fatalf("CreateWebShell: %v", err)
	}
	if shell.CreatedAt.IsZero() || time.Since(shell.CreatedAt) > time.Hour {
		t.Errorf("created_at not scanned: %v", shell.CreatedAt)
	}
	if shell.CommandCount != 0 || shell.LastCommandAt != nil {
		t.Errorf("fresh shell has command data: count=%d last=%v", shell.CommandCount, shell.LastCommandAt)
	}

	list, err := d.ListWebShells()
	if err != nil {
		t.Fatalf("ListWebShells: %v", err)
	}
	found := false
	for _, s := range list {
		if s.ID == shell.ID {
			found = true
			if s.CreatedAt.IsZero() {
				t.Error("list row lost created_at")
			}
		}
	}
	if !found {
		t.Fatal("created shell missing from list")
	}

	if _, err := d.AddShellCommand(shell.ID, "whoami", "www-data", 200, 12, ""); err != nil {
		t.Fatalf("AddShellCommand: %v", err)
	}
	got, err := d.GetWebShell(shell.ID)
	if err != nil {
		t.Fatalf("GetWebShell: %v", err)
	}
	if got.CommandCount != 1 || got.LastCommandAt == nil {
		t.Errorf("command count not joined: count=%d last=%v", got.CommandCount, got.LastCommandAt)
	}

	if err := d.MarkWebShellVerified(shell.ID, true); err != nil {
		t.Fatalf("MarkWebShellVerified: %v", err)
	}
	got, _ = d.GetWebShell(shell.ID)
	if got.LastVerifyOK == nil || !*got.LastVerifyOK || got.LastVerifiedAt == nil {
		t.Errorf("verify fields not scanned: ok=%v at=%v", got.LastVerifyOK, got.LastVerifiedAt)
	}
}

// CreateC2Implant + ListC2Implants + ListC2Jobs must scan their nullable
// columns in order too (the v2 additions appended at the end of implantCols).
func TestC2ImplantRoundtripPG(t *testing.T) {
	dsn := scratchDSN(t, "c2_implant_roundtrip")
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("PG unavailable: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	impl, err := d.CreateC2Implant(ImplantInput{
		Name: "rt implant", Kind: "pe", OS: "windows", Arch: "amd64",
		CallbackURL: "https://c2.example.com/api", ImplantID: "beacon0001",
		ImplantKey: "k1", SleepSecond: 60, Filename: "implant.exe", Owner: "operator",
	})
	if err != nil {
		t.Fatalf("CreateC2Implant: %v", err)
	}
	if impl.CreatedAt.IsZero() || impl.ExpiresAt != nil || impl.FallbackURL != "" {
		t.Errorf("implant row scanned wrong: %+v", impl)
	}
	list, err := d.ListC2Implants()
	if err != nil {
		t.Fatalf("ListC2Implants: %v", err)
	}
	if len(list) == 0 {
		t.Fatal("implant missing from list")
	}
	job, err := d.EnqueueC2JobKind(impl.ID, JobGetFile, "", "/etc/hosts", "")
	if err != nil {
		t.Fatalf("EnqueueC2JobKind: %v", err)
	}
	if job.Kind != JobGetFile || job.Path != "/etc/hosts" {
		t.Errorf("job kind/path not set: %+v", job)
	}
	jobs, err := d.ListC2Jobs(impl.ID, 10)
	if err != nil || len(jobs) == 0 || jobs[0].Kind != JobGetFile {
		t.Fatalf("ListC2Jobs: %v %+v", err, jobs)
	}
	next, err := d.NextC2JobKind(impl.ID)
	if err != nil || next == nil || next.Kind != JobGetFile {
		t.Fatalf("NextC2JobKind: %v %+v", err, next)
	}
}
