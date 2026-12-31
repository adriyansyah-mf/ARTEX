package shellpayload

import (
	"os"
	"strings"
	"testing"
)

// BuildNative must compile a runnable binary with the beacon parameters
// embedded (callback, id, key, sleep) for a cross-compiled target too.
func TestBuildNativeEmbedsParams(t *testing.T) {
	spec, err := NormalizeSpec(ImplantSpec{
		Kind: "pe", OS: OSWindows, Arch: "amd64",
		Callback: "https://c2.example.com/api", Fallback: "http://192.168.1.10:8443",
		ID: "deadbeefcafe", Key: "k3y", Sleep: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir() + string(os.PathSeparator) + ImplantFilename(spec)
	cmd, err := BuildNative(spec, out)
	if err != nil {
		t.Fatalf("build: %v (cmd %s)", err, cmd)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) < 1<<20 {
		t.Fatalf("artifact is only %d bytes; not a compiled binary", len(data))
	}
	// PE magic for a windows/amd64 build.
	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		t.Errorf("artifact does not look like a PE binary (magic %q)", data[:2])
	}
	for _, marker := range []string{"deadbeefcafe", "https://c2.example.com/api", "192.168.1.10:8443", "k3y"} {
		if !strings.Contains(string(data), marker) {
			t.Errorf("compiled binary does not embed %q", marker)
		}
	}
}

// LDFlags must carry every variable the implant reads at startup.
func TestLDFlagsVars(t *testing.T) {
	spec, _ := NormalizeSpec(ImplantSpec{Kind: "elf", Callback: "https://c2.example.com", ID: "abc", Key: "k", Sleep: 15})
	flags := LDFlags(spec)
	for _, want := range []string{"main.callback=", "main.implantID=", "main.beaconKey=", "main.beaconSleep=", "main.fallbackBase="} {
		if !strings.Contains(flags, want) {
			t.Errorf("ldflags %q missing %q", flags, want)
		}
	}
}

// goosGoarch maps native kinds to Go targets and text kinds to empty.
func TestGoosGoarch(t *testing.T) {
	cases := map[string][2]string{
		"pe": {"windows", "amd64"}, "dll": {"windows", "amd64"}, "elf": {"linux", "amd64"},
		"macho": {"darwin", "arm64"}, "sh": {"", ""}, "ps1": {"", ""},
	}
	for kind, want := range cases {
		spec, _ := NormalizeSpec(ImplantSpec{Kind: kind, Arch: "amd64"})
		if kind == "macho" {
			spec.Arch = "arm64"
		}
		osn, arch := goosGoarch(spec)
		if osn != want[0] || arch != want[1] {
			t.Errorf("%s: goosGoarch = (%s,%s), want %v", kind, osn, arch, want)
		}
	}
}
