package sandbox

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The worker's security tools are part of the reviewed supply chain: every
// downloaded binary carries a pinned SHA-256 per architecture, the Python
// closure is installed hash-checked and wheel-only, and the proxy wrapper the
// skills rely on ships executable.
func TestWorkerSecurityToolsArePinned(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "Dockerfile.worker"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	args := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		kv, ok := strings.CutPrefix(strings.TrimSpace(line), "ARG ")
		if !ok {
			continue
		}
		if k, v, ok := strings.Cut(kv, "="); ok {
			args[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	sha := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, tool := range []string{"TRIVY", "GITLEAKS", "OSV_SCANNER", "SYFT", "KUBECTL"} {
		if args[tool+"_VERSION"] == "" {
			t.Errorf("Dockerfile.worker missing ARG %s_VERSION", tool)
		}
		for _, arch := range []string{"AMD64", "ARM64"} {
			key := tool + "_SHA256_" + arch
			if !sha.MatchString(args[key]) {
				t.Errorf("Dockerfile.worker ARG %s = %q is not a 64-hex SHA-256 digest", key, args[key])
			}
		}
	}
	for _, needle := range []string{
		"COPY --from=wrap-build /out/trivy /out/gitleaks /out/osv-scanner /out/syft /out/kubectl /usr/local/bin/",
		"--require-hashes --only-binary :all: --no-deps -r /tmp/requirements-pytools.txt",
		"COPY sandbox/worker/artex-proxychains /usr/local/bin/artex-proxychains",
		"RUN chmod 0755 /usr/local/bin/artex-proxychains",
		"proxychains4",
	} {
		if !strings.Contains(text, needle) {
			t.Errorf("Dockerfile.worker missing %q", needle)
		}
	}

	req, err := os.ReadFile(filepath.Join("worker", "requirements-pytools.txt"))
	if err != nil {
		t.Fatal(err)
	}
	pinned := regexp.MustCompile(`^[A-Za-z0-9_.-]+==[^ ]+ \\$`)
	n := 0
	lines := strings.Split(strings.ReplaceAll(string(req), "\r\n", "\n"), "\n")
	for i, line := range lines {
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "    --hash=") {
			continue
		}
		if !pinned.MatchString(line) {
			t.Errorf("requirements-pytools.txt line %d is not an exact pin followed by hashes: %q", i+1, line)
			continue
		}
		if i+1 >= len(lines) || !strings.HasPrefix(lines[i+1], "    --hash=sha256:") {
			t.Errorf("requirements-pytools.txt pin %q has no hash", line)
		}
		n++
	}
	for _, want := range []string{"impacket==", "certipy-ad==", "bloodhound-ce==", "semgrep=="} {
		if !strings.Contains(string(req), "\n"+want) {
			t.Errorf("requirements-pytools.txt does not pin %s", strings.TrimSuffix(want, "=="))
		}
	}
	if n < 10 {
		t.Errorf("requirements-pytools.txt pins only %d packages; the closure looks truncated", n)
	}

	wrapper, err := os.ReadFile(filepath.Join("worker", "artex-proxychains"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(wrapper), "#!/bin/sh\n") || !strings.Contains(string(wrapper), "proxychains4 -q -f") {
		t.Error("sandbox/worker/artex-proxychains is not the expected sh wrapper")
	}
}
