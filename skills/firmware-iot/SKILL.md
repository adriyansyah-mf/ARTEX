---
name: firmware-iot
description: "Invoke this skill when the task is an authorized security analysis of firmware, embedded or IoT devices, or standalone binaries: extracting a firmware image, triaging its filesystem (hardcoded credentials, keys, outdated components, insecure services), checking binary hardening, building an SBOM matched to CVEs, and pointing deeper reverse engineering at the code that parses untrusted input."
---

# Firmware, IoT & Binary Analysis

Under an **authorized** engagement, analyse a firmware image or binary the operator supplied (or downloaded from the vendor's official site for a device in scope) and find what an attacker on the network or with physical access could abuse. Work is static first; dynamic work runs in emulation, never on a production device without approval. The standing finding quality gates apply. Use the ghidra or rea skill for decompilation and the patch-diff skill to compare firmware versions.

## Boundaries

- Treat the image as untrusted: extract and inspect it in the workspace, never execute extracted binaries on the host, and run emulation only inside the sandbox.
- Flashing, debug-port (UART/JTAG) work and fault injection on physical devices need explicit operator approval and are done by the operator; you advise.
- Never print private keys or passwords found in the image; report path, type and a hash or fingerprint.

## Method

1. **Identify.** `file`, `sha256sum`, size, vendor and version from the filename or headers. Search for the vendor's advisories and the version's CVEs; resolve them with `vuln_intel_lookup` (KEV, EPSS).
2. **Extract.** `binwalk -e` (the KETEX worker also ships `unsquashfs`, `7z`, `cpio`, `file` and the mtd-utils UBI tools; `unblob`, `jefferson` and `sasquatch` only when present). Check `command -v` first; when extraction tools are missing, report the gap. Note encrypted or signed images (high entropy with `binwalk -E`) and stop there unless the operator supplies a decryption path.
3. **Filesystem triage.**
   - Credentials: `/etc/passwd` and `/etc/shadow` entries (report hash type, crack only with approval), hardcoded passwords in scripts and configuration, default accounts.
   - Keys and certificates: private keys, shared TLS or SSH host keys reused across devices, API tokens, cloud credentials.
   - Services at boot: init scripts, `inittab`, systemd units, what listens on which port, Telnet or debug daemons, update mechanisms (unsigned updates, HTTP download).
   - Web interface: CGI binaries and scripts that pass request parameters to `system`, `popen`, `exec` or format strings (hand to codeaudit or ghidra for tracing).
   - Components: BusyBox, OpenSSL, dropbear, lighttpd, uClibc and kernel versions; build an SBOM (`syft dir:<rootfs>`, then `trivy sbom` or `osv-scanner` on it when their databases are reachable, otherwise version strings) and match CVEs.
4. **Binary hardening.** For each network-facing binary: architecture, NX, PIE, RELRO, stack canaries, FORTIFY (`checksec --file=<bin>` or `readelf`), stripped or not, dangerous imports (`strcpy`, `sprintf`, `system`, `gets`). Rank binaries by exposure (network-facing, runs as root) times weakness.
5. **Deep dive.** Decompile the top-ranked parsing functions with the ghidra or rea skill and trace attacker input to dangerous calls. For a version that fixed a CVE, diff it against the previous firmware with the patch-diff skill.
6. **Dynamic (approved).** Emulate the user space (`qemu-<arch>-static` with the extracted root, or a full-system emulator when available) to confirm a finding, in the sandbox only. The KETEX worker does not ship QEMU; report the gap when it is missing.

## Evidence

Image hash and version, the file path inside the image, the excerpt (credential redacted), the hardening table, and for code findings the function, the data flow and the emulation output.

## Lessons

Save generalized vendor patterns (for example where a vendor's images keep default credentials) with `knowledge_base_write`, never extracted secrets or customer device identifiers.
