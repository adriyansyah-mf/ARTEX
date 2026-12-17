---
name: vuln-research
description: "Invoke this skill when the task is finding new, previously unreported vulnerabilities (candidate CVEs) in software the operator is authorized to research: open-source projects, or products whose terms or the operator's engagement allow testing. Covers target selection, variant analysis from past CVEs, source audit and fuzzing in a lab, deduplication against known advisories, CVSS scoring and a coordinated-disclosure write-up ready for the vendor or a CNA."
---

# Vulnerability Research (new CVE hunting)

Find vulnerabilities nobody has reported yet, prove them in a lab, and package them for coordinated disclosure. Research happens on a local copy of the software (cloned source, installed release or container), never on someone else's production system. The standing finding quality gates apply with a stricter bar: a new-vulnerability claim needs a reproducible proof on a stock install, a confirmed root cause in the code, and a search showing it is not already known.

## Boundaries

- Test only on instances you run in the lab (the sandbox workspace or a container you started). Live third-party deployments are out of scope even when the bug is the same.
- Read the project's `SECURITY.md` or security policy first and follow it. Never open a public issue, pull request or commit message that reveals an unfixed vulnerability.
- The proof demonstrates the bug (a marker, a crash, a read of a file you planted); it is not a weaponized exploit.
- Reporting to the vendor, a CNA or a bug bounty program is the operator's decision and action; you prepare the draft.
- Follow the third-party-code-review skill before building or running downloaded code.

## Method

1. **Select the target.** Prefer software that is widely deployed, internet-facing and parses untrusted input (authentication, file upload, parsers, plugins of popular CMSs, network daemons, IoT web interfaces). Check its CVE history (web search, osv.dev, the vendor advisory page) and `vuln_intel_lookup` for KEV entries: a component with recent CVEs often has unfixed siblings.
2. **Variant analysis (highest yield).** For each past CVE of the target or its ecosystem:
   - Find the fixing commit (advisory references, `git log -S`, `git log --grep=CVE`), read the diff and name the root cause (missing check, wrong sanitizer, unsafe API).
   - Search the current code for the same pattern elsewhere: same API, same missing check, copy-pasted handlers, sibling endpoints the fix did not touch (`grep -rn`, `semgrep --config <your-rule>.yaml` with a custom rule written from the root cause, or CodeQL when available). The ARTEX worker ships `semgrep`, `gitleaks`, `osv-scanner` and `syft`; registry rule packs (`--config p/...`) and the OSV API need egress, local rules do not.
   - Check whether the fix is complete: alternate encodings, other HTTP methods, other entry points that reach the same sink, older supported branches without the backport.
   For closed-source targets use the patch-diff skill on before and after builds.
3. **Fresh audit.** Run the codeaudit skill on the areas with the highest attack surface: input inventory, forward trace to sinks, shared-defense catalog. Pay special attention to authorization checks that differ between similar endpoints, and to parsers.
4. **Fuzzing (when it fits; needs a toolchain the worker may not have, so check first).** For parsers and native code, write a harness for the parsing entry point (libFuzzer, AFL++, atheris for Python, go-fuzz/`go test -fuzz` for Go, Jazzer for Java), build with sanitizers (ASan, UBSan), seed with sample files, time-box the run, then minimize and deduplicate crashes by stack. A crash is a lead; its root cause and reachability from real input make it a finding.
5. **Reproduce on a stock install.** Deploy the latest release with default configuration in the sandbox (official container image or package). Write minimal reproduction steps and a proof with a negative control (the same request against the patched or a hardened configuration, or a benign input). Record the affected version range by testing the oldest and newest versions you can obtain.
6. **Deduplicate.** Before calling it new: search the project's issue tracker and security advisories (GitHub Security Advisories, the vendor's page), NVD/CVE.org, osv.dev, Exploit-DB and web search for the endpoint or function name with "vulnerability". Check whether the latest development branch already fixed it silently. State what you searched.
7. **Score and classify.** CWE (`knowledge_lookup`), CVSS v3.1 or v4.0 vector with a justification for each metric, prerequisites (authentication, configuration, user interaction).
8. **Disclosure package.** Draft, for the operator to send through the project's security channel or a CNA (GitHub Security Advisory for GitHub-hosted projects, MITRE or the vendor's own CNA):
   - Title, affected product, versions tested and the affected range.
   - Summary and root cause with file:line references.
   - Reproduction steps and the proof (minimal, non-destructive).
   - Impact, CVSS vector, CWE.
   - A suggested fix (patch or description).
   - Proposed disclosure timeline (commonly 90 days, or the project's policy).

## Output

A research log in the workspace (targets and patterns checked, including dead ends), a table of candidates (status: confirmed new, duplicate, not exploitable, needs more work), and one disclosure draft per confirmed new vulnerability.

## Lessons

Save the generalized root-cause patterns and semgrep or CodeQL rules that found real bugs with `knowledge_base_write`. Do not save details of an unfixed vulnerability in the shared knowledge base until it is publicly disclosed; keep them in the workspace.
