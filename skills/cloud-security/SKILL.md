---
name: cloud-security
description: "Invoke this skill when the task is an authorized security review of cloud or container infrastructure: AWS, Azure or GCP accounts (IAM, storage exposure, network exposure, logging), Kubernetes clusters (RBAC, workloads, secrets), container images and infrastructure-as-code (Terraform, CloudFormation, Helm, Dockerfiles). Read-only first, with operator-supplied audit credentials."
---

# Cloud & Infrastructure Security Review

Under an **authorized** engagement, assess cloud accounts, Kubernetes clusters, container images and infrastructure-as-code for misconfigurations an attacker could use: excessive privilege, public exposure, missing logging and paths from an exposed workload to the control plane. The standing finding quality gates in your system prompt apply: a misconfiguration is a finding only when you show the concrete resource, the setting and what it allows.

## Boundaries

| Allowed | Needs explicit operator approval in this conversation | Prohibited |
|---|---|---|
| Read-only API calls with credentials the operator supplied for the audit (SecurityAudit / ReadOnlyAccess, Reader, Viewer roles) | Any write, create, delete, policy or role change, starting or stopping resources | Using credentials found during the review against accounts outside scope |
| Static review of IaC, Helm charts, manifests, Dockerfiles and image layers | Assuming a discovered role, using a discovered key, or exec into a pod | Reading or exfiltrating customer data from buckets beyond a file listing and one proof object |
| Unauthenticated checks of resources the operator named (public bucket listing, exposed endpoints) | Requests to an instance metadata service from a compromised workload | Testing cloud provider infrastructure itself (out of every provider's policy) |

Never print secret values you encounter. Report the location and type, and redact the value.

## Inputs to ask for

- Account, subscription, project or cluster identifiers in scope, and the region list.
- How credentials are supplied (environment variables or a profile in the workspace). Never ask the operator to paste long-lived keys into chat; prefer short-lived audit credentials.
- Whether production workloads may be queried at all, and any rate limits.

## Method

1. **Tooling check.** The ARTEX worker ships `trivy` (images, filesystems, IaC and Kubernetes misconfiguration), `kubectl`, `syft` (SBOM) and `gitleaks`; the provider CLIs (aws, az, gcloud) and prowler are not installed, so call the provider's REST API with curl or ask the operator to run the CLI and upload the output. Check others with `command -v`; do not install software without approval. trivy downloads its vulnerability and check databases on first use; when the egress proxy denies that, scan with `--skip-db-update --skip-check-update` or `--offline-scan` and say the result may miss recent CVEs. When nothing is available, fall back to static review of IaC and manifests, and report the tooling gap.
2. **Identity first (blast radius).** Enumerate principals and their effective permissions: users with console access and no MFA, access keys older than 90 days, wildcard actions or resources (`"Action": "*"`, `"Resource": "*"`), `iam:PassRole` combined with compute creation, privilege-escalation-capable permissions (policy version edits, attaching policies, updating trust policies, creating keys for other users), cross-account trust policies with a broad principal or missing `ExternalId`. Azure: Owner/Contributor at subscription scope, app registrations with high Graph permissions. GCP: primitive roles, service account key sprawl, `iam.serviceAccountTokenCreator` on privileged accounts.
3. **Public exposure.** Storage (S3 bucket policy and ACL, Block Public Access off; Azure blob containers with anonymous access; GCS `allUsers`/`allAuthenticatedUsers`), snapshots and images shared publicly, security groups and firewall rules open to `0.0.0.0/0` on management ports, publicly reachable databases, serverless functions with unauthenticated URLs.
4. **Workload to control plane.** IMDSv1 still allowed (IMDSv2 not required), instance roles with broad permissions, secrets in user data, environment variables or task definitions, container images with embedded credentials.
5. **Kubernetes.** RBAC bindings granting `*` verbs, `secrets` get/list, `pods/exec`, `create pods` or `escalate`/`bind`; the default service account auto-mounted with privileges; privileged pods, `hostPath`, `hostNetwork`, `hostPID`; the dashboard, kubelet (10250) or etcd reachable without auth; missing NetworkPolicies; secrets in ConfigMaps. kube-bench for CIS node checks when available.
6. **Images and IaC.** `trivy image` / `trivy fs` / `trivy config`, `checkov -d`. Cross-check critical image CVEs with `vuln_intel_lookup` to flag CISA KEV and EPSS.
7. **Detection and logging.** CloudTrail / Activity Log / Audit Logs disabled or not multi-region, no log retention, GuardDuty / Defender / SCC off. These are findings of low severity on their own but raise the impact of everything else.
8. **Attack paths.** Chain findings into concrete paths (public workload → instance role → wildcard S3 → data). A path is a hypothesis until every hop is proven read-only; mark unproven hops.

## Evidence

For each finding: resource ARN/ID (redact account numbers in knowledge base notes), the exact setting (policy statement excerpt, CLI output), why it is exploitable, the least-privilege fix, and the CIS benchmark control when one applies.

## Lessons

Save generalized checks and false-positive patterns (for example "a bucket policy with `aws:SourceVpce` condition is not public") with `knowledge_base_write`; never account IDs, resource names or keys.
