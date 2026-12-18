---
name: active-directory
description: "Invoke this skill when the task is an authorized internal assessment of a Windows Active Directory environment: authenticated enumeration with an operator-supplied low-privilege account, identifying Kerberos, delegation, ACL, GPO and AD CS misconfigurations, and mapping privilege paths to Domain Admin. Credential attacks only with explicit approval."
---

# Active Directory Assessment

Under an **authorized** internal engagement, find how a low-privilege domain user could become a privileged one. The approach is enumerate, graph, then prove only the hops the operator approves. The standing finding quality gates apply: a path is a finding when each hop is shown with the object, the right and the evidence; a single unproven hop makes it a hypothesis.

## Boundaries

| Default (read-only, with the supplied account) | Needs explicit operator approval in this conversation |
|---|---|
| LDAP, SMB share listing, DNS and Kerberos enumeration | Requesting service tickets or AS-REP hashes for offline cracking, and any cracking |
| Collecting graph data (BloodHound collectors) at a low rate | Password spraying (requires the lockout policy and a spray plan first) |
| Reading GPOs and SYSVOL, AD CS template configuration | Relaying, coercion, poisoning (LLMNR/NBT-NS), DCSync, adding computers or changing any object |
| Checking SMB/LDAP signing and channel binding | Using any credential found during the review |

Never run anything that can lock accounts or degrade domain controllers without approval. Never write cracked passwords, hashes or tickets into the knowledge base or the report body; reference them by account and type.

## Inputs to ask for

Domain name and DC addresses in scope, the test account, the lockout policy if known, excluded hosts (critical servers), and the time window.

## Method

1. **Tooling and reachability.** The KETEX worker ships Impacket scripts (`GetUserSPNs.py`, `GetNPUsers.py`, `findDelegation.py`, `secretsdump.py`, `smbclient.py` and the rest), `certipy`, `bloodhound-ce-python`, `ldapsearch` and `smbclient`; check with `command -v` elsewhere. The worker has no direct route: run these clients through the task's SOCKS5 proxy with `artex-proxychains <command>` (for example `artex-proxychains ldapsearch -H ldap://DC ...`). Only TCP passes, so use Kerberos over TCP and LDAP/LDAPS, and expect no UDP (CLDAP, SNMP, NetBIOS name service). The domain controllers' ranges must be in the task scope, or the proxy denies them. Check reachability first and report a gap rather than guessing.
2. **Domain baseline.** Domain and forest functional level, password and lockout policy, fine-grained policies, `ms-DS-MachineAccountQuota`, trusts (direction, transitivity, SID filtering), domain controllers and their OS versions (`vuln_intel_lookup` for KEV-listed DC vulnerabilities, flagged not exploited).
3. **Accounts.** Privileged group membership (including nested), `adminCount=1` orphans, accounts with `DONT_REQUIRE_PREAUTH` (AS-REP roastable), user accounts with SPNs (kerberoastable) and their group memberships, passwords in description fields, `PASSWD_NOTREQD`, never-expiring passwords on privileged accounts, stale enabled accounts. List them; do not request tickets without approval.
4. **Delegation.** Unconstrained delegation on non-DC hosts, constrained delegation with protocol transition, resource-based constrained delegation write access.
5. **ACLs.** Dangerous rights on high-value objects: GenericAll, GenericWrite, WriteDacl, WriteOwner, ForceChangePassword, AddMember, DCSync rights granted outside the default set. Collect with a BloodHound collector at a low rate and query shortest paths from owned/test principals to Domain Admins and Tier 0 assets.
6. **AD CS.** Enumerate CAs and templates (certipy find, read-only) and classify the ESC misconfigurations: enrollee-supplied subject with client authentication, any-purpose or no EKU templates, enrollment agent templates, vulnerable template or CA ACLs, `EDITF_ATTRIBUTESUBJECTALTNAME2`, HTTP enrollment endpoints without EPA.
7. **GPO and SYSVOL.** GPP passwords (cpassword), scripts with embedded credentials, GPOs editable by non-admins and where they link.
8. **Protocol hardening.** SMB signing not required, LDAP signing and channel binding not enforced, NTLMv1 allowed, LAPS deployed or not, Print Spooler on DCs. These enable relay paths; report them as conditions, not as completed attacks.
9. **Prove approved hops.** For each hop the operator approves, perform the minimal action, record the evidence and revert where possible (for example remove an added group membership) with the operator informed.

## Evidence

Object distinguished names, the attribute or ACE, the collector or LDAP query output excerpt, and the graph path. Map to MITRE ATT&CK techniques with `knowledge_lookup` (for example T1558.003, T1558.004, T1649).

## Lessons

Save generalized checks and tool behaviours with `knowledge_base_write`, never domain names, account names, hashes or passwords.
