---
name: internal-network
description: "Invoke this skill when the task is an authorized internal or infrastructure network assessment beyond web: host discovery, service fingerprinting, exposed management interfaces, weak protocol configuration (SMB, SNMP, RDP, SSH, TLS, databases, IPMI, printers, VPN appliances) and network segmentation checks. Non-destructive by default."
---

# Internal Network & Infrastructure Assessment

Under an **authorized** engagement, assess non-web network services: what is reachable, what it runs, how it is configured, and whether segmentation holds. The standing finding quality gates apply: report what a service actually returned, not what its port number suggests.

## Boundaries

- Scan only ranges the operator confirmed in scope; exclude listed fragile hosts (OT/ICS, medical, legacy printers) and keep timing polite (`-T3` or lower, limited parallelism).
- Default credentials: try only vendor defaults, one attempt per service, and only with operator approval. No brute force without approval and a lockout policy.
- No exploits that can crash a service, no UDP floods, no ARP or DHCP spoofing, no changes to device configuration.
- OT/ICS protocols (Modbus, S7, DNP3, BACnet): passive identification only unless the operator approves a specific read.

## Method

1. **Discovery.** Confirm the scope list, then host discovery and top-port scans (`nmap -sS`/`-sT` as the environment allows; in the KETEX worker, `nmap` is a TCP-connect scan through the task proxy). Add service and version detection (`-sV`) on open ports and record every host and service with `insert_assets`.
2. **Fingerprint and match.** For each identified product and version call `vuln_intel_lookup` to flag CISA KEV entries and EPSS; hand edge devices (VPN, firewalls, load balancers, file transfer appliances) to the CVE Hunter first, they are the most exploited class.
   In the KETEX worker, clients that ignore `ALL_PROXY` (smbclient, ldapsearch, Impacket, database clients) reach the target through `artex-proxychains <command>`. Only TCP passes the proxy: UDP services (SNMP, NetBIOS name service, DNS over UDP, IPMI RMCP) cannot be tested from the worker; report them as untested. `sslscan`, `testssl.sh`, `smbclient`, `ldapsearch` and `snmpwalk` are installed.
3. **Per-service checks** (read-only):
   - SMB: signing required, SMBv1 enabled, null/guest sessions, readable shares and sensitive files in them (list, do not mass-download).
   - SNMP: v1/v2c with the `public`/`private` communities (approved default check), v3 configuration; what the MIB exposes.
   - RDP / SSH: NLA, weak ciphers and key exchange (`ssh-audit`), password authentication exposed to broad networks.
   - TLS on any service: protocol versions, weak ciphers, certificate validity (`sslscan`, `testssl.sh` or `nmap --script ssl-enum-ciphers`).
   - Databases and caches: unauthenticated access to Redis, MongoDB, Elasticsearch, Memcached, PostgreSQL/MySQL with default accounts (approved).
   - Management: IPMI/BMC, iLO/iDRAC, switch and router web or Telnet interfaces, hypervisor consoles, Docker or Kubernetes APIs exposed without auth.
   - Name services: zone transfers allowed, open recursive resolvers, LLMNR/NBT-NS/mDNS present (note as relay conditions; do not poison).
4. **Segmentation.** From the vantage point the operator gave you, test reachability of networks that policy says should be unreachable (user VLAN to server management, guest to corporate, IT to OT). Report the source, destination, port and result.
5. **Chain.** Combine findings into paths (for example a readable share with a script containing credentials) and hand Windows domain paths to the active-directory skill.

## Evidence

Host, port, protocol, the banner or response excerpt, the exact command, and a negative control where it matters (for example a second host that correctly requires signing).

## Lessons

Save generalized service checks and fingerprinting tricks with `knowledge_base_write`, never IPs, hostnames or credentials.
