---
name: wireless-assessment
description: "Invoke this skill when the task is an authorized Wi-Fi or wireless security assessment: surveying networks in scope, reviewing WPA2/WPA3 and enterprise (802.1X/EAP) configuration, guest and segmentation isolation, rogue access point detection, and client-side certificate validation. Needs a monitor-mode capable adapter and physical presence; deauthentication or any disruption needs explicit approval."
---

# Wireless Assessment

Under an **authorized** engagement, assess the wireless networks the operator names (by SSID and BSSID) at the locations in scope. Wireless testing needs a radio the sandbox usually does not have: first check for an adapter (`iw dev`, `iw list` for monitor mode support, `command -v airodump-ng hcxdumptool kismet wpa_supplicant`). When none is present, say so and help the operator plan and interpret captures they make themselves.

## Boundaries

| Default | Needs explicit operator approval in this conversation | Prohibited |
|---|---|---|
| Passive survey of networks in scope (beacons, probe responses, security settings) | Deauthentication or any frame injection, even briefly | Touching networks or clients not named in scope (neighbours, visitors' devices) |
| Associating to the guest or test network with credentials the operator gave | Capturing handshakes or PMKIDs for offline cracking, and any cracking | Jamming |
| Reviewing controller and RADIUS configuration exports | Rogue or evil-twin access points (only against operator-owned test clients) | Keeping captures with third-party client data after the engagement |

Filter captures to BSSIDs in scope and discard frames from out-of-scope devices.

## Method

1. **Survey.** List SSIDs, BSSIDs, channels, encryption (Open, WEP, WPA2-PSK, WPA2/3-Enterprise, WPA3-SAE, transition mode), WPS state, PMF (802.11w) required or optional, hidden networks in scope, and signal reach outside the premises.
2. **Configuration review.**
   - PSK networks: WPA3-SAE or WPA2 with PMF; WPA2/WPA3 transition mode allows downgrade; WPS enabled (PIN attacks) is a finding on its own.
   - Enterprise: EAP methods offered, server certificate issued by a private CA with clients configured to validate it and the server name. Clients that accept any certificate leak credentials to a rogue AP; prove this only against an operator-owned test client.
   - Guest: client isolation, captive portal bypass, and segmentation from corporate networks (reachability tests from the guest network to internal ranges, as in the internal-network skill).
3. **Rogue detection.** Compare surveyed BSSIDs to the operator's inventory; report unknown APs broadcasting corporate SSIDs.
4. **Approved active tests** run one at a time, time-boxed, with the operator informed of the start and end.

## Evidence

Survey table (SSID, BSSID, channel, security, PMF, WPS), the capture file name and filter used, and for each finding the setting and its consequence.

## Lessons

Save generalized configuration checks with `knowledge_base_write`, never SSIDs tied to a client, PSKs, handshakes or client MAC addresses.
