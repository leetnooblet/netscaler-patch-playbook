# Citrix NetScaler — December 10, 2026 Patch Playbook

**Defensive inventory, upgrade, and verification runbook for CTX697390 + CTX697402 (MS-ISAC Advisory 2026-154). No exploit code, no payloads, no invented IOCs.**

> Local draft for review — not published.

## Read this first: this is not a PDQ job

NetScaler ADC / Gateway / SVM / Console is an appliance (or virtual appliance), not a Windows endpoint. **PDQ Deploy/Inventory does not patch it directly.** Don't push a package at it and expect a firmware upgrade.

What this playbook does instead, in the same scan → patch → verify shape as a PDQ playbook:

1. **Inventory** every NetScaler you own — including the ones people forget (SVM on SDX, Console and its Agent, test/DR pairs).
2. **Check the build** on each one, by GUI, CLI, or Console.
3. **Check preconditions** against a copy of the config, offline and read-only (`check_netscaler.py` in this repo).
4. **Upgrade in the right order**, with a backup first and HA handled properly.
5. **Verify the build changed** — not "the job said success."
6. **Look at logs honestly** — Citrix published no IOCs for these CVEs, so this section tells you what you can and can't conclude.

## What happened

On December 10, 2026, Citrix (Cloud Software Group) published two bulletins:

- **CTX697390** — 12 CVEs in NetScaler ADC, Gateway, and SVM (CVE-2026-141110 through CVE-2026-141121)
- **CTX697402** — 2 CVEs in NetScaler Console and Console Agent (CVE-2026-141122, CVE-2026-141123)

14 flaws total, **6 critical at CVSS v4.0 9.3–9.4**. MS-ISAC rated it PATCH NOW (Advisory 2026-154).

| CVE | CVSS v4 | What it is | Precondition (Citrix) |
|---|---|---|---|
| CVE-2026-141110 | 9.4 | Unauthenticated authentication bypass, SVM | Access to SVM management IP |
| CVE-2026-141111 | 9.3 | Memory overflows, Gateway/AAA vservers — DoS, potential RCE | Gateway (SSL VPN, ICA Proxy, CVPN, RDP Proxy) or AAA vserver |
| CVE-2026-141112 | 9.3 | Memory overflows, LB/CS traffic — DoS, potential RCE | LB/CS vserver, ADNS services, or LSN with SIP/RTSP ALG |
| CVE-2026-141113 | 9.3 | Memory safety, feature datapaths (LSN/CGNAT, NAT64, tunnels, DHCP, LLDP, SASP, HA, cluster netprofile) — info disclosure, DoS, potential RCE | One of those features configured |
| CVE-2026-141122 | 9.4 | Memory overflows, Console + Console Agent — DoS, potential RCE | Access to Console IP |
| CVE-2026-141123 | 9.4 | Injection, Console + Console Agent — low-privileged user to root | Access to Console IP |
| CVE-2026-141120 | 8.8 | Core packet processing (IPv6/ICMP/L3) — info disclosure, DoS | **None. Every ADC/Gateway deployment.** |

The remaining seven (141114–141119, 141121) run 7.7–8.7: dynamic routing, SSL/TLS/DTLS, GSLB, HTTP/1.x-2-3 handling including request smuggling, advanced policy/WASM, AppFW/API security, and a management-plane privilege escalation.

**That 141120 line is the one that kills the "we're not configured that way" argument.** No specific configuration is required. If the build is old, upgrade it.

### Honest limits

- **No exploitation confirmed and no public proof-of-concept known** as of December 10, 2026. The bulletins don't claim active exploitation. That can change — recheck the bulletins before you schedule.
- **No workaround is listed by Citrix.** Patching is the remediation. Restricting management IPs is good hygiene and shrinks 141110/141121/141122/141123 exposure, but it is not a fix and does nothing for the datapath flaws.
- **13.0 and earlier are end-of-life** and get no fixes in these bulletins. That's a migration to 13.1 or 14.1, not a patch.
- Citrix-managed cloud services are updated by Citrix; this playbook is for customer-managed appliances.

## Fixed builds

| Product | Fixed build (or later on that train) |
|---|---|
| ADC / Gateway 14.1 | **14.1-73.64** |
| ADC / Gateway 13.1 | **13.1-64.43** |
| ADC 14.1-FIPS | **14.1-73.64 FIPS** |
| ADC 13.1-FIPS / 13.1-NDcPP | **13.1-37.296** |
| SVM 14.1 / 13.1 | **14.1-73.64 / 13.1-64.43** |
| Console 14.1 | **14.1-74.36** |

Stay on your train unless you have a reason to move. A security upgrade window is a bad time for a surprise feature migration.

## Step 1 — Inventory

List, on paper or in a ticket, every one of these. The forgotten box is the incident.

- [ ] Internet-facing Gateway / AAA (SSL VPN, ICA Proxy) — **patch first**
- [ ] Internet-facing LB/CS ADCs
- [ ] Internal ADCs
- [ ] **SVM on every SDX** — upgrading the ADC instances does *not* upgrade the SVM. CVE-2026-141110 stays open until the SVM itself is done.
- [ ] **NetScaler Console and Console Agents** — separate product, separate build number
- [ ] HA secondaries (both nodes, every pair)
- [ ] Cluster nodes
- [ ] DR / test / lab appliances, and anything with a management IP someone can reach
- [ ] Anything on 13.0 or earlier — flag for migration, don't leave it in the "patch later" pile

If you run Console, its instance list is your starting inventory — then ask what's *not* in Console.

## Step 2 — Check the build

**CLI** (SSH to the NSIP, log in, read-only):

```
show ns version
show ha node
show ns license
```

**GUI:** the build is shown on the appliance dashboard / System information after login.

**Console:** Infrastructure → Instances shows version per managed instance. Verify at least one by CLI anyway — trust, then check.

**SVM / Console:** check each in its own UI. Do not infer the SVM build from an ADC instance, or the Console build from what it manages.

Record build + train + FIPS/NDcPP or not, per node. FIPS builds have different fixed numbers; grabbing the non-FIPS image is a wasted window.

## Step 3 — Precondition check (offline, read-only)

Export a copy of `ns.conf` (and `ZebOS.conf` if you run dynamic routing) through your normal admin channel, then run the checker **on your workstation, against the copy**:

```sh
python3 check_netscaler.py --version 14.1-73.57 --config ./ns.conf
python3 check_netscaler.py --version 13.1-64.43 --product adc
python3 check_netscaler.py --version 14.1-74.20 --product console
```

It makes no network connections, needs no credentials, and writes nothing. It reports:

- whether the build is below the fixed build for its train
- which Citrix preconditions the config appears to meet (141111–141119), using the patterns Citrix published in CTX697390, simplified where noted in the script
- 141120 as always-applicable on ADC/Gateway

**Use this for ordering, not for skipping.** A config with no Gateway vserver still has 141120. "No preconditions matched" is never "don't patch."

Config files contain sensitive network detail. Keep the copy where you'd keep a firewall config, and delete it when you're done.

## Step 4 — Before you touch anything

Per appliance / pair:

1. **Save and back up.**
   ```
   save ns config
   create system backup <name> -level full
   show system backup
   ```
   Then **copy the backup off the appliance** and confirm you can read it. A backup that only exists on the box you're upgrading is a hope, not a backup. For VPX, a hypervisor snapshot is a useful extra — not a substitute for the config backup, and check your snapshot policy for HA pairs.
2. **Disk space.** `shell` then `df -h`. Upgrades need real room in `/var`; old builds, traces, and cores are the usual hogs. Clean per Citrix docs, not by guessing.
3. **Licensing.** `show ns license`. File-based licensing ended April 15, 2026 and current builds expect License Activation Service (LAS) compatibility — if your licensing isn't sorted, find that out *before* the window, not from a failed installer at 11pm.
4. **Customizations.** Custom Gateway logon pages and `/var/customizations` need backing up and handling per Citrix pre-upgrade guidance.
5. **HA health.** `show ha node` on both nodes: both UP, sync healthy, neither stuck in STAYPRIMARY/STAYSECONDARY (that blocks failover/upgrade).
6. **Access.** Working console/LOM or hypervisor console to every node, tested. Allocate more time than you think you need.
7. **Change record.** Current build, target build, backup location, rollback decision point, who tests what afterward.

## Step 5 — Upgrade, in this order

1. **Internet-facing Gateway/AAA** (141111 is unauthenticated, network-reachable, potential RCE on the box designed to face the internet)
2. **Internet-facing LB/CS**
3. **SVM and Console/Agents** — sooner if their management IPs are reachable beyond a tight admin network; 141110/141122 need only IP access
4. **Internal ADCs**
5. **13.0-and-earlier migrations** — plan separately, urgently, and restrict exposure meanwhile

Follow the official Citrix procedure for your platform and method (GUI, CLI `./installns`, or Console upgrade job) — this playbook deliberately doesn't replace it, because platform details differ and Citrix updates them:

- HA pair: https://docs.netscaler.com/us/en/citrix-adc/13-1/upgrade-downgrade-citrix-adc-appliance/upgrade-downgrade-ha-pair.html
- Console upgrade jobs: https://docs.netscaler.com/us/en/netscaler-application-delivery-management-software/current-release/infrastructure/maintenance-jobs/how-to-upgrade-netscaler-instances.html

### HA pair cautions

- **Secondary first, then primary.** Both nodes must end on the same version.
- While nodes run different versions, **synchronization and propagation are disabled** — don't make config changes mid-upgrade and expect them to replicate.
- After the secondary reboots, verify it came back UP and healthy *before* `force failover`. If the roles aren't what you expect, stop and understand why.
- After failover, **test real traffic** on the upgraded node (Gateway logon, a published app, key LB vservers) before upgrading the other node. The pair is your rollback until you do the second node.
- The new build isn't active until reboot. "Installer finished" ≠ patched.
- Don't leave a pair split-version overnight because the window ran short. Schedule for both nodes plus testing.

### SVM and Console

- SDX: upgrade the **SVM itself** in addition to instances, per Citrix SDX procedure and ordering guidance for your release.
- Console: upgrade Console to 14.1-74.36+ and confirm Agents are covered/updated per CTX697402 and Console docs. If you use Console to push ADC upgrades, consider doing Console first so the tool doing the patching isn't the vulnerable thing — balanced against not changing your upgrade tooling minutes before a Gateway window. Decide deliberately, write it down.

## Step 6 — Verify

Per node, after reboot:

```
show ns version
show ha node
```

- [ ] Build is at or above the fixed build for its train (run `check_netscaler.py --version <new>` if you want a second pair of eyes)
- [ ] Both HA nodes same version, sync/propagation restored and healthy
- [ ] Licenses still applied (`show ns license`)
- [ ] Vservers/services UP that were UP before; certificates present
- [ ] Gateway logon + one real application tested by a human
- [ ] SVM and Console builds verified in their own UIs
- [ ] `save ns config` once verified
- [ ] Ticket updated with before/after builds — this is your evidence later

## Step 7 — Read-only log look (and its limits)

**Citrix published no IOCs, signatures, or hunt guidance for these CVEs in CTX697390/CTX697402, and no exploitation was confirmed at publication.** Anyone handing you a specific "indicator" for these CVEs on December 10 is guessing. This playbook won't.

What is defensible, read-only, and worth doing if a box was internet-facing and unpatched:

- Preserve logs before they roll: appliance logs (`/var/log/`, e.g. `ns.log`, `auth.log` equivalents for your release), Console logs, and whatever you shipped to syslog/SIEM. Copy, don't modify.
- Look for the generic badness you'd want to know about anyway: unexpected admin logins or source IPs on NSIP/SVM/Console, config changes nobody made (`ns.conf` diffs against your backup), new local users, appliance crashes/restarts/core files you can't explain, Gateway auth anomalies.
- Check management-plane reachability from the firewall side: who *could* reach NSIP/CLIP/SNIP-with-management, SVM, and Console IPs? Tighten to an admin network regardless.
- If you find something you can't explain, stop cleaning and start preserving — engage Citrix Support / your IR process. Don't "fix" evidence.

Absence of weirdness in logs does not prove a memory-corruption flaw wasn't touched. Patching promptly is the control; this step is due diligence, not assurance.

## Sources

- Citrix CTX697390 — https://support.citrix.com/external/article/CTX697390/ctx697390-citrix-netscaler-adc-citrix-n.html
- Citrix CTX697402 — https://support.citrix.com/external/article/CTX697402/ctx697402-netscaler-console-security-bu.html
- MS-ISAC Advisory 2026-154 (December 10, 2026, PATCH NOW)
- NetScaler docs linked above

Recheck the bulletins before acting — Citrix revises them, and exploitation status is the field most likely to change.

## Disclaimer

Community runbook, not Citrix documentation and not a substitute for it. Test where you can, back up always, and follow the official procedure for your platform and release. You own your change window.

MIT license. Defensive use.
