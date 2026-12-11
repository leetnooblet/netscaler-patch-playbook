# NetScaler Dec 10, 2026 — Change-Window Checklist

One copy per appliance/pair. Detail in README.md.

Appliance/pair: __________  Platform: ______  Train/FIPS: ______
Current build: __________  Target build: __________  Window: ______

## Before
- [ ] Bulletin rechecked today (exploitation status): CTX697390 / CTX697402
- [ ] `show ns version` / `show ha node` / `show ns license` recorded, both nodes
- [ ] Licensing (LAS) confirmed good for target build
- [ ] `save ns config` + full backup created AND copied off-box AND readable
- [ ] Disk space in /var checked
- [ ] Customizations backed up / handled
- [ ] HA both UP, sync healthy, no STAYPRIMARY/STAYSECONDARY
- [ ] Console/LOM access tested, every node
- [ ] Correct image for train + FIPS/NDcPP staged, checksum verified per Citrix

## During (HA)
- [ ] Secondary upgraded first, rebooted, back UP healthy
- [ ] Roles are as expected before failover
- [ ] `force failover`; real traffic tested on upgraded node
- [ ] No config changes while split-version (sync/propagation disabled)
- [ ] Second node upgraded, rebooted

## After
- [ ] `show ns version` at/above fixed build, every node
- [ ] HA same version, sync restored
- [ ] Licenses, vservers, certificates good
- [ ] Gateway logon + real app tested by a human
- [ ] SVM done separately (SDX) / Console+Agents done
- [ ] `save ns config`; ticket updated with before/after builds
- [ ] Logs preserved if box was internet-facing; management IPs reviewed
