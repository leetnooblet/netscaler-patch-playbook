#!/usr/bin/env python3
"""Read-only checker for Citrix CTX697390 / CTX697402 (Dec 10, 2026).

Runs entirely offline against a version string you supply and, optionally,
a COPY of ns.conf you exported through your normal admin channel.
No network, no credentials, no writes, no appliance access.

Examples:
  python3 check_netscaler.py --version 14.1-73.57 --config ./ns.conf
  python3 check_netscaler.py --version 13.1-37.200 --product adc-fips
  python3 check_netscaler.py --version 14.1-74.20 --product console

Precondition patterns follow those Citrix published in CTX697390,
simplified in a few places (noted below). This orders your patching;
it never clears an appliance -- CVE-2026-141120 needs no configuration.
"""
import argparse, re, sys

FIXED = {
    # product: {train: (build_tuple, label)}
    "adc":     {"14.1": ((73, 64), "14.1-73.64"), "13.1": ((64, 43), "13.1-64.43")},
    "svm":     {"14.1": ((73, 64), "14.1-73.64"), "13.1": ((64, 43), "13.1-64.43")},
    "adc-fips":{"14.1": ((73, 64), "14.1-73.64 FIPS"), "13.1": ((37, 296), "13.1-37.296 FIPS/NDcPP")},
    "console": {"14.1": ((74, 36), "14.1-74.36")},
}

# (cve, cvss, label, [regexes]) -- any match = precondition appears met
CHECKS = [
 ("CVE-2026-141111","9.3","Gateway/AAA vserver",
  [r"^add vpn vserver ", r"^add authentication vserver "]),
 ("CVE-2026-141112","9.3","LB/CS vserver, ADNS, or LSN SIP/RTSP ALG",
  [r"^add (lb|cs) vserver ", r"^add service \S+ \S+ ADNS", r"-(rtsp|sip)alg ENABLED"]),
 ("CVE-2026-141113","9.3","LSN/NAT64/tunnel/DHCP/LLDP/SASP/HA/cluster datapath",
  [r"^add lsn ", r"^set ipv6 -natprefix", r"^add ipTunnel ", r"-dhcpClient ON",
   r"lldpmode|set lldp", r"^add lb wlm ", r"^add HA node ", r"^add cluster instance "]),
 ("CVE-2026-141114","7.7","Dynamic routing (confirm auth details in ZebOS.conf)",
  [r"^enable ns feature .*\b(BGP|OSPF|RIP|ISIS)\b"]),
 ("CVE-2026-141115","8.7","SSL/TLS/DTLS vserver or service (simplified pattern)",
  [r"^add (lb|cs|cr|vpn|authentication) vserver \S+ (SSL|DTLS|HTTP_QUIC)",
   r"^add (service|serviceGroup) .* (SSL|DTLS)\b", r"-dtls ON", r"^add ns encryptionKey"]),
 ("CVE-2026-141116","8.7","GSLB site", [r"^add gslb site "]),
 ("CVE-2026-141117","8.7","HTTP/SSL/TCP/QUIC LB/CS/VPN vserver (simplified)",
  [r"^add (lb|cs) vserver \S+ (HTTP|SSL|TCP|HTTP_QUIC)", r"^add vpn vserver \S+ SSL"]),
 ("CVE-2026-141118","8.7","Advanced policy expression / WASM (simplified)",
  [r"^add wasm module", r"^add feo policy", r"^add contentinspection policy",
   r"\b(AUTH_KEYID|XPATH|XML_DECRYPT|URLSET)\b"]),
 ("CVE-2026-141119","8.3","AppFW/API-security profile (confirm protections bound)",
  [r"^add appfw profile "]),
]

def parse(v):
    m = re.search(r"(\d+\.\d+)-(\d+)\.(\d+)", v)
    if not m: sys.exit(f"Cannot parse version {v!r}; expected e.g. 14.1-73.64")
    return m.group(1), (int(m.group(2)), int(m.group(3)))

def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--version", required=True, help="e.g. 14.1-73.57")
    a.add_argument("--product", choices=FIXED, default="adc")
    a.add_argument("--config", help="path to a COPY of ns.conf (read-only)")
    args = a.parse_args()
    train, build = parse(args.version)
    print(f"{args.product} {args.version}  (train {train})")
    trains = FIXED[args.product]
    if train not in trains:
        print(f"  NO FIXED BUILD listed for train {train} in CTX697390/CTX697402.")
        print("  13.0 and earlier are end-of-life: plan a migration to 13.1/14.1, restrict exposure meanwhile.")
        vulnerable = True
    else:
        fixed, label = trains[train]
        vulnerable = build < fixed
        print(f"  {'VULNERABLE BUILD' if vulnerable else 'At/above fixed build'}: fixed is {label} or later on this train.")
    if args.product in ("adc", "adc-fips") and vulnerable:
        print("  CVE-2026-141120 (8.8): applies to every ADC/Gateway deployment, no configuration required.")
    if args.product == "svm" and vulnerable:
        print("  CVE-2026-141110 (9.4): SVM auth bypass if management IP is reachable. ADC instance upgrades do not fix the SVM.")
    if args.product == "console" and vulnerable:
        print("  CVE-2026-141122/141123 (9.4): Console/Agent RCE and root escalation if Console IP is reachable.")
    if args.config:
        text = open(args.config, errors="replace").read()
        print(f"\nPreconditions appearing in {args.config} (ordering aid only, never a reason to skip):")
        hits = 0
        for cve, cvss, label, pats in CHECKS:
            if any(re.search(p, text, re.M | re.I) for p in pats):
                print(f"  MATCH  {cve} ({cvss})  {label}"); hits += 1
        if not hits:
            print("  No config preconditions matched. CVE-2026-141120 still applies on ADC/Gateway.")
    print("\nRecheck CTX697390/CTX697402 before acting; exploitation status can change.")
    return 1 if vulnerable else 0

if __name__ == "__main__":
    sys.exit(main())
