# CodeAlpha_NetworkIDS

**CodeAlpha Cyber Security Internship — Task 4: Network Intrusion Detection System**  
**Intern:** Narendra Vijay Borhade (`CA/DF1/437829`)

## Overview

A complete **Network Intrusion Detection & Active Response System** combining custom **Snort 3 / Suricata** detection rules (`rules/local.rules`), an automated Linux setup script (`suricata_setup.sh`), a Python alert/IPS response monitor (`nids_monitor.py`), and an interactive HTML SOC dashboard (`dashboard/nids_dashboard.html`).

## Custom Detection Rules (`rules/local.rules`)

| SID | Category | Threat Detected |
|---:|---|---|
| `1000001` | Reconnaissance | ICMP Ping Sweep (5+ echo requests / 10s) |
| `1000002` | Reconnaissance | TCP SYN Port Scan (10+ SYNs / 5s) |
| `1000003` | Credential Access | SSH Brute-Force Attempt (6+ SYNs to port 22 / 30s) |
| `1000004` | Web Attack | HTTP SQL Injection (`UNION SELECT` / boolean tautology) |
| `1000005` | Web Attack | HTTP Reflected XSS (`<script>`) |
| `1000006` | Web Attack | Path Traversal (`../etc/passwd`) |
| `1000007` | C2 / Malware | Outbound Reverse Shell (`/bin/sh`) |
| `1000008` | Exfiltration | High-Length Hex Subdomain DNS Tunneling |

## Quick Start

```bash
# 1. Run offline attack simulation, IPS response evaluation, and generate HTML dashboard
python3 nids_monitor.py --simulate --export-alerts alerts.json --export-blocked blocked_ips.json --export-dashboard dashboard/nids_dashboard.html

# 2. Deploy & validate rules with Suricata on Kali/Ubuntu Linux
chmod +x suricata_setup.sh
./suricata_setup.sh eth0

# 3. Parse live Suricata EVE JSON alerts
python3 nids_monitor.py --eve-json /var/log/suricata/eve.json --export-dashboard dashboard/nids_dashboard.html
```
