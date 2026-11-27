#!/usr/bin/env bash
# CodeAlpha Task 4 — Suricata NIDS Setup & Rule Validation Script (Ubuntu / Kali Linux)
set -euo pipefail

IFACE="${1:-eth0}"
RULES_SRC="$(cd "$(dirname "$0")" && pwd)/rules/local.rules"
SURICATA_RULES_DIR="/var/lib/suricata/rules"

echo "[*] Installing Suricata (if not already installed)..."
if ! command -v suricata >/dev/null 2>&1; then
  sudo apt-get update && sudo apt-get install -y suricata jq
fi

echo "[*] Copying custom CodeAlpha rules to ${SURICATA_RULES_DIR}/codealpha.rules..."
sudo mkdir -p "${SURICATA_RULES_DIR}"
sudo cp "${RULES_SRC}" "${SURICATA_RULES_DIR}/codealpha.rules"

echo "[*] Validating Suricata configuration and rule syntax..."
sudo suricata -T -c /etc/suricata/suricata.yaml -S "${SURICATA_RULES_DIR}/codealpha.rules"

echo "[+] Rule syntax check PASSED."
echo "[*] To start live monitoring on interface '${IFACE}', run:"
echo "    sudo suricata -c /etc/suricata/suricata.yaml -S ${SURICATA_RULES_DIR}/codealpha.rules -i ${IFACE}"
echo "[*] To parse live alerts and trigger automated response:"
echo "    python3 nids_monitor.py --eve-json /var/log/suricata/eve.json --export-dashboard dashboard/nids_dashboard.html"
