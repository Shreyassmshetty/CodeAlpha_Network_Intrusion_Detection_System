# NetShield – Network Intrusion Detection System (NIDS)

**CodeAlpha Cyber Security Internship Project**

NetShield is a passive, modular Network Intrusion Detection System (NIDS) that pairs **Suricata** as the real packet inspection engine with a **Python + Flask** log processing backend and dark SOC-style web dashboard.

---

## Core Capabilities

1. **Real Suricata Integration**: Monitors an authorized network interface via Suricata and continuously ingests structured **EVE JSON** (`eve.json`) security events.
2. **Custom Detection Ruleset (`rules/netshield.rules`)**: Safe, documented passive `alert` rules covering port scanning (SYN, NULL, XMAS), SSH brute-force attempts, cleartext Telnet, SMB probing, unusual ICMP sweeps/payloads, EICAR test signatures, automated web scanners, SQLi URI patterns, and long DNS queries.
3. **Strict Data Provenance**: Never generates fake live detections. Clearly separates `REAL_SURICATA` detections from explicitly loaded `TEST_DATA` (`data/sample_eve_test.json`).
4. **SOC Dashboard & Alert Triage**: KPI metrics, interactive time-series and distribution charts, severity/IP filtering, alert review persistence (SQLite), raw EVE inspection, and formula-safe CSV export.
5. **Non-Destructive Response Guidance**: Logs administrator notifications, records analyst notes, and provides investigation checklists and manual containment commands without automatically blocking IPs or disrupting connectivity.

---

## Project Architecture

```text
Authorized Lab Interface (eth0 / enp0s3)
           │
           ▼
   [ Suricata Engine ]  <── config/suricata.yaml + rules/netshield.rules
           │ writes structured NDJSON
           ▼
   /var/log/suricata/eve.json
           │ continuously read & parsed
           ▼
   [ Python Backend ]
     ├── backend/suricata_monitor.py  (Engine & log health checks)
     ├── backend/eve_parser.py        (EVE JSON normalization & analytics)
     ├── backend/alert_manager.py     (SQLite triage state & CSV export)
     ├── backend/response_advisor.py  (Safe manual containment playbooks)
     └── backend/app.py               (Flask REST API & UI server)
           │
           ▼
   [ SOC Web Dashboard ] (HTML / CSS / JavaScript)
```

---

## Quick Start

```bash
# 1. Create and activate a Python virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 2. Install Python dependencies
pip install -r requirements.txt

# 3. Point NetShield to your Suricata EVE JSON log (optional if using default)
export SURICATA_EVE_LOG="/var/log/suricata/eve.json"
export NETSHIELD_INTERFACE="eth0"

# 4. Launch the Flask SOC Dashboard
python run.py
```

Open `http://127.0.0.1:5000` in your browser.

---

## Documentation Index

- [Installation Guide](docs/INSTALLATION.md) — Installing Suricata and Python on Ubuntu/Debian/Kali Linux
- [Configuration Guide](docs/CONFIGURATION.md) — Interface selection, `suricata.yaml`, rules validation (`suricata -T`), and permissions
- [Testing Guide](docs/TESTING.md) — Safe local lab testing procedures and PCAP replay
- [Full Project Report](docs/PROJECT_REPORT.md) — Complete internship technical documentation
