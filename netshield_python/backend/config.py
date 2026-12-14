"""
NetShield NIDS - Central Configuration Module
Reads environment variables with safe defaults for local authorized lab setups.
"""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# Real Suricata EVE JSON log path (default Linux installation path)
SURICATA_EVE_LOG = os.environ.get("SURICATA_EVE_LOG", "/var/log/suricata/eve.json")

# Authorized network interface monitored by Suricata
SURICATA_INTERFACE = os.environ.get("NETSHIELD_INTERFACE", "eth0")

# Suricata binary name or path (validated via shutil.which before invocation)
SURICATA_BIN = os.environ.get("SURICATA_BIN", "suricata")

# Local SQLite database storing alert review states & admin notification audit logs
SQLITE_DB_PATH = os.environ.get(
    "NETSHIELD_DB_PATH", str(BASE_DIR / "data" / "netshield_state.db")
)

# Clearly labeled sample EVE JSON test dataset (never mixed silently with real logs)
SAMPLE_EVE_TEST_PATH = str(BASE_DIR / "data" / "sample_eve_test.json")

# Custom rules and Suricata config paths
RULES_FILE_PATH = str(BASE_DIR / "rules" / "netshield.rules")
SURICATA_CONFIG_PATH = str(BASE_DIR / "config" / "suricata.yaml")

# Flask server bind settings (default localhost for controlled lab security)
FLASK_HOST = os.environ.get("NETSHIELD_HOST", "127.0.0.1")
FLASK_PORT = int(os.environ.get("NETSHIELD_PORT", "5000"))

# Maximum EVE lines ingested per read cycle to protect memory in lab VMs
MAX_EVE_LINES = int(os.environ.get("NETSHIELD_MAX_EVE_LINES", "5000"))
