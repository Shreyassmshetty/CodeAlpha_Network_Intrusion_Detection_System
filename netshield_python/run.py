#!/usr/bin/env python3
"""
NetShield NIDS - Application Entrypoint
Run with: python run.py
"""

from backend.alert_manager import init_db
from backend.app import app
from backend.config import FLASK_HOST, FLASK_PORT

if __name__ == "__main__":
    init_db()
    print(f"[NetShield NIDS] Starting Flask SOC Dashboard on http://{FLASK_HOST}:{FLASK_PORT}")
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=False)
