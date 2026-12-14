"""
NetShield NIDS - Suricata Monitoring & Engine Health Module
Verifies whether Suricata is installed, inspects real EVE JSON log availability,
and handles missing installations gracefully without generating fake detections.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from . import config


def check_suricata_status() -> Dict[str, Any]:
    """Check real Suricata installation and EVE JSON log readiness."""
    suricata_path = shutil.which(config.SURICATA_BIN)
    installed = suricata_path is not None
    version = None

    if installed and suricata_path:
        try:
            # Safe list-based invocation (shell=False)
            result = subprocess.run(
                [suricata_path, "-V"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            output = (result.stdout or result.stderr or "").strip()
            version = output.splitlines()[0] if output else "Installed"
        except (OSError, subprocess.SubprocessError):
            version = "Installed (version query unavailable)"

    eve_path = Path(config.SURICATA_EVE_LOG)
    eve_exists = eve_path.is_file()
    eve_readable = eve_exists and os.access(eve_path, os.R_OK)
    eve_size_bytes = eve_path.stat().st_size if eve_readable else 0
    eve_modified = (
        datetime.fromtimestamp(eve_path.stat().st_mtime, tz=timezone.utc).isoformat()
        if eve_readable
        else None
    )

    if installed and eve_readable:
        engine_state = "monitoring_ready"
        status_message = (
            f"Suricata detected ({version}). Reading live EVE JSON from {eve_path}."
        )
    elif installed and not eve_exists:
        engine_state = "installed_awaiting_log"
        status_message = (
            f"Suricata is installed ({version}), but {eve_path} was not found. "
            "Start Suricata on an authorized interface to generate live EVE logs."
        )
    else:
        engine_state = "suricata_not_installed"
        status_message = (
            "Suricata binary is not installed on this host. Follow docs/INSTALLATION.md "
            "to install Suricata, or explicitly load the labeled Test Lab EVE JSON dataset."
        )

    return {
        "suricata_installed": installed,
        "suricata_path": suricata_path,
        "suricata_version": version,
        "interface": config.SURICATA_INTERFACE,
        "eve_log_path": str(eve_path),
        "eve_log_exists": eve_exists,
        "eve_log_readable": eve_readable,
        "eve_log_size_bytes": eve_size_bytes,
        "eve_log_last_modified": eve_modified,
        "engine_state": engine_state,
        "status_message": status_message,
        "passive_ids_only": True,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
