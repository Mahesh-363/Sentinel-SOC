"""Persistent gitignored local key store for development mode (never used outside dev)."""
from __future__ import annotations

import json
import os
import platform
import secrets
import subprocess
from pathlib import Path
from typing import Any, Dict, Optional

from cryptography.fernet import Fernet

_REPO_ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_DEV_KEY_FILE = _REPO_ROOT / ".sentinel_dev_keys.json"


def resolve_dev_key_file_path() -> Path:
    custom = (os.getenv("SENTINEL_DEV_KEY_FILE") or "").strip()
    return Path(custom) if custom else _DEFAULT_DEV_KEY_FILE


def restrict_file_to_current_user(path: Path) -> None:
    """Restrict local dev key file permissions to the current OS user only."""
    try:
        if platform.system() == "Windows":
            sid = None
            who = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=5)
            if who.returncode == 0 and "," in who.stdout:
                sid = who.stdout.strip().splitlines()[0].split(",", 1)[1].strip().strip('"')
            principal = f"*{sid}" if sid else os.environ.get("USERNAME", "")
            if principal:
                subprocess.run(
                    ["icacls", str(path), "/inheritance:r", "/grant:r", f"{principal}:(R,W)"],
                    capture_output=True, text=True, timeout=5,
                )
        else:
            os.chmod(path, 0o600)
    except Exception:
        # Permission hardening is best-effort on filesystems without ACL support
        pass


def load_or_create_dev_key_bundle(key_file: Optional[Path] = None) -> Dict[str, Any]:
    """Load persisted local dev SECRET_KEY & Fernet encryption keys, creating once if absent."""
    target = key_file or resolve_dev_key_file_path()
    data: Dict[str, Any] = {}
    if target.exists():
        try:
            loaded = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            data = {}

    changed = False
    if not isinstance(data.get("secret_key"), str) or len(data["secret_key"]) < 32:
        data["secret_key"] = secrets.token_urlsafe(48)
        changed = True

    keys = data.get("keys")
    if not isinstance(keys, dict) or not keys:
        keys = {"dev-v1": Fernet.generate_key().decode("ascii")}
        data["keys"] = keys
        changed = True

    active_id = str(data.get("active_key_id") or "")
    if not active_id or active_id not in keys:
        active_id = next(iter(keys.keys()))
        data["active_key_id"] = active_id
        changed = True

    # Validate active Fernet key; regenerate only if malformed
    try:
        Fernet(str(keys[active_id]).encode("ascii"))
    except Exception:
        keys[active_id] = Fernet.generate_key().decode("ascii")
        changed = True

    if changed or not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(data, indent=2), encoding="utf-8")
        restrict_file_to_current_user(target)

    return data
