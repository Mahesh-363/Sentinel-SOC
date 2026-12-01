"""Safe local evidence storage abstraction with SHA-256 integrity verification."""
import hashlib
import os
import re
import uuid
from typing import Tuple

_EVIDENCE_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "var", "evidence"))


def _safe_segment(val: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", val or "unknown")[:64]


def store_evidence_bytes(org_id: str, incident_id: str, filename: str, content: bytes) -> Tuple[str, str, int]:
    """
    Persist evidence bytes under var/evidence/<org_id>/<incident_id>/ and return
    (relative_storage_path, sha256_hex, byte_size).
    """
    if len(content) > 5 * 1024 * 1024:
        raise ValueError("Evidence payload exceeds 5MB per-artifact limit.")

    org_dir = _safe_segment(org_id)
    inc_dir = _safe_segment(incident_id)
    safe_name = _safe_segment(filename or "evidence.bin")
    unique_name = f"{uuid.uuid4().hex[:12]}_{safe_name}"

    target_dir = os.path.join(_EVIDENCE_ROOT, org_dir, inc_dir)
    os.makedirs(target_dir, exist_ok=True)
    abs_path = os.path.abspath(os.path.join(target_dir, unique_name))
    if not abs_path.startswith(_EVIDENCE_ROOT):
        raise ValueError("Invalid evidence storage path.")

    digest = hashlib.sha256(content).hexdigest()
    with open(abs_path, "wb") as f:
        f.write(content)

    rel_path = os.path.relpath(abs_path, _EVIDENCE_ROOT)
    return rel_path, digest, len(content)


def verify_evidence_hash(rel_path: str, expected_sha256: str) -> Tuple[bool, str]:
    """Re-compute SHA-256 of stored evidence artifact and compare against recorded hash."""
    abs_path = os.path.abspath(os.path.join(_EVIDENCE_ROOT, rel_path))
    if not abs_path.startswith(_EVIDENCE_ROOT) or not os.path.exists(abs_path):
        return False, "MISSING_ARTIFACT"

    h = hashlib.sha256()
    with open(abs_path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    actual = h.hexdigest()
    return actual == expected_sha256, actual
