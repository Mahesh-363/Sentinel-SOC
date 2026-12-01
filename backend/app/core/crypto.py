"""Cryptographic utilities for Secrets Vault encryption and RFC 6238 TOTP MFA."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Dict, List, Tuple
from urllib.parse import quote

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from backend.app.config import is_development_environment, settings
from backend.app.core.dev_keys import load_or_create_dev_key_bundle

_CIPHER_ENVELOPE_PREFIX = "v2:"


class SecretDecryptionError(ValueError):
    """Raised when ciphertext cannot be decrypted under any active or fallback key."""


def normalize_fernet_key(raw_key: str) -> bytes:
    """Validate a Fernet key or derive a 32-byte URL-safe Fernet key from >=32 char secret material."""
    cleaned = (raw_key or "").strip()
    try:
        key_bytes = cleaned.encode("utf-8")
        Fernet(key_bytes)
        return key_bytes
    except Exception:
        if len(cleaned) < 32:
            raise RuntimeError(
                "ENCRYPTION_KEY / SECRETS_ENCRYPTION_KEY must be a valid Fernet key or at least 32 characters."
            )
        digest = hashlib.sha256(cleaned.encode("utf-8")).digest()
        return base64.urlsafe_b64encode(digest)


def _derive_legacy_secret_fernet_key(secret_key: str) -> bytes:
    digest = hashlib.sha256(f"sentinel-dev-vault:{secret_key}".encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def _resolve_keyring() -> Tuple[str, MultiFernet, Dict[str, Fernet]]:
    """Build primary + rotated + legacy fallback MultiFernet keyring, failing closed outside dev."""
    fernets: List[Fernet] = []
    key_map: Dict[str, Fernet] = {}
    raw_key = (settings.SECRETS_ENCRYPTION_KEY or "").strip()

    if raw_key:
        active_id = (getattr(settings, "ENCRYPTION_KEY_ID", None) or "v1").strip()
        primary = Fernet(normalize_fernet_key(raw_key))
        fernets.append(primary)
        key_map[active_id] = primary
    elif not is_development_environment(settings.ENVIRONMENT):
        raise RuntimeError(
            "ENCRYPTION_KEY / SECRETS_ENCRYPTION_KEY must be explicitly configured outside development environments."
        )
    else:
        bundle = load_or_create_dev_key_bundle()
        active_id = str(bundle["active_key_id"])
        keys_dict = bundle["keys"]
        primary = Fernet(str(keys_dict[active_id]).encode("ascii"))
        fernets.append(primary)
        key_map[active_id] = primary
        for kid, k_val in keys_dict.items():
            if kid != active_id:
                try:
                    f_old = Fernet(normalize_fernet_key(str(k_val)))
                    fernets.append(f_old)
                    key_map[str(kid)] = f_old
                except Exception:
                    continue

    # Optional PREVIOUS_ENCRYPTION_KEYS="oldkid=key1,key2" for explicit rotation fallback
    prev_raw = (getattr(settings, "PREVIOUS_ENCRYPTION_KEYS", None) or "").strip()
    if prev_raw:
        for idx, item in enumerate(prev_raw.split(",")):
            entry = item.strip()
            if not entry:
                continue
            kid = f"prev-{idx + 1}"
            if "=" in entry and not entry.endswith("=" * (len(entry) - entry.find("="))):
                maybe_kid, maybe_key = entry.split("=", 1)
                if maybe_kid.strip() and len(maybe_key.strip()) >= 32:
                    kid, entry = maybe_kid.strip(), maybe_key.strip()
            try:
                f_prev = Fernet(normalize_fernet_key(entry))
                fernets.append(f_prev)
                key_map[kid] = f_prev
            except Exception:
                continue

    # Fallback path for ciphertexts written under older SECRET_KEY derivation
    if is_development_environment(settings.ENVIRONMENT) and settings.SECRET_KEY:
        legacy_key = _derive_legacy_secret_fernet_key(settings.SECRET_KEY)
        f_legacy = Fernet(legacy_key)
        fernets.append(f_legacy)
        key_map.setdefault("legacy-secret-derived", f_legacy)

    return active_id, MultiFernet(fernets), key_map


def parse_ciphertext_envelope(ciphertext: str) -> Tuple[str | None, str]:
    """Extract optional key_id from versioned envelope `v2:<key_id>:<fernet_token>`."""
    if ciphertext.startswith(_CIPHER_ENVELOPE_PREFIX):
        parts = ciphertext.split(":", 2)
        if len(parts) == 3 and parts[1] and parts[2]:
            return parts[1], parts[2]
    return None, ciphertext


def encrypt_secret(plaintext: str) -> str:
    """Encrypt sensitive plaintext using versioned MultiFernet envelope."""
    if not plaintext:
        raise ValueError("Secret value cannot be empty.")
    active_id, multi_cipher, _ = _resolve_keyring()
    token = multi_cipher.encrypt(plaintext.encode("utf-8")).decode("utf-8")
    return f"{_CIPHER_ENVELOPE_PREFIX}{active_id}:{token}"


def decrypt_secret(ciphertext: str) -> str:
    """Decrypt versioned or legacy Fernet ciphertext with MultiFernet fallback."""
    if not ciphertext:
        raise SecretDecryptionError("Encrypted value cannot be empty.")
    _, multi_cipher, key_map = _resolve_keyring()
    kid, raw_token = parse_ciphertext_envelope(ciphertext)
    token_bytes = raw_token.encode("utf-8")

    if kid and kid in key_map:
        try:
            return key_map[kid].decrypt(token_bytes).decode("utf-8")
        except InvalidToken:
            pass

    try:
        return multi_cipher.decrypt(token_bytes).decode("utf-8")
    except InvalidToken as exc:
        raise SecretDecryptionError("Unable to decrypt secret with active or fallback encryption keys.") from exc


def rotate_secret_ciphertext(ciphertext: str) -> str:
    """Decrypt with any active/fallback key and re-encrypt under the current active key ID."""
    plaintext = decrypt_secret(ciphertext)
    return encrypt_secret(plaintext)


def mask_secret_hint(plaintext: str) -> str:
    """Return a safe non-sensitive preview hint without leaking the secret."""
    if len(plaintext) <= 4:
        return "****"
    return f"****{plaintext[-4:]}"


def generate_totp_secret() -> str:
    """Generate a 160-bit Base32 TOTP secret compatible with standard authenticators."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_totp_uri(secret: str, account_email: str, issuer: str = "Sentinel SOC") -> str:
    """Build an otpauth:// URI for authenticator app enrollment."""
    label = quote(f"{issuer}:{account_email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def _totp_counter_code(secret: str, counter: int, digits: int = 6) -> str:
    padded = secret.upper().replace(" ", "")
    missing_padding = len(padded) % 8
    if missing_padding:
        padded += "=" * (8 - missing_padding)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def generate_totp_code(secret: str, for_time: int | None = None, step: int = 30) -> str:
    """Compute the current 6-digit RFC 6238 TOTP code."""
    ts = int(time.time()) if for_time is None else int(for_time)
    return _totp_counter_code(secret, ts // step)


def verify_totp_code_with_step(
    secret: str,
    code: str,
    window: int = 1,
    step: int = 30,
    for_time: int | None = None,
    min_valid_step: int | None = None,
) -> Tuple[bool, int | None]:
    """Verify a 6-digit TOTP code, rejecting replay at or before min_valid_step."""
    cleaned = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(cleaned) != 6 or not secret:
        return False, None
    ts = int(time.time()) if for_time is None else int(for_time)
    current_counter = ts // step
    for offset in range(-window, window + 1):
        step_counter = current_counter + offset
        expected = _totp_counter_code(secret, step_counter)
        if hmac.compare_digest(expected, cleaned):
            if min_valid_step is not None and step_counter <= min_valid_step:
                return False, step_counter
            return True, step_counter
    return False, None


def verify_totp_code(
    secret: str,
    code: str,
    window: int = 1,
    step: int = 30,
    for_time: int | None = None,
    min_valid_step: int | None = None,
) -> bool:
    """Verify a 6-digit TOTP code with +/- window step drift tolerance."""
    ok, _ = verify_totp_code_with_step(
        secret, code, window=window, step=step, for_time=for_time, min_valid_step=min_valid_step
    )
    return ok


def generate_backup_codes(count: int = 6) -> Tuple[List[str], List[str]]:
    """Generate human-readable one-time backup codes alongside their SHA-256 digests."""
    plain_codes = [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(count)]
    hashed = [hashlib.sha256(c.encode("utf-8")).hexdigest() for c in plain_codes]
    return plain_codes, hashed
