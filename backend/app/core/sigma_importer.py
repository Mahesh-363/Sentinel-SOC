"""Safe Sigma YAML rule parser, validator, and field mapper for M07."""
import json
import re
from typing import Any, Dict, List, Tuple
import yaml

from backend.app.core.mitre_attack import validate_mitre_technique


class SigmaValidationError(ValueError):
    """Raised when a Sigma YAML rule is malformed or uses unsupported constructs."""


_SUPPORTED_FIELD_MAP: Dict[str, str] = {
    "event_type": "event_type",
    "EventID": "external_event_id",
    "SourceIp": "source_ip",
    "src_ip": "source_ip",
    "DestinationIp": "destination_ip",
    "dst_ip": "destination_ip",
    "DestinationPort": "destination_port",
    "dst_port": "destination_port",
    "Channel": "source_channel",
    "CommandLine": "description",
    "Image": "description",
    "TargetUserName": "description",
    "User": "description",
    "title": "title",
    "description": "description",
}

_SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith"}

_LEVEL_TO_SEVERITY = {
    "informational": "Informational",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}


def parse_and_validate_sigma_yaml(raw_yaml: str) -> Dict[str, Any]:
    """
    Safely parse a single Sigma YAML document using yaml.safe_load and validate
    that only supported selection fields, modifiers, and conditions are used.
    """
    if not raw_yaml or len(raw_yaml) > 32768:
        raise SigmaValidationError("Sigma YAML must be non-empty and <= 32KB.")

    try:
        doc = yaml.safe_load(raw_yaml)
    except yaml.YAMLError as exc:
        raise SigmaValidationError(f"Invalid YAML syntax: {exc}") from exc

    if not isinstance(doc, dict):
        raise SigmaValidationError("Sigma rule must be a YAML mapping/object.")

    title = doc.get("title")
    if not title or not isinstance(title, str):
        raise SigmaValidationError("Sigma rule missing required string 'title'.")

    detection = doc.get("detection")
    if not isinstance(detection, dict):
        raise SigmaValidationError("Sigma rule missing required 'detection' mapping.")

    if "timeframe" in detection:
        raise SigmaValidationError("Unsupported Sigma construct: 'timeframe' in detection.")

    condition = detection.get("condition")
    if not condition or not isinstance(condition, str):
        raise SigmaValidationError("Sigma detection missing required 'condition' string.")

    cond_norm = condition.strip().lower()
    if "|" in cond_norm or "near" in cond_norm or "not " in cond_norm:
        raise SigmaValidationError(f"Unsupported Sigma condition operator in '{condition}'.")

    if cond_norm not in ("selection", "1 of selection*", "all of selection*"):
        # Also allow a single named selection block like "selection_1"
        if cond_norm not in {k.lower() for k in detection.keys() if k != "condition"}:
            raise SigmaValidationError(
                f"Unsupported Sigma condition '{condition}'. Supported: 'selection', '1 of selection*', 'all of selection*'."
            )

    mapped_matchers: List[Dict[str, Any]] = []
    for block_name, block_val in detection.items():
        if block_name == "condition":
            continue
        if not isinstance(block_val, dict):
            raise SigmaValidationError(f"Unsupported detection block '{block_name}': expected key-value mapping.")
        for raw_key, expected in block_val.items():
            parts = str(raw_key).split("|")
            field_name = parts[0]
            modifiers = parts[1:]
            if field_name not in _SUPPORTED_FIELD_MAP:
                raise SigmaValidationError(f"Unsupported Sigma field '{field_name}'.")
            for mod in modifiers:
                if mod not in _SUPPORTED_MODIFIERS:
                    raise SigmaValidationError(f"Unsupported Sigma modifier '|{mod}'.")
            if isinstance(expected, dict):
                raise SigmaValidationError(f"Nested dict not supported for field '{raw_key}'.")
            values = expected if isinstance(expected, list) else [expected]
            mapped_matchers.append({
                "sigma_field": field_name,
                "target_field": _SUPPORTED_FIELD_MAP[field_name],
                "modifiers": modifiers,
                "values": [str(v) for v in values],
            })

    if not mapped_matchers:
        raise SigmaValidationError("Sigma detection must define at least one field matcher.")

    level_raw = str(doc.get("level", "medium")).strip().lower()
    severity = _LEVEL_TO_SEVERITY.get(level_raw, "Medium")

    # Extract MITRE ATT&CK technique from tags if present (e.g., attack.t1059)
    mitre_tactic = None
    mitre_technique_id = None
    mitre_technique_name = None
    for tag in doc.get("tags") or []:
        m = re.match(r"(?i)^attack\.(t\d{4}(?:\.\d{3})?)$", str(tag).strip())
        if m:
            validated = validate_mitre_technique(m.group(1))
            if validated:
                mitre_technique_id, mitre_tactic, mitre_technique_name = validated
                break

    slug = re.sub(r"[^A-Z0-9]+", "_", title.upper()).strip("_")[:48]
    rule_code = f"SIGMA_{slug}" if slug else "SIGMA_CUSTOM_RULE"

    return {
        "rule_code": rule_code,
        "name": title[:255],
        "description": str(doc.get("description") or f"Imported Sigma rule: {title}"),
        "severity": severity,
        "category": str((doc.get("logsource") or {}).get("category") or "Sigma"),
        "mitre_tactic": mitre_tactic,
        "mitre_technique_id": mitre_technique_id,
        "mitre_technique_name": mitre_technique_name,
        "parameters_json": json.dumps({
            "condition": cond_norm,
            "matchers": mapped_matchers,
            "sigma_id": doc.get("id"),
            "author": doc.get("author"),
        }),
    }


def evaluate_sigma_rule_against_event(rule_params_json: str, event_attrs: Dict[str, Any]) -> bool:
    """Deterministically evaluate compiled Sigma matchers against a normalized SecurityEvent dict."""
    try:
        params = json.loads(rule_params_json or "{}")
    except Exception:
        return False
    matchers = params.get("matchers") or []
    if not matchers:
        return False
    cond = params.get("condition", "selection")

    results: List[bool] = []
    for m in matchers:
        target = m.get("target_field")
        val = str(event_attrs.get(target) or "")
        val_lower = val.lower()
        mods = set(m.get("modifiers") or [])
        expected_vals = [str(v) for v in (m.get("values") or [])]

        matched_any = False
        for exp in expected_vals:
            exp_lower = exp.lower()
            if "contains" in mods:
                ok = exp_lower in val_lower
            elif "startswith" in mods:
                ok = val_lower.startswith(exp_lower)
            elif "endswith" in mods:
                ok = val_lower.endswith(exp_lower)
            else:
                ok = val_lower == exp_lower
            if ok:
                matched_any = True
                break
        results.append(matched_any)

    if cond == "1 of selection*":
        return any(results)
    return all(results)
