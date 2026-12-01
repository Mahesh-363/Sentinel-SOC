"""Phase 4 (M05): Deterministic software normalization, version range matching, and confidence classification."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Optional
from packaging.version import InvalidVersion, Version

# Common Windows installer / browser PWA shim publishers
_BROWSER_PWA_PUBLISHERS = (
    "google\\chrome",
    "microsoft\\edge",
    "bravesoftware",
    "brave\\brave-browser",
    "mozilla",
)

# Canonical alias table mapping normalized lowercase product prefixes/keywords to
# (canonical_vendor, canonical_product, cpe_vendor, cpe_product, ecosystem)
PRODUCT_CATALOG_ALIASES: list[tuple[str, str, str, str, str, Optional[str]]] = [
    ("python", "Python Software Foundation", "Python", "python", "python", None),
    ("git", "Git", "Git", "git-scm", "git", None),
    ("node.js", "OpenJS Foundation", "Node.js", "nodejs", "node.js", None),
    ("nodejs", "OpenJS Foundation", "Node.js", "nodejs", "node.js", None),
    ("7-zip", "Igor Pavlov", "7-Zip", "7-zip", "7-zip", None),
    ("docker desktop", "Docker", "Docker Desktop", "docker", "docker_desktop", None),
    ("postgresql", "PostgreSQL Global Development Group", "PostgreSQL", "postgresql", "postgresql", None),
    ("redis on windows", "Microsoft / Redis", "Redis", "redis", "redis", None),
    ("redis", "Redis", "Redis", "redis", "redis", None),
    ("microsoft visual studio code", "Microsoft", "Visual Studio Code", "microsoft", "visual_studio_code", None),
    ("visual studio code", "Microsoft", "Visual Studio Code", "microsoft", "visual_studio_code", None),
    ("vlc media player", "VideoLAN", "VLC media player", "videolan", "vlc_media_player", None),
    ("brave", "Brave Software", "Brave", "brave", "brave", None),
    ("google chrome", "Google", "Google Chrome", "google", "chrome", None),
    ("microsoft edge", "Microsoft", "Microsoft Edge", "microsoft", "edge", None),
    ("mozilla firefox", "Mozilla", "Mozilla Firefox", "mozilla", "firefox", None),
    ("postman", "Postman", "Postman", "postman", "postman", None),
    ("openssl", "OpenSSL", "OpenSSL", "openssl", "openssl", None),
    ("openssh", "OpenBSD", "OpenSSH", "openbsd", "openssh", None),
    ("microsoft sql server", "Microsoft", "Microsoft SQL Server", "microsoft", "sql_server", None),
    ("github cli", "GitHub", "GitHub CLI", "github", "cli", None),
    ("github desktop", "GitHub", "GitHub Desktop", "github", "desktop", None),
    ("google drive", "Google", "Google Drive", "google", "drive", None),
    ("windows subsystem for linux", "Microsoft", "Windows Subsystem for Linux", "microsoft", "windows_subsystem_for_linux", None),
    ("microsoft onedrive", "Microsoft", "Microsoft OneDrive", "microsoft", "onedrive", None),
    ("nginx", "F5 / NGINX", "nginx", "f5", "nginx", None),
    ("apache http server", "Apache Software Foundation", "Apache HTTP Server", "apache", "http_server", None),
    ("winscp", "WinSCP", "WinSCP", "winscp", "winscp", None),
    ("putty", "Simon Tatham", "PuTTY", "putty", "putty", None),
    ("filezilla", "FileZilla", "FileZilla", "filezilla-project", "filezilla_client", None),
    ("curl", "curl", "curl", "haxx", "curl", None),
]

_ARCH_SUFFIX_RE = re.compile(r"\s*\((?:x64|x86|64-bit|32-bit|arm64|user|system|machine)\)\s*$", re.IGNORECASE)
_PYTHON_SUBCOMPONENT_RE = re.compile(
    r"^python\s+(\d+\.\d+(?:\.\d+)?)\s+(?:core interpreter|standard library|development libraries|"
    r"executables|pip bootstrap|tcltk support|test suite|documentation|utility scripts|"
    r"add to path|launcher)(?:\s*\(.*\))?$",
    re.IGNORECASE,
)
_SQL_SUBCOMPONENT_RE = re.compile(
    r"^(?:microsoft\s+)?sql server\s+(\d{4})\s+(?:batch parser|setup|native client|t-sql|clr types|rsfx|browser|common files|connection info|dmf|database engine services|database engine shared|sql diagnostics|shared management objects|shared management objects extensions|xevent).*$",
    re.IGNORECASE,
)
_EMBEDDED_VER_RE = re.compile(r"^(.*?)\s+(?:x64\s+|x86\s+)?(\d+\.\d+(?:\.\d+){0,2})\s*$", re.IGNORECASE)


@dataclass
class NormalizedSoftware:
    raw_name: str
    raw_publisher: Optional[str]
    raw_version: Optional[str]
    normalized_vendor: Optional[str]
    normalized_product: str
    normalized_version: Optional[str]
    product_key: str
    cpe_vendor: Optional[str]
    cpe_product: Optional[str]
    ecosystem: Optional[str]
    is_browser_webapp_shim: bool
    install_date: Optional[str] = None


@dataclass
class VersionMatchResult:
    matched: bool
    confidence: int
    classification: str  # CONFIRMED | PROBABLE | POSSIBLE_FALSE_POSITIVE | INSUFFICIENT_EVIDENCE
    reason: str
    affected_version_range: Optional[str] = None
    fixed_version: Optional[str] = None


def _slugify(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.strip().lower()).strip("_") or "unknown"


def clean_version_string(raw_ver: Optional[str]) -> Optional[str]:
    """Normalize common Windows registry / installer version quirks safely."""
    if not raw_ver:
        return None
    val = str(raw_ver).strip()
    if not val or val.lower() in {"unknown", "n/a", "none", "null", "-"}:
        return None
    # Strip trailing arch markers like '3.14-64' -> keep '3.14' if nothing better, or '-x64'
    val = re.sub(r"(?i)[-_](?:x64|x86|amd64|arm64|64|32)$", "", val).strip()
    # Strip Windows installer package revision suffix like '18.7-1' -> '18.7'
    m_pkg = re.match(r"^(\d+(?:\.\d+)+)-\d+$", val)
    if m_pkg:
        val = m_pkg.group(1)
    # Strip leading 'v'
    if val.lower().startswith("v") and len(val) > 1 and val[1].isdigit():
        val = val[1:]
    return val or None


def parse_version_safe(ver_str: Optional[str]) -> Optional[Version]:
    """Parse version string via packaging.version.Version with numeric tuple fallback."""
    cleaned = clean_version_string(ver_str)
    if not cleaned:
        return None
    try:
        return Version(cleaned)
    except InvalidVersion:
        # Extract leading numeric dotted prefix if present (e.g., '2.56.1.windows.1' -> '2.56.1')
        m = re.match(r"^(\d+(?:\.\d+){0,4})", cleaned)
        if m:
            try:
                return Version(m.group(1))
            except InvalidVersion:
                return None
        return None


def is_browser_pwa_shim(raw_name: str, raw_publisher: Optional[str]) -> bool:
    """Detect Chrome/Edge/Brave installed web-app shims so they never trigger server/CLI CVEs."""
    pub = (raw_publisher or "").strip().lower()
    if any(p in pub for p in _BROWSER_PWA_PUBLISHERS):
        # Browser itself is not a PWA shim
        low_name = raw_name.strip().lower()
        if any(b in low_name for b in ("google chrome", "microsoft edge", "brave", "firefox")):
            return False
        return True
    return False


def normalize_software_entry(entry: dict[str, Any]) -> Optional[NormalizedSoftware]:
    """Normalize a single M02 HostPostureSnapshot installed_software_json item."""
    raw_name = str(entry.get("name") or entry.get("raw_name") or "").strip()
    if not raw_name:
        return None
    raw_publisher = (entry.get("publisher") or entry.get("raw_publisher") or "").strip() or None
    raw_version = (str(entry.get("version") or entry.get("raw_version") or "").strip()) or None
    install_date = (str(entry.get("install_date") or "").strip()) or None

    if is_browser_pwa_shim(raw_name, raw_publisher):
        slug = _slugify(raw_name)
        return NormalizedSoftware(
            raw_name=raw_name,
            raw_publisher=raw_publisher,
            raw_version=raw_version,
            normalized_vendor=raw_publisher,
            normalized_product=raw_name,
            normalized_version=clean_version_string(raw_version),
            product_key=f"pwa_shim:{slug}",
            cpe_vendor=None,
            cpe_product=None,
            ecosystem=None,
            is_browser_webapp_shim=True,
            install_date=install_date,
        )

    cleaned_name = _ARCH_SUFFIX_RE.sub("", raw_name).strip()
    inferred_ver: Optional[str] = None

    # Collapse Python 3.11.9 sub-components into canonical Python runtime
    m_py = _PYTHON_SUBCOMPONENT_RE.match(raw_name)
    if m_py:
        cleaned_name = "Python"
        inferred_ver = m_py.group(1)
    else:
        m_sql = _SQL_SUBCOMPONENT_RE.match(raw_name)
        if m_sql:
            cleaned_name = f"Microsoft SQL Server {m_sql.group(1)}"

    # Extract embedded version from name like '7-Zip 26.06' or 'Postman x64 12.35.2' or 'Python 3.14.3'
    m_emb = _EMBEDDED_VER_RE.match(cleaned_name)
    if m_emb:
        prefix, emb_ver = m_emb.group(1).strip(), m_emb.group(2).strip()
        if prefix and not prefix.lower().endswith("server"):
            cleaned_name = prefix
            inferred_ver = inferred_ver or emb_ver

    # Prefer explicit version unless it is a truncated Windows stub like '3.14-64' while name has '3.14.3'
    norm_ver = clean_version_string(raw_version)
    if inferred_ver:
        if not norm_ver or (inferred_ver.startswith(norm_ver + ".") and len(inferred_ver) > len(norm_ver)):
            norm_ver = clean_version_string(inferred_ver)

    low_name = cleaned_name.lower()
    for prefix, vendor, product, cpe_v, cpe_p, eco in PRODUCT_CATALOG_ALIASES:
        if low_name == prefix or low_name.startswith(prefix + " "):
            eff_vendor = vendor
            if cpe_v == "redis" and raw_publisher and "poradowski" in raw_publisher.lower():
                eff_vendor = "Poradowski.com (Redis Windows port)"
            return NormalizedSoftware(
                raw_name=raw_name,
                raw_publisher=raw_publisher,
                raw_version=raw_version,
                normalized_vendor=eff_vendor,
                normalized_product=product,
                normalized_version=norm_ver,
                product_key=f"{cpe_v}:{cpe_p}",
                cpe_vendor=cpe_v,
                cpe_product=cpe_p,
                ecosystem=eco,
                is_browser_webapp_shim=False,
                install_date=install_date,
            )

    vendor_slug = _slugify(raw_publisher or "generic")
    prod_slug = _slugify(cleaned_name)
    return NormalizedSoftware(
        raw_name=raw_name,
        raw_publisher=raw_publisher,
        raw_version=raw_version,
        normalized_vendor=raw_publisher,
        normalized_product=cleaned_name,
        normalized_version=norm_ver,
        product_key=f"{vendor_slug}:{prod_slug}",
        cpe_vendor=None,
        cpe_product=None,
        ecosystem=None,
        is_browser_webapp_shim=False,
        install_date=install_date,
    )


def deduplicate_normalized_software(items: list[NormalizedSoftware]) -> list[NormalizedSoftware]:
    """Deduplicate multi-component installers (e.g., Python 10 sub-entries -> 1 entry per version)."""
    seen: dict[tuple[str, Optional[str]], NormalizedSoftware] = {}
    for item in items:
        key = (item.product_key, item.normalized_version)
        if key not in seen:
            seen[key] = item
    return list(seen.values())


def _format_range(r: dict[str, Any]) -> str:
    parts: list[str] = []
    v_si = r.get("version_start_including") or r.get("versionStartIncluding")
    v_se = r.get("version_start_excluding") or r.get("versionStartExcluding")
    v_ee = r.get("version_end_excluding") or r.get("versionEndExcluding")
    v_ei = r.get("version_end_including") or r.get("versionEndIncluding")
    if v_si:
        parts.append(f">={v_si}")
    if v_se:
        parts.append(f">{v_se}")
    if v_ee:
        parts.append(f"<{v_ee}")
    if v_ei:
        parts.append(f"<={v_ei}")
    if r.get("exact_version"):
        parts.append(f"=={r['exact_version']}")
    return " ".join(parts) if parts else "unspecified"


def _range_matches_product(sw: NormalizedSoftware, r: dict[str, Any]) -> tuple[bool, int, str]:
    """Check if a VulnerabilityRecord affected_ranges_json item targets this software."""
    r_vendor = (r.get("cpe_vendor") or r.get("vendor") or "").strip().lower()
    r_product = (r.get("cpe_product") or r.get("product") or r.get("package") or "").strip().lower()
    r_eco = (r.get("ecosystem") or "").strip().lower()

    if sw.cpe_vendor and sw.cpe_product and r_vendor and r_product:
        if sw.cpe_vendor.lower() == r_vendor and sw.cpe_product.lower() == r_product:
            return True, 92, "exact_cpe"
    if sw.cpe_product and r_product and sw.cpe_product.lower() == r_product:
        if not r_vendor or not sw.cpe_vendor:
            return True, 80, "cpe_product"
    if sw.ecosystem and r_eco and sw.ecosystem.lower() == r_eco and r_product:
        if r_product == sw.normalized_product.lower() or r_product == (sw.cpe_product or "").lower():
            return True, 85, "ecosystem_package"
    # Fallback keyword / product name match (lower confidence -> POSSIBLE_FALSE_POSITIVE unless exact)
    sw_low = sw.normalized_product.lower()
    if r_product and (r_product == sw_low or r_product.replace("_", " ") == sw_low):
        return True, 75, "exact_product_name"
    if r_product and len(r_product) >= 4 and (r_product in sw_low or sw_low in r_product):
        return True, 40, "keyword_partial"
    return False, 0, "no_match"


def _select_branch_fixed_version(
    installed_v: Version,
    matched_range: dict[str, Any],
    parsed_fixed: list[tuple[str, Version]],
) -> Optional[str]:
    """Select the fixed version from the matched branch rather than the smallest version across unrelated branches."""
    raw_ee = matched_range.get("version_end_excluding") or matched_range.get("versionEndExcluding")
    if raw_ee:
        ee_v = parse_version_safe(str(raw_ee))
        if ee_v is not None and ee_v > installed_v:
            return str(raw_ee).strip()

    # Prefer fixed versions > installed_v on the same (major, minor) branch
    same_branch = [
        (s, v)
        for s, v in parsed_fixed
        if v > installed_v and len(v.release) >= 2 and len(installed_v.release) >= 2 and v.release[:2] == installed_v.release[:2]
    ]
    if same_branch:
        return min(same_branch, key=lambda pair: pair[1])[0]

    # Next prefer fixed versions > installed_v on the same major branch
    same_major = [
        (s, v)
        for s, v in parsed_fixed
        if v > installed_v and len(v.release) >= 1 and len(installed_v.release) >= 1 and v.release[0] == installed_v.release[0]
    ]
    if same_major:
        return min(same_major, key=lambda pair: pair[1])[0]

    # Finally any fixed version strictly greater than installed_v
    higher = [(s, v) for s, v in parsed_fixed if v > installed_v]
    if higher:
        return min(higher, key=lambda pair: pair[1])[0]
    return None


def _check_os_and_disputed_applicability(
    vuln_title: str,
    vuln_description: str,
    asset_os_family: Optional[str],
) -> Optional[tuple[str, int, str]]:
    """Detect DISPUTED CVEs and OS-specific mechanisms (e.g. Unix sockets on Windows)."""
    blob = f"{vuln_title} {vuln_description}".lower()
    if "** disputed **" in blob or "disputed" in (vuln_description or "").lower()[:60]:
        return ("POSSIBLE_FALSE_POSITIVE", 30, "NVD advisory is marked DISPUTED; downgraded from CONFIRMED.")
    if asset_os_family and asset_os_family.strip().lower() == "windows":
        unix_markers = ("unix socket", "unix domain socket", "debian-specific", "linux only", "linux-only")
        for marker in unix_markers:
            if marker in blob:
                return (
                    "POSSIBLE_FALSE_POSITIVE",
                    20,
                    f"Advisory describes a Unix/Linux-specific condition ('{marker}') not applicable on Windows.",
                )
    return None


def evaluate_software_against_record(
    sw: NormalizedSoftware,
    affected_ranges: list[dict[str, Any]],
    fixed_versions: list[str],
    vuln_title: str = "",
    vuln_description: str = "",
    asset_os_family: Optional[str] = None,
) -> VersionMatchResult:
    """Match normalized software against a cached VulnerabilityRecord with strict confidence rules."""
    if sw.is_browser_webapp_shim:
        return VersionMatchResult(
            matched=False,
            confidence=0,
            classification="POSSIBLE_FALSE_POSITIVE",
            reason="Browser PWA web-app shim excluded from server/CLI CVE matching.",
        )

    installed_v = parse_version_safe(sw.normalized_version)
    if installed_v is None:
        # Check if product matches at all; if it does, mark INSUFFICIENT_EVIDENCE, never vulnerable
        for r in affected_ranges:
            prod_ok, _, _ = _range_matches_product(sw, r)
            if prod_ok:
                return VersionMatchResult(
                    matched=False,
                    confidence=15,
                    classification="INSUFFICIENT_EVIDENCE",
                    reason=f"Software '{sw.normalized_product}' has missing or unparseable version; cannot confirm CVE.",
                )
        return VersionMatchResult(
            matched=False,
            confidence=0,
            classification="INSUFFICIENT_EVIDENCE",
            reason="Missing installed version.",
        )

    best_non_match: Optional[VersionMatchResult] = None
    parsed_fixed = [(fv, parse_version_safe(fv)) for fv in fixed_versions if parse_version_safe(fv) is not None]
    min_fixed_str = min(parsed_fixed, key=lambda pair: pair[1])[0] if parsed_fixed else None

    for r in affected_ranges:
        prod_ok, base_conf, match_basis = _range_matches_product(sw, r)
        if not prod_ok:
            continue

        # Check explicit exact version
        exact_v = parse_version_safe(r.get("exact_version"))
        if exact_v is not None:
            if installed_v == exact_v:
                cls = "CONFIRMED" if base_conf >= 85 else ("PROBABLE" if base_conf >= 70 else "POSSIBLE_FALSE_POSITIVE")
                return VersionMatchResult(
                    matched=True,
                    confidence=base_conf,
                    classification=cls,
                    reason=f"Installed version {installed_v} equals affected version {exact_v} ({match_basis}).",
                    affected_version_range=_format_range(r),
                    fixed_version=min_fixed_str,
                )
            continue

        v_si = parse_version_safe(r.get("version_start_including") or r.get("versionStartIncluding"))
        v_se = parse_version_safe(r.get("version_start_excluding") or r.get("versionStartExcluding"))
        v_ei = parse_version_safe(r.get("version_end_including") or r.get("versionEndIncluding"))
        v_ee = parse_version_safe(r.get("version_end_excluding") or r.get("versionEndExcluding"))

        # Check lower bounds
        if v_si is not None and installed_v < v_si:
            continue
        if v_se is not None and installed_v <= v_se:
            continue
        # Check upper bounds
        if v_ei is not None and installed_v > v_ei:
            continue
        if v_ee is not None and installed_v >= v_ee:
            continue

        has_any_bound = any(x is not None for x in (v_si, v_se, v_ei, v_ee))
        if has_any_bound:
            # Also verify against fixed_versions if present and same major/minor
            if v_ei is None and v_ee is None and parsed_fixed:
                # Only upper-bounded by fixed_versions
                if any(installed_v >= fv for _, fv in parsed_fixed):
                    continue
            branch_fixed = _select_branch_fixed_version(installed_v, r, parsed_fixed)
            os_override = _check_os_and_disputed_applicability(vuln_title, vuln_description, asset_os_family)
            if os_override is not None:
                cls, conf, os_reason = os_override
                return VersionMatchResult(
                    matched=True,
                    confidence=conf,
                    classification=cls,
                    reason=f"{os_reason} (Range: {_format_range(r)}, {match_basis}).",
                    affected_version_range=_format_range(r),
                    fixed_version=branch_fixed,
                )
            cls = "CONFIRMED" if (base_conf >= 85 and (v_ei is not None or v_ee is not None)) else (
                "PROBABLE" if base_conf >= 65 else "POSSIBLE_FALSE_POSITIVE"
            )
            return VersionMatchResult(
                matched=True,
                confidence=base_conf if cls != "PROBABLE" else min(base_conf, 78),
                classification=cls,
                reason=f"Installed version {installed_v} falls within affected range {_format_range(r)} ({match_basis}).",
                affected_version_range=_format_range(r),
                fixed_version=branch_fixed,
            )

        # No explicit bounds in range dict: only flag if keyword/unbounded and fixed_versions implies older
        if parsed_fixed and all(installed_v < fv for _, fv in parsed_fixed):
            cls = "PROBABLE" if base_conf >= 75 else "POSSIBLE_FALSE_POSITIVE"
            return VersionMatchResult(
                matched=True,
                confidence=min(base_conf, 72) if cls == "PROBABLE" else 40,
                classification=cls,
                reason=f"Installed version {installed_v} is below known fixed version {min_fixed_str} ({match_basis}).",
                affected_version_range=f"<{min_fixed_str}",
                fixed_version=min_fixed_str,
            )

        # Unbounded keyword match -> POSSIBLE_FALSE_POSITIVE
        if match_basis == "keyword_partial":
            best_non_match = VersionMatchResult(
                matched=True,
                confidence=35,
                classification="POSSIBLE_FALSE_POSITIVE",
                reason=f"Ambiguous keyword match without verified version range ({match_basis}).",
                affected_version_range="unspecified",
                fixed_version=min_fixed_str,
            )

    if best_non_match is not None:
        return best_non_match

    # Conservative fallback: if no range existed at all (e.g. KEV-only record without ranges),
    # check title/description strictly for exact product name, and only mark POSSIBLE_FALSE_POSITIVE.
    if not affected_ranges and vuln_title:
        text_blob = f"{vuln_title} {vuln_description}".lower()
        prod_low = sw.normalized_product.lower()
        if len(prod_low) >= 4 and prod_low in text_blob:
            return VersionMatchResult(
                matched=True,
                confidence=35,
                classification="POSSIBLE_FALSE_POSITIVE",
                reason="Advisory lacks structured version ranges; matched product keyword in advisory text only.",
                affected_version_range="unspecified",
                fixed_version=min_fixed_str,
            )

    return VersionMatchResult(
        matched=False,
        confidence=0,
        classification="INSUFFICIENT_EVIDENCE",
        reason="Installed version not in affected ranges.",
    )


def evaluate_outdated_status(
    sw: NormalizedSoftware,
    verified_latest_version: Optional[str],
    latest_source: Optional[str] = None,
) -> tuple[str, Optional[str]]:
    """Conservatively determine outdated status ONLY from a verified advisory/fixed version."""
    if sw.is_browser_webapp_shim:
        return "UNKNOWN_NO_RELIABLE_SOURCE", "Browser web-app shim; version tracking not applicable."
    installed_v = parse_version_safe(sw.normalized_version)
    if installed_v is None:
        return "UNKNOWN_NO_RELIABLE_SOURCE", "Installed version missing or unparseable."
    latest_v = parse_version_safe(verified_latest_version)
    if latest_v is None:
        return "UNKNOWN_NO_RELIABLE_SOURCE", "No verified vendor or advisory fixed version in local cache."
    if installed_v < latest_v:
        return "OUTDATED", f"Installed {installed_v} is older than verified {latest_v} ({latest_source or 'cached advisory'})."
    return "CURRENT", f"Installed {installed_v} meets or exceeds {latest_v}."


def parse_record_json_lists(affected_ranges_json: str, fixed_versions_json: str) -> tuple[list[dict[str, Any]], list[str]]:
    try:
        ranges = json.loads(affected_ranges_json or "[]")
        if not isinstance(ranges, list):
            ranges = []
    except Exception:
        ranges = []
    try:
        fixed = json.loads(fixed_versions_json or "[]")
        if not isinstance(fixed, list):
            fixed = []
    except Exception:
        fixed = []
    return [r for r in ranges if isinstance(r, dict)], [str(x) for x in fixed if x]
