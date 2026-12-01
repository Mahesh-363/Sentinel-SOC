"""Free vulnerability data source adapters (OSV, NVD 2.0, CISA KEV) with rate limiting and strict input/privacy guards."""
from __future__ import annotations

import logging
import re
import threading
import time
from collections import deque
from datetime import datetime
from typing import Any, Deque, Dict, List, Optional
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("sentinel.vuln_sources")

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_CTRL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s,;\"'<>]+")


def sanitize_external_text(raw: Any, max_len: int = 2000) -> str:
    """Strip HTML tags and control characters from untrusted external feed text."""
    if raw is None:
        return ""
    text = str(raw)
    text = _CTRL_CHAR_RE.sub("", text)
    text = _HTML_TAG_RE.sub(" ", text)
    text = " ".join(text.split())
    return text[:max_len]


def sanitize_advisory_urls(raw_urls: List[Any], max_urls: int = 8) -> List[str]:
    """Allow only well-formed http/https advisory URLs from untrusted external feeds."""
    clean: List[str] = []
    seen = set()
    for item in raw_urls or []:
        u = str(item or "").strip()
        if not u or u in seen:
            continue
        try:
            parsed = urlparse(u)
            if parsed.scheme in ("http", "https") and parsed.netloc:
                seen.add(u)
                clean.append(u[:500])
                if len(clean) >= max_urls:
                    break
        except Exception:
            continue
    return clean


def score_to_severity(score: Optional[float], default: str = "Medium") -> str:
    if score is None:
        return default
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "Informational"


class SlidingWindowRateLimiter:
    """Thread-safe sliding window rate limiter (e.g. NVD 5 req / 30s without key)."""

    def __init__(self, max_requests: int, window_seconds: float):
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(0.1, float(window_seconds))
        self._timestamps: Deque[float] = deque()
        self._lock = threading.Lock()

    def acquire(self, sleep_fn=time.sleep) -> float:
        """Wait if window capacity is full; returns seconds slept."""
        slept = 0.0
        with self._lock:
            now = time.monotonic()
            while self._timestamps and (now - self._timestamps[0]) >= self.window_seconds:
                self._timestamps.popleft()
            if len(self._timestamps) >= self.max_requests:
                wait_for = self.window_seconds - (now - self._timestamps[0]) + 0.05
                if wait_for > 0:
                    sleep_fn(wait_for)
                    slept += wait_for
                now = time.monotonic()
                while self._timestamps and (now - self._timestamps[0]) >= self.window_seconds:
                    self._timestamps.popleft()
            self._timestamps.append(time.monotonic())
        return slept


class CISAKEVAdapter:
    """Free US CISA Known Exploited Vulnerabilities catalog adapter with conditional HTTP caching."""

    source_name = "CISA_KEV"
    endpoint_url = CISA_KEV_URL
    rate_limit_rule = "Public static JSON feed; conditional ETag / Last-Modified caching enforced"

    def fetch_catalog(
        self,
        etag: Optional[str] = None,
        last_modified: Optional[str] = None,
        timeout: float = 15.0,
    ) -> Dict[str, Any]:
        headers: Dict[str, str] = {"Accept": "application/json", "User-Agent": "SentinelSOC/4.0"}
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified

        try:
            with httpx.Client(timeout=timeout, follow_redirects=True) as client:
                res = client.get(self.endpoint_url, headers=headers)
        except Exception as exc:
            return {"ok": False, "not_modified": False, "error": f"CISA KEV request failed: {exc}", "records": []}

        if res.status_code == 304:
            return {
                "ok": True,
                "not_modified": True,
                "etag": etag,
                "last_modified": last_modified,
                "records": [],
            }
        if res.status_code != 200:
            return {
                "ok": False,
                "not_modified": False,
                "error": f"CISA KEV returned HTTP {res.status_code}",
                "records": [],
            }

        try:
            payload = res.json()
            vulns = payload.get("vulnerabilities")
            if not isinstance(vulns, list):
                return {"ok": False, "not_modified": False, "error": "Invalid CISA KEV JSON schema", "records": []}
        except Exception as exc:
            return {"ok": False, "not_modified": False, "error": f"Invalid CISA KEV JSON: {exc}", "records": []}

        now = datetime.utcnow()
        records: List[Dict[str, Any]] = []
        for item in vulns:
            if not isinstance(item, dict):
                continue
            cve_id = str(item.get("cveID") or "").strip().upper()
            if not _CVE_RE.match(cve_id):
                continue
            vendor = sanitize_external_text(item.get("vendorProject"), 120)
            product = sanitize_external_text(item.get("product"), 120)
            notes_raw = str(item.get("notes") or "")
            urls = sanitize_advisory_urls(_URL_IN_TEXT_RE.findall(notes_raw))
            if not urls:
                urls = ["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"]
            req_action = sanitize_external_text(item.get("requiredAction"), 800)
            records.append(
                {
                    "vuln_id": cve_id,
                    "cve_id": cve_id,
                    "source_primary": self.source_name,
                    "title": sanitize_external_text(item.get("vulnerabilityName") or f"{cve_id} ({product})", 250),
                    "description": sanitize_external_text(item.get("shortDescription") or item.get("vulnerabilityName"), 2000),
                    "cvss_score": None,
                    "severity": "High",
                    "is_kev": True,
                    "kev_date_added": sanitize_external_text(item.get("dateAdded"), 32) or None,
                    "kev_due_date": sanitize_external_text(item.get("dueDate"), 32) or None,
                    "kev_required_action": req_action or None,
                    "affected_ranges": [
                        {
                            "match_type": "kev_catalog",
                            "vendor": vendor.lower(),
                            "product": product.lower(),
                        }
                    ],
                    "fixed_versions": [],
                    "advisory_urls": urls,
                    "remediation_summary": req_action or None,
                    "fetched_at": now,
                }
            )

        return {
            "ok": True,
            "not_modified": False,
            "etag": res.headers.get("etag"),
            "last_modified": res.headers.get("last-modified"),
            "records": records,
        }


class OSVAdapter:
    """Free Open Source Vulnerabilities (OSV.dev) API v1 adapter (no key required)."""

    source_name = "OSV"
    endpoint_url = OSV_QUERYBATCH_URL
    rate_limit_rule = "No strict public quota; defensive <= 500 batch size, 15s timeout & retry backoff"

    def query_packages(
        self,
        package_queries: List[Dict[str, str]],
        timeout: float = 15.0,
        fetch_details: bool = True,
    ) -> Dict[str, Any]:
        """
        Query OSV strictly with sanitized {ecosystem, name, version} tuples.
        Never transmits internal hostnames, IPs, or tenant identifiers.
        """
        sanitized_queries: List[Dict[str, Any]] = []
        for q in package_queries or []:
            eco = str(q.get("ecosystem") or "").strip()
            name = str(q.get("name") or "").strip()
            ver = str(q.get("version") or "").strip()
            if eco and name and ver:
                sanitized_queries.append({"package": {"ecosystem": eco, "name": name}, "version": ver})

        if not sanitized_queries:
            return {"ok": True, "records": [], "error": None}

        records_by_id: Dict[str, Dict[str, Any]] = {}
        try:
            with httpx.Client(timeout=timeout) as client:
                for idx in range(0, len(sanitized_queries), 500):
                    chunk = sanitized_queries[idx : idx + 500]
                    res = client.post(
                        OSV_QUERYBATCH_URL,
                        json={"queries": chunk},
                        headers={"Content-Type": "application/json", "User-Agent": "SentinelSOC/4.0"},
                    )
                    if res.status_code != 200:
                        return {"ok": False, "records": [], "error": f"OSV querybatch HTTP {res.status_code}"}
                    data = res.json()
                    results = data.get("results")
                    if not isinstance(results, list):
                        return {"ok": False, "records": [], "error": "Invalid OSV querybatch schema"}

                    vuln_ids_to_fetch: List[str] = []
                    for r in results:
                        for v in (r.get("vulns") or []) if isinstance(r, dict) else []:
                            vid = str(v.get("id") or "").strip()
                            if vid and vid not in records_by_id:
                                vuln_ids_to_fetch.append(vid)

                    if fetch_details:
                        for vid in vuln_ids_to_fetch[:50]:
                            vres = client.get(f"{OSV_VULN_URL}/{vid}", headers={"User-Agent": "SentinelSOC/4.0"})
                            if vres.status_code == 200:
                                parsed = self.parse_osv_vuln(vres.json())
                                if parsed:
                                    records_by_id[parsed["vuln_id"]] = parsed
        except Exception as exc:
            return {"ok": False, "records": [], "error": f"OSV API error: {exc}"}

        return {"ok": True, "records": list(records_by_id.values()), "error": None}

    def parse_osv_vuln(self, raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(raw, dict):
            return None
        raw_id = str(raw.get("id") or "").strip()
        if not raw_id:
            return None
        aliases = [str(a).strip().upper() for a in (raw.get("aliases") or []) if isinstance(a, str)]
        cve_id = next((a for a in aliases if _CVE_RE.match(a)), raw_id.upper() if _CVE_RE.match(raw_id) else None)
        canonical_id = cve_id or raw_id

        ranges: List[Dict[str, Any]] = []
        fixed_versions: List[str] = []
        for aff in raw.get("affected") or []:
            if not isinstance(aff, dict):
                continue
            pkg = aff.get("package") or {}
            eco = sanitize_external_text(pkg.get("ecosystem"), 64)
            name = sanitize_external_text(pkg.get("name"), 128).lower()
            for rng in aff.get("ranges") or []:
                if not isinstance(rng, dict):
                    continue
                introduced = None
                fixed = None
                last_affected = None
                for ev in rng.get("events") or []:
                    if not isinstance(ev, dict):
                        continue
                    if ev.get("introduced"):
                        introduced = str(ev["introduced"]).strip()
                    if ev.get("fixed"):
                        fixed = str(ev["fixed"]).strip()
                        if fixed not in fixed_versions:
                            fixed_versions.append(fixed)
                    if ev.get("last_affected"):
                        last_affected = str(ev["last_affected"]).strip()
                ranges.append(
                    {
                        "match_type": "osv_ecosystem",
                        "ecosystem": eco,
                        "package": name,
                        "range_type": str(rng.get("type") or "ECOSYSTEM"),
                        "versionStartIncluding": None if introduced in (None, "0") else introduced,
                        "versionEndExcluding": fixed,
                        "versionEndIncluding": last_affected,
                    }
                )

        urls = sanitize_advisory_urls([r.get("url") for r in (raw.get("references") or []) if isinstance(r, dict)])
        summary = sanitize_external_text(raw.get("summary") or canonical_id, 250)
        details = sanitize_external_text(raw.get("details") or summary, 2000)

        return {
            "vuln_id": canonical_id,
            "cve_id": cve_id,
            "source_primary": self.source_name,
            "title": summary,
            "description": details,
            "cvss_score": None,
            "severity": "Medium",
            "is_kev": False,
            "affected_ranges": ranges,
            "fixed_versions": fixed_versions,
            "advisory_urls": urls or [f"https://osv.dev/vulnerability/{raw_id}"],
            "remediation_summary": (
                f"Upgrade affected package to fixed version {', '.join(fixed_versions[:3])}."
                if fixed_versions
                else None
            ),
            "fetched_at": datetime.utcnow(),
        }


class NVDAdapter:
    """Free NIST NVD API 2.0 adapter respecting 5 req/30s (no key) or 50 req/30s (optional free key)."""

    source_name = "NVD"
    endpoint_url = NVD_CVE_URL
    rate_limit_rule = "5 requests / 30s (anonymous) or 50 requests / 30s (free API key header)"

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = (api_key or "").strip() or None
        self.limiter = SlidingWindowRateLimiter(
            max_requests=45 if self.api_key else 5,
            window_seconds=30.0,
        )

    def fetch_cves(
        self,
        cpe_vendor: Optional[str] = None,
        cpe_product: Optional[str] = None,
        keyword: Optional[str] = None,
        cve_id: Optional[str] = None,
        results_per_page: int = 100,
        start_index: int = 0,
        max_retries: int = 2,
        timeout: float = 20.0,
    ) -> Dict[str, Any]:
        per_page = max(1, min(100, int(results_per_page)))
        start_idx = max(0, int(start_index))
        params: Dict[str, Any] = {"resultsPerPage": per_page, "startIndex": start_idx}
        if cve_id and _CVE_RE.match(cve_id.strip()):
            params["cveId"] = cve_id.strip().upper()
        elif cpe_vendor and cpe_product:
            v_clean = re.sub(r"[^a-z0-9_.\-]", "", cpe_vendor.lower())
            p_clean = re.sub(r"[^a-z0-9_.\-]", "", cpe_product.lower())
            params["virtualMatchString"] = f"cpe:2.3:a:{v_clean}:{p_clean}:*:*:*:*:*:*:*:*"
        elif keyword:
            params["keywordSearch"] = sanitize_external_text(keyword, 80)
        else:
            return {"ok": False, "records": [], "total_results": 0, "retries": 0, "error": "Missing valid NVD query target"}

        headers: Dict[str, str] = {"Accept": "application/json", "User-Agent": "SentinelSOC/4.0"}
        if self.api_key:
            headers["apiKey"] = self.api_key  # Never logged or exposed

        retries_used = 0
        res = None
        last_err: Optional[str] = None
        for attempt in range(max_retries + 1):
            self.limiter.acquire()
            try:
                with httpx.Client(timeout=timeout) as client:
                    res = client.get(self.endpoint_url, params=params, headers=headers)
                if res.status_code in (429, 503) and attempt < max_retries:
                    retries_used += 1
                    time.sleep(min(2.0 * (attempt + 1), 5.0))
                    continue
                break
            except Exception as exc:
                last_err = f"NVD API request failed: {exc}"
                if attempt < max_retries:
                    retries_used += 1
                    time.sleep(min(1.5 * (attempt + 1), 4.0))
                    continue
                return {"ok": False, "records": [], "total_results": 0, "retries": retries_used, "error": last_err}

        if res is None:
            return {"ok": False, "records": [], "total_results": 0, "retries": retries_used, "error": last_err or "NVD request failed"}
        if res.status_code in (403, 429):
            return {"ok": False, "records": [], "total_results": 0, "retries": retries_used, "error": f"NVD rate limit reached (HTTP {res.status_code})"}
        if res.status_code != 200:
            return {"ok": False, "records": [], "total_results": 0, "retries": retries_used, "error": f"NVD returned HTTP {res.status_code}"}

        try:
            body = res.json()
            vulns = body.get("vulnerabilities")
            if not isinstance(vulns, list):
                return {"ok": False, "records": [], "total_results": 0, "retries": retries_used, "error": "Invalid NVD 2.0 JSON schema"}
            total_results = int(body.get("totalResults") if body.get("totalResults") is not None else len(vulns))
        except Exception as exc:
            return {"ok": False, "records": [], "total_results": 0, "retries": retries_used, "error": f"Invalid NVD JSON: {exc}"}

        records: List[Dict[str, Any]] = []
        for entry in vulns:
            parsed = self.parse_nvd_item(entry)
            if parsed:
                records.append(parsed)
        return {
            "ok": True,
            "records": records,
            "total_results": total_results,
            "start_index": start_idx,
            "results_per_page": per_page,
            "retries": retries_used,
            "error": None,
        }

    def fetch_recent_cves_for_cpe(
        self,
        cpe_vendor: str,
        cpe_product: str,
        results_per_page: int = 100,
        max_pages: int = 3,
        timeout: float = 20.0,
    ) -> Dict[str, Any]:
        """
        Fetch NVD CVEs for a CPE using totalResults/startIndex pagination, prioritizing the newest pages
        since NVD 2.0 returns vulnerabilities oldest-first.
        """
        per_page = max(1, min(100, int(results_per_page)))
        page_cap = max(1, int(max_pages))
        first = self.fetch_cves(
            cpe_vendor=cpe_vendor,
            cpe_product=cpe_product,
            results_per_page=per_page,
            start_index=0,
            timeout=timeout,
        )
        if not first["ok"]:
            return {
                "ok": False,
                "records": [],
                "total_results": 0,
                "pages_fetched": 0,
                "pagination_complete": False,
                "limited_reason": first.get("error"),
                "retries": first.get("retries", 0),
                "error": first.get("error"),
            }

        all_records: Dict[str, Dict[str, Any]] = {r["vuln_id"]: r for r in first["records"] if r.get("vuln_id")}
        total_results = int(first.get("total_results") or 0)
        pages_fetched = 1
        retries_total = int(first.get("retries") or 0)
        errors: List[str] = []

        if total_results > per_page:
            # Build remaining page startIndex values from newest page backwards
            last_page_start = ((total_results - 1) // per_page) * per_page
            candidate_starts: List[int] = []
            cur = last_page_start
            while cur > 0:
                candidate_starts.append(cur)
                cur -= per_page

            for s_idx in candidate_starts[: max(0, page_cap - 1)]:
                page_res = self.fetch_cves(
                    cpe_vendor=cpe_vendor,
                    cpe_product=cpe_product,
                    results_per_page=per_page,
                    start_index=s_idx,
                    timeout=timeout,
                )
                retries_total += int(page_res.get("retries") or 0)
                if page_res["ok"]:
                    pages_fetched += 1
                    for rec in page_res["records"]:
                        if rec.get("vuln_id"):
                            all_records[rec["vuln_id"]] = rec
                else:
                    errors.append(str(page_res.get("error") or f"Failed page startIndex={s_idx}"))

        total_pages_needed = max(1, (total_results + per_page - 1) // per_page) if total_results > 0 else 1
        pagination_complete = (pages_fetched >= total_pages_needed) and not errors
        limited_reason = None
        if not pagination_complete:
            if errors:
                limited_reason = errors[0]
            else:
                limited_reason = (
                    f"Bounded pagination fetched {pages_fetched}/{total_pages_needed} pages "
                    f"(page 0 + newest {pages_fetched - 1} pages of {total_results} totalResults)"
                )

        return {
            "ok": True,
            "records": list(all_records.values()),
            "total_results": total_results,
            "pages_fetched": pages_fetched,
            "pagination_complete": pagination_complete,
            "limited_reason": limited_reason,
            "retries": retries_total,
            "error": errors[0] if errors else None,
        }

    def parse_nvd_item(self, entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(entry, dict) or not isinstance(entry.get("cve"), dict):
            return None
        cve = entry["cve"]
        cve_id = str(cve.get("id") or "").strip().upper()
        if not _CVE_RE.match(cve_id):
            return None

        desc = ""
        for d in cve.get("descriptions") or []:
            if isinstance(d, dict) and d.get("lang") == "en":
                desc = sanitize_external_text(d.get("value"), 2000)
                break
        if not desc:
            desc = sanitize_external_text(cve_id, 250)

        cvss_score: Optional[float] = None
        cvss_vector: Optional[str] = None
        metrics = cve.get("metrics") or {}
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            mlist = metrics.get(metric_key)
            if isinstance(mlist, list) and mlist:
                cdata = (mlist[0].get("cvssData") or {}) if isinstance(mlist[0], dict) else {}
                if isinstance(cdata.get("baseScore"), (int, float)):
                    cvss_score = float(cdata["baseScore"])
                    cvss_vector = sanitize_external_text(cdata.get("vectorString"), 128) or None
                    break

        ranges: List[Dict[str, Any]] = []
        fixed_versions: List[str] = []
        for cfg in cve.get("configurations") or []:
            for node in (cfg.get("nodes") or []) if isinstance(cfg, dict) else []:
                for match in (node.get("cpeMatch") or []) if isinstance(node, dict) else []:
                    if not isinstance(match, dict) or not match.get("vulnerable", True):
                        continue
                    crit = str(match.get("criteria") or "")
                    parts = crit.split(":")
                    c_vendor = parts[3].lower() if len(parts) > 4 else ""
                    c_product = parts[4].lower() if len(parts) > 5 else ""
                    c_ver = parts[5] if len(parts) > 6 and parts[5] not in ("*", "-") else None
                    end_excl = match.get("versionEndExcluding")
                    if end_excl and str(end_excl) not in fixed_versions:
                        fixed_versions.append(str(end_excl))
                    ranges.append(
                        {
                            "match_type": "cpe",
                            "vendor": c_vendor,
                            "product": c_product,
                            "exact_version": c_ver,
                            "versionStartIncluding": match.get("versionStartIncluding"),
                            "versionStartExcluding": match.get("versionStartExcluding"),
                            "versionEndIncluding": match.get("versionEndIncluding"),
                            "versionEndExcluding": end_excl,
                        }
                    )

        urls = sanitize_advisory_urls(
            [
                r.get("url")
                for r in (cve.get("references") or [])
                if isinstance(r, dict)
            ]
        )

        return {
            "vuln_id": cve_id,
            "cve_id": cve_id,
            "source_primary": self.source_name,
            "title": desc[:140] + ("..." if len(desc) > 140 else ""),
            "description": desc,
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vector,
            "severity": score_to_severity(cvss_score),
            "is_kev": False,
            "affected_ranges": ranges,
            "fixed_versions": fixed_versions,
            "advisory_urls": urls or [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
            "remediation_summary": (
                f"Upgrade {cpe_product or 'affected software'} to version {fixed_versions[0]} or newer per vendor advisory."
                if fixed_versions and (cpe_product := (ranges[0]["product"] if ranges else None))
                else None
            ),
            "fetched_at": datetime.utcnow(),
        }
