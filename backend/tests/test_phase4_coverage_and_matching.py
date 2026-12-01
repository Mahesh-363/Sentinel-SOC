"""Phase 4 M05 coverage transparency, NVD pagination/retry, normalization, and OSV runtime tests."""
from __future__ import annotations

import json
from datetime import datetime

import pytest

from backend.app.core import vuln_sources
from backend.app.core.vuln_cache_service import sync_vulnerability_sources
from backend.app.core.vuln_matcher import normalize_software_entry
from backend.app.core.vuln_service import run_vulnerability_scan
from backend.app.models.assets import Asset, Sensor
from backend.app.models.auth import Organization
from backend.app.models.findings import HostPostureSnapshot
from backend.app.models.vulnerabilities import VulnerabilityFinding


def _make_nvd_item(cve_id: str, vendor: str, product: str, start_incl: str, end_excl: str):
    return {
        "cve": {
            "id": cve_id,
            "descriptions": [{"lang": "en", "value": f"Test advisory {cve_id} for {product}"}],
            "metrics": {
                "cvssMetricV31": [
                    {"cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "baseSeverity": "HIGH"}}
                ]
            },
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*",
                                    "versionStartIncluding": start_incl,
                                    "versionEndExcluding": end_excl,
                                }
                            ]
                        }
                    ]
                }
            ],
            "references": [{"url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"}],
        }
    }


def test_normalization_vscode_sql_subcomponents_and_osv_runtime_distinction():
    """Verify VS Code, GitHub CLI/Desktop, WSL, SQL Server 2025 subcomponents, and OSV runtime exclusion."""
    vscode = normalize_software_entry({"name": "Microsoft Visual Studio Code (User)", "publisher": "Microsoft Corporation", "version": "1.148.0"})
    assert vscode.cpe_vendor == "microsoft"
    assert vscode.cpe_product == "visual_studio_code"
    assert vscode.ecosystem is None

    py = normalize_software_entry({"name": "Python 3.11.9 Core Interpreter (64-bit)", "publisher": "Python Software Foundation", "version": "3.11.9150.0"})
    assert py.cpe_vendor == "python" and py.cpe_product == "python"
    assert py.ecosystem is None  # Runtime must not query PyPI:python

    node = normalize_software_entry({"name": "Node.js", "publisher": "Node.js Foundation", "version": "26.13.1"})
    assert node.cpe_vendor == "nodejs" and node.cpe_product == "node.js"
    assert node.ecosystem is None  # Runtime must not query npm:node.js

    sql_sub = normalize_software_entry({"name": "SQL Server 2025 Batch Parser", "publisher": "Microsoft Corporation", "version": "17.0.1000.7"})
    assert sql_sub.cpe_vendor == "microsoft" and sql_sub.cpe_product == "sql_server"

    gh_cli = normalize_software_entry({"name": "GitHub CLI", "publisher": "GitHub, Inc.", "version": "2.106.0"})
    assert gh_cli.cpe_vendor == "github" and gh_cli.cpe_product == "cli"

    gh_desk = normalize_software_entry({"name": "GitHub Desktop", "publisher": "GitHub, Inc.", "version": "3.7.1"})
    assert gh_desk.cpe_vendor == "github" and gh_desk.cpe_product == "desktop"

    wsl = normalize_software_entry({"name": "Windows Subsystem for Linux", "publisher": "Microsoft Corporation", "version": "3.0.5.0"})
    assert wsl.cpe_vendor == "microsoft" and wsl.cpe_product == "windows_subsystem_for_linux"


def test_nvd_pagination_more_than_5_targets_retries_and_recent_cves(db_session, monkeypatch):
    """Verify >5 NVD targets are all queried, pagination fetches newest pages, and 429/503 retries succeed."""
    org = Organization(name="CovOrg", slug="cov-org", demo_mode_enabled=False)
    db_session.add(org)
    db_session.flush()

    queried_calls: list[tuple[str, int]] = []
    attempts_for_git = 0

    class FakeResp:
        def __init__(self, status_code, payload):
            self.status_code = status_code
            self._payload = payload

        def json(self):
            return self._payload

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url, params=None, headers=None):
            nonlocal attempts_for_git
            vms = params.get("virtualMatchString", "")
            start_idx = int(params.get("startIndex", 0))
            queried_calls.append((vms, start_idx))
            if "git-scm:git" in vms:
                attempts_for_git += 1
                if attempts_for_git == 1:
                    return FakeResp(429, {})
                if start_idx == 0:
                    return FakeResp(200, {
                        "totalResults": 250,
                        "vulnerabilities": [_make_nvd_item("CVE-2008-0001", "git-scm", "git", "1.0.0", "2.0.0")],
                    })
                if start_idx == 200:
                    return FakeResp(200, {
                        "totalResults": 250,
                        "vulnerabilities": [_make_nvd_item("CVE-2026-9999", "git-scm", "git", "2.50.0", "2.57.0")],
                    })
                return FakeResp(200, {"totalResults": 250, "vulnerabilities": []})
            return FakeResp(200, {"totalResults": 0, "vulnerabilities": []})

    monkeypatch.setattr(vuln_sources.httpx, "Client", FakeClient)
    monkeypatch.setattr(vuln_sources.time, "sleep", lambda s: None)
    monkeypatch.setattr(vuln_sources.SlidingWindowRateLimiter, "acquire", lambda self: None)

    targets = [
        ("7-zip", "7-zip"),
        ("brave", "brave"),
        ("docker", "docker_desktop"),
        ("git-scm", "git"),
        ("microsoft", "sql_server"),
        ("postgresql", "postgresql"),
        ("redis", "redis"),
        ("videolan", "vlc_media_player"),
    ]
    res = sync_vulnerability_sources(db_session, org_id=org.id, sync_kev=False, nvd_targets=targets, osv_packages=[])

    cov = res["nvd_coverage"]
    assert cov["targets_requested"] == 8
    assert cov["targets_queried"] == 8
    assert cov["targets_succeeded"] == 8
    assert cov["retries"] >= 1
    assert any("redis:redis" in c[0] for c in queried_calls)
    assert any("videolan:vlc_media_player" in c[0] for c in queried_calls)
    assert any("git-scm:git" in c[0] and c[1] == 200 for c in queried_calls)


def test_coverage_transparency_partial_failure_unmapped_and_no_false_positives(db_session, monkeypatch):
    """Verify COMPLETED_WITH_LIMITATIONS, unmapped reporting, unaffected version safety, and online/offline parity."""
    org = Organization(name="CovScanOrg", slug="cov-scan-org", demo_mode_enabled=False)
    db_session.add(org)
    db_session.flush()

    asset = Asset(
        organization_id=org.id,
        hostname="WIN11-COV",
        os_family="Windows",
        is_demo=False,
    )
    db_session.add(asset)
    db_session.flush()
    sensor = Sensor(organization_id=org.id, asset_id=asset.id, name="S1", os_type="Windows", status="Online", is_demo=False)
    db_session.add(sensor)
    db_session.flush()

    db_session.add(
        HostPostureSnapshot(
            organization_id=org.id,
            sensor_id=sensor.id,
            asset_id=asset.id,
            os_platform="Windows",
            installed_software_json=json.dumps([
                {"name": "7-Zip 26.06 (x64)", "publisher": "Igor Pavlov", "version": "26.06"},
                {"name": "Redis 5.0.14.1", "publisher": "Redis", "version": "5.0.14.1"},
                {"name": "CapCut", "publisher": "Bytedance", "version": "9.4.0"},
            ]),
            listening_ports_json="[]",
            collected_at=datetime.utcnow(),
            is_demo=False,
        )
    )
    db_session.flush()

    monkeypatch.setattr(vuln_sources.CISAKEVAdapter, "fetch_catalog", lambda self, **kw: {"ok": True, "records": [], "not_modified": True})

    def fake_nvd(self, cpe_vendor, cpe_product, results_per_page=100, max_pages=3, timeout=20.0):
        if cpe_product == "7-zip":
            # Unaffected older CVE (< 18.00) must NOT match 26.06
            return {
                "ok": True,
                "records": [
                    {
                        "vuln_id": "CVE-2018-5996",
                        "cve_id": "CVE-2018-5996",
                        "title": "Old 7-Zip",
                        "description": "Old 7-Zip",
                        "cvss_score": 7.8,
                        "severity": "High",
                        "is_kev": False,
                        "affected_ranges": [{"match_type": "cpe", "vendor": "7-zip", "product": "7-zip", "versionEndExcluding": "18.00"}],
                        "fixed_versions": ["18.00"],
                        "advisory_urls": ["https://nvd.nist.gov/vuln/detail/CVE-2018-5996"],
                    }
                ],
                "total_results": 1,
                "pages_fetched": 1,
                "pagination_complete": True,
                "retries": 0,
                "error": None,
            }
        if cpe_product == "redis":
            return {
                "ok": False,
                "records": [],
                "total_results": 0,
                "pages_fetched": 0,
                "pagination_complete": False,
                "retries": 2,
                "error": "NVD rate limit reached (HTTP 429)",
            }
        return {"ok": True, "records": [], "total_results": 0, "pages_fetched": 1, "pagination_complete": True, "retries": 0, "error": None}

    monkeypatch.setattr(vuln_sources.NVDAdapter, "fetch_recent_cves_for_cpe", fake_nvd)

    online_run = run_vulnerability_scan(db_session, org=org, asset_id=asset.id, scan_mode="ONLINE_AND_CACHE", refresh_sources=True)
    assert online_run.status == "COMPLETED_WITH_LIMITATIONS"
    cov = json.loads(online_run.coverage_json)
    assert cov["total_installed_software"] == 3
    assert cov["mapped_items_count"] == 2
    assert cov["unmapped_items_count"] == 1
    assert cov["unmapped_items"][0]["product"] == "CapCut"
    assert cov["nvd_sync"]["targets_failed"] == 1
    assert len(cov["feed_errors"]) == 1
    assert db_session.query(VulnerabilityFinding).filter_by(organization_id=org.id).count() == 0

    offline_run = run_vulnerability_scan(db_session, org=org, asset_id=asset.id, scan_mode="OFFLINE_CACHE_ONLY", refresh_sources=False)
    assert offline_run.status == "COMPLETED_WITH_LIMITATIONS"
    assert offline_run.total_findings == online_run.total_findings == 0
