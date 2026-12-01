"""Standalone smoke-test script for a deployed Sentinel SOC Public Demo."""
import sys
import httpx


def run_smoke_test(base_url: str) -> int:
    base = base_url.rstrip("/")
    checks = [
        ("GET", f"{base}/health", 200),
        ("GET", f"{base}/api/v1/public-demo/status", 200),
        ("GET", f"{base}/api/v1/public-demo/overview", 200),
        ("GET", f"{base}/api/v1/public-demo/assets", 200),
        ("POST", f"{base}/api/v1/public-demo/assets", 405),
        ("GET", f"{base}/api/v1/assets", 401),
        ("POST", f"{base}/api/v1/network/scans", 401),
        ("POST", f"{base}/api/v1/sensors/enroll", 401),
        ("POST", f"{base}/api/v1/aws/accounts", 401),
    ]
    failed = 0
    for method, url, expected in checks:
        try:
            r = httpx.request(method, url, timeout=15.0)
            ok = r.status_code == expected
            print(f"[{'PASS' if ok else 'FAIL'}] {method} {url} -> {r.status_code} (expected {expected})")
            if not ok:
                failed += 1
        except Exception as exc:
            print(f"[FAIL] {method} {url} -> {type(exc).__name__}: {exc}")
            failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"
    raise SystemExit(run_smoke_test(target))
