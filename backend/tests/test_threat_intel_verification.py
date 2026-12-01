from datetime import datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest

from backend.app.core.threat_intel.adapters import get_threat_provider_health
from backend.app.core.threat_intel.service import (
    PUBLIC_FEEDS,
    fetch_and_ingest_public_feed,
    lookup_ioc,
    match_event_against_threat_intel,
    upsert_threat_indicator,
)
from backend.app.models.auth import Organization
from backend.app.models.events import SecurityEvent, ThreatIndicator


def test_public_feeds_are_https_only():
    for key, meta in PUBLIC_FEEDS.items():
        assert meta["url"].startswith("https://"), f"Feed {key} must be HTTPS"


def test_keyed_providers_optional_without_paid_keys(db_session):
    providers = get_threat_provider_health(db_session)
    names = {p["provider_name"] for p in providers}
    assert {"AbuseIPDB", "GreyNoise", "AlienVault OTX", "Spamhaus"}.issubset(names)


@pytest.mark.asyncio
async def test_feed_urlhaus_410_handling_stale_cache_and_event_match(db_session, monkeypatch):
    org = Organization(name="TI Verify Org", slug="ti-verify-org")
    db_session.add(org)
    db_session.commit()

    class Fake410Client:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, headers=None):
            return SimpleNamespace(status_code=410, text="Gone")

    monkeypatch.setattr(httpx, "AsyncClient", Fake410Client)
    run = await fetch_and_ingest_public_feed(
        db_session,
        organization_id=org.id,
        is_demo=False,
        feed_key="urlhaus_recent",
    )
    assert run.status == "FAILED"
    assert "HTTP 410" in (run.error_message or "")

    # SHA-256 deduplication across repeated upserts
    i1, created1 = upsert_threat_indicator(
        db_session,
        organization_id=org.id,
        is_demo=False,
        raw_value="203.0.113.77",
        indicator_type="IPv4",
        threat_type="Botnet C2",
        source="abuse.ch Feodo Tracker",
        confidence=90,
        has_supporting_evidence=True,
    )
    i2, created2 = upsert_threat_indicator(
        db_session,
        organization_id=org.id,
        is_demo=False,
        raw_value="203.0.113.77",
        indicator_type="IPv4",
        threat_type="Botnet C2",
        source="abuse.ch Feodo Tracker",
        confidence=92,
        has_supporting_evidence=True,
    )
    assert created1 is True and created2 is False
    assert i1.id == i2.id
    assert i1.dedup_hash == i2.dedup_hash

    # Event matching while fresh
    ev = SecurityEvent(
        organization_id=org.id,
        event_type="outbound_c2",
        severity="High",
        title="Outbound C2 connection",
        description="Outbound C2 connection to 203.0.113.77",
        source_ip="203.0.113.77",
        destination_port=443,
        is_demo=False,
    )
    db_session.add(ev)
    db_session.flush()
    matches = match_event_against_threat_intel(db_session, ev)
    assert len(matches) == 1
    assert matches[0].reputation_tier == "CONFIRMED_THREAT"

    # Stale cache behaviour
    i2.expires_at = datetime.utcnow() - timedelta(hours=2)
    db_session.commit()
    stale_lookup = lookup_ioc(
        db_session,
        organization_id=org.id,
        is_demo=False,
        raw_value="203.0.113.77",
    )
    assert stale_lookup["is_stale"] is True
    assert stale_lookup["reputation_tier"] == "UNCERTAIN"
