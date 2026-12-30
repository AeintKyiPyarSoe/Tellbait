"""
Unit tests for URL Heuristics, Homoglyphs, and Brand Verification Subsystems.
Verifies FR-URL-03, FR-URL-04, FR-BRD-04 and AC-URL-02, AC-BRD-01.
"""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from backend.services.url_analyzer import is_homoglyph_attack, is_ip_address, parse_url_components
from backend.services.brand_matcher import verify_brand_integrity
from backend.database.connection import SessionLocal, init_db
from backend.database.models import ThreatIntelCacheModel
from backend.database.seed import KNOWN_MALICIOUS_DOMAINS
from backend.main import app

def test_homoglyph_detection():
    # Cyrillic 'а' lookalike substitution in paypal
    spoofed_domain = "рaypal.com"  # starts with Cyrillic 'р'
    assert is_homoglyph_attack(spoofed_domain) is True
    # Punycode prefix
    punycode_domain = "xn--pypal-4ve.com"
    assert is_homoglyph_attack(punycode_domain) is True
    # Normal domain
    assert is_homoglyph_attack("paypal.com") is False

def test_ip_address_url():
    assert is_ip_address("192.168.1.100") is True
    assert is_ip_address("192.168.1.100:8080") is True
    assert is_ip_address("google.com") is False

def test_url_component_parsing():
    parsed = parse_url_components("https://secure.paypal.com.login-verify.xyz/auth")
    assert parsed["root_domain"] == "login-verify.xyz"
    assert parsed["public_suffix"] == "xyz"
    assert parsed["is_suspicious_tld"] is True
    assert parsed["subdomain_depth"] == 3

def test_brand_mismatch_detection():
    init_db()
    with SessionLocal() as db:
        cv_objects = [
            {"object_class": "brand_logo", "confidence": 0.95, "matched_brand": "PayPal", "box": {"xmin": 0.1, "ymin": 0.1, "xmax": 0.3, "ymax": 0.2}}
        ]
        analyzed_urls = [
            {"full_url": "https://paypal-update.xyz/login", "root_domain": "paypal-update.xyz", "netloc": "paypal-update.xyz"}
        ]
        result = verify_brand_integrity(cv_objects, analyzed_urls, "", db=db)
        
        assert result["has_brand"] is True
        assert result["brand_name"] == "PayPal"
        assert result["is_impersonation"] is True
        assert result["is_authentic_match"] is False

def test_builtin_malicious_domains_are_renewed_at_every_start():
    """The list used to be written on the first start only, so it stopped working 60 days later."""
    def scan():
        resp = TestClient(app).post("/api/v1/scan/text", json={"text": "https://kbank-verify-security.cc"})
        return resp.json()["detected_urls"][0]["threat_status"]

    init_db()
    assert scan() == "MALICIOUS"
    with SessionLocal() as db:
        db.query(ThreatIntelCacheModel).update({
            "expires_at": datetime.now(timezone.utc) - timedelta(days=1),
            "threat_provider": "PhishTank",
        })
        db.commit()
    assert scan() != "MALICIOUS"  # an expired entry is not used (FR-URL-08)

    init_db()  # the next start of the app, with the same database
    assert scan() == "MALICIOUS"
    with SessionLocal() as db:
        entries = db.query(ThreatIntelCacheModel).all()
        assert len(entries) == len(KNOWN_MALICIOUS_DOMAINS)
        assert {e.threat_provider for e in entries} == {"ScamLens demo list"}
