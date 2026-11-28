import httpx
import pytest
import respx

from app import urlcheck
from app.privacy import mask_sensitive
from app.schemas import FindingKind

from .conftest import make_settings


def test_extract_urls_skips_emails_and_finds_bare_domains():
    got = urlcheck.extract_urls("Go to amaz0n-deals.shop/sale or https://bit.ly/abc. Mail bob@gmail.com")
    assert got == ["http://amaz0n-deals.shop/sale", "https://bit.ly/abc"]


@pytest.mark.parametrize("url,needle", [
    ("http://paypa1-secure.top/login", "look-alike"),
    ("http://paypal.com.verify-acct.xyz/a", "subdomain"),
    ("https://bit.ly/x", "shortener"),
    ("http://203.0.113.9/login", "raw IP"),
    ("https://xn--pypal-4ve.com", "punycode"),
])
def test_heuristics_flag(url, needle):
    assert any(needle in s for s in urlcheck.heuristic_signs(url)), urlcheck.heuristic_signs(url)


@pytest.mark.parametrize("url", ["https://www.amazon.com/dp/1", "https://www.paypal.com", "https://startups.com",
                                 "https://bbc.co.uk/news", "https://s3.amazonaws.com/x", "https://www.ups.com/track"])
def test_heuristics_quiet_on_legit(url):
    assert urlcheck.heuristic_signs(url) == []


async def test_redirects_refuse_private_addresses():
    async with httpx.AsyncClient() as c:
        final, notes = await urlcheck.expand_redirects(c, "http://127.0.0.1:8080/admin")
    assert final == "http://127.0.0.1:8080/admin" and "private" in notes[0]


@respx.mock
async def test_full_check_with_threat_intel(monkeypatch):
    monkeypatch.setattr(urlcheck, "_public_only", lambda host: True)
    respx.get("https://bit.ly/abc").mock(return_value=httpx.Response(301, headers={"location": "https://paypa1-login.top/x"}))
    respx.get("https://paypa1-login.top/x").mock(return_value=httpx.Response(200, text="hi"))
    respx.get("https://rdap.org/domain/paypa1-login.top").mock(return_value=httpx.Response(
        200, json={"events": [{"eventAction": "registration", "eventDate": "2026-11-20T00:00:00Z"}]}))
    respx.post(url__startswith="https://safebrowsing.googleapis.com/").mock(return_value=httpx.Response(
        200, json={"matches": [{"threatType": "SOCIAL_ENGINEERING", "threat": {"url": "https://paypa1-login.top/x"}}]}))
    s = make_settings(SOURCEWISE_URL_FETCH=True, SOURCEWISE_RDAP=True, google_safe_browsing_api_key="k")
    out = await urlcheck.check_urls(["https://bit.ly/abc"], s)
    r = out.reports[0]
    assert r.final_url == "https://paypa1-login.top/x" and r.domain == "paypa1-login.top"
    assert r.domain_age_days is not None and r.domain_age_days < 90
    assert {"heuristics", "redirects", "domain_age", "google_safe_browsing"} <= set(r.checks_run)
    kinds = [f.kind for f in out.findings()]
    assert kinds[0] == FindingKind.confirmed_indicator and "phishing" in out.findings()[0].detail
    assert FindingKind.warning_sign in kinds
    assert not any("No threat-intelligence" in l for l in out.limitations)


@respx.mock
async def test_threat_intel_outage_is_a_limitation_not_a_verdict():
    respx.post(url__startswith="https://safebrowsing.googleapis.com/").mock(return_value=httpx.Response(500))
    s = make_settings(google_safe_browsing_api_key="k")
    out = await urlcheck.check_urls(["https://example.com"], s)
    assert not any(f.kind == FindingKind.confirmed_indicator for f in out.findings())
    assert any("could not be reached" in l for l in out.limitations)


def test_masking():
    text, n = mask_sensitive("Pay with 4111-1111-1111-1111 or order #12345678901234 (not a card). PIN: 1234. "
                             "SSN 123-45-6789, IBAN GB82 WEST 1234 5698 7654 32")
    assert "4111" not in text.replace("ending 1111", "") and "12345678901234" in text
    assert "1234." not in text and "123-45-6789" not in text and "GB82" not in text
    assert n == 4
