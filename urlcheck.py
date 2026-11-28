"""Link checks used by scam investigations.

Two strictly separated outputs:
  * warning_signs  - heuristics (lookalike domain, new domain, shortener, raw IP, ...). Never proof.
  * threat_matches - hits from an external threat-intelligence database (Google Safe Browsing,
                     abuse.ch URLhaus). Only these may become `confirmed_indicator` findings.

Redirect expansion fetches the link from the server, so it is guarded against SSRF: every hop's
host must resolve only to public IP addresses, and no response body is read.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import httpx
import tldextract

from .schemas import Finding, FindingKind, UrlCheckSummary

_extract = tldextract.TLDExtract(suffix_list_urls=())  # bundled public-suffix snapshot, no network

URL_RE = re.compile(
    r"""(?ix)
    \b(
      (?:https?://)[^\s<>"'()\[\]{}]+                          # explicit scheme
      |
      (?<![@\w.-])(?:www\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+    # bare domain ...
      (?:com|net|org|info|biz|io|co|shop|store|online|site|xyz|top|club|app|link|live|us|uk|de|ru|cn|in|me|ly|gl|gd|to|cc|vip|icu|buzz|ca|au)
      (?:/[^\s<>"'()\[\]{}]*)?                                  # ... with optional path
    )""",
)

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id", "lnkd.in", "bl.ink",
}
# TLDs that are disproportionately abused in phishing/fake-shop campaigns (heuristic only).
RISKY_TLDS = {"zip", "mov", "xyz", "top", "icu", "buzz", "click", "rest", "cam", "monster",
              "quest", "cfd", "sbs", "lol", "bond", "shop", "online", "site", "live", "vip"}
BRANDS = {
    "paypal", "amazon", "apple", "icloud", "microsoft", "outlook", "office365", "google", "gmail",
    "facebook", "instagram", "whatsapp", "netflix", "chase", "wellsfargo", "bankofamerica",
    "citibank", "hsbc", "barclays", "santander", "usps", "fedex", "dhl", "ups", "royalmail",
    "irs", "hmrc", "coinbase", "binance", "metamask", "steam", "walmart", "target", "ebay",
    "costco", "bestbuy", "venmo", "zelle", "cashapp", "docusign", "dropbox", "linkedin",
}
# Real domains that legitimately contain a brand word.
LEGIT_DOMAINS = {
    "amazonaws.com", "amazon.co.uk", "amazon.de", "amazon.ca", "amazon.in", "googleusercontent.com",
    "googleapis.com", "google.co.uk", "appleid.apple.com", "microsoftonline.com", "office.com",
    "paypal.me", "paypalobjects.com", "fbcdn.net", "whatsapp.net", "steampowered.com",
    "steamcommunity.com", "chase.com", "usps.com", "ups.com", "irs.gov", "hmrc.gov.uk",
}
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})


def _brand_hit(name: str, subdomain: str) -> tuple[str, str] | None:
    tokens = [t for t in re.split(r"[-.]", name) if t]
    plain = name.translate(_LEET).replace("-", "")
    plain_tokens = [t.translate(_LEET) for t in tokens]
    for brand in sorted(BRANDS, key=len, reverse=True):
        if name == brand:
            return None  # e.g. paypal.<other tld>: handled by registrar/age checks, not flagged here
        short = len(brand) <= 4  # "ups", "irs", "dhl": only match as a whole token
        if brand in tokens or (not short and brand in name):
            return brand, "contains"
        if plain == brand or brand in plain_tokens or (not short and brand in plain):
            return brand, "lookalike"
        if brand in subdomain.split(".") or (not short and brand in subdomain):
            return brand, "subdomain"
    return None


def extract_urls(*texts: str | None, limit: int = 5) -> list[str]:
    seen: list[str] = []
    for text in texts:
        if not text:
            continue
        for m in URL_RE.finditer(text):
            u = m.group(1).rstrip(".,;:!?)'\"")
            if "@" in u.split("/")[0] and not u.lower().startswith("http"):
                continue  # an e-mail address, not a link
            if not re.match(r"(?i)https?://", u):
                u = "http://" + u
            if u not in seen:
                seen.append(u)
            if len(seen) >= limit:
                return seen
    return seen


def registrable_domain(host: str) -> str | None:
    ex = _extract(host)
    if not ex.domain or not ex.suffix:
        return None
    return f"{ex.domain}.{ex.suffix}".lower()


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def heuristic_signs(url: str) -> list[str]:
    signs: list[str] = []
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if not host:
        return ["The link could not be parsed."]
    if _is_ip(host):
        signs.append("The link points to a raw IP address instead of a named website.")
    if "xn--" in host:
        signs.append("The domain uses punycode (internationalised characters), which can imitate a familiar name.")
    if "@" in (parts.netloc or ""):
        signs.append("The link contains '@', which can hide the real destination.")
    ex = _extract(host)
    reg = registrable_domain(host)
    if reg and reg in SHORTENERS:
        signs.append("The link uses a URL shortener, which hides the final destination.")
    if ex.suffix and ex.suffix.split(".")[-1] in RISKY_TLDS:
        signs.append(f"The '.{ex.suffix}' ending is common on short-lived scam sites (not proof on its own).")
    name = (ex.domain or "").lower()
    if reg not in LEGIT_DOMAINS:
        hit = _brand_hit(name, (ex.subdomain or "").lower())
        if hit:
            brand, where = hit
            if where == "subdomain":
                signs.append(f"'{brand}' appears only in the subdomain; the real site is '{reg}'.")
            elif where == "lookalike":
                signs.append(f"'{reg}' imitates the brand name '{brand}' with look-alike characters.")
            else:
                signs.append(f"'{reg}' contains the brand name '{brand}' but is not that brand's usual domain.")
    if host.count(".") >= 4:
        signs.append("The address has an unusually deep chain of subdomains.")
    if len(name) > 25 or name.count("-") >= 3:
        signs.append("The domain name is long or heavily hyphenated, a pattern common in throwaway sites.")
    return signs


# --------------------------------------------------------------------------- network checks

def _public_only(host: str) -> bool | None:
    """True if every address is public, False if any is private/reserved, None if it doesn't resolve."""
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return None
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global or ip.is_multicast:
            return False
    return True if infos else None


async def expand_redirects(client: httpx.AsyncClient, url: str, max_hops: int = 5) -> tuple[str, list[str]]:
    """Follow redirects hop by hop without reading bodies. Returns (final_url, notes)."""
    notes: list[str] = []
    current = url
    for _ in range(max_hops):
        host = urlsplit(current).hostname
        public = await asyncio.to_thread(_public_only, host) if host else None
        if public is None:
            notes.append("The site's address could not be found; it may be offline or taken down.")
            return current, notes
        if not public:
            notes.append("Stopped following the link: it points to a private network address.")
            return current, notes
        try:
            async with client.stream("GET", current, follow_redirects=False) as resp:
                if resp.is_redirect and "location" in resp.headers:
                    current = urljoin(current, resp.headers["location"])
                    continue
                return current, notes
        except httpx.ConnectError as e:
            if "CERTIFICATE" in str(e).upper() or "SSL" in str(e).upper():
                notes.append("The site's HTTPS certificate is not valid.")
            else:
                notes.append("The site could not be reached.")
            return current, notes
        except httpx.HTTPError:
            notes.append("The site could not be reached.")
            return current, notes
    notes.append("The link redirects many times, which is common in tracking and scam chains.")
    return current, notes


async def rdap_age_days(client: httpx.AsyncClient, domain: str) -> int | None:
    resp = await client.get(f"https://rdap.org/domain/{domain}", follow_redirects=True,
                            headers={"Accept": "application/rdap+json"})
    if resp.status_code != 200:
        return None
    for ev in resp.json().get("events", []):
        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
            created = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
            return max(0, (datetime.now(timezone.utc) - created).days)
    return None


async def safe_browsing(client: httpx.AsyncClient, key: str, urls: list[str]) -> dict[str, list[str]]:
    body = {
        "client": {"clientId": "sourcewise", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in urls],
        },
    }
    resp = await client.post(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}", json=body)
    resp.raise_for_status()
    hits: dict[str, list[str]] = {}
    for m in resp.json().get("matches", []):
        u = m.get("threat", {}).get("url")
        label = {"SOCIAL_ENGINEERING": "phishing / social engineering", "MALWARE": "malware",
                 "UNWANTED_SOFTWARE": "unwanted software",
                 "POTENTIALLY_HARMFUL_APPLICATION": "harmful app"}.get(m.get("threatType"), m.get("threatType"))
        hits.setdefault(u, []).append(f"Google Safe Browsing lists this link as {label}.")
    return hits


async def urlhaus(client: httpx.AsyncClient, key: str, url: str) -> list[str]:
    resp = await client.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}, headers={"Auth-Key": key})
    resp.raise_for_status()
    data = resp.json()
    if data.get("query_status") == "ok":
        threat = data.get("threat") or "malware distribution"
        return [f"abuse.ch URLhaus lists this link for {threat.replace('_', ' ')} (status: {data.get('url_status', 'unknown')})."]
    return []


@dataclass
class UrlReport:
    url: str
    final_url: str | None = None
    domain: str | None = None
    domain_age_days: int | None = None
    warning_signs: list[str] = field(default_factory=list)
    threat_matches: list[str] = field(default_factory=list)
    checks_run: list[str] = field(default_factory=list)

    def summary(self) -> UrlCheckSummary:
        return UrlCheckSummary(**self.__dict__)


@dataclass
class UrlCheckOutcome:
    reports: list[UrlReport]
    limitations: list[str]

    def findings(self) -> list[Finding]:
        out: list[Finding] = []
        for r in self.reports:
            label = r.domain or r.url
            for t in r.threat_matches:
                out.append(Finding(title=f"Known malicious link: {label}", detail=t,
                                   kind=FindingKind.confirmed_indicator, confidence=0.95))
            for w in r.warning_signs:
                out.append(Finding(title=f"Link warning sign: {label}", detail=w,
                                   kind=FindingKind.warning_sign, confidence=0.5))
        return out

    def as_prompt_json(self) -> list[dict]:
        return [r.summary().model_dump() for r in self.reports]


async def check_urls(urls: list[str], settings, client: httpx.AsyncClient | None = None) -> UrlCheckOutcome:
    limitations: list[str] = []
    if not urls:
        return UrlCheckOutcome([], [])
    own_client = client is None
    client = client or httpx.AsyncClient(timeout=settings.url_check_timeout_s,
                                         headers={"User-Agent": "SourceWise-LinkCheck/1.0"})
    reports = [UrlReport(url=u) for u in urls]
    try:
        async def one(r: UrlReport):
            r.warning_signs.extend(heuristic_signs(r.url))
            r.checks_run.append("heuristics")
            if settings.url_fetch_enabled:
                try:
                    r.final_url, notes = await expand_redirects(client, r.url)
                    r.warning_signs.extend(notes)
                    r.checks_run.append("redirects")
                    if r.final_url != r.url:
                        r.warning_signs.extend(s for s in heuristic_signs(r.final_url) if s not in r.warning_signs)
                except Exception:
                    pass
            host = urlsplit(r.final_url or r.url).hostname or ""
            r.domain = registrable_domain(host) if host and not _is_ip(host) else host or None
            if settings.rdap_enabled and r.domain and not _is_ip(host):
                try:
                    r.domain_age_days = await rdap_age_days(client, r.domain)
                    r.checks_run.append("domain_age")
                    if r.domain_age_days is not None and r.domain_age_days < 90:
                        r.warning_signs.append(
                            f"The domain {r.domain} was registered only {r.domain_age_days} days ago.")
                except Exception:
                    pass

        await asyncio.wait_for(asyncio.gather(*(one(r) for r in reports)), timeout=settings.url_check_timeout_s + 2)

        targets = {r.url: r for r in reports}
        for r in reports:
            if r.final_url and r.final_url != r.url:
                targets[r.final_url] = r
        intel_ran = False
        if settings.google_safe_browsing_api_key:
            try:
                hits = await safe_browsing(client, settings.google_safe_browsing_api_key, list(targets))
                intel_ran = True
                for u, msgs in hits.items():
                    if u in targets:
                        targets[u].threat_matches.extend(msgs)
                for r in reports:
                    r.checks_run.append("google_safe_browsing")
            except Exception:
                limitations.append("Google Safe Browsing could not be reached for this check.")
        if settings.urlhaus_auth_key:
            for u, r in targets.items():
                try:
                    r.threat_matches.extend(await urlhaus(client, settings.urlhaus_auth_key, u))
                    intel_ran = True
                    if "urlhaus" not in r.checks_run:
                        r.checks_run.append("urlhaus")
                except Exception:
                    limitations.append("abuse.ch URLhaus could not be reached for this check.")
                    break
        if not intel_ran:
            limitations.append("No threat-intelligence database was checked, so no link could be confirmed "
                               "as malicious; link findings are warning signs only.")
    except asyncio.TimeoutError:
        limitations.append("Some link checks timed out.")
    finally:
        if own_client:
            await client.aclose()
    return UrlCheckOutcome(reports, sorted(set(limitations), key=limitations.index))
