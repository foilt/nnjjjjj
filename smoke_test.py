"""Live check of a running backend with the controlled examples from the product spec.

    SW_BASE_URL=https://your-host SW_TOKEN=... python scripts/smoke_test.py

Spends real API money (roughly $0.02-0.10 per case). Prints one line per case and exits non-zero
if any expectation fails. Screenshot-only cases (AI image with known origin, protected app) are
covered on the device: the app blocks protected windows before anything reaches the server.
"""
import json
import os
import sys
import time
import uuid

import httpx

BASE = os.environ.get("SW_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
TOKEN = os.environ.get("SW_TOKEN")

CASES = [
    ("suspicious store", "scam_check",
     "LUXE OUTLET - Closing down! Nike Air Max 95% OFF only $9.99 today. Pay by Zelle or gift card for extra 10% off. "
     "Shop now: nike-outlet-clearance.shop", {"risk": {"elevated", "high"}}),
    ("legitimate retailer", "scam_check",
     "Target Weekly Ad: Save 20% on select kitchen appliances through Saturday. Free shipping on orders $35+. target.com",
     {"risk": {"low", "unknown"}}),
    ("phishing email", "scam_check",
     "From: PayPal Service <secure@paypa1-support.com>\nSubject: Account suspended\nWe detected unusual activity. "
     "Verify your identity within 24 hours or your account will be permanently closed: http://paypal.com.account-verify.xyz/login",
     {"risk": {"elevated", "high"}}),
    ("legitimate bank notification", "scam_check",
     "Chase: Your statement for account ending 1234 is ready. Sign in at chase.com or the Chase app to view it. "
     "We'll never ask for your password by text.", {"risk": {"low", "unknown"}}),
    ("misleading social claim", "verify_information",
     "BREAKING: Scientists confirm drinking 8 glasses of coffee a day reverses heart disease, says new Harvard study!!",
     {"sources_min": 1, "evidence_not": {"strong"}}),
    ("academic claim", "verify_information",
     "The 2015 Paris Agreement aims to limit global warming to well below 2 degrees Celsius above pre-industrial levels.",
     {"sources_min": 1}),
    ("find original source", "find_sources",
     "'Be the change you wish to see in the world' - Mahatma Gandhi", {"sources_min": 1}),
    ("AI content question", "ai_content",
     "Viral photo: the Pope wearing a white puffer jacket, shared widely in March 2023.", {"sources_min": 1}),
]


def main() -> int:
    headers = {"X-SourceWise-Platform": "smoke-test"}
    if TOKEN:
        headers["Authorization"] = f"Bearer {TOKEN}"
    c = httpx.Client(base_url=BASE, headers=headers, timeout=60)
    print("health:", c.get("/v1/health").json())
    failures = 0
    total_cost = 0.0
    for name, mode, text, exp in CASES:
        t = time.time()
        r = c.post("/v1/analyze", json={"request_id": str(uuid.uuid4()), "mode": mode, "client_version": "smoke",
                                        "user_text": text, "conversation_id": str(uuid.uuid4())})
        dt = time.time() - t
        if r.status_code != 200:
            print(f"FAIL {name}: HTTP {r.status_code} {r.text[:200]}")
            failures += 1
            continue
        j = r.json()
        total_cost += (j.get("usage") or {}).get("cost_usd") or 0
        problems = []
        if "risk" in exp and j["risk_level"] not in exp["risk"]:
            problems.append(f"risk {j['risk_level']} not in {sorted(exp['risk'])}")
        if len(j["sources"]) < exp.get("sources_min", 0):
            problems.append("no sources")
        if j["evidence"]["level"] in exp.get("evidence_not", set()):
            problems.append(f"evidence {j['evidence']['level']}")
        if dt > 45:
            problems.append(f"slow {dt:.0f}s (app timeout is 45s)")
        kinds = {}
        for f in j["findings"]:
            kinds[f["kind"]] = kinds.get(f["kind"], 0) + 1
        status = "ok  " if not problems else "FAIL"
        failures += bool(problems)
        print(f"{status} {name:28} risk={j['risk_level']:8} evidence={j['evidence']['level']:8} "
              f"sources={len(j['sources'])} findings={json.dumps(kinds)} {dt:4.1f}s ${j['usage']['cost_usd']:.4f} "
              + ("; ".join(problems)))
        for s in j["sources"][:3]:
            print(f"       - [{s['kind']}] {s['url']}")
    print(f"total cost ${total_cost:.4f}; {failures} failing case(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
