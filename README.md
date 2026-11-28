# SourceWise API (verification backend)

The shared backend for the SourceWise Android app and the Chrome extension. It implements the
contract in the Android `TECH_SPEC.md` §4 exactly (`/v1/health`, `/v1/analyze`, `/v1/chat`) plus
the planned endpoints, using Claude (with Anthropic-hosted web search) or Google Gemini (with Grounding with Google
Search) for reasoning and real evidence retrieval.

**AI provider:** `SOURCEWISE_LLM_PROVIDER=gemini` + `GEMINI_API_KEY` (free key from aistudio.google.com;
`gemini-2.5-flash` includes free Google Search grounding, up to 500 grounded requests/day), or
`anthropic` + `ANTHROPIC_API_KEY`. The source and confirmed-indicator guarantees are identical for both.

## What it does

| Endpoint | Purpose |
|---|---|
| `GET /v1/health` | Status, version, AI provider, which threat-intel feeds are on, auth mode |
| `POST /v1/analyze` | Screenshot / text / link analysis for all six modes (`screen_analysis`, `scam_check`, `verify_information`, `find_sources`, `summarize`, `ai_content`) |
| `POST /v1/chat` | Follow-up questions grounded on the earlier analysis (same `conversation_id`), with web search |
| `DELETE /v1/conversations/{id}` | User-controlled deletion of the server-side conversation context |
| `POST /v1/urls/check` | Link checks only, no AI (`{"urls": [...]}`) |
| `POST /v1/scam/investigate`, `/v1/sources/verify`, `/v1/evidence/search`, `/v1/images/understand` | Same body as `/v1/analyze` with the mode fixed (scam_check, verify_information, find_sources, screen_analysis) |
| `GET /v1/usage?days=30` | Requests, tokens, web searches and cost by day, platform, mode and endpoint |

Interactive docs: `/docs`.

### How an analysis runs

1. Validate the request (image type, size, base64) and **mask credentials and financial data** in
   the OCR text and user text (Luhn-valid card numbers, IBANs, SSNs, passwords, PINs, one-time codes).
2. **Link checks** for every link in the request or on screen (up to 5):
   heuristics (look-alike brand domains, brand-in-subdomain, punycode, raw IPs, shorteners, risky TLDs),
   redirect expansion (SSRF-guarded: public IPs only, no bodies read), domain age via RDAP,
   and **Google Safe Browsing** / **abuse.ch URLhaus** when keys are configured.
3. **Claude** (`claude-opus-5-5`, adaptive thinking, effort per mode) sees the image, the masked text and
   the link-check results, runs up to 2–4 **web searches** (executed by Anthropic, real URLs), and returns
   the result through a strict JSON tool schema that mirrors `AnalysisResult`.
4. **Server-side guarantees** applied to whatever the model returns:
   - `confirmed_indicator` findings come **only** from threat-intel hits. A model "confirmation" is downgraded to `warning_sign`.
   - Every source URL must match a page the search/fetch tools actually returned (or the user's own URL). Others are dropped and the removal is disclosed in `limitations`.
   - Evidence is capped at `weak` when no verifiable source can be shown.
   - A confirmed threat-intel hit sets `risk_level` to `high`.
   - Every result carries limitations, including that the screenshot was discarded.
5. Usage (tokens, searches, cost, latency; never content) is written to SQLite.

### Privacy

- Screenshots are processed in memory and never stored or logged. Request bodies are never logged.
- The server keeps only the masked text and the returned result per conversation, in memory, for
  2 hours (`SOURCEWISE_CONVERSATION_TTL_S`), deletable with `DELETE /v1/conversations/{id}`.
- Content goes to Anthropic for analysis (the app's disclosure card says this before capture).

## Run locally

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env            # put ANTHROPIC_API_KEY in it
uvicorn app.main:app --reload   # http://127.0.0.1:8000/docs
pytest                          # 48 tests, no network or key needed
```

Without a key, set `SOURCEWISE_LLM_PROVIDER=fake` to get placeholder answers (labelled `is_demo: true`).

Point the **Android emulator** at `http://10.0.2.2:8000` (allowed by the app for development).
A real phone needs an HTTPS host (below).

## Deploy

Any Docker host works (`Dockerfile`, listens on `$PORT`).

- **Render** (recommended): push this folder to a GitHub repo, then *New → Blueprint* and pick the repo.
  `render.yaml` creates the service with a disk for the usage DB, generates `SOURCEWISE_API_TOKENS`
  and `SOURCEWISE_ADMIN_TOKEN`, and asks you for `ANTHROPIC_API_KEY` (plus the optional threat-intel keys).
- **Fly.io**: `fly launch --copy-config --no-deploy`, `fly volumes create sourcewise_data --size 1`,
  `fly secrets set ANTHROPIC_API_KEY=... SOURCEWISE_API_TOKENS=...`, `fly deploy`.
- **Railway**: new project from the repo (it detects the Dockerfile), add the same variables, add a volume at `/srv/data`.

Run one instance: rate limits and conversation context are in-process.

### Connect the app

In SourceWise on the phone: Settings → Backend URL = `https://<your-host>`, API token = one value
from `SOURCEWISE_API_TOKENS`, turn **Demo mode off**. The status pill stops showing DEMO.

Chrome extension: same URL and token, header `X-SourceWise-Platform: chrome`. CORS allows
`chrome-extension://<id>` by default (`SOURCEWISE_CORS_ORIGIN_REGEX`).

### Live check

```bash
SW_BASE_URL=https://<your-host> SW_TOKEN=<token> python scripts/smoke_test.py
```

Runs the spec's controlled examples (suspicious store, legitimate retailer, phishing e-mail, real bank
notice, misleading claim, academic claim, original-source trace, AI-image question) and checks
risk levels, sources and latency against the app's 45 s timeout.

## Configuration

See `.env.example`. Key settings: `ANTHROPIC_API_KEY` (required), `SOURCEWISE_API_TOKENS`,
`SOURCEWISE_ADMIN_TOKEN`, `GOOGLE_SAFE_BROWSING_API_KEY`, `URLHAUS_AUTH_KEY`,
`SOURCEWISE_DAILY_BUDGET_USD` (hard daily spend cap, returns 429 `daily_budget_reached`),
`SOURCEWISE_RATE_LIMIT_PER_MINUTE`, `SOURCEWISE_MODEL`, `SOURCEWISE_LLM_TIMEOUT_S`.

## Costs

Claude Opus 5.5 list price is $4 / $20 per million input/output tokens, and web search is $10 per
1,000 searches. A screenshot scam check is typically a few thousand tokens plus 1–3 searches,
roughly $0.02–0.08. `/v1/usage` shows actual spend; the default Render config caps it at $10/day.

## Errors

Every 4xx/5xx is `{"code": "...", "message": "..."}`: `invalid_request`, `empty_request`,
`invalid_image` (400), `unauthorized` (401), `image_too_large` / `payload_too_large` (413),
`unsupported_image` (415), `ai_declined` (422), `rate_limited` / `daily_budget_reached` (429),
`internal_error` (500), `ai_unavailable` (503), `ai_timeout` (504).

## Layout

```
app/main.py        routes, auth, rate limit, budget, error envelope
app/analyzer.py    shared business logic and result guarantees
app/gemini.py      Gemini provider: Google Search grounding, JSON result, resolved source links
app/llm.py         Claude tool loop (web search + strict result tool), usage/cost, fake provider
app/prompts.py     system prompts, per-mode instructions and search budgets, result schema
app/urlcheck.py    link heuristics, redirects, RDAP, Safe Browsing, URLhaus
app/privacy.py     masking of card numbers, codes, passwords
app/store.py       conversation context (memory) and usage (SQLite)
scripts/           e2e server for client tests, live smoke test
tests/             48 tests
```
