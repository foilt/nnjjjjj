"""SourceWise verification backend (FastAPI). Serves the Android app and the Chrome extension."""
from __future__ import annotations

import logging
import time
from collections import defaultdict, deque

from fastapi import Depends, FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from .analyzer import Analyzer, RequestProblem
from .config import Settings, get_settings
from .gemini import GeminiProvider
from .llm import AIRateLimited, AIRefused, AITimeout, AIUnavailable, AnthropicProvider, FakeProvider, LLMRun
from .schemas import (AnalysisMode, AnalysisResult, AnalyzeRequest, ChatRequest, ChatResponse, HealthResponse,
                      UrlCheckRequest, UrlCheckResponse)
from .store import ConversationStore, UsageStore, token_fingerprint
from .urlcheck import check_urls

log = logging.getLogger("sourcewise")
MAX_BODY_BYTES = 10 * 1024 * 1024


def _err(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"code": code, "message": message})


class Caller:
    def __init__(self, token: str | None, ip: str, platform: str, client_version: str, is_admin: bool):
        self.token, self.ip, self.platform, self.client_version, self.is_admin = token, ip, platform, client_version, is_admin
        self.fingerprint = token_fingerprint(token)

    @property
    def key(self) -> str:
        return self.fingerprint if self.token else f"ip:{self.ip}"


def create_app(settings: Settings | None = None, provider=None) -> FastAPI:
    s = settings or get_settings()
    app = FastAPI(title="SourceWise API", version=__version__, docs_url="/docs", redoc_url=None)
    app.add_middleware(CORSMiddleware, allow_origin_regex=s.cors_origin_regex, allow_methods=["GET", "POST", "DELETE"],
                       allow_headers=["Authorization", "Content-Type", "X-SourceWise-Platform", "X-SourceWise-Client-Version"])

    if provider is None:
        if s.llm_provider == "fake":
            provider = FakeProvider()
        elif s.llm_provider == "gemini":
            try:
                provider = GeminiProvider(s)
            except AIUnavailable:
                provider = None
        else:
            try:
                provider = AnthropicProvider(s)
            except AIUnavailable:
                provider = None
    conversations = ConversationStore(s.conversation_ttl_s)
    usage = UsageStore(s.db_path)
    analyzer = Analyzer(s, provider, conversations) if provider else None
    windows: dict[str, deque] = defaultdict(deque)
    app.state.settings, app.state.usage, app.state.conversations = s, usage, conversations

    # ------------------------------------------------------------- errors
    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError):
        first = exc.errors()[0] if exc.errors() else {}
        where = ".".join(str(p) for p in first.get("loc", []) if p != "body")
        return _err(400, "invalid_request", f"Invalid request: {where} {first.get('msg', '')}".strip())

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException):
        if isinstance(exc.detail, dict):
            return _err(exc.status_code, exc.detail["code"], exc.detail["message"])
        return _err(exc.status_code, {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "error"),
                    str(exc.detail))

    @app.exception_handler(RequestProblem)
    async def _problem(_: Request, exc: RequestProblem):
        return _err(exc.status, exc.code, exc.message)

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception):
        log.exception("unhandled error")
        return _err(500, "internal_error", "SourceWise hit an unexpected error.")

    @app.middleware("http")
    async def _limits(request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_BODY_BYTES:
            return _err(413, "payload_too_large", "The request is too large. Crop the screenshot and try again.")
        started = time.monotonic()
        resp = await call_next(request)
        log.info("%s %s %s %dms", request.method, request.url.path, resp.status_code,
                 (time.monotonic() - started) * 1000)  # metadata only, never bodies
        return resp

    # ------------------------------------------------------------- auth
    def caller(request: Request, authorization: str | None = Header(default=None),
               x_sourcewise_platform: str | None = Header(default=None),
               x_sourcewise_client_version: str | None = Header(default=None)) -> Caller:
        token = None
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip() or None
        is_admin = bool(s.admin_token and token == s.admin_token)
        if s.tokens and not is_admin and token not in s.tokens:
            raise StarletteHTTPException(401, {"code": "unauthorized", "message": "Missing or invalid API token."})
        ip = request.headers.get("x-forwarded-for", "").split(",")[0].strip() or (request.client.host if request.client else "?")
        return Caller(token, ip, (x_sourcewise_platform or "unknown")[:20], (x_sourcewise_client_version or "")[:40], is_admin)

    def ai_gate(c: Caller = Depends(caller)) -> Caller:
        if analyzer is None:
            raise StarletteHTTPException(503, {"code": "ai_unavailable",
                                               "message": "The AI provider is not configured on this server."})
        now = time.time()
        w = windows[c.key]
        while w and w[0] < now - 60:
            w.popleft()
        if len(w) >= s.rate_limit_per_minute:
            raise StarletteHTTPException(429, {"code": "rate_limited", "message": "Too many requests. Wait a minute."})
        w.append(now)
        if s.daily_budget_usd > 0 and usage.spent_today() >= s.daily_budget_usd:
            raise StarletteHTTPException(429, {"code": "daily_budget_reached",
                                               "message": "SourceWise has reached today's usage limit. Try again tomorrow."})
        return c

    def record(c: Caller, endpoint: str, mode: str | None, run: LLMRun | None, status: str, latency_ms: int = 0):
        u = run.usage if run else None
        usage.record(endpoint=endpoint, platform=c.platform, client_version=c.client_version, mode=mode,
                     model=run.model if run else None, caller=c.fingerprint, status=status,
                     input_tokens=u.input_tokens if u else 0, output_tokens=u.output_tokens if u else 0,
                     cache_read_tokens=u.cache_read_tokens if u else 0, cache_write_tokens=u.cache_write_tokens if u else 0,
                     web_searches=u.web_searches if u else 0, web_fetches=u.web_fetches if u else 0,
                     cost_usd=round(u.cost_usd, 6) if u else 0.0, latency_ms=run.latency_ms if run else latency_ms)

    async def guarded(c: Caller, endpoint: str, mode: str | None, coro):
        started = time.monotonic()
        try:
            result, run = await coro
        except AIUnavailable as e:
            record(c, endpoint, mode, None, "ai_unavailable")
            log.warning("AI unavailable: %s", e)
            raise StarletteHTTPException(503, {"code": "ai_unavailable", "message": "The AI service is unavailable. Try again shortly."})
        except AIRateLimited:
            record(c, endpoint, mode, None, "ai_rate_limited")
            raise StarletteHTTPException(429, {"code": "rate_limited", "message": "The AI service is busy. Wait a moment and try again."})
        except AITimeout:
            record(c, endpoint, mode, None, "timeout", int((time.monotonic() - started) * 1000))
            raise StarletteHTTPException(504, {"code": "ai_timeout", "message": "The analysis took too long. Try again, or crop to the part you care about."})
        except AIRefused:
            record(c, endpoint, mode, None, "refused")
            raise StarletteHTTPException(422, {"code": "ai_declined", "message": "SourceWise couldn't analyse this content."})
        record(c, endpoint, mode, run, "ok")
        return result

    # ------------------------------------------------------------- routes
    @app.get("/v1/health", response_model=HealthResponse)
    async def health():
        intel = [n for n, k in (("google_safe_browsing", s.google_safe_browsing_api_key),
                                ("urlhaus", s.urlhaus_auth_key)) if k]
        return HealthResponse(status="ok" if analyzer else "degraded", version=__version__,
                              ai_provider=getattr(provider, "name", "none"), threat_intel=intel,
                              auth="token" if s.tokens else "open")

    @app.post("/v1/analyze", response_model=AnalysisResult, response_model_exclude_none=False)
    async def analyze(body: AnalyzeRequest, c: Caller = Depends(ai_gate)):
        return await guarded(c, "analyze", body.mode.value, analyzer.analyze(body))

    @app.post("/v1/chat", response_model=ChatResponse)
    async def chat(body: ChatRequest, c: Caller = Depends(ai_gate)):
        return await guarded(c, "chat", body.mode.value if body.mode else None, analyzer.chat(body))

    @app.delete("/v1/conversations/{conversation_id}")
    async def delete_conversation(conversation_id: str, c: Caller = Depends(caller)):
        return {"deleted": conversations.delete(conversation_id)}

    @app.post("/v1/urls/check", response_model=UrlCheckResponse)
    async def urls_check(body: UrlCheckRequest, c: Caller = Depends(caller)):
        urls = [u if u.lower().startswith(("http://", "https://")) else "https://" + u for u in body.urls]
        out = await check_urls(urls, s)
        return UrlCheckResponse(results=[r.summary() for r in out.reports], findings=out.findings(),
                                limitations=out.limitations)

    def fixed_mode(path: str, mode: AnalysisMode, endpoint: str):
        async def handler(request: Request, c: Caller = Depends(ai_gate)):
            try:
                raw = await request.json()
                raw = {**raw, "mode": mode.value} if isinstance(raw, dict) else raw
                body = AnalyzeRequest.model_validate(raw)
            except (ValueError, ValidationError):
                raise RequestProblem(400, "invalid_request", "Invalid request body.")
            return await guarded(c, endpoint, mode.value, analyzer.analyze(body))
        app.post(path, response_model=AnalysisResult, name=endpoint)(handler)

    fixed_mode("/v1/scam/investigate", AnalysisMode.scam_check, "scam_investigate")
    fixed_mode("/v1/sources/verify", AnalysisMode.verify_information, "sources_verify")
    fixed_mode("/v1/evidence/search", AnalysisMode.find_sources, "evidence_search")
    fixed_mode("/v1/images/understand", AnalysisMode.screen_analysis, "images_understand")

    @app.get("/v1/usage")
    async def usage_report(days: int = 30, c: Caller = Depends(caller)):
        days = max(1, min(days, 365))
        # Admins see everything; app tokens see only their own usage.
        return usage.report(days, None if (c.is_admin or not s.tokens) else c.fingerprint)

    return app


app = create_app()
