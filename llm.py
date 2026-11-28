"""AI provider layer. One real provider (Claude via the Anthropic SDK) and a fake for tests.

Each call is a short tool loop: Claude may run server-side web searches (executed by Anthropic,
results come back with real URLs) and must finish by calling `submit_investigation`, whose strict
JSON schema matches the app's AnalysisResult. Every URL Claude cites is later checked against the
search results actually retrieved (see analyzer.py), so citations cannot be invented.
"""
from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

import anthropic

# List prices, USD per million tokens (input, output, cache read, cache write 5 min).
PRICES = {
    "claude-opus-5-5": (4.0, 20.0, 0.20, 5.0),
    "claude-opus-5": (5.0, 25.0, 0.50, 6.25),
    "claude-opus-4-8": (5.0, 25.0, 0.50, 6.25),
    "claude-sonnet-5-5": (2.0, 10.0, 0.10, 2.5),
    "claude-sonnet-5": (2.0, 10.0, 0.20, 2.5),
    "claude-haiku-5-5": (0.10, 0.50, 0.01, 0.125),
}
WEB_SEARCH_USD = 10.0 / 1000


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    web_searches: int = 0
    web_fetches: int = 0
    cost_usd: float = 0.0

    def add_response(self, model: str, u: Any) -> None:
        if u is None:
            return
        i, o = getattr(u, "input_tokens", 0) or 0, getattr(u, "output_tokens", 0) or 0
        cr = getattr(u, "cache_read_input_tokens", 0) or 0
        cw = getattr(u, "cache_creation_input_tokens", 0) or 0
        stu = getattr(u, "server_tool_use", None)
        ws = (getattr(stu, "web_search_requests", 0) or 0) if stu else 0
        wf = (getattr(stu, "web_fetch_requests", 0) or 0) if stu else 0
        p = PRICES.get(model) or next((v for k, v in PRICES.items() if model.startswith(k)), PRICES["claude-opus-5-5"])
        self.input_tokens += i + cr + cw
        self.output_tokens += o
        self.cache_read_tokens += cr
        self.cache_write_tokens += cw
        self.web_searches += ws
        self.web_fetches += wf
        self.cost_usd += (i * p[0] + o * p[1] + cr * p[2] + cw * p[3]) / 1e6 + ws * WEB_SEARCH_USD


@dataclass
class SearchHit:
    url: str
    title: str
    page_age: str | None = None


@dataclass
class Citation:
    url: str
    title: str
    cited_text: str


@dataclass
class LLMRun:
    tool_input: dict | None
    text: str
    search_hits: list[SearchHit] = field(default_factory=list)
    fetched_urls: list[str] = field(default_factory=list)
    citations: list[Citation] = field(default_factory=list)
    usage: Usage = field(default_factory=Usage)
    model: str = ""
    latency_ms: int = 0
    is_demo: bool = False


class AIUnavailable(Exception):
    """No usable AI provider (missing key, auth failure, outage)."""


class AIRateLimited(Exception):
    pass


class AITimeout(Exception):
    pass


class AIRefused(Exception):
    pass


class Provider(Protocol):
    name: str

    async def run(self, *, system: str, messages: list[dict], submit_tool: dict | None,
                  max_searches: int, allow_fetch: bool, effort: str, timeout_s: float) -> LLMRun: ...


def _collect(block: Any, run: LLMRun) -> None:
    t = getattr(block, "type", None)
    if t == "web_search_tool_result":
        content = getattr(block, "content", None)
        if isinstance(content, list):  # an error result is a single object, not a list
            for r in content:
                url = getattr(r, "url", None)
                if url:
                    run.search_hits.append(SearchHit(url=url, title=getattr(r, "title", "") or url,
                                                     page_age=getattr(r, "page_age", None)))
    elif t == "web_fetch_tool_result":
        content = getattr(block, "content", None)
        url = getattr(content, "url", None)
        if url:
            run.fetched_urls.append(url)
    elif t == "text":
        run.text += getattr(block, "text", "") or ""
        for c in getattr(block, "citations", None) or []:
            url = getattr(c, "url", None)
            if url:
                run.citations.append(Citation(url=url, title=getattr(c, "title", "") or url,
                                              cited_text=getattr(c, "cited_text", "") or ""))


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, settings, client: Any | None = None):
        if client is None and not settings.anthropic_api_key:
            raise AIUnavailable("ANTHROPIC_API_KEY is not set")
        self.s = settings
        self.client = client or anthropic.AsyncAnthropic(
            api_key=settings.anthropic_api_key, timeout=settings.llm_timeout_s, max_retries=1)

    def _tools(self, submit_tool: dict | None, max_searches: int, allow_fetch: bool) -> list[dict]:
        tools: list[dict] = []
        if max_searches > 0:
            tools.append({"type": self.s.web_search_tool, "name": "web_search", "max_uses": max_searches})
        if allow_fetch:
            tools.append({"type": self.s.web_fetch_tool, "name": "web_fetch", "max_uses": 2,
                          "max_content_tokens": 8000})
        if submit_tool:
            tools.append(submit_tool)
        return tools

    async def _create(self, **kw):
        if self.s.fallbacks:
            fb: Any = self.s.fallbacks if self.s.fallbacks == "default" else [{"model": self.s.fallbacks}]
            return await self.client.beta.messages.create(
                betas=["server-side-fallback-2026-07-01"], fallbacks=fb, **kw)
        return await self.client.beta.messages.create(**kw)

    async def run(self, *, system, messages, submit_tool, max_searches, allow_fetch, effort, timeout_s) -> LLMRun:
        run = LLMRun(tool_input=None, text="")
        started = time.monotonic()
        msgs = list(messages)
        tools = self._tools(submit_tool, max_searches, allow_fetch)
        nudged = False
        try:
            async with asyncio.timeout(timeout_s):
                for _ in range(6):
                    kw: dict[str, Any] = dict(
                        model=self.s.model, max_tokens=self.s.max_output_tokens,
                        system=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
                        messages=msgs, output_config={"effort": effort},
                    )
                    if tools:
                        kw["tools"] = tools
                    resp = await self._create(**kw)
                    run.model = getattr(resp, "model", self.s.model) or self.s.model
                    run.usage.add_response(run.model, getattr(resp, "usage", None))
                    for b in resp.content:
                        _collect(b, run)
                        if getattr(b, "type", None) == "tool_use" and submit_tool and b.name == submit_tool["name"]:
                            run.tool_input = b.input if isinstance(b.input, dict) else json.loads(b.input)
                    if run.tool_input is not None:
                        break
                    if resp.stop_reason == "refusal":
                        raise AIRefused("The AI model declined this request.")
                    if resp.stop_reason == "pause_turn":
                        msgs.append({"role": "assistant", "content": resp.content})
                        continue
                    if submit_tool and not nudged:
                        # Forced tool_choice is not available on this model, so ask once more.
                        nudged = True
                        msgs.append({"role": "assistant", "content": resp.content})
                        msgs.append({"role": "user", "content": "Now call submit_investigation with your result."})
                        continue
                    break
        except TimeoutError as e:
            raise AITimeout("The AI analysis took too long.") from e
        except anthropic.RateLimitError as e:
            raise AIRateLimited(str(e)) from e
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as e:
            raise AIUnavailable("The AI provider rejected the server's API key.") from e
        except anthropic.APITimeoutError as e:
            raise AITimeout("The AI analysis took too long.") from e
        except (anthropic.APIConnectionError, anthropic.InternalServerError) as e:
            raise AIUnavailable("The AI provider could not be reached.") from e
        run.latency_ms = int((time.monotonic() - started) * 1000)
        return run


class FakeProvider:
    """Deterministic stand-in used by tests and local end-to-end runs without an API key.

    Results are labelled is_demo=true so a client can never mistake them for a real analysis.
    `script` lets tests supply exact outputs.
    """
    name = "fake"

    def __init__(self, script: list[LLMRun] | None = None):
        self.script = list(script or [])
        self.calls: list[dict] = []

    async def run(self, **kw) -> LLMRun:
        self.calls.append(kw)
        if self.script:
            return self.script.pop(0)
        if kw.get("submit_tool"):
            return LLMRun(
                tool_input={
                    "summary": "DEMO backend: fake AI provider, no real analysis was done.",
                    "risk_level": "unknown",
                    "findings": [{"title": "Fake provider", "detail": "Set ANTHROPIC_API_KEY for real analysis.",
                                  "kind": "info", "confidence": 1.0}],
                    "evidence": {"level": "none", "rationale": "No evidence was retrieved."},
                    "explanation": "The server is running with SOURCEWISE_LLM_PROVIDER=fake.",
                    "limitations": ["Fake provider: results are placeholders."],
                    "sources": [], "next_steps": ["Configure a real AI provider."],
                },
                text="", is_demo=True, model="fake",
            )
        return LLMRun(tool_input=None, text="DEMO backend reply: the fake AI provider is active.",
                      is_demo=True, model="fake")
