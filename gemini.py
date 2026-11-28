"""Google Gemini provider (REST, no extra dependency), with Grounding with Google Search.

Same contract as AnthropicProvider.run(). Differences handled here:
  * Gemini cannot combine Google Search with a strict output schema in every model, so the
    model writes the result as JSON text; if that JSON does not parse, a second, tool-free call
    with responseMimeType=application/json converts it.
  * Sources come from groundingMetadata (the pages Google Search actually returned). Their
    redirect links are resolved to the real page URLs, so the user can open the original site.
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Any

import httpx

from .llm import AIRateLimited, AIRefused, AITimeout, AIUnavailable, Citation, LLMRun, SearchHit, Usage

API = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
# Paid-tier list prices, USD per million tokens (input, output incl. thinking). Free tier records $0.
PRICES = {"gemini-2.5-flash-lite": (0.10, 0.40), "gemini-2.5-flash": (0.30, 2.50), "gemini-2.5-pro": (1.25, 10.0),
          "gemini-3.5-flash": (0.30, 2.50), "gemini-3.1-flash-lite": (0.10, 0.40)}
REDIRECT_HOST = "vertexaisearch.cloud.google.com"
THINKING = {"low": 0, "medium": 2048, "high": 8192}

JSON_NOTE = """

Output format for this deployment: your search tool is Google Search. Instead of calling \
submit_investigation, reply with ONLY one JSON object (no markdown fences, no prose) that matches \
this JSON Schema:
{schema}
For "sources", list the pages you found through Google Search that support your findings. Use \
their exact URLs; if you don't know a page's exact URL, leave it out (the server attaches the \
search results it retrieved)."""


def _parts(content: Any) -> list[dict]:
    if isinstance(content, str):
        return [{"text": content}]
    out = []
    for b in content:
        if b.get("type") == "image":
            out.append({"inline_data": {"mime_type": b["source"]["media_type"], "data": b["source"]["data"]}})
        elif b.get("type") == "text":
            out.append({"text": b["text"]})
    return out


def parse_json_object(text: str) -> dict | None:
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip())
    start, end = t.find("{"), t.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        v = json.loads(t[start:end + 1])
        return v if isinstance(v, dict) else None
    except json.JSONDecodeError:
        return None


class GeminiProvider:
    name = "gemini"

    def __init__(self, settings, http: httpx.AsyncClient | None = None):
        if http is None and not settings.gemini_api_key:
            raise AIUnavailable("GEMINI_API_KEY is not set")
        self.s = settings
        self.http = http or httpx.AsyncClient(timeout=settings.llm_timeout_s)

    def _price(self) -> tuple[float, float]:
        if self.s.gemini_free_tier:
            return (0.0, 0.0)
        m = self.s.gemini_model
        return PRICES.get(m) or next((v for k, v in PRICES.items() if m.startswith(k)), PRICES["gemini-2.5-flash"])

    def _budget(self, effort: str) -> int:
        b = THINKING.get(effort, 1024)
        return max(b, 128) if "pro" in self.s.gemini_model else b  # Pro models can't turn thinking off

    async def _call(self, body: dict, usage: Usage) -> dict:
        try:
            r = await self.http.post(API.format(model=self.s.gemini_model), json=body,
                                     headers={"x-goog-api-key": self.s.gemini_api_key or ""})
        except httpx.TimeoutException as e:
            raise AITimeout("The AI analysis took too long.") from e
        except httpx.HTTPError as e:
            raise AIUnavailable("The AI provider could not be reached.") from e
        if r.status_code == 429:
            raise AIRateLimited("Gemini quota exceeded")
        if r.status_code in (401, 403) or (r.status_code == 400 and "API_KEY" in r.text):
            raise AIUnavailable("Gemini rejected the server's API key.")
        if r.status_code >= 400:
            raise AIUnavailable(f"Gemini error {r.status_code}")
        data = r.json()
        um = data.get("usageMetadata") or {}
        i = um.get("promptTokenCount", 0) or 0
        o = (um.get("candidatesTokenCount", 0) or 0) + (um.get("thoughtsTokenCount", 0) or 0)
        pi, po = self._price()
        usage.input_tokens += i
        usage.output_tokens += o
        usage.cost_usd += (i * pi + o * po) / 1e6
        fb = data.get("promptFeedback") or {}
        if fb.get("blockReason"):
            raise AIRefused("Gemini declined this request.")
        return data

    async def _resolve(self, uri: str) -> str:
        if REDIRECT_HOST not in uri:
            return uri
        try:
            r = await self.http.get(uri, follow_redirects=False, timeout=4)
            loc = r.headers.get("location")
            return loc if loc and loc.startswith("http") else uri
        except httpx.HTTPError:
            return uri

    async def run(self, *, system, messages, submit_tool, max_searches, allow_fetch, effort, timeout_s) -> LLMRun:
        run = LLMRun(tool_input=None, text="", model=self.s.gemini_model)
        started = time.monotonic()
        sys_text = system
        if submit_tool:
            sys_text += JSON_NOTE.format(schema=json.dumps(submit_tool["input_schema"], separators=(",", ":")))
        contents = [{"role": "model" if m["role"] == "assistant" else "user", "parts": _parts(m["content"])}
                    for m in messages]
        body: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": sys_text}]},
            "contents": contents,
            "generationConfig": {"maxOutputTokens": self.s.max_output_tokens,
                                 "thinkingConfig": {"thinkingBudget": self._budget(effort)}},
        }
        if max_searches > 0:
            body["tools"] = [{"google_search": {}}]
        try:
            async with asyncio.timeout(timeout_s):
                data = await self._call(body, run.usage)
                cand = (data.get("candidates") or [{}])[0]
                if cand.get("finishReason") in ("SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII"):
                    raise AIRefused("Gemini declined this request.")
                run.text = "".join(p.get("text", "") for p in (cand.get("content") or {}).get("parts", [])
                                   if not p.get("thought"))
                gm = cand.get("groundingMetadata") or {}
                run.usage.web_searches += len(gm.get("webSearchQueries") or [])
                chunks = [c.get("web") or {} for c in gm.get("groundingChunks") or []]
                resolved = await asyncio.gather(*(self._resolve(c.get("uri", "")) for c in chunks))
                snippets: dict[int, str] = {}
                for sup in gm.get("groundingSupports") or []:
                    seg = (sup.get("segment") or {}).get("text", "")
                    for idx in sup.get("groundingChunkIndices") or []:
                        snippets.setdefault(idx, seg)
                for idx, (c, url) in enumerate(zip(chunks, resolved)):
                    if not url.startswith("http"):
                        continue
                    title = c.get("title") or url
                    run.search_hits.append(SearchHit(url=url, title=title))
                    if REDIRECT_HOST not in url:
                        run.citations.append(Citation(url=url, title=title, cited_text=snippets.get(idx, "")))

                if submit_tool:
                    run.tool_input = parse_json_object(run.text)
                    if run.tool_input is None and run.text.strip():
                        fix = {
                            "contents": [{"role": "user", "parts": [{"text":
                                "Convert this analysis into one JSON object matching the schema below. "
                                "Keep every URL exactly as written.\n\nSchema:\n"
                                + json.dumps(submit_tool["input_schema"]) + "\n\nAnalysis:\n" + run.text}]}],
                            "generationConfig": {"responseMimeType": "application/json",
                                                 "maxOutputTokens": self.s.max_output_tokens,
                                                 "thinkingConfig": {"thinkingBudget": 0}},
                        }
                        d2 = await self._call(fix, run.usage)
                        c2 = (d2.get("candidates") or [{}])[0]
                        run.tool_input = parse_json_object(
                            "".join(p.get("text", "") for p in (c2.get("content") or {}).get("parts", [])))
                    if run.tool_input is not None:
                        run.text = ""
        except TimeoutError as e:
            raise AITimeout("The AI analysis took too long.") from e
        run.latency_ms = int((time.monotonic() - started) * 1000)
        return run
