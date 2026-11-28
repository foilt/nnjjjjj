"""Business logic shared by every platform: analysis, chat, and result guarantees.

Guarantees enforced here, regardless of what the model returns:
  * `confirmed_indicator` findings come only from threat-intelligence hits (urlcheck.py).
  * Every source URL was actually returned by a web search/fetch in this request (or is the
    user's own URL). Anything else is dropped and the removal is disclosed in `limitations`.
  * Evidence cannot be rated above "weak" without at least one verified source.
  * Screenshots are never stored; only redacted text and the result are kept, in memory.
"""
from __future__ import annotations

import base64
import binascii
import json
from urllib.parse import urlsplit

from . import prompts
from .llm import LLMRun, Provider
from .privacy import mask_sensitive
from .schemas import (AnalysisMode, AnalysisResult, AnalyzeRequest, ChatRequest, ChatResponse,
                      EvidenceAssessment, EvidenceLevel, Finding, FindingKind, RiskLevel, SourceKind,
                      SourceRef, UsageInfo)
from .store import ConversationContext, ConversationStore
from .urlcheck import check_urls, extract_urls, registrable_domain

ALLOWED_IMAGE_TYPES = {"image/jpeg", "image/png", "image/webp", "image/gif"}
ALWAYS_LIMITATION = "SourceWise uses AI and web search. It can miss things or be wrong, so treat this as guidance, not a verdict."
_LEVEL_ORDER = ["none", "weak", "moderate", "strong"]


class RequestProblem(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def norm_url(u: str) -> str:
    try:
        p = urlsplit(u.strip())
    except ValueError:
        return u.strip()
    host = (p.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    path = p.path.rstrip("/")
    return f"{host}{path}" + (f"?{p.query}" if p.query else "")


def _decode_image(req: AnalyzeRequest, max_bytes: int) -> str | None:
    if not req.image:
        return None
    if req.image.mime_type not in ALLOWED_IMAGE_TYPES:
        raise RequestProblem(415, "unsupported_image", "Images must be JPEG, PNG, WebP or GIF.")
    data = req.image.data_base64.strip()
    if len(data) * 3 // 4 > max_bytes:
        raise RequestProblem(413, "image_too_large", "The screenshot is too large. Crop it and try again.")
    try:
        raw = base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError):
        raise RequestProblem(400, "invalid_image", "The image data is not valid base64.")
    if len(raw) < 100:
        raise RequestProblem(400, "invalid_image", "The image is empty or corrupt.")
    return data


def _publisher(url: str) -> str:
    host = urlsplit(url).hostname or ""
    return registrable_domain(host) or host


class Analyzer:
    def __init__(self, settings, provider: Provider, conversations: ConversationStore):
        self.s, self.provider, self.conversations = settings, provider, conversations

    # ------------------------------------------------------------------ analyze
    async def analyze(self, req: AnalyzeRequest) -> tuple[AnalysisResult, LLMRun]:
        image_b64 = _decode_image(req, self.s.max_image_bytes)
        cap = self.s.max_text_chars
        extracted, n1 = mask_sensitive((req.extracted_text or "")[:cap] or None)
        user_text, n2 = mask_sensitive((req.user_text or "")[:cap] or None)
        url = (req.url or "").strip() or None
        if url and not url.lower().startswith(("http://", "https://")):
            url = "https://" + url
        if not any([image_b64, extracted, user_text, url]):
            raise RequestProblem(400, "empty_request", "Nothing to analyse: send a screenshot, text or a link.")

        mode = req.mode.value
        urls = ([url] if url else [])
        if mode in ("scam_check", "screen_analysis", "verify_information", "find_sources"):
            urls += [u for u in extract_urls(extracted, user_text) if u != url]
        link_checks = await check_urls(urls[:5], self.s) if (urls and mode != "summarize") else None

        parts: list[str] = [f"Task: {req.mode.value}. {prompts.MODE_INSTRUCTIONS[mode]}",
                            f"User locale: {req.locale}. Client: {req.platform}."]
        if extracted:
            parts.append(f"<screen_text source=\"on-device OCR of the user-approved, redacted screenshot\">\n{extracted}\n</screen_text>")
        if user_text:
            parts.append(f"<user_text>\n{user_text}\n</user_text>")
        if url:
            parts.append(f"<user_url>{url}</user_url>")
        if link_checks and link_checks.reports:
            parts.append("<link_checks note=\"server-side checks; threat_matches are from external threat databases\">\n"
                         + json.dumps(link_checks.as_prompt_json(), ensure_ascii=False) + "\n</link_checks>")
        if image_b64:
            parts.append("The attached image is the user-approved screenshot (black boxes are the user's redactions).")
        content: list[dict] = []
        if image_b64:
            content.append({"type": "image", "source": {"type": "base64", "media_type": req.image.mime_type,
                                                        "data": image_b64}})
        content.append({"type": "text", "text": "\n\n".join(parts)})

        max_searches, effort = prompts.MODE_BUDGET[mode]
        allow_fetch = bool(url) and mode in ("verify_information", "find_sources", "scam_check", "ai_content")
        run = await self.provider.run(system=prompts.SYSTEM, messages=[{"role": "user", "content": content}],
                                      submit_tool=prompts.SUBMIT_TOOL, max_searches=max_searches,
                                      allow_fetch=allow_fetch, effort=effort, timeout_s=self.s.llm_timeout_s)

        result = self._build_result(req, run, url, link_checks, masked=n1 + n2)
        self.conversations.put(ConversationContext(
            conversation_id=result.conversation_id, mode=mode,
            approved_text="\n\n".join(x for x in [extracted, user_text, url] if x)[:cap],
            result_json=result.model_dump_json(include={"summary", "findings", "explanation", "sources", "risk_level"}),
            had_image=bool(image_b64),
        ))
        return result, run

    def _build_result(self, req, run: LLMRun, url, link_checks, masked: int) -> AnalysisResult:
        data = run.tool_input or {}
        limitations: list[str] = []
        if run.tool_input is None:
            limitations.append("The AI did not return a structured result, so this is its plain-text answer.")

        # Findings: link-check results first (only these can be confirmed), then the model's.
        findings: list[Finding] = []
        if link_checks:
            findings.extend(link_checks.findings())
            limitations.extend(link_checks.limitations)
        for f in data.get("findings", []) or []:
            try:
                kind = FindingKind(f.get("kind", "info"))
            except ValueError:
                kind = FindingKind.info
            if kind == FindingKind.confirmed_indicator:
                kind = FindingKind.warning_sign  # the model may not confirm on its own
            conf = f.get("confidence")
            conf = None if conf is None else max(0.0, min(1.0, float(conf)))
            if f.get("title") or f.get("detail"):
                findings.append(Finding(title=str(f.get("title", ""))[:200], detail=str(f.get("detail", ""))[:1200],
                                        kind=kind, confidence=conf))

        # Sources: keep only URLs that were really retrieved in this request.
        allowed = {norm_url(h.url): h for h in run.search_hits}
        allowed.update({norm_url(u): None for u in run.fetched_urls})
        allowed.update({norm_url(c.url): None for c in run.citations})
        if url:
            allowed[norm_url(url)] = None
        sources: list[SourceRef] = []
        seen: set[str] = set()
        dropped = 0
        for s in data.get("sources", []) or []:
            u = str(s.get("url", "")).strip()
            key = norm_url(u)
            if not u.lower().startswith(("http://", "https://")) or key not in allowed:
                dropped += 1
                continue
            if key in seen:
                continue
            seen.add(key)
            hit = allowed.get(key)
            try:
                kind = SourceKind(s.get("kind", "reference"))
            except ValueError:
                kind = SourceKind.reference
            sources.append(SourceRef(title=(s.get("title") or (hit.title if hit else u))[:200], url=u,
                                     publisher=(s.get("publisher") or _publisher(u))[:80],
                                     snippet=(s.get("snippet") or None) and str(s.get("snippet"))[:500], kind=kind))
        if not sources:
            for c in run.citations:  # fall back to Claude's own web citations
                key = norm_url(c.url)
                if key not in seen:
                    seen.add(key)
                    sources.append(SourceRef(title=c.title[:200], url=c.url, publisher=_publisher(c.url),
                                             snippet=c.cited_text[:500] or None, kind=SourceKind.reference))
        sources = sources[:8]
        if dropped:
            limitations.append(f"{dropped} cited link(s) were removed because they did not match any page "
                               "SourceWise actually retrieved.")

        ev = data.get("evidence") or {}
        level = ev.get("level", "none") if ev.get("level") in _LEVEL_ORDER else "none"
        rationale = str(ev.get("rationale") or "No evidence assessment was returned.")
        if not sources and _LEVEL_ORDER.index(level) > 1:
            level = "weak"
            rationale += " (Rated weak because no verifiable source could be shown.)"

        try:
            risk = RiskLevel(data.get("risk_level", "unknown"))
        except ValueError:
            risk = RiskLevel.unknown
        if any(f.kind == FindingKind.confirmed_indicator for f in findings):
            risk = RiskLevel.high

        limitations.extend(str(x) for x in (data.get("limitations") or []) if x)
        if masked:
            limitations.append(f"{masked} sensitive item(s), such as card numbers or codes, were hidden "
                               "before the AI saw the text.")
        if req.image:
            limitations.append("The screenshot was analysed and then discarded; it was not stored.")
        limitations.append(ALWAYS_LIMITATION)

        summary = str(data.get("summary") or run.text.strip()[:600] or "SourceWise could not produce a summary.")
        return AnalysisResult(
            request_id=req.request_id,
            conversation_id=req.conversation_id or req.request_id,
            mode=req.mode,
            is_demo=run.is_demo,
            risk_level=risk,
            summary=summary,
            findings=findings[:14],
            evidence=EvidenceAssessment(level=EvidenceLevel(level), rationale=rationale),
            explanation=str(data.get("explanation") or (run.text.strip() if run.tool_input is None else "")),
            limitations=list(dict.fromkeys(limitations)),
            sources=sources,
            next_steps=[str(x) for x in (data.get("next_steps") or [])][:6],
            usage=UsageInfo(input_tokens=run.usage.input_tokens, output_tokens=run.usage.output_tokens,
                            cost_usd=round(run.usage.cost_usd, 5)),
            url_checks=[r.summary() for r in link_checks.reports] if link_checks else [],
        )

    # ------------------------------------------------------------------ chat
    async def chat(self, req: ChatRequest) -> tuple[ChatResponse, LLMRun]:
        ctx = self.conversations.get(req.conversation_id)
        message, _ = mask_sensitive(req.message)
        turns: list[dict] = []
        if ctx:
            turns.append({"role": "user", "content":
                          f"<prior_context mode=\"{ctx.mode}\" screenshot_was_attached=\"{str(ctx.had_image).lower()}\">\n"
                          f"<approved_text>\n{ctx.approved_text}\n</approved_text>\n"
                          f"<previous_result>\n{ctx.result_json}\n</previous_result>\n</prior_context>"})
        else:
            turns.append({"role": "user", "content": "<prior_context>The earlier analysis is no longer available "
                          "on the server; rely on the conversation below.</prior_context>"})
        for m in req.history[-12:]:
            text, _ = mask_sensitive(m.content[:4000])
            turns.append({"role": m.role.value, "content": text})
        turns.append({"role": "user", "content": message})
        # Merge consecutive same-role turns so roles alternate, as the API requires.
        merged: list[dict] = []
        for t in turns:
            if merged and merged[-1]["role"] == t["role"]:
                merged[-1]["content"] += "\n\n" + t["content"]
            else:
                merged.append(dict(t))

        run = await self.provider.run(system=prompts.CHAT_SYSTEM, messages=merged, submit_tool=None,
                                      max_searches=3, allow_fetch=False, effort="low",
                                      timeout_s=self.s.llm_timeout_s)
        sources, seen = [], set()
        for c in run.citations:
            key = norm_url(c.url)
            if key not in seen:
                seen.add(key)
                sources.append(SourceRef(title=c.title[:200], url=c.url, publisher=_publisher(c.url),
                                         snippet=c.cited_text[:500] or None, kind=SourceKind.reference))
        reply = run.text.strip() or "Sorry, I couldn't produce an answer. Please try again."
        return ChatResponse(conversation_id=req.conversation_id, reply=reply, is_demo=run.is_demo,
                            sources=sources[:6],
                            usage=UsageInfo(input_tokens=run.usage.input_tokens,
                                            output_tokens=run.usage.output_tokens,
                                            cost_usd=round(run.usage.cost_usd, 5))), run
