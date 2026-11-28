"""Runs the real API with a scripted AI provider, for client end-to-end tests without an API key.

    python scripts/e2e_server.py  # listens on 127.0.0.1:8765, token "e2e-token"
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import uvicorn  # noqa: E402

from app.config import Settings  # noqa: E402
from app.llm import FakeProvider, LLMRun, SearchHit, Usage  # noqa: E402
from app.main import create_app  # noqa: E402


class ScriptedProvider(FakeProvider):
    async def run(self, **kw):
        if not kw.get("submit_tool"):
            return LLMRun(tool_input=None, text="Prices 90% below retail are the most common sign of a fake shop.",
                          model="scripted", is_demo=True, usage=Usage(input_tokens=400, output_tokens=30, cost_usd=0.0022))
        return LLMRun(
            tool_input={
                "summary": "Scripted result: this offer shows scam warning signs.", "risk_level": "elevated",
                "findings": [{"title": "Unrealistic discount", "detail": "90% off.", "kind": "warning_sign", "confidence": 0.8}],
                "evidence": {"level": "moderate", "rationale": "Consumer agencies describe this pattern."},
                "explanation": "Scripted.", "limitations": ["Scripted provider."],
                "sources": [{"title": "How to spot a fake online store", "url": "https://consumer.ftc.gov/fake-stores",
                             "publisher": "FTC", "snippet": "Too-good-to-be-true prices", "kind": "reference"}],
                "next_steps": ["Don't pay."]},
            text="", model="scripted", is_demo=True,
            search_hits=[SearchHit(url="https://consumer.ftc.gov/fake-stores", title="FTC")],
            usage=Usage(input_tokens=1500, output_tokens=400, web_searches=2, cost_usd=0.034))


settings = Settings(_env_file=None, SOURCEWISE_DB_PATH=":memory:", SOURCEWISE_URL_FETCH=False, SOURCEWISE_RDAP=False,
                    SOURCEWISE_API_TOKENS="e2e-token")
uvicorn.run(create_app(settings, provider=ScriptedProvider()), host="127.0.0.1", port=8765, log_level="warning")
