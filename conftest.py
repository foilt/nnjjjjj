import base64
import io

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.llm import FakeProvider, LLMRun, SearchHit, Usage
from app.main import create_app


def make_settings(**kw) -> Settings:
    base = dict(SOURCEWISE_DB_PATH=":memory:", SOURCEWISE_URL_FETCH=False, SOURCEWISE_RDAP=False,
                SOURCEWISE_LLM_PROVIDER="fake", anthropic_api_key=None, google_safe_browsing_api_key=None,
                urlhaus_auth_key=None, SOURCEWISE_API_TOKENS="")
    base.update(kw)
    return Settings(_env_file=None, **base)


def png_b64(size: int = 400) -> str:
    # Valid-looking image bytes; the server only checks type, size and base64 validity.
    return base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\0" * size).decode()


def scam_run(**over) -> LLMRun:
    data = {
        "summary": "This store shows several scam warning signs.",
        "risk_level": "elevated",
        "findings": [
            {"title": "Unrealistic discount", "detail": "90% off branded goods.", "kind": "warning_sign", "confidence": 0.8},
            {"title": "Model claims confirmed", "detail": "x", "kind": "confirmed_indicator", "confidence": 3},
        ],
        "evidence": {"level": "moderate", "rationale": "Scam reports exist for this domain."},
        "explanation": "Fake shops often...",
        "limitations": ["Could not verify the seller's address."],
        "sources": [
            {"title": "FTC: fake online stores", "url": "https://consumer.ftc.gov/articles/fake-stores",
             "publisher": "FTC", "snippet": "Scammers create fake stores", "kind": "reference"},
            {"title": "Invented", "url": "https://made-up.example/report", "publisher": "", "snippet": "", "kind": "corroborating"},
        ],
        "next_steps": ["Don't pay", "Report the ad"],
    }
    data.update(over)
    return LLMRun(tool_input=data, text="", model="claude-opus-5-5",
                  search_hits=[SearchHit(url="https://www.consumer.ftc.gov/articles/fake-stores/", title="FTC")],
                  usage=Usage(input_tokens=1200, output_tokens=300, web_searches=2, cost_usd=0.0308))


@pytest.fixture
def fake():
    return FakeProvider()


@pytest.fixture
def client_factory():
    def make(provider=None, **settings):
        app = create_app(make_settings(**settings), provider=provider or FakeProvider())
        return TestClient(app)
    return make


def analyze_body(**over):
    body = {"request_id": "req-1", "mode": "scam_check", "platform": "android", "client_version": "android-0.2.0",
            "image": {"mime_type": "image/png", "data_base64": png_b64(), "width": 720, "height": 1600},
            "extracted_text": "MEGA SALE 90% OFF Nike shoes! Order now at amaz0n-deals.shop", "user_text": None,
            "url": None, "locale": "en-US", "conversation_id": "conv-1"}
    body.update(over)
    return body
