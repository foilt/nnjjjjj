"""Contract and behaviour tests for the HTTP API, using the fake AI provider."""
from app.llm import AIRefused, AITimeout, FakeProvider, LLMRun, Usage
from app.schemas import AnalysisResult

from .conftest import analyze_body, png_b64, scam_run

CONTRACT_KEYS = {"request_id", "conversation_id", "mode", "is_demo", "risk_level", "summary", "findings",
                 "evidence", "explanation", "limitations", "sources", "next_steps", "usage"}


def test_health(client_factory):
    r = client_factory().get("/v1/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok" and r.json()["version"]


def test_analyze_matches_app_contract(client_factory):
    c = client_factory(FakeProvider([scam_run()]))
    r = c.post("/v1/analyze", json=analyze_body(), headers={"X-SourceWise-Platform": "android"})
    assert r.status_code == 200, r.text
    j = r.json()
    assert CONTRACT_KEYS <= set(j)
    AnalysisResult.model_validate(j)
    assert j["request_id"] == "req-1" and j["conversation_id"] == "conv-1" and j["mode"] == "scam_check"
    assert j["is_demo"] is False
    assert j["usage"] == {"input_tokens": 1200, "output_tokens": 300, "cost_usd": 0.0308}
    assert set(j["evidence"]) == {"level", "rationale"}
    for f in j["findings"]:
        assert f["kind"] in {"warning_sign", "confirmed_indicator", "claim", "info", "positive_signal"}
        assert 0 <= f["confidence"] <= 1


def test_model_cannot_confirm_on_its_own(client_factory):
    j = client_factory(FakeProvider([scam_run()])).post("/v1/analyze", json=analyze_body()).json()
    assert not [f for f in j["findings"] if f["kind"] == "confirmed_indicator"]
    assert any(f["title"] == "Model claims confirmed" and f["kind"] == "warning_sign" for f in j["findings"])
    assert j["risk_level"] == "elevated"


def test_link_heuristics_become_warning_signs(client_factory):
    j = client_factory(FakeProvider([scam_run()])).post("/v1/analyze", json=analyze_body()).json()
    link = [f for f in j["findings"] if f["title"].startswith("Link warning sign")]
    assert link and all(f["kind"] == "warning_sign" for f in link)
    assert any("amazon" in f["detail"] for f in link)
    assert j["url_checks"][0]["domain"] == "amaz0n-deals.shop"
    assert any("No threat-intelligence database" in l for l in j["limitations"])


def test_invented_sources_are_removed(client_factory):
    j = client_factory(FakeProvider([scam_run()])).post("/v1/analyze", json=analyze_body()).json()
    urls = [s["url"] for s in j["sources"]]
    assert urls == ["https://consumer.ftc.gov/articles/fake-stores"]  # matches www./trailing-slash variant
    assert any("1 cited link(s) were removed" in l for l in j["limitations"])


def test_evidence_capped_without_sources(client_factory):
    run = scam_run(sources=[], evidence={"level": "strong", "rationale": "Trust me."})
    j = client_factory(FakeProvider([run])).post("/v1/analyze", json=analyze_body()).json()
    assert j["sources"] == []
    assert j["evidence"]["level"] == "weak"


def test_screenshot_disclosed_not_stored(client_factory):
    c = client_factory(FakeProvider([scam_run()]))
    j = c.post("/v1/analyze", json=analyze_body()).json()
    assert any("not stored" in l for l in j["limitations"])
    ctx = c.app.state.conversations.get("conv-1")
    assert ctx and ctx.had_image and png_b64() not in ctx.approved_text + ctx.result_json


def test_sensitive_text_masked_before_ai(client_factory):
    fake = FakeProvider([scam_run()])
    c = client_factory(fake)
    body = analyze_body(extracted_text="Card 4111 1111 1111 1111. Your verification code is 482913. password: hunter22")
    j = c.post("/v1/analyze", json=body).json()
    sent = fake.calls[0]["messages"][0]["content"][-1]["text"]
    assert "4111 1111 1111 1111" not in sent and "482913" not in sent and "hunter22" not in sent
    assert "ending 1111" in sent
    assert any("sensitive item" in l for l in j["limitations"])


def test_text_only_and_url_only_requests(client_factory):
    fake = FakeProvider()
    c = client_factory(fake)
    assert c.post("/v1/analyze", json=analyze_body(image=None, extracted_text=None, user_text="Is this true?")).status_code == 200
    r = c.post("/v1/analyze", json=analyze_body(image=None, extracted_text=None, url="example.com/x", mode="find_sources"))
    assert r.status_code == 200
    assert fake.calls[-1]["allow_fetch"] is True
    assert r.json()["is_demo"] is True  # fake provider is always labelled demo


def test_error_envelopes(client_factory):
    c = client_factory()
    r = c.post("/v1/analyze", json=analyze_body(image=None, extracted_text=None))
    assert r.status_code == 400 and r.json()["code"] == "empty_request"
    r = c.post("/v1/analyze", json=analyze_body(mode="nonsense"))
    assert r.status_code == 400 and r.json()["code"] == "invalid_request" and r.json()["message"]
    r = c.post("/v1/analyze", json=analyze_body(image={"mime_type": "image/tiff", "data_base64": png_b64(), "width": 1, "height": 1}))
    assert r.status_code == 415
    r = c.post("/v1/analyze", json=analyze_body(image={"mime_type": "image/png", "data_base64": "!!notbase64!!" * 20, "width": 1, "height": 1}))
    assert r.status_code == 400 and r.json()["code"] == "invalid_image"
    r = c.post("/v1/analyze", content=b"{bad json", headers={"content-type": "application/json"})
    assert r.status_code == 400 and set(r.json()) == {"code", "message"}
    assert c.get("/v1/nope").json()["code"] == "not_found"


def test_image_too_large_is_413(client_factory):
    c = client_factory(SOURCEWISE_MAX_IMAGE_BYTES=1000)
    r = c.post("/v1/analyze", json=analyze_body(image={"mime_type": "image/jpeg", "data_base64": png_b64(5000), "width": 1, "height": 1}))
    assert r.status_code == 413 and r.json()["code"] == "image_too_large"


def test_auth_tokens(client_factory):
    c = client_factory(SOURCEWISE_API_TOKENS="tok-a,tok-b")
    assert c.get("/v1/health").status_code == 200  # health stays public
    r = c.post("/v1/analyze", json=analyze_body())
    assert r.status_code == 401 and r.json()["code"] == "unauthorized"
    assert c.post("/v1/analyze", json=analyze_body(), headers={"Authorization": "Bearer nope"}).status_code == 401
    assert c.post("/v1/analyze", json=analyze_body(), headers={"Authorization": "Bearer tok-b"}).status_code == 200


def test_rate_limit(client_factory):
    c = client_factory(SOURCEWISE_RATE_LIMIT_PER_MINUTE=2)
    codes = [c.post("/v1/analyze", json=analyze_body()).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_daily_budget(client_factory):
    c = client_factory(FakeProvider([scam_run()]), SOURCEWISE_DAILY_BUDGET_USD=0.01)
    assert c.post("/v1/analyze", json=analyze_body()).status_code == 200  # costs 0.0308
    r = c.post("/v1/analyze", json=analyze_body())
    assert r.status_code == 429 and r.json()["code"] == "daily_budget_reached"


def test_ai_failures_map_to_client_codes(client_factory):
    class Boom(FakeProvider):
        def __init__(self, exc):
            super().__init__()
            self.exc = exc

        async def run(self, **kw):
            raise self.exc
    r = client_factory(Boom(AITimeout("slow"))).post("/v1/analyze", json=analyze_body())
    assert r.status_code == 504 and r.json()["code"] == "ai_timeout"
    r = client_factory(Boom(AIRefused("no"))).post("/v1/analyze", json=analyze_body())
    assert r.status_code == 422 and r.json()["code"] == "ai_declined"


def test_no_ai_key_means_503(client_factory):
    from fastapi.testclient import TestClient
    from app.main import create_app
    from .conftest import make_settings
    c = TestClient(create_app(make_settings(SOURCEWISE_LLM_PROVIDER="anthropic")))
    assert c.get("/v1/health").json()["status"] == "degraded"
    r = c.post("/v1/analyze", json=analyze_body())
    assert r.status_code == 503 and r.json()["code"] == "ai_unavailable"


def test_chat_is_grounded_on_prior_analysis(client_factory):
    chat_run = LLMRun(tool_input=None, text="Yes, the 90% discount is a classic fake-shop sign.", model="claude-opus-5-5",
                      usage=Usage(input_tokens=500, output_tokens=40, cost_usd=0.0028))
    from app.llm import Citation
    chat_run.citations = [Citation(url="https://consumer.ftc.gov/x", title="FTC", cited_text="Too good to be true")]
    fake = FakeProvider([scam_run(), chat_run])
    c = client_factory(fake)
    c.post("/v1/analyze", json=analyze_body())
    r = c.post("/v1/chat", json={"conversation_id": "conv-1", "message": "Is the discount suspicious?", "mode": "scam_check",
                                 "history": [{"role": "user", "content": "Check this"},
                                             {"role": "assistant", "content": "This store shows several scam warning signs."}],
                                 "platform": "android"})
    assert r.status_code == 200, r.text
    j = r.json()
    assert set(j) >= {"conversation_id", "reply", "is_demo", "sources", "usage"}
    assert j["reply"].startswith("Yes") and j["sources"][0]["url"] == "https://consumer.ftc.gov/x"
    msgs = fake.calls[1]["messages"]
    assert "MEGA SALE" in msgs[0]["content"] and "<previous_result>" in msgs[0]["content"]
    roles = [m["role"] for m in msgs]
    assert roles[0] == "user" and roles[-1] == "user"
    assert all(a != b for a, b in zip(roles, roles[1:]))  # strictly alternating


def test_chat_without_server_context_still_works(client_factory):
    r = client_factory().post("/v1/chat", json={"conversation_id": "unknown", "message": "hi"})
    assert r.status_code == 200 and r.json()["is_demo"] is True


def test_delete_conversation(client_factory):
    c = client_factory(FakeProvider([scam_run()]))
    c.post("/v1/analyze", json=analyze_body())
    assert c.delete("/v1/conversations/conv-1").json() == {"deleted": True}
    assert c.app.state.conversations.get("conv-1") is None


def test_fixed_mode_endpoints(client_factory):
    fake = FakeProvider()
    c = client_factory(fake)
    for path, mode in [("/v1/scam/investigate", "scam_check"), ("/v1/sources/verify", "verify_information"),
                       ("/v1/evidence/search", "find_sources"), ("/v1/images/understand", "screen_analysis")]:
        body = analyze_body()
        body.pop("mode")
        r = c.post(path, json=body, headers={"X-SourceWise-Platform": "chrome"})
        assert r.status_code == 200 and r.json()["mode"] == mode


def test_usage_tracking(client_factory):
    c = client_factory(FakeProvider([scam_run()]))
    c.post("/v1/analyze", json=analyze_body(), headers={"X-SourceWise-Platform": "android"})
    c.post("/v1/chat", json={"conversation_id": "conv-1", "message": "hi"}, headers={"X-SourceWise-Platform": "chrome"})
    rep = c.get("/v1/usage").json()
    assert rep["totals"]["requests"] == 2
    assert rep["totals"]["cost_usd"] == 0.0308
    assert {p["platform"] for p in rep["by_platform"]} == {"android", "chrome"}


def test_usage_scoped_to_token(client_factory):
    c = client_factory(SOURCEWISE_API_TOKENS="a,b", SOURCEWISE_ADMIN_TOKEN="admin")
    c.post("/v1/analyze", json=analyze_body(), headers={"Authorization": "Bearer a"})
    assert c.get("/v1/usage", headers={"Authorization": "Bearer b"}).json()["totals"]["requests"] == 0
    assert c.get("/v1/usage", headers={"Authorization": "Bearer admin"}).json()["totals"]["requests"] == 1


def test_cors_for_chrome_extension(client_factory):
    c = client_factory()
    origin = "chrome-extension://" + "a" * 32
    r = c.options("/v1/analyze", headers={"Origin": origin, "Access-Control-Request-Method": "POST"})
    assert r.headers.get("access-control-allow-origin") == origin
    r = c.options("/v1/analyze", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in r.headers
