"""The Claude tool loop, driven by a stub client that returns SDK-shaped objects."""
from types import SimpleNamespace as NS

import pytest

from app.llm import AIRefused, AnthropicProvider
from app.prompts import SUBMIT_TOOL

from .conftest import make_settings


def usage(i=100, o=50, ws=0):
    return NS(input_tokens=i, output_tokens=o, cache_read_input_tokens=0, cache_creation_input_tokens=0,
              server_tool_use=NS(web_search_requests=ws, web_fetch_requests=0))


class StubClient:
    def __init__(self, responses):
        self.responses, self.requests = list(responses), []
        self.beta = NS(messages=NS(create=self._create))

    async def _create(self, **kw):
        self.requests.append(kw)
        return self.responses.pop(0)


def search_block():
    return NS(type="web_search_tool_result", content=[NS(type="web_search_result", url="https://www.ftc.gov/a", title="FTC", page_age=None)])


async def test_loop_pause_then_submit():
    submit = NS(type="tool_use", name="submit_investigation", id="t1", input={"summary": "ok"})
    client = StubClient([
        NS(model="claude-opus-5-5", stop_reason="pause_turn", content=[search_block()], usage=usage(ws=1)),
        NS(model="claude-opus-5-5", stop_reason="tool_use", content=[NS(type="text", text="Done.", citations=None), submit], usage=usage()),
    ])
    p = AnthropicProvider(make_settings(), client=client)
    run = await p.run(system="s", messages=[{"role": "user", "content": "x"}], submit_tool=SUBMIT_TOOL,
                      max_searches=3, allow_fetch=False, effort="medium", timeout_s=5)
    assert run.tool_input == {"summary": "ok"}
    assert [h.url for h in run.search_hits] == ["https://www.ftc.gov/a"]
    assert run.usage.web_searches == 1 and run.usage.input_tokens == 200
    assert abs(run.usage.cost_usd - (200 * 4 + 100 * 20) / 1e6 - 0.01) < 1e-9
    req = client.requests[0]
    assert req["model"] == "claude-opus-5-5" and req["fallbacks"] == "default"
    assert req["betas"] == ["server-side-fallback-2026-07-01"]
    assert req["output_config"] == {"effort": "medium"}
    assert "thinking" not in req and "temperature" not in req and "tool_choice" not in req
    assert {t.get("type", "custom") for t in req["tools"]} == {"web_search_20260209", "custom"}
    assert len(client.requests[1]["messages"]) == 2  # paused turn appended


async def test_nudges_once_when_tool_not_called():
    submit = NS(type="tool_use", name="submit_investigation", id="t1", input={"summary": "late"})
    client = StubClient([
        NS(model="m", stop_reason="end_turn", content=[NS(type="text", text="Here's what I found", citations=None)], usage=usage()),
        NS(model="m", stop_reason="tool_use", content=[submit], usage=usage()),
    ])
    run = await AnthropicProvider(make_settings(), client=client).run(
        system="s", messages=[{"role": "user", "content": "x"}], submit_tool=SUBMIT_TOOL, max_searches=0,
        allow_fetch=False, effort="low", timeout_s=5)
    assert run.tool_input == {"summary": "late"}
    assert client.requests[1]["messages"][-1]["content"].startswith("Now call submit_investigation")
    assert "tools" in client.requests[0] and all(t.get("name") != "web_search" for t in client.requests[0]["tools"])


async def test_chat_collects_citations():
    cit = NS(type="web_search_result_location", url="https://who.int/x", title="WHO", cited_text="quote")
    client = StubClient([NS(model="m", stop_reason="end_turn", content=[NS(type="text", text="Answer", citations=[cit])], usage=usage())])
    run = await AnthropicProvider(make_settings(), client=client).run(
        system="s", messages=[{"role": "user", "content": "x"}], submit_tool=None, max_searches=3,
        allow_fetch=False, effort="low", timeout_s=5)
    assert run.text == "Answer" and run.citations[0].url == "https://who.int/x"


async def test_refusal_raises():
    client = StubClient([NS(model="m", stop_reason="refusal", content=[], usage=usage())])
    with pytest.raises(AIRefused):
        await AnthropicProvider(make_settings(), client=client).run(
            system="s", messages=[], submit_tool=SUBMIT_TOOL, max_searches=0, allow_fetch=False, effort="low", timeout_s=5)
