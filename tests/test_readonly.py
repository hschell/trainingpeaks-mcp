"""The read-only guard: tool allowlist and transport check."""

import json

import httpx
import pytest

from tp_mcp import readonly
from tp_mcp.server import TOOLS, call_tool, list_tools

FITNESS = "https://tpapi.trainingpeaks.com/fitness/v1/athletes/1/reporting/performancedata/2026-01-01/2026-02-01"
ANALYZE = "https://api.peakswaresb.com/workout-analysis/v2/analyze/"
BLOCKED = sorted({t.name for t in TOOLS} - readonly.ALLOWED_TOOLS)


@pytest.fixture(autouse=True)
def _enforce(monkeypatch):
    monkeypatch.setattr(readonly, "ENFORCE", True)


def test_default_is_enforced():
    import ast
    from pathlib import Path

    tree = ast.parse(Path(readonly.__file__).read_text())
    values = [
        n.value.value
        for n in tree.body
        if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "ENFORCE"
    ]
    assert values == [True]


def test_allowlist_names_exist_and_are_reads():
    by_name = {t.name: t for t in TOOLS}
    assert set(by_name) >= readonly.ALLOWED_TOOLS
    assert all(by_name[n].annotations.read_only_hint for n in readonly.ALLOWED_TOOLS)
    assert not any(n.endswith("_file") or n == "tp_refresh_auth" for n in readonly.ALLOWED_TOOLS)


async def test_only_allowlisted_tools_listed():
    assert {t.name for t in await list_tools()} == readonly.ALLOWED_TOOLS


@pytest.mark.parametrize("name", BLOCKED)
async def test_blocked_tool_call_never_reaches_handler(name, monkeypatch):
    from tp_mcp import server

    async def boom(args):
        raise AssertionError("handler ran")

    monkeypatch.setitem(server._TOOL_HANDLERS, name, boom)
    out = json.loads((await call_tool(name, {}))[0].text)
    assert out["error_code"] == "READ_ONLY"


@pytest.mark.parametrize(
    "method,url",
    [
        ("GET", "https://tpapi.trainingpeaks.com/users/v3/token"),
        ("POST", FITNESS),
        ("POST", ANALYZE + "summary"),
        ("POST", ANALYZE + "charts"),
        ("POST", ANALYZE + "laps"),
    ],
)
def test_allowed_requests(method, url):
    readonly.check_request(method, httpx.URL(url))


@pytest.mark.parametrize(
    "method,url",
    [
        ("POST", "https://tpapi.trainingpeaks.com/fitness/v6/athletes/1/workouts"),
        ("PUT", "https://tpapi.trainingpeaks.com/fitness/v6/athletes/1/workouts/2"),
        ("DELETE", "https://tpapi.trainingpeaks.com/fitness/v6/athletes/1/workouts/2"),
        ("PATCH", FITNESS),
        ("PUT", FITNESS),
        ("POST", FITNESS + "/extra"),
        ("POST", "https://tpapi.trainingpeaks.com/x" + httpx.URL(FITNESS).path),
        ("POST", "https://tpapi.trainingpeaks.com/workout-analysis/v2/analyze/summary"),
        ("POST", ANALYZE + "other"),
        ("POST", "https://api.peakswaresb.com/rx/activity"),
        ("GET", "http://tpapi.trainingpeaks.com/users/v3/token"),
        ("GET", "https://tpapi.trainingpeaks.com.evil.example/users/v3/token"),
        ("GET", "https://example.com/"),
        ("GET", "https://tpapi.trainingpeaks.com:8443/users/v3/token"),
    ],
)
def test_blocked_requests(method, url):
    with pytest.raises(readonly.ReadOnlyViolationError):
        readonly.check_request(method, httpx.URL(url))


async def test_transport_blocks_before_sending():
    sent = []

    def handler(request):
        sent.append(request.method)
        return httpx.Response(200, json={})

    transport = readonly.ReadOnlyTransport(httpx.MockTransport(handler))
    async with httpx.AsyncClient(transport=transport) as client:
        await client.get("https://tpapi.trainingpeaks.com/users/v3/user")
        with pytest.raises(readonly.ReadOnlyViolationError):
            await client.post("https://tpapi.trainingpeaks.com/fitness/v6/athletes/1/workouts", json={})
    assert sent == ["GET"]


def test_every_http_client_uses_the_guard():
    import re
    from pathlib import Path

    src = Path(readonly.__file__).parent
    calls = [m for p in src.rglob("*.py") for m in re.findall(r"httpx\.(?:Async)?Client\([^)]*\)?", p.read_text())]
    assert calls
    assert all("ReadOnlyTransport(" in c for c in calls)
