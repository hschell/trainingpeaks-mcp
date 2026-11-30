"""Read-only enforcement for this fork.

Two independent, deny-by-default layers:

1. ``ALLOWED_TOOLS``: only these tools are listed, and only these can be called.
2. ``ReadOnlyTransport``: every HTTP request must be a GET to a known
   TrainingPeaks host, or one of a few POSTs that only run a report query.
   Anything else raises before a byte is sent.

Deliberately not configurable by environment variable or tool argument.
To change what is allowed, edit this file and review the diff.
"""

import re

import httpx

# Code-level switch used only by the upstream test suite (tests/conftest.py).
ENFORCE = True

ALLOWED_TOOLS: frozenset[str] = frozenset(
    {
        # Workouts
        "tp_get_workouts",
        "tp_get_workout",
        "tp_get_workout_comments",
        "tp_get_workout_note",
        "tp_get_workout_prs",
        # Analysis
        "tp_analyze_workout",
        "tp_get_peaks",
        "tp_get_fitness",
        "tp_get_weekly_summary",
        "tp_get_atp",
        # Health metrics and settings (reads)
        "tp_get_athlete_settings",
        "tp_get_metrics",
        "tp_get_nutrition",
        # Events and calendar (reads)
        "tp_get_focus_event",
        "tp_get_next_event",
        "tp_get_events",
        "tp_list_notes",
        "tp_get_note",
        "tp_get_note_comments",
        "tp_get_availability",
        # Strength (reads)
        "tp_get_strength_workouts",
        "tp_get_strength_workout",
        "tp_get_strength_summary",
        # Reference and auth
        "tp_get_workout_types",
        "tp_get_profile",
        "tp_auth_status",
    }
)

_TP_HOST = "tpapi.trainingpeaks.com"
_PSB_HOST = "api.peakswaresb.com"
ALLOWED_HOSTS: frozenset[str] = frozenset({_TP_HOST, _PSB_HOST})

# POSTs that query a report and change nothing: exact host + full path match.
_DATE = r"\d{4}-\d{2}-\d{2}"
_QUERY_POSTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (_TP_HOST, re.compile(rf"/fitness/v1/athletes/\d+/reporting/performancedata/{_DATE}/{_DATE}", re.ASCII)),
    (_PSB_HOST, re.compile(r"/workout-analysis/v2/analyze/(?:summary|charts|laps)", re.ASCII)),
)


class ReadOnlyViolationError(httpx.TransportError):
    """A request was blocked by the read-only guard before being sent."""


def tool_allowed(name: str) -> bool:
    return not ENFORCE or name in ALLOWED_TOOLS


def check_request(method: str, url: httpx.URL) -> None:
    """Raise ReadOnlyViolationError unless the request is an allowed read."""
    if not ENFORCE:
        return
    path = url.raw_path.split(b"?", 1)[0].decode("ascii")
    if url.scheme == "https" and url.host in ALLOWED_HOSTS and url.port in (None, 443):
        if method == "GET":
            return
        if method == "POST" and any(url.host == h and p.fullmatch(path) for h, p in _QUERY_POSTS):
            return
    # Host and path only: never include headers, body or query values.
    raise ReadOnlyViolationError(f"Blocked by read-only guard: {method} {url.host}{path}")


class ReadOnlyTransport(httpx.AsyncBaseTransport):
    """Checks every request, then delegates to the normal transport."""

    def __init__(self, inner: httpx.AsyncBaseTransport | None = None) -> None:
        self._inner = inner if inner is not None else httpx.AsyncHTTPTransport()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        check_request(request.method, request.url)
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()
