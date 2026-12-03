"""Find request headers and cookies that can be removed without changing the response.

Focus a flow and run ``:minimize``. The addon replays the request once per
candidate item, with that single item removed, compares the response with a
baseline.
"""

import asyncio
import difflib
import json
import logging
import re
import uuid
from dataclasses import dataclass

from mitmproxy import command
from mitmproxy import ctx
from mitmproxy import http
from mitmproxy.log import ALERT
from mitmproxy.utils import asyncio_utils

PINNED_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "content-type",
        "connection",
        "transfer-encoding",
        "upgrade",
        "x-mitm-trace-id",
    }
)
PINNED_PREFIXES = ("proxy-", ":")

SIMILARITY_THRESHOLD = 0.98

REPLAY_TIMEOUT = 30.0

MAX_COMPARE_CHARS = 100_000

_VOLATILE_RE = re.compile(
    r"""
      [0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}
    | \b[0-9a-fA-F]{16,}\b
    | \b[A-Za-z0-9+/_=-]{32,}\b
    | \b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b
    | \b(?:1[0-9]{9}|1[0-9]{12})\b
    """,
    re.VERBOSE,
)


@dataclass
class Item:
    kind: str  # "header" or "cookie"
    name: str


def _cookie_fields(request: http.Request) -> list[list[str]]:
    fields = []
    for raw in request.headers.get_all("Cookie") or []:
        pairs = [part.strip() for part in raw.split(";") if part.strip()]
        if pairs:
            fields.append(pairs)
    return fields


def _cookie_names(request: http.Request) -> list[str]:
    names = []
    seen = set()
    for field in _cookie_fields(request):
        for pair in field:
            name = pair.split("=", 1)[0].strip()
            if name and name not in seen:
                seen.add(name)
                names.append(name)
    return names


def _items(request: http.Request) -> list[Item]:
    items = []
    seen = set()
    for name, _ in request.headers.items(multi=True):
        lname = name.lower()
        if (
            lname in seen
            or lname == "cookie"
            or lname in PINNED_HEADERS
            or lname.startswith(PINNED_PREFIXES)
        ):
            continue
        seen.add(lname)
        items.append(Item("header", lname))
    items.extend(Item("cookie", name) for name in _cookie_names(request))
    return items


def _remove_cookie(request: http.Request, name: str) -> None:
    kept_fields = []
    for field in _cookie_fields(request):
        kept = [pair for pair in field if pair.split("=", 1)[0].strip() != name]
        if kept:
            kept_fields.append("; ".join(kept))
    if kept_fields:
        request.headers.set_all("Cookie", kept_fields)
    else:
        request.headers.pop("Cookie", None)


def _build(base: http.HTTPFlow, item: Item | None) -> tuple[http.HTTPFlow, str]:
    variant = base.copy()
    variant.id = uuid.uuid4().hex
    token = uuid.uuid4().hex
    variant.metadata["min_tok"] = token
    variant.metadata["minimizer"] = True
    if item is not None:
        if item.kind == "header":
            variant.request.headers.pop(item.name, None)
        else:
            _remove_cookie(variant.request, item.name)
    return variant, token


def _mask(text: str) -> str:
    text = re.sub(r"\s+", " ", text)
    return _VOLATILE_RE.sub("<volatile>", text)


def _body_signature(response: http.Response) -> str:
    text = (response.content or b"").decode("utf-8", "replace")
    if len(text) > MAX_COMPARE_CHARS:
        text = text[:MAX_COMPARE_CHARS]
    return _mask(text)


def _signature(flow: http.HTTPFlow | None) -> tuple[int, str, str, str] | None:
    if flow is None or flow.response is None:
        return None
    response = flow.response
    return (
        response.status_code,
        response.headers.get("content-type", ""),
        _mask(response.headers.get("Location", "")),
        _body_signature(response),
    )


def _compare(
    base: tuple[int, str, str, str], test: tuple[int, str, str, str] | None
) -> tuple[bool, str]:
    if test is None:
        return False, "no response"
    if base[0] != test[0]:
        return False, f"status {test[0]} != {base[0]}"
    if base[1] != test[1]:
        return False, "content-type differs"
    if base[2] != test[2]:
        return False, "location differs"
    if base[3] == test[3]:
        return True, "body identical"
    if not base[3] or not test[3]:
        return False, "body length differs"
    matcher = difflib.SequenceMatcher(None, base[3], test[3], autojunk=False)
    quick = matcher.quick_ratio()
    if quick < SIMILARITY_THRESHOLD:
        return False, f"body similarity {quick:.2f}"
    ratio = matcher.ratio()
    return ratio >= SIMILARITY_THRESHOLD, f"body similarity {ratio:.2f}"


class Minimizer:
    def __init__(self) -> None:
        self._pending: dict[str, tuple[asyncio.Event, http.HTTPFlow]] = {}
        self._running = False

    def response(self, flow: http.HTTPFlow) -> None:
        self._resolve(flow)

    def error(self, flow: http.HTTPFlow) -> None:
        self._resolve(flow)

    def _resolve(self, flow: http.HTTPFlow) -> None:
        entry = self._pending.get(flow.metadata.get("min_tok"))
        if entry and entry[1] is flow:
            entry[0].set()

    @command.command("minimize")
    def minimize(self) -> None:
        flow = ctx.master.view.focus.flow
        if not isinstance(flow, http.HTTPFlow) or flow.response is None:
            logging.log(ALERT, "minimize: focus a completed HTTP flow first")
            return
        if flow.websocket is not None:
            logging.log(ALERT, "minimize: WebSocket flows are not supported")
            return
        if self._running:
            logging.log(ALERT, "minimize: already running")
            return

        self._running = True
        base = flow.copy()
        asyncio_utils.create_task(self._run(base), name="minimizer", keep_ref=True)

    async def _run(self, base: http.HTTPFlow) -> None:
        previous_anticache = ctx.options.anticache
        ctx.options.anticache = False
        try:
            items = _items(base.request)
            header_names = [item.name for item in items if item.kind == "header"]
            cookie_names = [item.name for item in items if item.kind == "cookie"]
            logging.log(
                ALERT,
                f"minimize: {base.request.method} {base.request.pretty_url}\n"
                f"minimize: headers ({len(header_names)}): "
                f"{', '.join(header_names) or '(none)'}\n"
                f"minimize: cookies ({len(cookie_names)}): "
                f"{', '.join(cookie_names) or '(none)'}\n"
                f"minimize: sending {len(items) + 1} requests",
            )

            baseline = await self._replay(base, None)
            baseline_signature = _signature(baseline)
            if baseline_signature is None:
                logging.log(ALERT, "minimize: baseline request failed, aborting")
                return

            removable: dict[str, list[str]] = {"header": [], "cookie": []}
            for index, item in enumerate(items, 1):
                variant = await self._replay(base, item)
                is_removable, detail = _compare(baseline_signature, _signature(variant))
                verdict = "REMOVABLE" if is_removable else f"kept ({detail})"
                logging.log(
                    ALERT,
                    f"minimize: [{index}/{len(items)}] {item.kind} "
                    f"'{item.name}' — {verdict}",
                )
                if is_removable:
                    removable[item.kind].append(item.name)

            self._report(base, len(header_names), len(cookie_names), removable)
        finally:
            ctx.options.anticache = previous_anticache
            self._running = False

    async def _replay(
        self, base: http.HTTPFlow, item: Item | None
    ) -> http.HTTPFlow | None:
        variant, token = _build(base, item)
        event = asyncio.Event()
        self._pending[token] = (event, variant)
        try:
            ctx.master.commands.call("replay.client", [variant])
            await asyncio.wait_for(event.wait(), REPLAY_TIMEOUT)
        except asyncio.TimeoutError:
            logging.log(
                ALERT, f"minimize: replay timed out after {REPLAY_TIMEOUT:.0f}s"
            )
            return None
        finally:
            self._pending.pop(token, None)
        return variant

    def _report(
        self,
        base: http.HTTPFlow,
        header_count: int,
        cookie_count: int,
        removable: dict[str, list[str]],
    ) -> None:
        headers = removable["header"]
        cookies = [re.escape(name) for name in removable["cookie"]]
        lines = [
            "",
            f"minimize: {base.request.method} {base.request.pretty_url}",
            f"minimize: removable headers ({len(headers)}/{header_count})"
            f"{json.dumps(headers)}",
            "",
            f"minimize: removable cookies ({len(cookies)}/{cookie_count})"
            f"{json.dumps(cookies)}",
        ]
        text = "\n".join(lines)
        logging.log(ALERT, text)


addons = [Minimizer()]
