"""unifi_console_channel_ai: the radio_ai setting group (fake console; shapes from Channel-AI-Optimization.har)."""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import json
from typing import Any

import httpx
import pytest
from conftest import make_jwt
from mcp.client import Client
from test_writes import Wrapped

from unifi_console_mcp.server import create_server

BASE = "/proxy/network/api/s/default"
TOOL = "unifi_console_channel_ai"
RADIO_AI = {
    "_id": "f5649678",
    "key": "radio_ai",
    "site_id": "s",
    "enabled": True,
    "cron_expr": "0 3 * * *",
    "radios": ["ng", "na"],
    "optimize": ["channel"],
    "setting_preference": "auto",
    "default": True,
    "auto_enabled": False,
    "auto_channel_presets_type": "maximum_speed",
    "auto_adjust_channels_to_country": True,
    "channels_ng": ["1", "6", "11"],
    "channels_na": ["36", "40"],
    "channels_6e": ["1", "5"],
    "ht_modes_ng": ["20"],
    "ht_modes_na": ["20", "40"],
    "channels_blacklist": [{"channel": "14", "channel_width": "20", "radio": "ng"}],
    "radios_configuration": [{"channel_width": 80, "dfs": True, "radio": "na"}],
    "exclude_devices": [],
    "high_priority_devices": [],
}


class FakeRadioAi:
    def __init__(self) -> None:
        self.group = copy.deepcopy(RADIO_AI)
        self.posts: list[tuple[str, dict]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        if path == "/api/auth/login":
            return httpx.Response(
                200, json={}, headers={"set-cookie": f"TOKEN={make_jwt()}; Path=/", "x-csrf-token": "c"}
            )
        ok = lambda d: httpx.Response(200, json={"meta": {"rc": "ok"}, "data": d})
        if path == BASE + "/get/setting/radio_ai":
            return ok([copy.deepcopy(self.group)])
        if path == BASE + "/set/setting/radio_ai" and method == "POST":
            body: Any = json.loads(request.content)
            self.posts.append(("radio_ai", body))
            self.group = {**self.group, **body}
            return ok([copy.deepcopy(self.group)])
        return httpx.Response(404, json={})


@pytest.fixture
def make_session(settings, tmp_path):
    @contextlib.asynccontextmanager
    async def opener(net, *, entities=frozenset({"channel_ai"})):
        s = dataclasses.replace(settings, enable_writes=True, write_entities=entities, journal_dir=tmp_path / "journal")
        mcp, api = create_server(s, transport=httpx.MockTransport(net))
        try:
            async with Client(mcp) as client:
                yield Wrapped(client)
        finally:
            await api.client.aclose()

    return opener


async def raw(c, args):
    return (await c.call_tool(TOOL, args)).content[0].text


async def call(c, args):
    return json.loads(await raw(c, args))


async def apply(c, args):
    pre = await call(c, args)
    assert pre.get("ok") and not pre["errors"], pre
    return pre, await call(c, {**args, "confirm": True, "fingerprint": pre["fingerprint"]})


async def test_switching_off_sends_the_whole_group_as_the_ui_does(make_session):
    net = FakeRadioAi()
    async with make_session(net) as c:
        pre, out = await apply(c, {"enabled": False})
    assert any("stops" in w for w in pre["warnings"])
    _key, body = net.posts[0]
    assert body == {**RADIO_AI, "enabled": False}  # whole group, _id, site_id and key included
    assert out["verified"] and out["rollback"]["arguments"] == {"action": "update", "enabled": True}


async def test_start_hour_and_bands(make_session):
    net = FakeRadioAi()
    async with make_session(net) as c:
        pre, out = await apply(c, {"start_hour": 10, "bands": ["5"]})
        body = net.posts[0][1]
        assert body["cron_expr"] == "0 10 * * *" and body["radios"] == ["na"]
        assert any("10:00" in w for w in pre["warnings"])
        assert out["rollback"]["arguments"] == {"action": "update", "start_hour": 3, "bands": ["2.4", "5"]}
        # re-choosing the same bands in another order is no change
        pre = await call(c, {"bands": ["5"]})
        assert pre.get("note", "").startswith("Already") or pre.get("no_change"), pre


@pytest.mark.parametrize(
    "args,text",
    [({"start_hour": 24}, "0 to 23"), ({"bands": []}, "one or more"), ({}, "Nothing to change")],
)
async def test_bad_values_are_refused(make_session, args, text):
    net = FakeRadioAi()
    async with make_session(net) as c:
        assert text in await raw(c, args)
    assert net.posts == []


async def test_turning_it_on_warns_about_reconnects(make_session):
    net = FakeRadioAi()
    net.group["enabled"] = False
    async with make_session(net) as c:
        pre = await call(c, {"enabled": True})
    assert any("reconnect" in w for w in pre["warnings"])
