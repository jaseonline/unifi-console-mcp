"""Port automations (v2 `port-automations`): created paused, names resolved, whole updates without id/index, UI rules."""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import json
import uuid
from typing import Any

import httpx
import pytest
from conftest import make_jwt
from mcp.client import Client
from test_writes import Wrapped

from unifi_console_mcp.server import create_server

AUTOS = "/proxy/network/v2/api/site/default/port-automations"
PROFILES = "/proxy/network/api/s/default/rest/portconf"
DEVICES = "/proxy/network/api/s/default/stat/device"
TAGS = "/proxy/network/v2/api/site/default/device-tags"
TOOL = "unifi_console_port_automation"
NOTE = "approved in chat"
SW1, SW2, AP = "02:00:00:00:00:51", "02:00:00:00:00:52", "02:00:00:00:00:61"
GOOD, LOCKED, DOT1X = "3f6a9c2e-7b1d-4e58-a0c4-9d2e6b8f1a37", "p-locked", "p-dot1x"
TAG_ID = "8d2f6b1a-4c7e-4a93-b5d0-2e9c7f1a6b48"
PROFILE_ROWS = [
    {"_id": GOOD, "name": "Cameras VLAN", "native_networkconf_id": "n1", "tagged_vlan_mgmt": "block_all"},
    {"_id": LOCKED, "name": "Locked", "native_networkconf_id": "n1", "port_security_enabled": True},
    {"_id": DOT1X, "name": "Dot1x", "native_networkconf_id": "n1", "dot1x_ctrl": "auto"},
    {"_id": "p-dead", "name": "Dead end", "native_networkconf_id": "", "tagged_vlan_mgmt": "block_all"},
]
DEVICE_ROWS = [
    {"mac": SW1, "name": "Switch Office", "type": "usw", "port_table": [{"port_idx": i} for i in range(1, 9)]},
    {"mac": SW2, "name": "Switch Loft", "type": "usw", "port_table": [{"port_idx": i} for i in range(1, 17)]},
    {"mac": AP, "name": "AP Hall", "type": "uap"},
]
TAG_ROWS = [{"_id": TAG_ID, "name": "Core", "member_device_macs": [SW1]}]


def make_auto(ident="a1", name="Existing", index=0, **extra):
    auto = {
        "id": ident,
        "index": index,
        "name": name,
        "enabled": False,
        "port_profile_id": GOOD,
        "match": {"mac_ouis": ["0a1b2c"], "vendor_ids": []},
        "scope": {"device_tag_ids": [], "port_range": {"from_port": 2, "to_port": 4}, "switch_macs": [SW1]},
    }
    auto.update(extra)
    return auto


class FakeAutos:
    def __init__(self, items=()) -> None:
        self.items = {a["id"]: copy.deepcopy(a) for a in items}
        self.log: list[tuple[str, str, object]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        if path == "/api/auth/login":
            return httpx.Response(
                200, json={}, headers={"set-cookie": f"TOKEN={make_jwt()}; Path=/", "x-csrf-token": "c"}
            )
        body: Any = json.loads(request.content) if request.content else None
        self.log.append((method, path, body))
        if path == PROFILES:
            return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": PROFILE_ROWS})
        if path == DEVICES:
            return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": DEVICE_ROWS})
        if path == TAGS:
            return httpx.Response(200, json=TAG_ROWS)
        if path == AUTOS and method == "GET":
            return httpx.Response(200, json=sorted(self.items.values(), key=lambda a: a["index"]))
        if path == AUTOS and method == "POST":
            if "id" in body or "index" in body:
                return httpx.Response(400, json={"message": "Validation failed"})
            nxt = max([a["index"] for a in self.items.values()], default=-1) + 1
            new = {**body, "id": str(uuid.uuid4()), "index": nxt}
            new["scope"] = {"port_range": None, **new["scope"]}
            self.items[new["id"]] = new
            return httpx.Response(201, json=new)
        if path.startswith(AUTOS + "/"):
            ident = path.rsplit("/", 1)[1]
            if method == "PUT":
                if "id" in body or "index" in body or "scope" not in body:
                    return httpx.Response(400, json={"message": "Validation failed"})
                new = {**body, "id": ident, "index": self.items[ident]["index"]}
                new["scope"] = {"port_range": None, **new["scope"]}  # left out -> stored as null
                self.items[ident] = new
                return httpx.Response(200, json=new)
            if method == "DELETE":
                self.items.pop(ident, None)
                return httpx.Response(204)
        return httpx.Response(404, json={})

    def writes(self):
        return [e for e in self.log if e[0] in ("POST", "PUT", "DELETE")]


@pytest.fixture
def make_session(settings, tmp_path):
    @contextlib.asynccontextmanager
    async def opener(net: FakeAutos):
        s = dataclasses.replace(settings, enable_writes=True, journal_dir=tmp_path / "journal")
        mcp, api = create_server(s, transport=httpx.MockTransport(net))
        try:
            async with Client(mcp) as client:
                yield Wrapped(client)
        finally:
            await api.client.aclose()

    return opener


async def call(c, args):
    res = await c.call_tool(TOOL, args)
    assert not res.is_error, res
    return json.loads(res.content[0].text)


async def apply(c, args):
    pre = await call(c, args)
    assert pre.get("ok") and not pre["errors"], pre
    out = await call(c, {**args, "confirm": True, "fingerprint": pre["fingerprint"], "approval_note": NOTE})
    return pre, out


NEW = {"action": "create", "name": "Cameras", "port_profile": "Cameras VLAN", "vendor_ids": [94, 96]}


async def test_create_on_every_switch_matches_the_capture_but_starts_paused(make_session):
    net = FakeAutos()
    async with make_session(net) as c:
        pre, out = await apply(c, NEW)
    assert net.writes()[0][2] == {
        "name": "Cameras",
        "enabled": False,
        "port_profile_id": GOOD,
        "match": {"vendor_ids": [94, 96], "mac_ouis": []},
        "scope": {"switch_macs": [], "device_tag_ids": []},
    }
    assert pre["tier"] == "C" and out["http_status"] == 201 and out["verified"] is True, out
    assert any("paused" in w for w in pre["warnings"])
    assert out["rollback"] == {"action": "delete", "target": out["id"]}


async def test_switch_names_ouis_and_a_port_range(make_session):
    net = FakeAutos()
    args = {
        **NEW,
        "vendor_ids": None,
        "mac_ouis": ["0A:1B:2C"],
        "switches": ["Switch Office"],
        "from_port": 4,
        "to_port": 4,
        "enabled": True,
    }
    async with make_session(net) as c:
        pre, out = await apply(c, {k: v for k, v in args.items() if v is not None})
    body = net.writes()[0][2]
    assert body["match"] == {"vendor_ids": [], "mac_ouis": ["0a1b2c"]}
    assert body["scope"] == {"switch_macs": [SW1], "device_tag_ids": [], "port_range": {"from_port": 4, "to_port": 4}}
    assert out["verified"], out
    assert any("ports 4-4 of Switch Office" in w for w in pre["warnings"])


async def test_moving_to_a_device_tag_drops_the_port_range(make_session):
    net = FakeAutos([make_auto()])
    async with make_session(net) as c:
        _, out = await apply(c, {"action": "update", "target": "Existing", "device_tags": ["Core"]})
    method, path, body = net.writes()[0]
    assert (method, path) == ("PUT", AUTOS + "/a1")
    assert "id" not in body and "index" not in body
    assert body["scope"] == {"switch_macs": [], "device_tag_ids": [TAG_ID]}
    assert out["verified"], out
    assert net.items["a1"]["scope"]["port_range"] is None


async def test_pause_and_resume_send_the_whole_automation(make_session):
    net = FakeAutos([make_auto(enabled=True)])
    async with make_session(net) as c:
        _, out = await apply(c, {"action": "disable", "target": "Existing"})
    body = net.writes()[0][2]
    assert body["enabled"] is False and body["match"] == {"mac_ouis": ["0a1b2c"], "vendor_ids": []}
    assert out["verified"] and out["rollback"] == {"action": "enable", "target": "a1"}


async def test_changing_only_the_ports_keeps_the_switches(make_session):
    net = FakeAutos([make_auto()])
    async with make_session(net) as c:
        _, out = await apply(c, {"action": "update", "target": "Existing", "to_port": 8})
    assert net.writes()[0][2]["scope"] == {
        "switch_macs": [SW1],
        "device_tag_ids": [],
        "port_range": {"from_port": 2, "to_port": 8},
    }
    assert out["verified"], out


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"port_profile": "Locked"}, "MAC address filter"),
        ({"port_profile": "Dot1x"}, "802.1X"),
        ({"port_profile": "Dead end"}, "blocks every tagged network"),
        ({"vendor_ids": [], "mac_ouis": ["xyz"]}, "first six hex digits"),
        ({"switches": ["AP Hall"]}, "is not a switch"),
        ({"switches": ["Switch Office"], "from_port": 3, "to_port": 12}, "has 8 ports"),
        ({"switches": ["Switch Office"], "from_port": 5, "to_port": 2}, "no higher than to_port"),
        ({"name": "bad\x07name"}, "control characters"),
    ],
)
async def test_bad_automations_are_refused(make_session, change, message):
    net = FakeAutos()
    async with make_session(net) as c:
        pre = await call(c, {**NEW, **change})
    assert any(message in e for e in pre["errors"]), pre["errors"]
    assert net.writes() == []


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"switches": ["Switch Office"], "device_tags": ["Core"]}, "not both"),
        ({"all_switches": True, "switches": ["Switch Office"]}, "cannot be combined"),
        ({"port_profile": "Nope"}, "No port profile matches"),
    ],
)
async def test_bad_inputs_are_explained(make_session, change, message):
    async with make_session(FakeAutos()) as c:
        res = await call(c, {**NEW, **change})
    assert res["ok"] is False and message in res["error"], res


async def test_create_needs_a_match(make_session):
    async with make_session(FakeAutos()) as c:
        res = await call(c, {"action": "create", "name": "x", "port_profile": "Cameras VLAN"})
    assert res["ok"] is False and "vendor_ids or mac_ouis" in res["error"]


async def test_earlier_automations_are_mentioned(make_session):
    net = FakeAutos([make_auto(enabled=True, name="First")])
    async with make_session(net) as c:
        pre = await call(c, {**NEW, "enabled": True})
    assert any("1 enabled one(s) come before" in w for w in pre["warnings"])
    assert any("Traffic Identification" in w for w in pre["warnings"])


async def test_delete_answers_204(make_session):
    net = FakeAutos([make_auto(enabled=True)])
    async with make_session(net) as c:
        pre, out = await apply(c, {"action": "delete", "target": "Existing"})
    assert net.writes()[0][:2] == ("DELETE", AUTOS + "/a1") and out["verified"], out
    assert any("stay on their ports" in w for w in pre["warnings"])
    assert out["rollback"]["action"] == "create"


async def test_generic_tool_refuses_and_names_the_typed_one(make_session):
    net = FakeAutos()
    async with make_session(net) as c:
        res = await c.call_tool(
            "unifi_console_call_operation", {"operation_id": "createPortAutomation", "confirm": True, "body": {}}
        )
    assert TOOL in res.content[0].text and net.writes() == []
