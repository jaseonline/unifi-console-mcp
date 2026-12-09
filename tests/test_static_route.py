"""Static routes (legacy `rest/routing`): create switched off, whole-route updates, type changes, tier C gates."""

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

ROUTES = "/proxy/network/api/s/default/rest/routing"
NETWORKS = "/proxy/network/api/s/default/rest/networkconf"
DEVICES = "/proxy/network/api/s/default/stat/device"
TOOL = "unifi_console_static_route"
WAN_ID = "85425c54-aa12-44a8-998e-e00820f48ff9"
LAN_ID = "98fba899-f53a-4e3d-b257-5b8e2e594189"
GW_MAC = "00:11:22:33:44:55"
NETS = [
    {"_id": LAN_ID, "name": "LAN_IoT", "purpose": "corporate", "ip_subnet": "192.0.2.1/24"},
    {"_id": WAN_ID, "name": "WAN1", "purpose": "wan"},
]
DEVS = [
    {"_id": "gw", "mac": GW_MAC, "type": "uxg", "name": "Gateway"},
    {"_id": "sw", "mac": "00:11:22:33:44:66", "type": "usw", "name": "Switch"},
]
NOTE = "approved in chat"


def make_route(ident="r1", name="Existing", **extra):
    route = {
        "_id": ident,
        "site_id": "site",
        "name": name,
        "enabled": False,
        "type": "static-route",
        "gateway_type": "default",
        "gateway_device": GW_MAC,
        "static-route_type": "nexthop-route",
        "static-route_network": "198.51.100.0/24",
        "static-route_nexthop": "192.0.2.20",
        "managed_by": "user",
        "external_id": "ext-1",
    }
    route.update(extra)
    return route


class FakeRouting:
    def __init__(self, items=()) -> None:
        self.items = {r["_id"]: copy.deepcopy(r) for r in items}
        self.log: list[tuple[str, str, object]] = []

    @staticmethod
    def env(data):
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": data})

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        if path == "/api/auth/login":
            return httpx.Response(
                200, json={}, headers={"set-cookie": f"TOKEN={make_jwt()}; Path=/", "x-csrf-token": "c"}
            )
        body: Any = json.loads(request.content) if request.content else None
        self.log.append((method, path, body))
        if path == NETWORKS:
            return self.env(NETS)
        if path == DEVICES:
            return self.env(DEVS)
        if path == ROUTES and method == "GET":
            return self.env(list(self.items.values()))
        if path == ROUTES and method == "POST":
            new = {**body, "_id": uuid.uuid4().hex, "site_id": "site", "managed_by": "user", "external_id": "x"}
            self.items[new["_id"]] = new
            return self.env([new])
        if path.startswith(ROUTES + "/"):
            ident = path.rsplit("/", 1)[1]
            if method == "PUT":
                self.items[ident] = {**self.items[ident], **body}  # the console merges and keeps old fields
                return self.env([self.items[ident]])
            if method == "DELETE":
                self.items.pop(ident, None)
                return self.env([])
        return httpx.Response(404, json={})

    def writes(self):
        return [e for e in self.log if e[0] in ("POST", "PUT", "DELETE")]


@pytest.fixture
def make_session(settings, tmp_path):
    @contextlib.asynccontextmanager
    async def opener(net: FakeRouting):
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


NEW = {
    "action": "create",
    "name": "zz-route",
    "destination": "198.51.100.0/24",
    "route_type": "nexthop",
    "next_hop": "192.0.2.20",
}


async def test_create_matches_the_capture_but_starts_off(make_session):
    net = FakeRouting()
    async with make_session(net) as c:
        pre, out = await apply(c, NEW)
    assert net.writes()[0][2] == {
        "enabled": False,
        "name": "zz-route",
        "type": "static-route",
        "static-route_nexthop": "192.0.2.20",
        "static-route_network": "198.51.100.0/24",
        "static-route_type": "nexthop-route",
        "gateway_type": "default",
        "gateway_device": GW_MAC,
    }
    assert pre["tier"] == "C" and any("switched off" in w for w in pre["warnings"])
    assert out["verified"] is True and out["rollback"] == {"action": "delete", "target": out["id"]}


async def test_interface_route_resolves_the_wan_by_name(make_session):
    net = FakeRouting()
    args = {**NEW, "route_type": "interface", "interface": "WAN1"}
    del args["next_hop"]
    async with make_session(net) as c:
        _, out = await apply(c, args)
    body = net.writes()[0][2]
    assert body["static-route_type"] == "interface-route" and body["static-route_interface"] == WAN_ID
    assert out["verified"]


async def test_interface_must_be_a_wan_or_vpn(make_session):
    async with make_session(FakeRouting()) as c:
        res = await call(c, {**NEW, "route_type": "interface", "interface": "LAN_IoT"})
    assert res["ok"] is False and "not a WAN or VPN" in res["error"]


async def test_type_change_sends_the_whole_route_and_rolls_back_by_tool_names(make_session):
    net = FakeRouting([make_route()])
    async with make_session(net) as c:
        _, out = await apply(c, {"action": "update", "target": "Existing", "route_type": "blackhole"})
    method, path, body = net.writes()[0]
    assert method == "PUT" and path.endswith("/r1") and body["_id"] == "r1" and body["static-route_type"] == "blackhole"
    assert out["verified"] and out["rollback"] == {
        "action": "update",
        "target": "r1",
        "changes": {"route_type": "nexthop"},
    }


async def test_tier_c_needs_an_approval_note(make_session):
    net = FakeRouting([make_route()])
    async with make_session(net) as c:
        pre = await call(c, {"action": "enable", "target": "Existing"})
        assert "approval_note" in pre["apply_blocked_reason"]
        res = await c.call_tool(
            TOOL, {"action": "enable", "target": "Existing", "confirm": True, "fingerprint": pre["fingerprint"]}
        )
        assert "approval_note" in res.content[0].text and net.writes() == []
        out = await call(
            c,
            {
                "action": "enable",
                "target": "Existing",
                "confirm": True,
                "fingerprint": pre["fingerprint"],
                "approval_note": NOTE,
            },
        )
    assert any("takes effect at once" in w for w in pre["warnings"])
    assert net.writes()[0][2]["enabled"] is True and out["rollback"] == {"action": "disable", "target": "r1"}


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"destination": "0.0.0.0/0"}, "default route"),
        ({"destination": "198.51.100.7/24"}, "host bits"),
        ({"route_type": "blackhole", "destination": "192.0.2.0/25"}, "drop traffic to the local network"),
        ({"next_hop": "198.51.100.1"}, "inside the destination"),
        ({"next_hop": "nope"}, "needs next_hop"),
    ],
)
async def test_unsafe_or_broken_routes_are_refused(make_session, change, message):
    net = FakeRouting()
    async with make_session(net) as c:
        pre = await call(c, {**NEW, **change})
    assert any(message in e for e in pre["errors"]), pre["errors"]
    assert net.writes() == []


async def test_overlap_with_a_lan_and_an_unreachable_next_hop_warn(make_session):
    async with make_session(FakeRouting([make_route()])) as c:
        pre = await call(c, {**NEW, "name": "other", "destination": "192.0.2.128/25", "next_hop": "203.0.113.1"})
    text = " ".join(pre["warnings"])
    assert "overlaps the local network LAN_IoT" in text and "not inside any local network" in text


async def test_delete_and_its_rollback(make_session):
    net = FakeRouting([make_route(enabled=True)])
    async with make_session(net) as c:
        pre, out = await apply(c, {"action": "delete", "target": "Existing"})
    assert net.writes()[0][:2] == ("DELETE", ROUTES + "/r1") and out["verified"]
    assert any("normal routing table" in w for w in pre["warnings"])
    assert out["rollback"] == {
        "action": "create",
        "changes": {
            "name": "Existing",
            "destination": "198.51.100.0/24",
            "route_type": "nexthop",
            "next_hop": "192.0.2.20",
            "enabled": True,
        },
    }


async def test_generic_tool_refuses_and_names_the_typed_one(make_session):
    net = FakeRouting()
    async with make_session(net) as c:
        res = await c.call_tool(
            "unifi_console_call_operation", {"operation_id": "createStaticRoute", "confirm": True, "body": {}}
        )
    assert TOOL in res.content[0].text and net.writes() == []
