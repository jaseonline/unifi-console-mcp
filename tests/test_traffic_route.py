"""Policy-based routes (v2 `trafficroutes`): create switched off, whole-route updates, list clearing, kill switch."""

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

ROUTES = "/proxy/network/v2/api/site/default/trafficroutes"
NETWORKS = "/proxy/network/api/s/default/rest/networkconf"
TOOL = "unifi_console_traffic_route"
WAN_ID = "85425c54-aa12-44a8-998e-e00820f48ff9"
LAN_ID = "e4c2b208-d69f-48fc-b264-564f51e9cc1a"
NETS = [
    {"_id": LAN_ID, "name": "LAN_Main", "purpose": "corporate", "ip_subnet": "192.0.2.1/24"},
    {"_id": WAN_ID, "name": "WAN1", "purpose": "wan"},
]
MAC = "00:11:22:33:44:55"
NOTE = "approved in chat"


def make_route(ident="t1", name="Existing", **extra):
    route = {
        "_id": ident,
        "description": name,
        "domains": [],
        "enabled": False,
        "ip_addresses": [],
        "ip_ranges": [],
        "kill_switch_enabled": True,
        "matching_target": "INTERNET",
        "network_id": WAN_ID,
        "next_hop": "",
        "regions": [],
        "target_devices": [{"type": "ALL_CLIENTS"}],
    }
    route.update(extra)
    return route


class FakeRoutes:
    def __init__(self, items=()) -> None:
        self.items = {r["_id"]: copy.deepcopy(r) for r in items}
        self.log: list[tuple[str, str, object]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        if path == "/api/auth/login":
            return httpx.Response(
                200, json={}, headers={"set-cookie": f"TOKEN={make_jwt()}; Path=/", "x-csrf-token": "c"}
            )
        body: Any = json.loads(request.content) if request.content else None
        self.log.append((method, path, body))
        if path == NETWORKS:
            return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": NETS})
        if path == ROUTES and method == "GET":
            return httpx.Response(200, json=list(self.items.values()))
        if path == ROUTES and method == "POST":
            new = {**body, "_id": uuid.uuid4().hex}
            self.items[new["_id"]] = new
            return httpx.Response(201, json=new)
        if path.startswith(ROUTES + "/"):
            ident = path.rsplit("/", 1)[1]
            if method == "PUT":
                if body.get("_id") != ident or "target_devices" not in body:  # the console wants the whole route
                    return httpx.Response(400, json={"message": "Validation failed"})
                self.items[ident] = body
                return httpx.Response(200, json=body)
            if method == "DELETE":
                self.items.pop(ident, None)
                return httpx.Response(200)
        return httpx.Response(404, json={})

    def writes(self):
        return [e for e in self.log if e[0] in ("POST", "PUT", "DELETE")]


@pytest.fixture
def make_session(settings, tmp_path):
    @contextlib.asynccontextmanager
    async def opener(net: FakeRoutes):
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


NEW = {"action": "create", "description": "zz-route", "interface": "WAN1", "all_clients": True}


async def test_create_matches_the_capture_but_starts_off(make_session):
    net = FakeRoutes()
    async with make_session(net) as c:
        pre, out = await apply(c, NEW)
    assert net.writes()[0][2] == {
        "enabled": False,
        "description": "zz-route",
        "network_id": WAN_ID,
        "kill_switch_enabled": True,
        "target_devices": [{"type": "ALL_CLIENTS"}],
        "next_hop": "",
        "matching_target": "INTERNET",
        "ip_addresses": [],
        "ip_ranges": [],
        "domains": [],
        "regions": [],
    }
    assert pre["tier"] == "C" and out["http_status"] == 201 and out["verified"] is True
    assert out["rollback"] == {"action": "delete", "target": out["id"]}


async def test_switching_to_domains_sends_the_whole_route_and_empties_other_lists(make_session):
    net = FakeRoutes([make_route(matching_target="REGION", regions=["AE"])])
    async with make_session(net) as c:
        _, out = await apply(
            c,
            {
                "action": "update",
                "target": "Existing",
                "matching_target": "DOMAIN",
                "domains": ["example.com", "Example.org"],
                "target_networks": ["LAN_Main"],
                "target_clients": [MAC.upper()],
            },
        )
    body = net.writes()[0][2]
    assert body["_id"] == "t1" and body["regions"] == [] and body["ip_addresses"] == []
    assert body["domains"] == [
        {"domain": "example.com", "ports": [], "port_ranges": []},
        {"domain": "example.org", "ports": [], "port_ranges": []},
    ]
    assert body["target_devices"] == [{"type": "NETWORK", "network_id": LAN_ID}, {"type": "CLIENT", "client_mac": MAC}]
    assert out["verified"] and out["rollback"]["changes"]["regions"] == ["AE"]


async def test_ip_matching_builds_addresses_and_ranges(make_session):
    net = FakeRoutes([make_route()])
    async with make_session(net) as c:
        _, out = await apply(
            c,
            {
                "action": "update",
                "target": "Existing",
                "matching_target": "IP",
                "ip_addresses": ["192.0.2.10", {"ip_or_subnet": "198.51.100.0/24", "ports": [8080]}],
                "ip_ranges": ["192.0.2.20-192.0.2.50"],
            },
        )
    body = net.writes()[0][2]
    assert body["ip_addresses"] == [
        {"ip_or_subnet": "192.0.2.10", "ip_version": "v4", "ports": [], "port_ranges": []},
        {"ip_or_subnet": "198.51.100.0/24", "ip_version": "v4", "ports": [8080], "port_ranges": []},
    ]
    assert body["ip_ranges"] == [{"ip_start": "192.0.2.20", "ip_stop": "192.0.2.50", "ip_version": "v4"}]
    assert out["verified"]


async def test_enabling_a_kill_switch_for_everyone_warns_loudly_and_needs_approval(make_session):
    net = FakeRoutes([make_route()])
    async with make_session(net) as c:
        pre = await call(c, {"action": "enable", "target": "Existing"})
        res = await c.call_tool(
            TOOL, {"action": "enable", "target": "Existing", "confirm": True, "fingerprint": pre["fingerprint"]}
        )
        assert "approval_note" in res.content[0].text and net.writes() == []
        _, out = await apply(c, {"action": "enable", "target": "Existing"})
    assert any("EVERY client loses internet" in w for w in pre["warnings"])
    assert net.writes()[0][2]["enabled"] is True and out["rollback"] == {"action": "disable", "target": "t1"}


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"matching_target": "DOMAIN"}, "needs at least one entry in domains"),
        ({"matching_target": "REGION", "regions": ["GBR"]}, "two-letter country code"),
        ({"matching_target": "DOMAIN", "domains": ["not a domain"]}, "not a domain name"),
        ({"matching_target": "IP", "ip_ranges": ["192.0.2.50-192.0.2.10"]}, "lower to the higher"),
        ({"all_clients": None, "target_clients": ["nope"]}, "not a MAC address"),
    ],
)
async def test_bad_routes_are_refused(make_session, change, message):
    net = FakeRoutes()
    args = {k: v for k, v in {**NEW, **change}.items() if v is not None}
    async with make_session(net) as c:
        pre = await call(c, args)
    assert any(message in e for e in pre["errors"]), pre["errors"]
    assert net.writes() == []


async def test_interface_must_be_a_wan_or_vpn(make_session):
    async with make_session(FakeRoutes()) as c:
        res = await call(c, {**NEW, "interface": "LAN_Main"})
    assert res["ok"] is False and "not a WAN or VPN" in res["error"]


async def test_delete_with_an_empty_reply(make_session):
    net = FakeRoutes([make_route(enabled=True)])
    async with make_session(net) as c:
        pre, out = await apply(c, {"action": "delete", "target": "Existing"})
    assert net.writes()[0][:2] == ("DELETE", ROUTES + "/t1") and out["verified"]
    assert any("normal route" in w for w in pre["warnings"])
    assert out["rollback"]["action"] == "create" and out["rollback"]["changes"]["description"] == "Existing"


async def test_generic_tool_refuses_and_names_the_typed_one(make_session):
    net = FakeRoutes()
    async with make_session(net) as c:
        res = await c.call_tool(
            "unifi_console_call_operation", {"operation_id": "createTrafficRoute", "confirm": True, "body": {}}
        )
    assert TOOL in res.content[0].text and net.writes() == []
