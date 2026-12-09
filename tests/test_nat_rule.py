"""NAT rules (v2 `nat`): created switched off with the next free index, whole-rule updates, clearing fields, filter
checks, DNAT on the inbound interface."""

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

RULES = "/proxy/network/v2/api/site/default/nat"
NETWORKS = "/proxy/network/api/s/default/rest/networkconf"
GROUPS = "/proxy/network/api/s/default/rest/firewallgroup"
TOOL = "unifi_console_nat_rule"
WAN_ID = "85425c54-aa12-44a8-998e-e00820f48ff9"
LAN_ID = "e4c2b208-d69f-48fc-b264-564f51e9cc1a"
GROUP_ID = "6a1f0c2e9b3d4a5f7e8c9d0a"
NETS = [
    {"_id": LAN_ID, "name": "LAN_Main", "purpose": "corporate", "ip_subnet": "192.0.2.1/24"},
    {"_id": WAN_ID, "name": "WAN1", "purpose": "wan"},
]
NOTE = "approved in chat"
FILTER_DEFAULTS = {"firewall_group_ids": [], "invert_address": False, "invert_port": False}


def stored_filter(flt):
    return {**FILTER_DEFAULTS, **flt}


def make_rule(ident="n1", name="Existing", **extra):
    rule = {
        "_id": ident,
        "description": name,
        "destination_filter": stored_filter({"filter_type": "NONE"}),
        "enabled": False,
        "exclude": False,
        "ip_address": "198.51.100.10",
        "ip_version": "IPV4",
        "is_predefined": False,
        "logging": False,
        "out_interface": WAN_ID,
        "pppoe_use_base_interface": False,
        "protocol": "tcp_udp",
        "port": "8080",
        "rule_index": 0,
        "setting_preference": "manual",
        "source_filter": stored_filter({"filter_type": "NONE"}),
        "type": "SNAT",
    }
    rule.update(extra)
    return rule


class FakeNat:
    """Stores what it is sent, fills each filter's defaults, keeps only what a PUT carries (as captured) and refuses a
    create whose rule_index another rule has (as the console did live)."""

    def __init__(self, items=()) -> None:
        self.items = {r["_id"]: copy.deepcopy(r) for r in items}
        self.log: list[tuple[str, str, object]] = []

    @staticmethod
    def store(body):
        out = dict(body)
        for key in ("source_filter", "destination_filter"):
            if key in out:
                out[key] = stored_filter(out[key])
        return out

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
        if path == GROUPS:
            return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [{"_id": GROUP_ID, "name": "Servers"}]})
        if path == RULES and method == "GET":
            return httpx.Response(200, json=list(self.items.values()))
        if path == RULES and method == "POST":
            if any(r.get("rule_index") == body.get("rule_index") for r in self.items.values()):
                return httpx.Response(
                    400, json={"code": "api.err.NatRuleInvalidParameters", "message": "duplicate rule_index"}
                )
            new = self.store({**body, "_id": str(uuid.uuid4())})
            self.items[new["_id"]] = new
            return httpx.Response(201, json=new)
        if path.startswith(RULES + "/"):
            ident = path.rsplit("/", 1)[1]
            if method == "PUT":
                if body.get("_id") != ident or "type" not in body:
                    return httpx.Response(400, json={"message": "Validation failed"})
                self.items[ident] = self.store(body)
                return httpx.Response(200, json=self.items[ident])
            if method == "DELETE":
                self.items.pop(ident, None)
                return httpx.Response(200)
        return httpx.Response(404, json={})

    def writes(self):
        return [e for e in self.log if e[0] in ("POST", "PUT", "DELETE")]


@pytest.fixture
def make_session(settings, tmp_path):
    @contextlib.asynccontextmanager
    async def opener(net: FakeNat):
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


NEW = {"action": "create", "description": "zz-nat", "type": "MASQUERADE", "interface": "WAN1"}


async def test_create_matches_the_capture_but_starts_off(make_session):
    net = FakeNat()
    async with make_session(net) as c:
        pre, out = await apply(c, NEW)
    assert net.writes()[0][2] == {
        "enabled": False,
        "rule_index": 0,
        "is_predefined": False,
        "description": "zz-nat",
        "type": "MASQUERADE",
        "ip_version": "IPV4",
        "out_interface": WAN_ID,
        "protocol": "all",
        "source_filter": {"filter_type": "NONE"},
        "destination_filter": {"filter_type": "NONE"},
        "setting_preference": "manual",
        "logging": False,
        "exclude": False,
        "pppoe_use_base_interface": False,
    }
    assert pre["tier"] == "C" and out["http_status"] == 201 and out["verified"] is True
    assert any("switched off" in w for w in pre["warnings"])
    assert out["rollback"] == {"action": "delete", "target": out["id"]}


async def test_snat_with_an_ipv6_interface_id_filter(make_session):
    net = FakeNat()
    flt = {"filter_type": "IID_AND_PORT", "iid": "::ff:40ff:fe00:b/::ffff:ffff:ffff:ffff"}
    args = {
        **NEW,
        "type": "SNAT",
        "ip_version": "IPV6",
        "ip_address": "2001:db8::10",
        "source_filter": flt,
        "enabled": True,
    }
    async with make_session(net) as c:
        pre, out = await apply(c, args)
    body = net.writes()[0][2]
    assert body["source_filter"] == flt and body["ip_address"] == "2001:db8::10" and body["enabled"] is True
    assert out["verified"], out
    assert any("translated to 2001:db8::10" in w for w in pre["warnings"])


async def test_clearing_the_port_leaves_it_out_of_the_whole_rule(make_session):
    net = FakeNat([make_rule()])
    async with make_session(net) as c:
        _, out = await apply(c, {"action": "update", "target": "Existing", "port": "", "protocol": "all"})
    body = net.writes()[0][2]
    assert "port" not in body and body["_id"] == "n1" and body["ip_address"] == "198.51.100.10"
    assert out["verified"], out
    assert "port" not in net.items["n1"]
    assert out["rollback"]["changes"] == {"port": "8080", "protocol": "tcp_udp"}


async def test_rollback_of_a_new_port_clears_it_again(make_session):
    net = FakeNat([make_rule(port=None)])
    del net.items["n1"]["port"]
    async with make_session(net) as c:
        _, out = await apply(c, {"action": "update", "target": "Existing", "port": "9000"})
    assert out["verified"] and out["rollback"]["changes"] == {"port": ""}


async def test_a_filter_is_replaced_whole_and_checked_on_read_back(make_session):
    old = stored_filter({"filter_type": "ADDRESS_AND_PORT", "address": "192.0.2.0/24", "port": "443"})
    net = FakeNat([make_rule(source_filter=old)])
    async with make_session(net) as c:
        _, out = await apply(
            c,
            {
                "action": "update",
                "target": "Existing",
                "source_filter": {"filter_type": "ADDRESS_AND_PORT", "firewall_group_ids": [GROUP_ID]},
            },
        )
    assert net.writes()[0][2]["source_filter"] == {"filter_type": "ADDRESS_AND_PORT", "firewall_group_ids": [GROUP_ID]}
    assert out["verified"], out


async def test_enable_and_its_rollback(make_session):
    net = FakeNat([make_rule()])
    async with make_session(net) as c:
        pre, out = await apply(c, {"action": "enable", "target": "Existing"})
    assert net.writes()[0][2]["enabled"] is True and out["rollback"] == {"action": "disable", "target": "n1"}
    assert any("cut the matching clients off" in w for w in pre["warnings"])


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"type": "SNAT"}, "SNAT needs ip_address"),
        ({"type": "SNAT", "ip_address": "2001:db8::1"}, "is IPv6 but the rule is IPv4"),
        ({"ip_address": "198.51.100.1"}, "MASQUERADE uses the interface's own address"),
        ({"type": "SNAT", "ip_address": "198.51.100.1", "port": "8080"}, "needs protocol tcp"),
        ({"source_filter": {"filter_type": "IID_AND_PORT", "iid": "::10"}}, "needs ip_version IPV6"),
        ({"source_filter": {"filter_type": "ADDRESS_AND_PORT", "address": "nope"}}, "not an IP address or subnet"),
        ({"source_filter": {"filter_type": "ADDRESS_AND_PORT"}}, "needs an address, a port"),
        ({"destination_filter": {"filter_type": "ADDRESS_AND_PORT", "port": "443"}}, "a port needs protocol"),
        ({"source_filter": {"filter_type": "ADDRESS_AND_PORT", "firewall_group_ids": ["x"]}}, "does not exist"),
        ({"protocol": "tcp", "destination_filter": {"filter_type": "ADDRESS_AND_PORT", "port": "99999"}}, "not a port"),
    ],
)
async def test_bad_rules_are_refused(make_session, change, message):
    net = FakeNat()
    async with make_session(net) as c:
        pre = await call(c, {**NEW, **change})
    assert any(message in e for e in pre["errors"]), pre["errors"]
    assert net.writes() == []


async def test_unknown_types_and_filter_fields_are_refused(make_session):
    net = FakeNat()
    async with make_session(net) as c:
        res = await c.call_tool(TOOL, {**NEW, "type": "REDIRECT"})
        assert res.is_error and "'DNAT'" in res.content[0].text, res
        bad = await call(c, {**NEW, "source_filter": {"filter_type": "NONE", "bogus": 1}})
    assert bad["ok"] is False and "Unknown filter field" in bad["error"] and net.writes() == []


async def test_a_new_rule_takes_the_next_free_index(make_session):
    net = FakeNat([make_rule(), make_rule("n2", "Second", rule_index=3)])
    async with make_session(net) as c:
        _, out = await apply(c, NEW)
    assert net.writes()[0][2]["rule_index"] == 4 and out["http_status"] == 201


DNAT = {
    "action": "create",
    "description": "ZZTEST",
    "type": "DNAT",
    "interface": "LAN_Main",
    "ip_address": "192.0.2.20",
    "destination_filter": {"filter_type": "NETWORK_CONF", "network_conf_id": "LAN_Main", "invert_address": True},
}


async def test_dnat_matches_the_capture_on_the_inbound_interface(make_session):
    net = FakeNat([make_rule()])
    async with make_session(net) as c:
        _, out = await apply(c, DNAT)
    body = net.writes()[0][2]
    # nat-dnat.har, apart from `enabled` (the UI creates rules switched on)
    assert body == {
        "enabled": False,
        "rule_index": 1,
        "is_predefined": False,
        "description": "ZZTEST",
        "type": "DNAT",
        "ip_version": "IPV4",
        "in_interface": LAN_ID,
        "protocol": "all",
        "source_filter": {"filter_type": "NONE"},
        "destination_filter": {"filter_type": "NETWORK_CONF", "network_conf_id": LAN_ID, "invert_address": True},
        "ip_address": "192.0.2.20",
        "setting_preference": "manual",
        "logging": False,
        "exclude": False,
        "pppoe_use_base_interface": False,
    }
    assert out["verified"], out


async def test_enabled_dnat_explains_the_redirect(make_session):
    async with make_session(FakeNat()) as c:
        pre = await call(c, {**DNAT, "enabled": True})
    assert not pre["errors"], pre
    assert any("arriving on LAN_Main has its destination translated to 192.0.2.20" in w for w in pre["warnings"])
    assert any("not network LAN_Main" in w for w in pre["warnings"])


async def test_dnat_on_a_wan_points_at_port_forwards(make_session):
    async with make_session(FakeNat()) as c:
        pre = await call(c, {**DNAT, "interface": "WAN1"})
    assert not pre["errors"] and any("unifi_console_port_forward" in w for w in pre["warnings"])


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"ip_address": ""}, "DNAT needs ip_address"),
        ({"destination_filter": {"filter_type": "NETWORK_CONF"}}, "needs network_conf_id"),
        (
            {"destination_filter": {"filter_type": "NETWORK_CONF", "network_conf_id": LAN_ID, "address": "192.0.2.1"}},
            "takes no address",
        ),
        (
            {"source_filter": {"filter_type": "ADDRESS_AND_PORT", "network_conf_id": LAN_ID}},
            "needs filter_type NETWORK_CONF",
        ),
    ],
)
async def test_bad_dnat_rules_are_refused(make_session, change, message):
    net = FakeNat()
    async with make_session(net) as c:
        pre = await call(c, {**DNAT, **change})
    assert any(message in e for e in pre["errors"]), pre["errors"]
    assert net.writes() == []


async def test_a_single_host_with_a_prefix_is_refused(make_session):
    async with make_session(FakeNat()) as c:
        pre = await call(c, {**NEW, "source_filter": {"filter_type": "ADDRESS_AND_PORT", "address": "192.0.2.1/32"}})
        ok = await call(c, {**NEW, "source_filter": {"filter_type": "ADDRESS_AND_PORT", "address": "192.0.2.0/24"}})
    assert any("as '192.0.2.1', without a prefix length" in e for e in pre["errors"]), pre["errors"]
    assert not ok["errors"]


async def test_a_rule_cannot_switch_between_dnat_and_snat(make_session):
    net = FakeNat([make_rule()])
    async with make_session(net) as c:
        pre = await call(c, {"action": "update", "target": "Existing", "type": "DNAT"})
    assert any("cannot change between DNAT" in e for e in pre["errors"]) and net.writes() == []


async def test_a_lan_interface_is_only_a_warning(make_session):
    async with make_session(FakeNat()) as c:
        pre = await call(c, {**NEW, "interface": "LAN_Main"})
    assert not pre["errors"] and any("is not a WAN" in w for w in pre["warnings"])


async def test_predefined_rules_are_left_alone(make_session):
    net = FakeNat([make_rule(is_predefined=True)])
    async with make_session(net) as c:
        upd = await call(c, {"action": "update", "target": "Existing", "logging": True})
        dele = await call(c, {"action": "delete", "target": "Existing"})
    assert any("predefined" in e for e in upd["errors"]) and any("predefined" in e for e in dele["errors"])


async def test_delete_with_an_empty_reply(make_session):
    net = FakeNat([make_rule(enabled=True)])
    async with make_session(net) as c:
        pre, out = await apply(c, {"action": "delete", "target": "Existing"})
    assert net.writes()[0][:2] == ("DELETE", RULES + "/n1") and out["verified"]
    assert any("default NAT" in w for w in pre["warnings"])
    assert out["rollback"]["action"] == "create" and out["rollback"]["changes"]["description"] == "Existing"


async def test_generic_tool_refuses_and_names_the_typed_one(make_session):
    net = FakeNat()
    async with make_session(net) as c:
        res = await c.call_tool(
            "unifi_console_call_operation", {"operation_id": "createNatRule", "confirm": True, "body": {}}
        )
    assert TOOL in res.content[0].text and net.writes() == []
