"""Switch port profiles (legacy `rest/portconf`): whole-profile writes, `forward` from the tagging, tier by use."""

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

from unifi_console_mcp.entities.port_profile import DEFAULTS, EMPTY_DROPPED
from unifi_console_mcp.server import create_server

PROFILES = "/proxy/network/api/s/default/rest/portconf"
NETWORKS = "/proxy/network/api/s/default/rest/networkconf"
DEVICES = "/proxy/network/api/s/default/stat/device"
AUTOMATIONS = "/proxy/network/v2/api/site/default/port-automations"
TOOL = "unifi_console_port_profile"
MAIN = "095fd156-f0dc-4b35-a83c-ec96b7bb2805"
IOT = "98fba899-f53a-4e3d-b257-5b8e2e594189"
GUEST = "e4c2b208-d69f-48fc-b264-564f51e9cc1a"
WAN = "85425c54-aa12-44a8-998e-e00820f48ff9"
NETS = [
    {"_id": MAIN, "name": "Default", "purpose": "corporate"},
    {"_id": IOT, "name": "LAN_IoT", "purpose": "corporate"},
    {"_id": GUEST, "name": "Guest", "purpose": "guest"},
    {"_id": WAN, "name": "WAN1", "purpose": "wan"},
]
NOTE = "approved in chat"


def make_profile(ident="p1", name="Cameras", **extra):
    prof = {
        **copy.deepcopy(DEFAULTS),
        "_id": ident,
        "site_id": "site",
        "external_id": "ext",
        "name": name,
        "native_networkconf_id": IOT,
        "forward": "all",
        "stormctrl_bcast_rate": 100,
        "stormctrl_mcast_rate": 100,
        "stormctrl_ucast_rate": 100,
        "link_debounce": 300,
    }
    prof.update(extra)
    return prof


class FakePortconf:
    def __init__(self, items=(), used_by=None, automations=None) -> None:
        self.items = {p["_id"]: copy.deepcopy(p) for p in items}
        self.used_by = used_by  # profile id the switch's port 3 uses
        self.automations = automations  # None: a console without port automations (the list answers 404)
        self.log: list[tuple[str, str, object]] = []

    @staticmethod
    def env(data):
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": data})

    def devices(self):
        overrides = [{"port_idx": 1, "name": "Uplink", "setting_preference": "manual", "native_networkconf_id": MAIN}]
        if self.used_by:
            overrides.append(
                {
                    "port_idx": 3,
                    "name": "Cam",
                    "poe_mode": "auto",
                    "setting_preference": "auto",
                    "portconf_id": self.used_by,
                }
            )
        return [
            {"_id": "sw", "mac": "00:11:22:33:44:66", "type": "usw", "name": "Switch A", "port_overrides": overrides}
        ]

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
            return self.env(self.devices())
        if path == AUTOMATIONS and method == "GET" and self.automations is not None:
            return httpx.Response(200, json=self.automations)  # v2: a bare array
        if path == PROFILES and method == "GET":
            return self.env(list(self.items.values()))
        if path == PROFILES and method == "POST":
            new = self.store(
                {"_id": uuid.uuid4().hex, "site_id": "site", "external_id": "x", "link_debounce": 300}, body
            )
            self.items[new["_id"]] = new
            return self.env([new])
        if path.startswith(PROFILES + "/"):
            ident = path.rsplit("/", 1)[1]
            if method == "PUT":
                self.items[ident] = self.store(self.items[ident], body)
                return self.env([self.items[ident]])
            if method == "DELETE":
                if self.used_by == ident:
                    return httpx.Response(
                        400, json={"meta": {"rc": "error", "msg": "api.err.ObjectReferredByDevice"}, "data": []}
                    )
                auto = next((a for a in self.automations or [] if a["port_profile_id"] == ident), None)
                if auto:  # as captured from the UI
                    meta = {"rc": "error", "type": "PortAutomation", "id": auto["id"], "name": auto["name"]}
                    return httpx.Response(400, json={"meta": {**meta, "msg": "api.err.ObjectReferredBy"}, "data": []})
                self.items.pop(ident, None)
                return self.env([])
        return httpx.Response(404, json={})

    def writes(self):
        return [e for e in self.log if e[0] in ("POST", "PUT", "DELETE")]

    @staticmethod
    def store(old, body):
        """As the console does: empty lists and strings are dropped, and `forward` is worked out from the tagging
        (with auto, a `forward` in the body is stored as customize)."""
        new = {**old, **body}
        for k in EMPTY_DROPPED:  # the fields the live console dropped when empty
            if body.get(k) in ([], ""):
                new.pop(k, None)
        mode = new.get("tagged_vlan_mgmt")
        if mode == "auto":  # seen live: only a create without forward got "all"; an edit keeps customize
            new["forward"] = "customize" if "forward" in body or old.get("forward") == "customize" else "all"
        else:
            new["forward"] = {"custom": "customize", "block_all": "native"}.get(mode, new.get("forward"))
        return new


@pytest.fixture
def make_session(settings, tmp_path):
    @contextlib.asynccontextmanager
    async def opener(net: FakePortconf):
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


async def apply(c, args, note=None):
    pre = await call(c, args)
    assert pre.get("ok") and not pre["errors"], pre
    extra = {"approval_note": note} if note else {}
    return pre, await call(c, {**args, "confirm": True, "fingerprint": pre["fingerprint"], **extra})


async def test_create_sends_the_ui_body_without_forward(make_session):
    net = FakePortconf()
    async with make_session(net) as c:
        pre, out = await apply(c, {"action": "create", "name": "zz-profile", "native_network": "Default"})
    assert net.writes()[0][2] == {**DEFAULTS, "name": "zz-profile", "native_networkconf_id": MAIN}
    assert pre["tier"] == "A" and pre["apply_blocked_reason"] is None
    # the console dropped the empty lists and worked out forward: all
    assert out["verified"] is True and "mismatches" not in out, out
    assert out["rollback"] == {"action": "delete", "target": out["id"]}
    assert next(iter(net.items.values()))["forward"] == "all"


async def test_a_forward_the_console_got_wrong_is_reported(make_session):
    net = FakePortconf([make_profile()])
    net.store = lambda old, body: {**old, **body, "forward": "all"}  # a console that did not work forward out
    async with make_session(net) as c:
        _, out = await apply(c, {"action": "update", "target": "Cameras", "tagged_networks": "none"})
    assert out["verified"] is False
    assert {"field": "forward (worked out by the console)", "requested": "native", "stored": "all"} in out["mismatches"]


async def test_tagged_list_becomes_custom_with_the_rest_excluded(make_session):
    net = FakePortconf([make_profile()])
    async with make_session(net) as c:
        _, out = await apply(c, {"action": "update", "target": "Cameras", "tagged_networks": ["Guest"]})
    body = net.writes()[0][2]
    assert body["_id"] == "p1" and body["name"] == "Cameras"  # the whole profile, as the UI sends it
    assert body["tagged_vlan_mgmt"] == "custom" and "forward" not in body
    assert body["excluded_networkconf_ids"] == [MAIN]  # neither the native network nor a WAN
    assert net.items["p1"]["forward"] == "customize"
    assert out["verified"] and out["rollback"] == {
        "action": "update",
        "target": "p1",
        "changes": {"tagged_vlan_mgmt": "auto", "excluded_networkconf_ids": []},
    }


async def test_no_tagged_networks_is_block_all_with_native_forwarding(make_session):
    net = FakePortconf([make_profile(tagged_vlan_mgmt="custom", forward="customize", excluded_networkconf_ids=[MAIN])])
    async with make_session(net) as c:
        _, out = await apply(c, {"action": "update", "target": "Cameras", "tagged_networks": "none"})
    body = net.writes()[0][2]
    assert body["tagged_vlan_mgmt"] == "block_all" and "forward" not in body
    assert body["excluded_networkconf_ids"] == [] and out["verified"], out
    assert net.items["p1"]["forward"] == "native" and "excluded_networkconf_ids" not in net.items["p1"]


async def test_auto_stored_as_customize_is_accepted_and_forward_never_sent(make_session):
    net = FakePortconf([make_profile(forward="customize")])  # tagged auto but stored customize, as seen on the console
    async with make_session(net) as c:
        _, out = await apply(c, {"action": "update", "target": "Cameras", "name": "Cameras 2"})
    assert "forward" not in net.writes()[0][2]
    assert out["verified"] is True and net.items["p1"]["forward"] == "customize"


async def test_fixed_speed_turns_autonegotiation_off(make_session):
    net = FakePortconf([make_profile()])
    async with make_session(net) as c:
        _, out = await apply(c, {"action": "update", "target": "Cameras", "speed": 100, "poe_mode": "off"})
    body = net.writes()[0][2]
    assert (
        body["autoneg"] is False and body["speed"] == 100 and body["full_duplex"] is True and body["poe_mode"] == "off"
    )
    assert out["verified"]


async def test_storm_control_needs_a_value_for_its_type(make_session):
    net = FakePortconf([make_profile()])
    async with make_session(net) as c:
        pre = await call(
            c, {"action": "update", "target": "Cameras", "stormctrl_type": "level", "stormctrl_ucast_enabled": True}
        )
        assert any("stormctrl_ucast_level must be 1 to 100" in e for e in pre["errors"])
        _, out = await apply(
            c,
            {
                "action": "update",
                "target": "Cameras",
                "stormctrl_type": "level",
                "stormctrl_ucast_enabled": True,
                "stormctrl_ucast_level": 50,
            },
        )
    assert out["verified"] and net.writes()[0][2]["stormctrl_ucast_level"] == 50


async def test_a_profile_in_use_is_tier_c_and_names_the_ports(make_session):
    net = FakePortconf([make_profile()], used_by="p1")
    args = {"action": "update", "target": "Cameras", "native_network": "Guest", "poe_mode": "off"}
    async with make_session(net) as c:
        pre = await call(c, args)
        assert pre["tier"] == "C" and "approval_note" in pre["apply_blocked_reason"]
        res = await c.call_tool(TOOL, {**args, "confirm": True, "fingerprint": pre["fingerprint"]})
        assert "approval_note" in res.content[0].text and net.writes() == []
        _, out = await apply(c, args, note=NOTE)
    text = " ".join(pre["warnings"])
    assert "Switch A port 3" in text and "move from LAN_IoT to Guest" in text and "PoE goes off" in text
    assert out["verified"] and net.writes()[0][2]["native_networkconf_id"] == GUEST


async def test_an_unused_profile_is_tier_a(make_session):
    net = FakePortconf([make_profile()], used_by="other")
    async with make_session(net) as c:
        pre = await call(c, {"action": "update", "target": "Cameras", "name": "Renamed"})
    assert pre["tier"] == "A" and not any("port(s) use" in w for w in pre["warnings"])


async def test_delete_is_refused_while_a_port_uses_the_profile(make_session):
    net = FakePortconf([make_profile()], used_by="p1")
    async with make_session(net) as c:
        pre = await call(c, {"action": "delete", "target": "Cameras"})
    assert any("Switch A port 3" in e and "unifi_console_switch_port" in e for e in pre["errors"])
    assert net.writes() == []


def make_automation(profile_id="p1", name="Cameras by vendor"):
    return {
        "id": "a1",
        "index": 0,
        "name": name,
        "enabled": True,
        "port_profile_id": profile_id,
        "match": {"vendor_ids": [94], "mac_ouis": ["00005e"]},
        "scope": {"switch_macs": [], "device_tag_ids": [], "port_range": None},
    }


async def test_delete_is_refused_while_a_port_automation_uses_the_profile(make_session):
    net = FakePortconf([make_profile()], automations=[make_automation()])
    async with make_session(net) as c:
        pre = await call(c, {"action": "delete", "target": "Cameras"})
    assert pre["used_by"] == ["port automation: Cameras by vendor"]
    assert any("port automation: Cameras by vendor" in e for e in pre["errors"])
    assert net.writes() == []


async def test_an_edit_warns_about_port_automations_using_the_profile(make_session):
    net = FakePortconf([make_profile()], automations=[make_automation(), make_automation("p9", "Other")])
    async with make_session(net) as c:
        pre = await call(c, {"action": "update", "target": "Cameras", "name": "Renamed"})
    assert pre["used_by"] == ["port automation: Cameras by vendor"] and not pre["errors"]
    assert any("takes effect for them" in w for w in pre["warnings"])


async def test_automations_naming_other_profiles_do_not_block_a_delete(make_session):
    net = FakePortconf([make_profile()], automations=[make_automation("p9", "Other")])
    async with make_session(net) as c:
        _, out = await apply(c, {"action": "delete", "target": "Cameras"})
    assert net.writes()[0][:2] == ("DELETE", PROFILES + "/p1") and out["verified"]


async def test_only_a_404_for_port_automations_counts_as_none(make_session):
    class Failing(FakePortconf):
        def __call__(self, request):
            if request.url.path == AUTOMATIONS:
                return httpx.Response(500, json={})
            return super().__call__(request)

    net = Failing([make_profile()])
    async with make_session(net) as c:
        res = await c.call_tool(TOOL, {"action": "delete", "target": "Cameras"})
    assert "Could not check what uses this port profile" in res.content[0].text
    assert net.writes() == []


async def test_delete_of_an_unused_profile_and_its_rollback(make_session):
    net = FakePortconf([make_profile()])
    async with make_session(net) as c:
        _, out = await apply(c, {"action": "delete", "target": "Cameras"})
    assert net.writes()[0][:2] == ("DELETE", PROFILES + "/p1") and out["verified"]
    changes = out["rollback"]["changes"]
    assert out["rollback"]["action"] == "create" and changes["name"] == "Cameras"
    assert changes["native_networkconf_id"] == IOT and "forward" not in changes and "external_id" not in changes


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"native_network": "WAN1"}, "No local network matches"),
        ({"tagged_networks": ["Nope"]}, "No local network matches"),
    ],
)
async def test_unknown_or_non_local_networks_are_refused(make_session, change, message):
    net = FakePortconf([make_profile()])
    async with make_session(net) as c:
        res = await call(c, {"action": "update", "target": "Cameras", **change})
    assert res["ok"] is False and message in res["error"] and net.writes() == []


async def test_names_must_be_unique(make_session):
    net = FakePortconf([make_profile(), make_profile("p2", "Phones")])
    async with make_session(net) as c:
        pre = await call(c, {"action": "update", "target": "Phones", "name": "Cameras"})
    assert any("already called 'Cameras'" in e for e in pre["errors"])
