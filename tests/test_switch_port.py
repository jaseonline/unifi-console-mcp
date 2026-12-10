"""Switch port settings through the write framework: whole port_overrides array, one port per call, protections, health guard."""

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

API = "/proxy/network/api/s/default"
DEVICES, BASIC, NETS, STA, PROFILES = (
    f"{API}/stat/device",
    f"{API}/stat/device-basic",
    f"{API}/rest/networkconf",
    f"{API}/stat/sta",
    f"{API}/rest/portconf",
)
PROFILE_ID = "pc-1"
TOOL = "unifi_console_switch_port"
NOTE = "plan claude/unifi-console-switch-port-plan-2026-10-18.md, approved in chat"
N_PRIV, N_IOT, N_SON = "n-priv", "n-iot", "n-son"
SW, SW_MAC = "sw-a", "aa:00:00:00:00:01"
GW_MAC, AP_MAC = "aa:00:00:00:00:10", "aa:00:00:00:00:20"


def entry(idx, **kw):
    base = {
        "port_idx": idx,
        "name": f"Port {idx}",
        "forward": "all",
        "native_networkconf_id": N_PRIV,
        "isolation": False,
        "poe_mode": "auto",
        "stp_port_mode": True,
        "flow_control_enabled": True,
        "autoneg": True,
        "lldpmed_enabled": True,
    }
    return {**base, **kw}


def overrides():
    return [
        entry(1, name="Gateway", poe_mode="off", stp_edge_state="auto"),
        entry(
            2,
            name="Sonos Playbar",
            native_networkconf_id=N_SON,
            stormctrl_bcast_enabled=True,
            stormctrl_bcast_rate=300,
            stormctrl_type="rate",
        ),
        entry(3, name="AP", link_debounce_auto=True),
        entry(4, name="Cloud Key"),
        entry(5, name="spare"),
        entry(
            7,
            name="odd",
            forward="customize",
            excluded_networkconf_ids=[N_IOT],
            dot1x_ctrl="force_authorized",
            port_security_enabled=False,
        ),
    ]


def port_table():
    rows = []
    for i in range(1, 9):
        rows.append(
            {
                "port_idx": i,
                "name": f"Port {i}",
                "up": i in (1, 2, 3, 4),
                "is_uplink": i == 1,
                "poe_caps": 0 if i == 1 else 7,
                "poe_enable": i in (3, 4),
                "poe_power": "6.5" if i in (3, 4) else "0.00",
            }
        )
    return rows


def switch():
    return {
        "_id": SW,
        "mac": SW_MAC,
        "name": "Switch A",
        "type": "usw",
        "model": "USL16P",
        "state": 1,
        "adopted": True,
        "config_network": {"ip": "192.168.1.3"},
        "stp_priority": "4096",
        "port_overrides": overrides(),
        "port_table": port_table(),
        "uplink": {"port_idx": 1, "type": "wire", "uplink_mac": GW_MAC, "uplink_device_name": "Gateway"},
    }


def devices():
    return [
        switch(),
        {"_id": "gw", "mac": GW_MAC, "name": "Gateway", "type": "ugw", "state": 1, "adopted": True, "uplink": {}},
        {
            "_id": "ap",
            "mac": AP_MAC,
            "name": "AP Pro",
            "type": "uap",
            "state": 1,
            "adopted": True,
            "uplink": {"uplink_mac": SW_MAC, "uplink_remote_port": 3, "type": "wire"},
        },
    ]


class FakeSwitchNet:
    def __init__(self) -> None:
        self.devs = devices()
        self.log: list[tuple[str, str, object]] = []
        self.mutate = None  # fn(overrides) -> overrides, applied on every PUT (a console that alters other entries)
        self.ap_down_on_put = False
        self.provisioning_reads = 0  # after the first PUT the AP shows state 5 for this many health reads
        self.fail_after = None
        self.n_writes = 0
        self.drift = False  # live counters on the device record change on every read, as on a real console
        self.reads = 0
        self.stale_reads = 0  # device reads served from before the write, as when the console applies a change late
        self._stale_snapshot = None

    def sw(self):
        return self.devs[0]

    def ov(self):
        return copy.deepcopy(self.sw()["port_overrides"])

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        if path == "/api/auth/login":
            return httpx.Response(
                200, json={}, headers={"set-cookie": f"TOKEN={make_jwt()}; Path=/", "x-csrf-token": "c"}
            )
        wrap = lambda x: {"meta": {"rc": "ok"}, "data": x}
        if method == "GET":
            if path == DEVICES:
                if self.stale_reads:
                    if self._stale_snapshot is None:
                        self._stale_snapshot = copy.deepcopy(self.devs)
                    elif self.n_writes > 0:
                        self.stale_reads -= 1
                        return httpx.Response(200, json=wrap(copy.deepcopy(self._stale_snapshot)))
                if self.drift:
                    self.reads += 1
                    self.sw().update(
                        {"_uptime": 1000 + self.reads, "total_used_power": 18.0 - self.reads / 7, "satisfaction": 100}
                    )
                return httpx.Response(200, json=wrap(copy.deepcopy(self.devs)))
            if path == BASIC:
                if self.devs[2]["state"] == 5:
                    self.provisioning_reads -= 1
                    if self.provisioning_reads < 0:
                        self.devs[2]["state"] = 1
                return httpx.Response(
                    200, json=wrap([{k: d[k] for k in ("mac", "name", "type", "state", "adopted")} for d in self.devs])
                )
            if path == NETS:
                return httpx.Response(
                    200,
                    json=wrap(
                        [
                            {
                                "_id": N_PRIV,
                                "name": "LAN_Private",
                                "purpose": "corporate",
                                "ip_subnet": "192.168.1.1/24",
                            },
                            {"_id": N_IOT, "name": "LAN_IoT", "purpose": "corporate", "ip_subnet": "10.88.1.1/24"},
                            {"_id": N_SON, "name": "LAN_Sonos", "purpose": "corporate", "ip_subnet": "10.88.2.1/24"},
                        ]
                    ),
                )
            if path == PROFILES:
                return httpx.Response(200, json=wrap([{"_id": PROFILE_ID, "name": "Cameras", "forward": "native"}]))
            if path == STA:
                return httpx.Response(
                    200,
                    json=wrap(
                        [
                            {"mac": "c1", "name": "Sonos Playbar", "sw_mac": SW_MAC, "sw_port": 2, "ip": "10.88.2.5"},
                            {
                                "mac": "c2",
                                "name": "Cloud Key Gen2 Plus",
                                "sw_mac": SW_MAC,
                                "sw_port": 4,
                                "ip": "127.0.0.1",
                            },
                        ]
                    ),
                )
            return httpx.Response(404, json={})
        body: Any = json.loads(request.content) if request.content else None
        self.log.append((method, path, body))
        self.n_writes += 1
        if self.fail_after is not None and self.n_writes > self.fail_after:
            return httpx.Response(500, json={"message": "boom"})
        if method == "PUT" and path == f"{API}/rest/device/{SW}":
            assert set(body) == {"port_overrides"}, body
            arr = copy.deepcopy(body["port_overrides"])
            self.sw()["port_overrides"] = self.mutate(arr) if self.mutate else arr
            if self.ap_down_on_put and self.n_writes == 1:
                self.devs[2]["state"] = 0
            if self.provisioning_reads and self.n_writes == 1:
                self.devs[2]["state"] = 5
            return httpx.Response(200, json=wrap([self.sw()]))
        return httpx.Response(404, json={})

    def writes(self):
        return [e for e in self.log if "login" not in e[1]]


@pytest.fixture
def make_session(settings, tmp_path, monkeypatch):
    monkeypatch.setattr("unifi_console_mcp.entities.switch_port.socket.gethostbyname", lambda host: "127.0.0.1")

    @contextlib.asynccontextmanager
    async def opener(net, *, entities=frozenset({"switch_port"}), writes=True, force_fail=False, provision_wait=10.0):
        s = dataclasses.replace(
            settings,
            enable_writes=writes,
            write_entities=entities,
            journal_dir=tmp_path / "journal",
            dns_probe_window=1.0,
            dns_probe_force_fail=force_fail,
            provision_wait=provision_wait,
        )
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
    res = await c.call_tool(TOOL, args)
    assert not res.is_error, res
    return json.loads(res.content[0].text)


async def apply(c, args, note=NOTE):
    pre = await call(c, args)
    assert pre.get("ok") and not pre["errors"], pre
    return pre, await call(c, {**args, "confirm": True, "fingerprint": pre["fingerprint"], "approval_note": note})


def ent(arr, idx):
    return next((e for e in arr if e["port_idx"] == idx), None)


def untouched(before, after, *ports):
    for e in before:
        if e["port_idx"] not in ports:
            assert ent(after, e["port_idx"]) == e


# ------------------------------------------------------------------------------------------------ add, edit, reset
async def test_rename_a_port_without_an_entry_adds_one_and_sends_everything_else_unchanged(make_session):
    net = FakeSwitchNet()
    before = net.ov()
    async with make_session(net) as c:
        pre, out = await apply(c, {"target": "Switch A", "port": 6, "name": "Spare 6"})
    assert pre["request"]["body_fields"] == ["port_overrides"]
    assert pre["after"]["name"] == "Spare 6" and pre["before"] is None
    assert any("no saved settings yet" in w for w in pre["warnings"])
    sent = net.writes()[0][2]["port_overrides"]
    untouched(before, sent, 6)
    new = ent(sent, 6)
    assert new["name"] == "Spare 6" and new["native_networkconf_id"] == N_PRIV and new["poe_mode"] == "auto"
    assert out["applied"] and out["verified"] and out["guard"]["probe_after"] == "ok"
    untouched(before, net.ov(), 6)
    assert out["rollback"]["arguments"] == {"action": "update", "target": "Switch A", "port": 6, "reset": True}


async def test_fingerprint_ignores_live_counters_on_the_device_record(make_session):
    """Regression: `_uptime` and `total_used_power` changed on every read, so no preview could ever be confirmed."""
    net = FakeSwitchNet()
    net.drift = True
    args = {"target": "Switch A", "port": 5, "isolation": True}
    async with make_session(net) as c:
        first, second = await call(c, args), await call(c, args)
        assert first["fingerprint"] == second["fingerprint"]
        out = await call(c, {**args, "confirm": True, "fingerprint": first["fingerprint"], "approval_note": NOTE})
    assert out["applied"] and out["verified"]
    assert ent(net.ov(), 5)["isolation"] is True


async def test_preview_is_still_stale_when_another_port_changes_meanwhile(make_session):
    net = FakeSwitchNet()
    net.drift = True
    args = {"target": "Switch A", "port": 5, "isolation": True}
    async with make_session(net) as c:
        pre = await call(c, args)
        ent(net.sw()["port_overrides"], 3)["name"] = "AP renamed in the UI"  # someone edits another port
        res = await raw(c, {**args, "confirm": True, "fingerprint": pre["fingerprint"], "approval_note": NOTE})
    assert "differs from the preview" in res
    assert net.writes() == []


async def test_edit_an_uneven_entry_changes_only_the_asked_fields(make_session):
    net = FakeSwitchNet()
    before = net.ov()
    async with make_session(net) as c:
        pre, out = await apply(c, {"target": SW_MAC, "port": 5, "isolation": True, "bpdu_guard": True})
    assert pre["diff"] and set(pre["diff"]) == {"isolation", "stp_bpdu_guard_enabled"}
    now = net.ov()
    untouched(before, now, 5)
    assert ent(now, 5)["isolation"] is True and ent(now, 5)["stp_bpdu_guard_enabled"] is True
    assert out["verified"] and out["rollback"]["arguments"]["isolation"] is False


async def test_reset_removes_an_untouched_entry_only(make_session):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        await apply(c, {"target": "Switch A", "port": 6, "name": "x"})
        _, out = await apply(c, {"target": "Switch A", "port": 6, "reset": True})
        assert ent(net.ov(), 6) is None and out["verified"]
        refused = await raw(c, {"target": "Switch A", "port": 7, "reset": True})
        assert "beyond what this tool creates" in refused
        assert "no saved settings" in await raw(c, {"target": "Switch A", "port": 8, "reset": True})
        assert "reset takes no other fields" in await raw(
            c, {"target": "Switch A", "port": 6, "reset": True, "name": "q"}
        )


async def test_storm_control_and_native_network_by_name(make_session):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        await apply(
            c,
            {
                "target": "Switch A",
                "port": 5,
                "native_network": "LAN_IoT",
                "storm_control": {"unicast": {"enabled": True, "rate": 500}},
            },
        )
    e = ent(net.ov(), 5)
    assert (
        e["native_networkconf_id"] == N_IOT
        and e["stormctrl_ucast_enabled"] is True
        and e["stormctrl_ucast_rate"] == 500
    )


async def test_storm_control_rollback_survives_the_two_part_stormctrl_type_key(make_session):
    # Setting a storm threshold also writes stormctrl_type, a key with only two parts; building the rollback used to
    # unpack it as three and raised after the write had already succeeded.
    net = FakeSwitchNet()
    async with make_session(net) as c:
        _, out = await apply(c, {"target": "Switch A", "port": 2, "storm_control": {"unicast": {"enabled": False}}})
        assert out["verified"] and out["rollback"]["arguments"]["target"] == "Switch A"
        _, out = await apply(c, {"target": "Switch A", "port": 5, "storm_control": {"unicast": {"rate": 700}}})
        assert out["verified"] and "rollback" in out


async def test_a_stale_first_read_back_is_retried_before_it_counts_as_a_mismatch(make_session):
    net = FakeSwitchNet()
    net.stale_reads = 2
    async with make_session(net) as c:
        _, out = await apply(c, {"target": "Switch A", "port": 5, "storm_control": {"unicast": {"rate": 700}}})
    assert out["verified"], out
    assert ent(net.ov(), 5)["stormctrl_ucast_rate"] == 700


async def test_blocked_networks_need_customize_mode(make_session):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        assert "customize" in await raw(c, {"target": "Switch A", "port": 5, "blocked_networks": ["LAN_IoT"]})
        await apply(c, {"target": "Switch A", "port": 7, "blocked_networks": ["LAN_IoT", "LAN_Sonos"]})
        assert "not a network" in await raw(c, {"target": "Switch A", "port": 7, "blocked_networks": ["nope"]})
    assert ent(net.ov(), 7)["excluded_networkconf_ids"] == [N_IOT, N_SON]


# ------------------------------------------------------------------------------------------------ validation
@pytest.mark.parametrize(
    "args,text",
    [
        ({"port": 99, "name": "x"}, "no port 99"),
        ({"port": 1, "poe_mode": "off", "acknowledge_infrastructure": True}, "not a PoE port"),
        ({"port": 5, "native_network": "nope"}, "not a network"),
        ({"port": 5, "storm_control": {"unicast": {"rate": 0}}}, "whole number"),
        ({"port": 5, "storm_control": {"unicast": {"rate": 10**9}}}, "whole number"),
        ({"port": 5}, "Nothing to change"),
        ({"port": 5, "name": " "}, "1 to 64"),
    ],
)
async def test_bad_requests_are_refused(make_session, args, text):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        assert text in await raw(c, {"target": "Switch A", **args})
    assert net.writes() == []


async def test_target_must_be_a_switch(make_session):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        assert "not a switch" in await raw(c, {"target": "Gateway", "port": 1, "name": "x"})
        assert "No switch" in await raw(c, {"target": "nope", "port": 1, "name": "x"})
        assert "Extra inputs" in await raw(c, {"target": "Switch A", "port": 5, "port_security": True})


# ------------------------------------------------------------------------------------------------ protections
@pytest.mark.parametrize("port,what", [(1, "uplink"), (3, "AP Pro"), (4, "console")])
async def test_risky_fields_on_infrastructure_ports_are_refused_unless_acknowledged(make_session, port, what):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        for args in (
            {"poe_mode": "off"} if port != 1 else {"isolation": True},
            {"native_network": "LAN_IoT"},
            {"bpdu_guard": True},
            {"storm_control": {"broadcast": {"enabled": True}}},
            {"stp_uplink": True},
            {"stp_edge": "enabled"},
        ):
            pre = await call(c, {"target": "Switch A", "port": port, **args})
            assert any("Infrastructure stop" in e and what in e for e in pre["errors"]), (port, args, pre["errors"])
            assert "Infrastructure stop" in await raw(
                c,
                {
                    "target": "Switch A",
                    "port": port,
                    **args,
                    "confirm": True,
                    "fingerprint": pre["fingerprint"],
                    "approval_note": NOTE,
                },
            )
    assert net.writes() == []


async def test_name_is_always_allowed_and_acknowledgement_unlocks_the_rest(make_session):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        pre, out = await apply(c, {"target": "Switch A", "port": 1, "name": "Gateway link"})
        assert out["verified"] and ent(net.ov(), 1)["name"] == "Gateway link"
        pre, out = await apply(
            c, {"target": "Switch A", "port": 3, "isolation": True, "acknowledge_infrastructure": True}
        )
        assert any("Acknowledged" in w for w in pre["warnings"]) and out["verified"]


async def test_client_port_warnings(make_session):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        pre = await call(c, {"target": "Switch A", "port": 2, "poe_mode": "off", "native_network": "LAN_IoT"})
    text = " ".join(pre["warnings"])
    assert not pre["errors"] and "Sonos Playbar" in text and "native VLAN moves from LAN_Sonos to LAN_IoT" in text
    assert "client" in pre["warnings"][0]


async def test_poe_off_on_a_port_drawing_power_is_warned(make_session):
    net = FakeSwitchNet()
    net.sw()["port_table"][1]["poe_enable"], net.sw()["port_table"][1]["poe_power"] = True, "9.1"
    async with make_session(net) as c:
        pre = await call(c, {"target": "Switch A", "port": 2, "poe_mode": "off"})
    assert any("9.1 W" in w for w in pre["warnings"])


# ------------------------------------------------------------------------------------------------ verification and safety net
async def test_verification_catches_a_console_that_alters_other_entries(make_session):
    net = FakeSwitchNet()
    net.mutate = lambda arr: [e for e in arr if e["port_idx"] != 5]
    async with make_session(net) as c:
        _, out = await apply(c, {"target": "Switch A", "port": 6, "name": "x"})
    assert out["verified"] is False and "attention" in out
    assert any(m["field"].startswith("port 5") for m in out["mismatches"])


async def test_health_guard_failure_restores_the_previous_array_once(make_session):
    net = FakeSwitchNet()
    net.ap_down_on_put = True
    before = net.ov()
    async with make_session(net) as c:
        _, out = await apply(c, {"target": "Switch A", "port": 6, "name": "x"})
    assert out["applied"] is False and out["guard"]["auto_restored"] and out["guard"]["restore_verified"]
    assert "AP Pro" in out["guard"]["probe_after"]
    assert net.ov() == before
    assert len(net.writes()) == 2


async def test_forced_failure_switch_proves_the_restore(make_session):
    net = FakeSwitchNet()
    before = net.ov()
    async with make_session(net, force_fail=True) as c:
        _, out = await apply(c, {"target": "Switch A", "port": 5, "isolation": True})
    assert out["applied"] is False and out["guard"]["auto_restored"] and net.ov() == before
    assert "forced failure" in out["guard"]["probe_after"]


async def test_failed_restore_is_reported_loudly(make_session):
    net = FakeSwitchNet()
    net.ap_down_on_put = True
    net.fail_after = 1
    async with make_session(net) as c:
        _, out = await apply(c, {"target": "Switch A", "port": 6, "name": "x"})
    assert out["guard"].get("restore_error") and "restore failed" in out["attention"]


async def test_a_device_already_down_is_not_blamed(make_session):
    net = FakeSwitchNet()
    net.devs[2]["state"] = 0
    async with make_session(net) as c:
        _, out = await apply(c, {"target": "Switch A", "port": 6, "name": "x"})
    assert out["applied"] and out["guard"]["probe_after"] == "ok"


# ------------------------------------------------------------------------------------------------ gates
async def test_gates_and_stale_fingerprint(make_session):
    net = FakeSwitchNet()
    args = {"target": "Switch A", "port": 6, "name": "x"}
    async with make_session(net, writes=False) as c:
        assert (await call(c, args))["apply_blocked_reason"]
    async with make_session(net, entities=frozenset({"port_forward"})) as c:
        pre = await call(c, args)
        assert "WRITE_ENTITIES allowlist" in await raw(
            c, {**args, "confirm": True, "fingerprint": pre["fingerprint"], "approval_note": NOTE}
        )
    async with make_session(net) as c:
        pre = await call(c, args)
        assert "approval_note" in await raw(c, {**args, "confirm": True, "fingerprint": pre["fingerprint"]})
        net.sw()["port_overrides"].append(entry(8, name="changed meanwhile"))
        assert "differs from the preview" in await raw(
            c, {**args, "confirm": True, "fingerprint": pre["fingerprint"], "approval_note": NOTE}
        )
    assert net.writes() == []


async def test_no_change_sends_nothing(make_session):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        out = await call(c, {"target": "Switch A", "port": 5, "name": "spare"})
        assert out["note"].startswith("Already")
    assert net.writes() == []


# ------------------------------------------------------------------------------------------------ port profiles, storm level
def on_profile(net, idx=5):
    """Port idx takes its settings from a port profile: the short entry the UI saves (captured 2026-12-02)."""
    arr = [e for e in net.sw()["port_overrides"] if e["port_idx"] != idx]
    arr.append(
        {"port_idx": idx, "name": "Camera", "poe_mode": "auto", "setting_preference": "auto", "portconf_id": PROFILE_ID}
    )
    net.sw()["port_overrides"] = arr


async def test_a_port_on_a_profile_takes_only_name_and_poe_mode(make_session):
    net = FakeSwitchNet()
    on_profile(net)
    before = net.ov()
    async with make_session(net) as c:
        pre, out = await apply(c, {"target": "Switch A", "port": 5, "name": "Camera 2", "poe_mode": "off"})
        assert any("port profile 'Cameras'" in w for w in pre["warnings"])
        assert out["verified"]
        e = ent(net.ov(), 5)
        assert e == {**ent(before, 5), "name": "Camera 2", "poe_mode": "off"}
        untouched(before, net.ov(), 5)
        n = len(net.writes())
        for args in (
            {"isolation": True},
            {"native_network": "LAN_IoT"},
            {"storm_control": {"broadcast": {"enabled": True}}},
            {"name": "x", "bpdu_guard": True},
        ):
            res = await raw(c, {"target": "Switch A", "port": 5, **args})
            assert "uses the port profile 'Cameras'" in res and "Only name and poe_mode" in res, res
        assert "uses the port profile 'Cameras'" in await raw(c, {"target": "Switch A", "port": 5, "reset": True})
    assert len(net.writes()) == n


async def test_other_ports_on_a_profile_are_sent_back_unchanged(make_session):
    net = FakeSwitchNet()
    on_profile(net, 7)
    before = net.ov()
    async with make_session(net) as c:
        _, out = await apply(c, {"target": "Switch A", "port": 5, "isolation": True})
    assert out["verified"]
    sent = net.writes()[0][2]["port_overrides"]
    assert ent(sent, 7) == ent(before, 7) and ent(sent, 7)["portconf_id"] == PROFILE_ID
    untouched(before, sent, 5)


def level_port(net, idx=5):
    ent(net.sw()["port_overrides"], idx).update(
        {"stormctrl_type": "level", "stormctrl_bcast_enabled": True, "stormctrl_bcast_level": 99}
    )


async def test_stp_uplink_and_edge_are_written_as_the_ui_saves_them(make_session):
    net = FakeSwitchNet()
    before = net.ov()
    async with make_session(net) as c:
        pre, out = await apply(c, {"target": "Switch A", "port": 2, "stp_uplink": True, "stp_edge": "enabled"})
    assert any("edge port" in w for w in pre["warnings"]) and any("STP Uplink" in w for w in pre["warnings"])
    e = ent(net.ov(), 2)
    assert e["stp_uplink"] is True and e["stp_edge_state"] == "enabled" and out["verified"]
    untouched(before, net.ov(), 2)
    assert out["rollback"]["arguments"]["stp_uplink"] is False
    assert "stp_edge" not in out["rollback"]["arguments"]  # port 2 had no edge state saved, so there is none to restore


async def test_stp_edge_rollback_restores_the_old_state(make_session):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        _, out = await apply(
            c, {"target": "Switch A", "port": 1, "stp_edge": "disabled", "acknowledge_infrastructure": True}
        )
    assert ent(net.ov(), 1)["stp_edge_state"] == "disabled"
    assert out["rollback"]["arguments"]["stp_edge"] == "auto"


async def test_edge_on_an_unused_port_is_not_warned(make_session):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        pre = await call(c, {"target": "Switch A", "port": 6, "stp_edge": "enabled"})
    assert not pre["errors"] and not any("edge port" in w for w in pre["warnings"])


async def test_storm_level_is_set_on_a_port_set_by_level(make_session):
    net = FakeSwitchNet()
    level_port(net)
    before = net.ov()
    async with make_session(net) as c:
        pre, out = await apply(
            c,
            {
                "target": "Switch A",
                "port": 5,
                "storm_control": {"broadcast": {"level": 10}, "multicast": {"enabled": True, "level": 70}},
            },
        )
    e = ent(net.ov(), 5)
    assert out["verified"] and e["stormctrl_type"] == "level"
    assert (
        e["stormctrl_bcast_level"] == 10 and e["stormctrl_mcast_enabled"] is True and e["stormctrl_mcast_level"] == 70
    )
    assert not any("switches from" in w for w in pre["warnings"]) and not any(
        "rate units" in w for w in pre["warnings"]
    )
    untouched(before, net.ov(), 5)
    sc = out["rollback"]["arguments"]["storm_control"]
    assert sc["broadcast"]["level"] == 99 and sc["multicast"]["enabled"] is None and "mode" not in sc


async def test_storm_level_is_refused_on_a_port_set_by_rate_unless_mode_switches(make_session):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        res = await raw(c, {"target": "Switch A", "port": 2, "storm_control": {"broadcast": {"level": 10}}})
        assert "by rate, not by level" in res and "mode=level" in res
        # Port 2 has broadcast enabled by rate; switching to level without a broadcast level is refused.
        res = await raw(c, {"target": "Switch A", "port": 2, "storm_control": {"mode": "level"}})
        assert "needs a level for every enabled kind: broadcast" in res
        pre, out = await apply(
            c, {"target": "Switch A", "port": 2, "storm_control": {"mode": "level", "broadcast": {"level": 5}}}
        )
    assert any("switches from rate to level" in w for w in pre["warnings"])
    e = ent(net.ov(), 2)
    assert e["stormctrl_type"] == "level" and e["stormctrl_bcast_level"] == 5 and e["stormctrl_bcast_rate"] == 300
    sc = out["rollback"]["arguments"]["storm_control"]
    assert sc["mode"] == "rate" and sc["broadcast"]["level"] is None


async def test_storm_mode_back_to_rate_from_level(make_session):
    net = FakeSwitchNet()
    level_port(net)
    async with make_session(net) as c:
        res = await raw(c, {"target": "Switch A", "port": 5, "storm_control": {"mode": "rate"}})
        assert "needs a rate for every enabled kind: broadcast" in res
        _, out = await apply(
            c, {"target": "Switch A", "port": 5, "storm_control": {"mode": "rate", "broadcast": {"rate": 400}}}
        )
    e = ent(net.ov(), 5)
    assert out["verified"] and e["stormctrl_type"] == "rate" and e["stormctrl_bcast_rate"] == 400


@pytest.mark.parametrize(
    "storm,text",
    [
        ({"broadcast": {"level": 0}}, "1 to 100"),
        ({"broadcast": {"level": 101}}, "1 to 100"),
        ({"broadcast": {"level": 10, "rate": 10}}, "not both"),
    ],
)
async def test_bad_storm_levels_are_refused(make_session, storm, text):
    net = FakeSwitchNet()
    level_port(net)
    async with make_session(net) as c:
        assert text in await raw(c, {"target": "Switch A", "port": 5, "storm_control": storm})
    assert net.writes() == []


# ------------------------------------------------------------------------------------------------ disable and enable
def disabled_like_the_ui(e):
    return (
        e["native_networkconf_id"] == ""
        and e["tagged_vlan_mgmt"] == "block_all"
        and e["port_security_enabled"] is True
        and e["port_security_mac_address"] == []
        and e["excluded_networkconf_ids"] == []
        and "forward" not in e
    )


async def test_disable_a_client_port_as_the_ui_does_and_roll_it_back_with_its_tagging(make_session):
    net = FakeSwitchNet()
    ent(net.sw()["port_overrides"], 2)["tagged_vlan_mgmt"] = "block_all"
    before = net.ov()
    async with make_session(net) as c:
        pre, out = await apply(c, {"target": "Switch A", "port": 2, "enabled": False})
        assert any("switched off" in w and "Sonos Playbar" in w for w in pre["warnings"])
        sent = net.writes()[0][2]["port_overrides"]
        assert disabled_like_the_ui(ent(sent, 2))
        untouched(before, sent, 2)
        assert out["verified"]
        args = out["rollback"]["arguments"]
        assert args == {
            "action": "update",
            "target": "Switch A",
            "port": 2,
            "enabled": True,
            "native_network": N_SON,
            "tagged_vlans": "block_all",
        }
        # replaying the rollback switches it back on with the old network and tagging, not every VLAN
        _, back = await apply(c, args)
    e = ent(net.ov(), 2)
    assert e["native_networkconf_id"] == N_SON and e["tagged_vlan_mgmt"] == "block_all"
    assert e["port_security_enabled"] is False and back["verified"]
    assert back["rollback"]["arguments"]["enabled"] is False


async def test_disable_a_port_without_an_entry_adds_a_disabled_one(make_session):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        pre, out = await apply(c, {"target": "Switch A", "port": 6, "enabled": False})
    assert disabled_like_the_ui(ent(net.ov(), 6)) and out["verified"]
    assert any("nothing is connected" in w for w in pre["warnings"])


@pytest.mark.parametrize("port,what", [(1, "uplink"), (3, "AP Pro"), (4, "console")])
async def test_disable_is_refused_on_infrastructure_even_when_acknowledged(make_session, port, what):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        pre = await call(c, {"target": "Switch A", "port": port, "enabled": False, "acknowledge_infrastructure": True})
    assert any("Disabling it is refused" in e and what in e for e in pre["errors"]), pre["errors"]
    assert net.writes() == []


@pytest.mark.parametrize(
    "setup,args,text",
    [
        (lambda n: None, {"port": 7, "enabled": False}, "custom VLAN tagging"),
        (
            lambda n: ent(n.sw()["port_overrides"], 5).update(
                {"port_security_enabled": True, "port_security_mac_address": ["aa:bb:cc:00:00:01"]}
            ),
            {"port": 5, "enabled": False},
            "port security",
        ),
        (on_profile, {"port": 5, "enabled": False}, "port profile"),
        (lambda n: None, {"port": 5, "enabled": False, "native_network": "LAN_IoT"}, "only taken with enabled=true"),
        (lambda n: None, {"port": 5, "enabled": False, "isolation": True}, "not isolation"),
        (lambda n: None, {"port": 5, "tagged_vlans": "allow_all"}, "only taken with enabled=true"),
        (lambda n: None, {"port": 6, "enabled": True}, "nothing to enable"),
    ],
)
async def test_bad_disable_and_enable_requests_are_refused(make_session, setup, args, text):
    net = FakeSwitchNet()
    setup(net)
    async with make_session(net) as c:
        res = await raw(c, {"target": "Switch A", **args})
    assert text in res, res
    assert net.writes() == []


async def test_enable_needs_network_and_tagging_and_a_disabled_port_takes_only_a_name(make_session):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        await apply(c, {"target": "Switch A", "port": 5, "enabled": False})
        n = len(net.writes())
        res = await raw(c, {"target": "Switch A", "port": 5, "enabled": True, "native_network": "LAN_IoT"})
        assert "needs native_network and tagged_vlans" in res
        assert "switch it on first" in await raw(c, {"target": "Switch A", "port": 5, "isolation": True})
        _, out = await apply(c, {"target": "Switch A", "port": 5, "name": "spare (off)"})
        assert out["verified"] and disabled_like_the_ui(ent(net.ov(), 5))
        pre, out = await apply(
            c,
            {
                "target": "Switch A",
                "port": 5,
                "enabled": True,
                "native_network": "LAN_IoT",
                "tagged_vlans": "allow_all",
            },
        )
    e = ent(net.ov(), 5)
    assert e["native_networkconf_id"] == N_IOT and e["tagged_vlan_mgmt"] == "auto" and out["verified"]
    assert any("switched back on" in w for w in pre["warnings"]) and len(net.writes()) == n + 2


async def test_a_port_the_console_reports_disabled_is_recognised(make_session):
    net = FakeSwitchNet()
    ent(net.sw()["port_overrides"], 5).update(
        {
            "forward": "disabled",
            "native_networkconf_id": "",
            "tagged_vlan_mgmt": "block_all",
            "port_security_enabled": True,
        }
    )
    async with make_session(net) as c:
        res = await raw(c, {"target": "Switch A", "port": 5, "enabled": False})
        assert "already disabled" in res, res
        assert "already enabled" in await raw(c, {"target": "Switch A", "port": 2, "enabled": True})
    assert net.writes() == []


async def test_enable_and_disable_verify_when_the_console_drops_the_empty_exclusion_list(make_session):
    # Seen live (2026-12-10): the console does not store an empty excluded_networkconf_ids, and fills forward itself.
    net = FakeSwitchNet()

    def like_the_console(arr):
        for e in arr:
            if e.get("excluded_networkconf_ids") == []:
                del e["excluded_networkconf_ids"]
        return arr

    net.mutate = like_the_console
    async with make_session(net) as c:
        _, off = await apply(c, {"target": "Switch A", "port": 5, "enabled": False})
        args = {
            "target": "Switch A",
            "port": 5,
            "enabled": True,
            "native_network": "LAN_IoT",
            "tagged_vlans": "block_all",
        }
        _, on = await apply(c, args)
    assert off["verified"] and on["verified"], (off.get("mismatches"), on.get("mismatches"))


async def test_storm_rate_is_refused_on_a_port_set_by_level(make_session):
    net = FakeSwitchNet()
    ent(net.sw()["port_overrides"], 5).update(
        {"stormctrl_type": "level", "stormctrl_bcast_enabled": True, "stormctrl_bcast_level": 99}
    )
    async with make_session(net) as c:
        res = await raw(c, {"target": "Switch A", "port": 5, "storm_control": {"broadcast": {"rate": 500}}})
        assert "by level" in res and net.writes() == []
        pre, out = await apply(c, {"target": "Switch A", "port": 5, "storm_control": {"broadcast": {"enabled": False}}})
    assert not any("rate units" in w for w in pre["warnings"])
    e = ent(net.ov(), 5)
    assert out["verified"] and e["stormctrl_type"] == "level" and e["stormctrl_bcast_level"] == 99
    assert e["stormctrl_bcast_enabled"] is False and "stormctrl_bcast_rate" not in e


@pytest.mark.parametrize(
    ("op", "path_params", "body"),
    [
        ("createPortProfile", {}, {"name": "x"}),
        ("deletePortProfile", {"id": PROFILE_ID}, None),
        ("resetPortAutoEdge", {"mac": SW_MAC}, [{"port_idx": 5}]),
    ],
)
async def test_generic_tool_refuses_the_port_profile_writes(make_session, op, path_params, body):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        args = {"operation_id": op, "confirm": True, "path_params": path_params}
        if body is not None:
            args["body"] = body
        res = await c.call_tool("unifi_console_call_operation", args)
    text = res.content[0].text
    assert f"{op} " in text and "changes configuration" in text
    if op != "resetPortAutoEdge":
        assert "unifi_console_port_profile" in text
    assert net.writes() == []


async def test_generic_tool_refuses_the_device_settings_write(make_session):
    net = FakeSwitchNet()
    async with make_session(net) as c:
        res = await c.call_tool(
            "unifi_console_call_operation",
            {
                "operation_id": "updateDeviceSettings",
                "confirm": True,
                "path_params": {"id": SW},
                "body": {"port_overrides": []},
            },
        )
    assert TOOL in res.content[0].text and net.writes() == []


# ------------------------------------------------------------------------------------------------ provisioning
async def test_a_device_still_provisioning_after_the_window_is_waited_for(make_session):
    # Seen live (2026-12-10): a gateway re-provisions for about 30 s, as long as the default window.
    net = FakeSwitchNet()
    net.provisioning_reads = 6  # about 2 s of state 5 at the test's 0.33 s interval; the window is 1 s
    async with make_session(net) as c:
        _, out = await apply(c, {"target": "Switch A", "port": 5, "isolation": True})
    assert out["applied"] and out["guard"]["probe_after"] == "ok", out
    assert len(net.writes()) == 1 and ent(net.ov(), 5)["isolation"] is True


async def test_a_device_that_never_finishes_provisioning_is_restored(make_session):
    net = FakeSwitchNet()
    net.provisioning_reads = 1000
    async with make_session(net, provision_wait=1.0) as c:
        _, out = await apply(c, {"target": "Switch A", "port": 5, "isolation": True})
    assert out["guard"]["auto_restored"] is True, out
    assert "still provisioning" in out["guard"]["probe_after"]
    assert len(net.writes()) == 2 and not ent(net.ov(), 5).get("isolation")
