"""unifi_console_ap_radio: one radio of one access point (fake console; shapes from AP-radio.har, 2026-12-10)."""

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
TOOL = "unifi_console_ap_radio"
NOTE = "approved in chat 10 Dec"
AP, MESH, SW = "ap-1", "ap-2", "sw-1"
AP_MAC, MESH_MAC, SW_MAC = "aa:00:00:00:01:01", "aa:00:00:00:01:02", "aa:00:00:00:01:03"
CHANNELS_NG = [str(c) for c in range(1, 14)]
CHANNELS_NA = ["36", "40", "44", "48", "100", "104", "149", "153", "157", "161", "165"]


def radios():
    """As the console stores them: the UI's keys plus read-only facts that must never be sent."""
    return [
        {
            "name": "wifi0",
            "radio": "ng",
            "channel": 6,
            "ht": 40,
            "tx_power_mode": "custom",
            "tx_power": 14,
            "min_rssi_enabled": False,
            "min_rssi": -77,
            "antenna_gain": 3,
            "antenna_id": -1,
            "vwire_enabled": True,
            "hard_noise_floor_enabled": False,
            "max_txpower": 22,
            "min_txpower": 6,
            "nss": 3,
            "radio_caps": 16420,
            "builtin_antenna": True,
        },
        {
            "name": "wifi1",
            "radio": "na",
            "channel": 153,
            "ht": 40,
            "tx_power_mode": "auto",
            "tx_power": 6,
            "min_rssi_enabled": False,
            "min_rssi": -72,
            "antenna_gain": 3,
            "antenna_id": -1,
            "vwire_enabled": True,
            "hard_noise_floor_enabled": False,
            "max_txpower": 22,
            "min_txpower": 6,
            "has_dfs": True,
            "is_11ac": True,
        },
    ]


def devices():
    return [
        {
            "_id": AP,
            "mac": AP_MAC,
            "name": "AP-AC-Pro2",
            "type": "uap",
            "state": 1,
            "adopted": True,
            "radio_table": radios(),
            "radio_table_stats": [{"radio": "ng", "num_sta": 2}, {"radio": "na", "num_sta": 5}],
            "uplink": {"uplink_mac": SW_MAC, "type": "wire"},
        },
        {
            "_id": MESH,
            "mac": MESH_MAC,
            "name": "AP-AC-Mesh",
            "type": "uap",
            "state": 1,
            "adopted": True,
            "radio_table": radios(),
            "uplink": {"uplink_mac": SW_MAC, "type": "wire"},
        },
        {"_id": SW, "mac": SW_MAC, "name": "Switch 16 PoE", "type": "usw", "state": 1, "adopted": True},
    ]


class FakeRadios:
    def __init__(self) -> None:
        self.devs = devices()
        self.log: list[tuple[str, str, Any]] = []
        self.radio_ai: dict[str, Any] | None = {
            "key": "radio_ai",
            "channels_ng": CHANNELS_NG,
            "channels_na": CHANNELS_NA,
        }
        self.drop_on_put = False

    def dev(self, _id):
        return next(d for d in self.devs if d["_id"] == _id)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        if path == "/api/auth/login":
            return httpx.Response(
                200, json={}, headers={"set-cookie": f"TOKEN={make_jwt()}; Path=/", "x-csrf-token": "c"}
            )
        wrap = lambda x: httpx.Response(200, json={"meta": {"rc": "ok"}, "data": x})
        if method == "GET":
            if path == API + "/stat/device":
                return wrap(copy.deepcopy(self.devs))
            if path == API + "/stat/device-basic":
                return wrap([{k: d[k] for k in ("mac", "name", "type", "state", "adopted")} for d in self.devs])
            if path == API + "/get/setting/radio_ai":
                return wrap([copy.deepcopy(self.radio_ai)]) if self.radio_ai else httpx.Response(500, json={})
            return httpx.Response(404, json={})
        body: Any = json.loads(request.content) if request.content else None
        self.log.append((method, path, body))
        if method == "PUT" and path.startswith(API + "/rest/device/"):
            assert set(body) == {"radio_table"}, body
            d = self.dev(path.rsplit("/", 1)[1])
            stored = {r["radio"]: r for r in d["radio_table"]}
            new = []
            for e in body["radio_table"]:
                # the console keeps its read-only facts and the last min_rssi / tx_power it saw
                new.append({**stored.get(e["radio"], {}), **e})
            d["radio_table"] = new
            if self.drop_on_put:
                d["state"] = 0
            return wrap([copy.deepcopy(d)])
        return httpx.Response(404, json={})

    def writes(self):
        return [e for e in self.log if "login" not in e[1]]


@pytest.fixture
def make_session(settings, tmp_path):
    @contextlib.asynccontextmanager
    async def opener(net, *, entities=frozenset({"ap_radio"}), force_fail=False):
        s = dataclasses.replace(
            settings,
            enable_writes=True,
            write_entities=entities,
            journal_dir=tmp_path / "journal",
            dns_probe_window=1.0,
            dns_probe_force_fail=force_fail,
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
    return json.loads(await raw(c, args))


async def apply(c, args, note=NOTE):
    pre = await call(c, args)
    assert pre.get("ok") and not pre["errors"], pre
    return pre, await call(c, {**args, "confirm": True, "fingerprint": pre["fingerprint"], "approval_note": note})


def sent_radio(net, band, n=0):
    return next(e for e in net.writes()[n][2]["radio_table"] if e["radio"] == band)


async def test_width_change_sends_the_ui_keys_only_and_keeps_the_other_radio(make_session):
    net = FakeRadios()
    async with make_session(net) as c:
        pre, out = await apply(c, {"target": "AP-AC-Pro2", "band": "5", "width": 80})
    assert any("5 client(s)" in w and "reconnect" in w for w in pre["warnings"])
    na, ng = sent_radio(net, "na"), sent_radio(net, "ng")
    assert na["ht"] == 80
    # tx_power only with custom, min_rssi only while enabled, no read-only facts
    assert "tx_power" not in na and "min_rssi" not in na and "max_txpower" not in na and "is_11ac" not in na
    assert ng == {
        "name": "wifi0",
        "radio": "ng",
        "channel": 6,
        "ht": 40,
        "tx_power_mode": "custom",
        "tx_power": 14,
        "min_rssi_enabled": False,
        "antenna_gain": 3,
        "antenna_id": -1,
        "vwire_enabled": True,
        "hard_noise_floor_enabled": False,
    }
    assert out["verified"], json.dumps(out)[:3000]
    assert out["rollback"]["arguments"] == {
        "action": "update",
        "target": "AP-AC-Pro2",
        "band": "5",
        "width": 40,
    }


async def test_power_and_min_rssi_follow_the_captured_shapes(make_session):
    net = FakeRadios()
    async with make_session(net) as c:
        _, out = await apply(c, {"target": "AP-AC-Pro2", "band": "2.4", "tx_power_mode": "auto"})
        assert "tx_power" not in sent_radio(net, "ng", 0) and out["verified"]
        assert out["rollback"]["arguments"]["tx_power_mode"] == "custom"
        assert out["rollback"]["arguments"]["tx_power"] == 14
        pre, out = await apply(c, {"target": "AP-AC-Pro2", "band": "2.4", "min_rssi": -77})
        ng = sent_radio(net, "ng", 1)
        assert ng["min_rssi_enabled"] is True and ng["min_rssi"] == -77
        assert any("Minimum RSSI -77" in w for w in pre["warnings"])
        _, out = await apply(c, {"target": "AP-AC-Pro2", "band": "2.4", "min_rssi_off": True})
        ng = sent_radio(net, "ng", 2)
        assert ng["min_rssi_enabled"] is False and "min_rssi" not in ng and out["verified"]
        assert out["rollback"]["arguments"]["min_rssi"] == -77


async def test_custom_power_and_channel_are_checked(make_session):
    net = FakeRadios()
    async with make_session(net) as c:
        _, out = await apply(
            c, {"target": "AP-AC-Pro2", "band": "5", "tx_power_mode": "custom", "tx_power": 17, "channel": 36}
        )
        na = sent_radio(net, "na")
        assert na["tx_power"] == 17 and na["channel"] == 36 and out["verified"]
        for args, text in (
            ({"band": "5", "channel": 52}, "not allowed on 5 GHz"),
            ({"band": "2.4", "channel": 14}, "not allowed on 2.4 GHz"),
            ({"band": "2.4", "width": 80}, "20, 40 MHz"),
            ({"band": "2.4", "tx_power": 30}, "from 6 to 22"),
            ({"band": "5", "tx_power": 10, "tx_power_mode": "low"}, "only applies with tx_power_mode=custom"),
            ({"band": "2.4", "min_rssi": -40}, "-95 to -60"),
            ({"band": "6", "width": 20}, "no 6 GHz radio"),
            ({"band": "5"}, "Nothing to change"),
            ({"band": "2.4", "min_rssi": -80, "min_rssi_off": True}, "not both"),
        ):
            assert text in await raw(c, {"target": "AP-AC-Pro2", **args}), (args, text)
        assert "not an access point" in await raw(c, {"target": "Switch 16 PoE", "band": "5", "width": 20})
    assert len(net.writes()) == 1


async def test_channel_list_unreadable_is_a_warning_not_a_stop(make_session):
    net = FakeRadios()
    net.radio_ai = None
    async with make_session(net) as c:
        pre = await call(c, {"target": "AP-AC-Pro2", "band": "5", "channel": 52})
    assert not pre["errors"] and any("could not be read" in w for w in pre["warnings"])


async def test_turning_a_radio_off_needs_the_acknowledgement(make_session):
    net = FakeRadios()
    async with make_session(net) as c:
        pre = await call(c, {"target": "AP-AC-Pro2", "band": "2.4", "tx_power_mode": "disabled"})
        assert any("switches the 2.4 GHz radio off and disconnects 2 client(s)" in e for e in pre["errors"])
        pre, out = await apply(
            c, {"target": "AP-AC-Pro2", "band": "2.4", "tx_power_mode": "disabled", "acknowledge_radio_off": True}
        )
    assert out["verified"] and sent_radio(net, "ng")["tx_power_mode"] == "disabled"
    assert out["rollback"]["arguments"]["tx_power_mode"] == "custom"


async def test_a_wireless_uplink_needs_the_infrastructure_acknowledgement(make_session):
    net = FakeRadios()
    net.dev(MESH)["uplink"] = {"uplink_mac": AP_MAC, "type": "wireless"}
    async with make_session(net) as c:
        pre = await call(c, {"target": "AP-AC-Pro2", "band": "5", "channel": 36})
        assert any("Infrastructure stop" in e and "AP-AC-Mesh" in e for e in pre["errors"])
        pre, out = await apply(
            c, {"target": "AP-AC-Pro2", "band": "5", "channel": 36, "acknowledge_infrastructure": True}
        )
    assert out["verified"]


async def test_health_guard_restores_the_previous_radios_once(make_session):
    net = FakeRadios()
    net.drop_on_put = True
    async with make_session(net) as c:
        _, out = await apply(c, {"target": "AP-AC-Pro2", "band": "5", "width": 20})
    assert len(net.writes()) == 2
    restored = net.writes()[1][2]["radio_table"]
    assert next(e for e in restored if e["radio"] == "na")["ht"] == 40
    assert out["guard"]["auto_restored"] is True


async def test_gates_apply(make_session):
    net = FakeRadios()
    async with make_session(net, entities=frozenset({"switch_port"})) as c:
        pre = await call(c, {"target": "AP-AC-Pro2", "band": "5", "width": 20})
        res = await raw(
            c,
            {
                "target": "AP-AC-Pro2",
                "band": "5",
                "width": 20,
                "confirm": True,
                "fingerprint": pre["fingerprint"],
                "approval_note": NOTE,
            },
        )
    assert "WRITE_ENTITIES" in res and net.writes() == []
