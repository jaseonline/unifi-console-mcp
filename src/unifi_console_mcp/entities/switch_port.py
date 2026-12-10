"""Switch port settings (legacy `rest/device/{id}`, the whole `port_overrides` array). Tier C.

Captured 2026-10-17: the UI saves a port edit as PUT `rest/device/{device _id}` with the **entire `port_overrides` array**
(nothing else). The array is sparse (a port with no saved settings has no entry) and uneven (entries carry 20 to 40 keys and
the key set differs per entry). An entry left out presumably returns that port to defaults, so every entry must be sent back
exactly as read. This tool therefore changes ONE port of ONE switch per call, shows only that port in the preview and diff,
and after the write proves that every other entry is identical to what it was.

Why tier C: a wrong native VLAN, PoE off, isolation or storm-control setting on an uplink, gateway, switch, access point or
Cloud Key port can strand a device, and the console itself sits on a switch port (so a restore request could not get through
either). Ports are classified from live data (uplink, infrastructure, client, unused). Risky fields on uplink and infrastructure
ports are refused unless `acknowledge_infrastructure=true`; a name change is always allowed. Disabling a port is not offered.
`reset` removes an override entry only when it is still exactly what this tool would create.

Safety net: a health guard. Before the change the adopted devices that are connected are noted; after it they are polled and,
if one that was connected is not connected any more, the previous array is put back once and the result says so. The guard
cannot see a problem that only shows up later (for example a PoE-off access point is noticed only after the controller's own
timeout), so the protections above carry most of the weight.

STP Uplink (`stp_uplink`), STP edge (`stp_edge_state`: auto, enabled, disabled) and storm control by level
(`stormctrl_type: level` with `stormctrl_<kind>_level` percentages) are written as the UI saves them in `port-management.har`
(2026-12-02); `enabled` for edge comes from the port profile capture. All three are risky on uplink and infrastructure ports.

Disable and enable (captured 2026-12-10, `port-disabled.har`): the UI disables a port by saving its entry with
`native_networkconf_id: ""`, `tagged_vlan_mgmt: block_all`, `port_security_enabled: true` with an empty MAC list,
`excluded_networkconf_ids: []` and no `forward` key; the console then stores `forward: disabled`. The UI's re-enable sets
the network back but tagging to `auto` (every VLAN), whatever it was before, so `enabled=true` here needs the native
network and the tagging (`allow_all` or `block_all`) explicitly, and the rollback of a disable puts back what was there.
Disabling is refused outright on uplink and infrastructure ports (no acknowledgement unlocks it), on a port that uses a
port profile, and on a port whose tagging or port security this tool could not restore (custom tagging, a MAC list).

Not offered (values or meaning not yet confirmed on this console): port profiles, port security, 802.1X,
egress rate limits, the forwarding mode, tagged-VLAN management other than blocking networks on an entry already in
`customize` mode.

Port profiles (captured 2026-12-02): a port that uses a profile has a short entry, `port_idx`, `name`, `poe_mode`,
`setting_preference: auto` and `portconf_id`, and the profile supplies everything else. Only `name` and `poe_mode`, which
the UI also sets on such an entry, are changed here; anything else is refused, because the profile would override it and
the change would look applied without taking effect. Storm control saved as `stormctrl_type: level` takes levels, and one
saved as `rate` takes rates: the switch ignores the other kind, so a value of the wrong kind is refused unless
`storm_control.mode` switches the port over in the same call.
"""

from __future__ import annotations

import asyncio
import copy
import ipaddress
import json
import socket
import time
from dataclasses import replace
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel, ConfigDict, Field

from ..api import error_text
from ..client import UniFiError
from ..writes import EntitySpec, Findings, Guard, Plan, WriteEngine, covers, same

KEY = "switch_port"
TOOL = "unifi_console_switch_port"
FRIENDLY = (
    "port",
    "name",
    "poe_mode",
    "native_network",
    "blocked_networks",
    "isolation",
    "bpdu_guard",
    "flow_control",
    "storm_control",
    "keepalive",
    "lldpmed",
    "stp_uplink",
    "stp_edge",
    "enabled",
    "tagged_vlans",
    "reset",
)
STORM = {"broadcast": "bcast", "multicast": "mcast", "unicast": "ucast"}
RISKY = frozenset(
    {
        "poe_mode",
        "native_networkconf_id",
        "excluded_networkconf_ids",
        "isolation",
        "stp_bpdu_guard_enabled",
        "flow_control_enabled",
        "stormctrl_bcast_enabled",
        "stormctrl_mcast_enabled",
        "stormctrl_ucast_enabled",
        "stormctrl_bcast_rate",
        "stormctrl_mcast_rate",
        "stormctrl_ucast_rate",
        "stormctrl_bcast_level",
        "stormctrl_mcast_level",
        "stormctrl_ucast_level",
        "stormctrl_type",
        "stp_uplink",
        "stp_edge_state",
    }
)
MAX_RATE = 100000
EDGE_STATES = ("auto", "enabled", "disabled")
TAGGING = {"allow_all": "auto", "block_all": "block_all"}
# What the UI itself sets on the short entry of a port that uses a port profile (see the module docstring).
PROFILE_FIELDS = frozenset({"name", "poe_mode"})
GUARD_TEXT = (
    "Safety net: every adopted device that is connected now must still be connected after the change; if one is not, the "
    "previous port settings are put back automatically, once, and the result says so."
)
IGNORE = frozenset(
    {
        "site_id",
        "attr_hidden_id",
        "attr_no_delete",
        "attr_no_edit",
        "port_overrides",
        "port_table",
        "uplink",
        "last_seen",
        "uptime",
        "state",
        "sys_stats",
        "system-stats",
        "stat",
        "tx_bytes",
        "rx_bytes",
        "bytes",
    }
)


# ----------------------------------------------------------------------------------------------- helpers
def _entry_map(arr: list[dict[str, Any]] | None) -> dict[int, dict[str, Any]]:
    return {int(e["port_idx"]): e for e in (arr or []) if isinstance(e, dict) and e.get("port_idx") is not None}


def changed_ports(before: dict[str, Any] | None, after: dict[str, Any] | None) -> list[int]:
    b, a = _entry_map((before or {}).get("port_overrides")), _entry_map((after or {}).get("port_overrides"))
    return sorted(i for i in set(b) | set(a) if i not in b or i not in a or not same(b[i], a[i]))


def focus(
    before: dict[str, Any] | None, after: dict[str, Any] | None
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    ports = changed_ports(before, after)
    b, a = _entry_map((before or {}).get("port_overrides")), _entry_map((after or {}).get("port_overrides"))
    if len(ports) == 1:
        return b.get(ports[0]), a.get(ports[0])
    return ({f"port {i}": b.get(i) for i in ports} or None, {f"port {i}": a.get(i) for i in ports} or None)


def _profile_name(profiles: list[dict[str, Any]], profile_id: str) -> str:
    hit = next((p for p in profiles if str(p.get("_id")) == str(profile_id)), None)
    return f"'{hit.get('name')}'" if hit and hit.get("name") else f"id {profile_id}"


def _port_row(device: dict[str, Any], idx: int) -> dict[str, Any] | None:
    return next((p for p in device.get("port_table") or [] if int(p.get("port_idx", -1)) == idx), None)


def is_disabled(e: dict[str, Any] | None) -> bool:
    """A port the console holds as disabled (`forward: disabled`), or one saved the way the UI disables it."""
    if not e:
        return False
    if e.get("forward"):
        return e.get("forward") == "disabled"
    return (
        e.get("native_networkconf_id") == ""
        and e.get("tagged_vlan_mgmt") == "block_all"
        and bool(e.get("port_security_enabled"))
        and not e.get("port_security_mac_address")
    )


def _tagging_of(e: dict[str, Any]) -> str | None:
    """allow_all or block_all for an enabled entry, None for anything this tool cannot put back."""
    t = e.get("tagged_vlan_mgmt")
    if t is None:
        t = {"all": "auto", "native": "block_all"}.get(str(e.get("forward")))
    return next((k for k, v in TAGGING.items() if v == t), None)


def _net(nets: list[dict[str, Any]], ref: str) -> dict[str, Any] | None:
    ref_l = ref.strip().lower()
    for n in nets:
        if str(n.get("_id")) == ref:
            return n
    hits = [n for n in nets if str(n.get("name") or "").lower() == ref_l]
    return hits[0] if len(hits) == 1 else None


def _default_native(device: dict[str, Any], nets: list[dict[str, Any]]) -> str | None:
    ip = (device.get("config_network") or {}).get("ip") or device.get("ip")
    try:
        addr = ipaddress.ip_address(ip)  # type: ignore[arg-type]  # None raises TypeError, caught below
    except (TypeError, ValueError):
        return None
    for n in nets:
        try:
            if (
                n.get("ip_subnet")
                and n.get("purpose") != "wan"
                and addr in ipaddress.ip_interface(n["ip_subnet"]).network
            ):
                return str(n["_id"])
        except ValueError:
            continue
    return None


def new_entry(idx: int, device: dict[str, Any], native: str) -> dict[str, Any]:
    """The entry for a port that has none yet: what the UI saves for an ordinary client port."""
    row = _port_row(device, idx) or {}
    entry: dict[str, Any] = {
        "setting_preference": "manual",
        "port_idx": idx,
        "name": row.get("name") or f"Port {idx}",
        "forward": "all",
        "native_networkconf_id": native,
        "voice_networkconf_id": "",
        "tagged_vlan_mgmt": "auto",
        "isolation": False,
        "autoneg": True,
        "flow_control_enabled": True,
        "stp_port_mode": True,
        "lldpmed_enabled": True,
        "port_keepalive_enabled": False,
        "egress_rate_limit_kbps_enabled": False,
        "port_security_enabled": False,
        "port_security_mac_address": [],
    }
    if int(row.get("poe_caps") or 0) > 0:
        entry["poe_mode"] = "auto"
    return entry


def classify(
    device: dict[str, Any],
    idx: int,
    others: list[dict[str, Any]],
    clients: list[dict[str, Any]],
    console_ip: str | None,
) -> tuple[str, str]:
    """(kind, what): uplink, infrastructure, client or unused."""
    row = _port_row(device, idx) or {}
    mac = str(device.get("mac") or "").lower()
    if (
        row.get("is_uplink")
        or int((device.get("uplink") or {}).get("port_idx") or 0) == idx
        and (device.get("uplink") or {}).get("type") == "wire"
    ):
        up = device.get("uplink") or {}
        return "uplink", f"uplink to {up.get('uplink_device_name') or 'the upstream device'}"
    for d in others:
        up = d.get("uplink") or {}
        if (
            str(up.get("uplink_mac") or "").lower() == mac
            and int(up.get("uplink_remote_port") or 0) == idx
            and d.get("type") != "uap"
            or (
                d.get("type") == "uap"
                and str(up.get("uplink_mac") or "").lower() == mac
                and int(up.get("uplink_remote_port") or 0) == idx
            )
        ):
            return "infrastructure", f"{d.get('name') or d.get('mac')} ({d.get('type')})"
    for c in clients:
        if (
            str(c.get("sw_mac") or "").lower() == mac
            and int(c.get("sw_port") or 0) == idx
            and console_ip
            and c.get("ip") == console_ip
        ):
            return "infrastructure", "the console (this server reaches it through this port)"
    if row.get("up"):
        who = [
            str(c.get("name") or c.get("hostname") or c.get("mac"))
            for c in clients
            if str(c.get("sw_mac") or "").lower() == mac and int(c.get("sw_port") or 0) == idx
        ]
        return "client", ", ".join(who[:3]) or "a device with link"
    return "unused", "no link"


# ----------------------------------------------------------------------------------------------- prepare
def prepare_ctx(
    action: str, before: dict[str, Any] | None, changes: dict[str, Any], ctx: dict[str, list[dict[str, Any]]]
) -> dict[str, Any]:
    if action != "update" or before is None:
        raise UniFiError("Only update exists for switch ports: there is nothing to create or delete.")
    bad = set(changes) - set(FRIENDLY)
    if bad:
        raise UniFiError(f"Unknown field(s): {', '.join(sorted(bad))}. Use: {', '.join(FRIENDLY)}.")
    if before.get("type") != "usw":
        raise UniFiError(f"'{before.get('name')}' is not a switch (type {before.get('type')}).")
    if "port" not in changes:
        raise UniFiError("port is required: the port number on the switch.")
    idx = int(changes["port"])
    table = _port_row(before, idx)
    if table is None:
        raise UniFiError(
            f"{before.get('name')} has no port {idx}. Ports: {', '.join(str(p.get('port_idx')) for p in before.get('port_table') or [])}."
        )
    nets = [n for n in ctx.get("networks", []) if n.get("purpose") != "wan"]
    arr = copy.deepcopy(before.get("port_overrides") or [])
    pos = next((i for i, e in enumerate(arr) if int(e.get("port_idx", -1)) == idx), None)
    wanted = {k: v for k, v in changes.items() if k not in ("port", "reset")}
    if changes.get("reset"):
        if wanted:
            raise UniFiError("reset takes no other fields.")
        if pos is None:
            raise UniFiError(f"Port {idx} has no saved settings to reset.")
        if arr[pos].get("portconf_id"):
            raise UniFiError(
                f"Port {idx} uses the port profile {_profile_name(ctx.get('profiles', []), arr[pos]['portconf_id'])}, so it "
                "is not reset here. Change its profile in the UI."
            )
        native = arr[pos].get("native_networkconf_id") or ""
        pristine = {k: v for k, v in new_entry(idx, before, native).items() if k != "name"}
        if {k: v for k, v in arr[pos].items() if k != "name"} != pristine:
            raise UniFiError(
                f"Port {idx} has settings beyond what this tool creates, so it is not reset here. Use the UI's reset on that port."
            )
        del arr[pos]
        return {"port_overrides": arr}
    if not wanted:
        raise UniFiError("Nothing to change: pass at least one setting besides port.")
    if "enabled" in wanted:
        return _enable_or_disable(before, idx, arr, pos, wanted, nets, ctx)
    if "tagged_vlans" in wanted:
        raise UniFiError("tagged_vlans is only taken with enabled=true, when a disabled port is switched back on.")
    if pos is not None and is_disabled(arr[pos]):
        beyond = sorted(set(wanted) - {"name"})
        if beyond:
            raise UniFiError(
                f"Port {idx} is disabled; switch it on first with enabled=true (only the name can change while it is off)."
            )
    if pos is None:
        native = None
        if "native_network" in wanted:
            n = _net(nets, str(wanted["native_network"]))
            native = str(n["_id"]) if n else None
        native = native or _default_native(before, nets)
        if not native:
            raise UniFiError(
                f"Port {idx} has no saved settings yet and the switch's own network could not be worked out; pass native_network."
            )
        arr.append(new_entry(idx, before, native))
        pos = len(arr) - 1
    e = arr[pos]
    if e.get("portconf_id"):
        beyond = sorted(set(wanted) - PROFILE_FIELDS)
        if beyond:
            raise UniFiError(
                f"Port {idx} uses the port profile {_profile_name(ctx.get('profiles', []), e['portconf_id'])}, which supplies "
                f"{', '.join(beyond)}; a value set here would be overridden by the profile. Only name and poe_mode can be "
                "changed on this port. Change the profile, or move the port off it, in the UI."
            )
    if "name" in wanted:
        name = str(wanted["name"]).strip()
        if not name or len(name) > 64:
            raise UniFiError("name must be 1 to 64 characters.")
        e["name"] = name
    if "poe_mode" in wanted:
        if int(table.get("poe_caps") or 0) == 0:
            raise UniFiError(f"Port {idx} is not a PoE port.")
        if wanted["poe_mode"] not in ("auto", "off"):
            raise UniFiError("poe_mode must be auto or off.")
        e["poe_mode"] = wanted["poe_mode"]
    if "native_network" in wanted:
        n = _net(nets, str(wanted["native_network"]))
        if not n:
            raise UniFiError(
                f"native_network '{wanted['native_network']}' is not a network on this console (names are matched exactly)."
            )
        e["native_networkconf_id"] = str(n["_id"])
    if "blocked_networks" in wanted:
        if e.get("forward") != "customize":
            raise UniFiError(
                f"blocked_networks only applies to a port whose forwarding mode is 'customize' (port {idx} is '{e.get('forward')}'); "
                "the forwarding mode itself is not changed here."
            )
        ids = []
        for ref in wanted["blocked_networks"]:
            n = _net(nets, str(ref))
            if not n:
                raise UniFiError(f"blocked_networks: '{ref}' is not a network on this console.")
            ids.append(str(n["_id"]))
        e["excluded_networkconf_ids"] = ids
    for k_in, k_out in (
        ("isolation", "isolation"),
        ("bpdu_guard", "stp_bpdu_guard_enabled"),
        ("flow_control", "flow_control_enabled"),
        ("keepalive", "port_keepalive_enabled"),
        ("lldpmed", "lldpmed_enabled"),
    ):
        if k_in in wanted:
            e[k_out] = bool(wanted[k_in])
    if "stp_uplink" in wanted:
        e["stp_uplink"] = bool(wanted["stp_uplink"])
    if "stp_edge" in wanted:
        if wanted["stp_edge"] not in EDGE_STATES:
            raise UniFiError(f"stp_edge must be one of {', '.join(EDGE_STATES)}.")
        e["stp_edge_state"] = wanted["stp_edge"]
    if "storm_control" in wanted:
        _storm(e, idx, wanted["storm_control"])
    arr[pos] = e
    return {"port_overrides": arr}


def _enable_or_disable(
    before: dict[str, Any],
    idx: int,
    arr: list[dict[str, Any]],
    pos: int | None,
    wanted: dict[str, Any],
    nets: list[dict[str, Any]],
    ctx: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    on = bool(wanted["enabled"])
    beyond = sorted(set(wanted) - {"enabled", "name", "native_network", "tagged_vlans"})
    if beyond:
        raise UniFiError(f"enabled takes only name, native_network and tagged_vlans with it, not {', '.join(beyond)}.")
    if pos is None:
        if on:
            raise UniFiError(f"Port {idx} has no saved settings, so it is not disabled; there is nothing to enable.")
        native = _default_native(before, nets)
        if not native:
            raise UniFiError(f"Port {idx} has no saved settings and the switch's own network could not be worked out.")
        arr.append(new_entry(idx, before, native))
        pos = len(arr) - 1
    e = arr[pos]
    if e.get("portconf_id"):
        raise UniFiError(
            f"Port {idx} uses the port profile {_profile_name(ctx.get('profiles', []), e['portconf_id'])}; it is not "
            "switched on or off here. Change it in the UI."
        )
    if "name" in wanted:
        name = str(wanted["name"]).strip()
        if not name or len(name) > 64:
            raise UniFiError("name must be 1 to 64 characters.")
        e["name"] = name
    if not on:
        if "native_network" in wanted or "tagged_vlans" in wanted:
            raise UniFiError("native_network and tagged_vlans are only taken with enabled=true.")
        if is_disabled(e):
            if "name" not in wanted:
                raise UniFiError(f"Port {idx} is already disabled; there is nothing to change.")
            arr[pos] = e
            return {"port_overrides": arr}
        if _tagging_of(e) is None:
            raise UniFiError(
                f"Port {idx} uses custom VLAN tagging ({e.get('tagged_vlan_mgmt') or e.get('forward')}), which this tool "
                "could not put back after a disable. Disable it in the UI."
            )
        if e.get("port_security_enabled") or e.get("port_security_mac_address"):
            raise UniFiError(
                f"Port {idx} has port security on; disabling clears its MAC list, which this tool could not put back. "
                "Disable it in the UI."
            )
        e.pop("forward", None)
        e.update(
            {
                "native_networkconf_id": "",
                "tagged_vlan_mgmt": "block_all",
                "excluded_networkconf_ids": [],
                "port_security_enabled": True,
                "port_security_mac_address": [],
            }
        )
        arr[pos] = e
        return {"port_overrides": arr}
    if not is_disabled(e):
        if "native_network" in wanted or "tagged_vlans" in wanted:
            raise UniFiError(
                f"Port {idx} is already on; change its native network with native_network alone (without enabled)."
            )
        if "name" not in wanted:
            raise UniFiError(f"Port {idx} is already enabled; there is nothing to change.")
        arr[pos] = e
        return {"port_overrides": arr}
    if "native_network" not in wanted or "tagged_vlans" not in wanted:
        raise UniFiError(
            "enabled=true needs native_network and tagged_vlans (allow_all or block_all): the UI's own re-enable tags "
            "every VLAN, so nothing is assumed here."
        )
    n = _net(nets, str(wanted["native_network"]))
    if not n:
        raise UniFiError(
            f"native_network '{wanted['native_network']}' is not a network on this console (names are matched exactly)."
        )
    if wanted["tagged_vlans"] not in TAGGING:
        raise UniFiError("tagged_vlans must be allow_all or block_all.")
    e.pop("forward", None)
    e.update(
        {
            "native_networkconf_id": str(n["_id"]),
            "tagged_vlan_mgmt": TAGGING[wanted["tagged_vlans"]],
            "excluded_networkconf_ids": [],
            "port_security_enabled": False,
            "port_security_mac_address": [],
        }
    )
    arr[pos] = e
    return {"port_overrides": arr}


def _storm(e: dict[str, Any], idx: int, sc: dict[str, Any]) -> None:
    """Apply storm_control to one entry. Rates and levels are separate fields; the switch reads only the kind that
    stormctrl_type names, so a value of the other kind is refused unless mode switches the port over."""
    current = e.get("stormctrl_type") or "rate"
    mode = sc.get("mode")
    if mode is not None and mode not in ("rate", "level"):
        raise UniFiError("storm_control.mode must be rate or level.")
    effective = mode or current
    for kind, short in STORM.items():
        cfg = sc.get(kind)
        if cfg is None:
            continue
        if set(cfg) - {"enabled", "rate", "level"}:
            raise UniFiError(f"storm_control.{kind} takes enabled, rate and level only.")
        if "rate" in cfg and "level" in cfg:
            raise UniFiError(f"storm_control.{kind}: give a rate or a level, not both.")
        if "enabled" in cfg:
            e[f"stormctrl_{short}_enabled"] = bool(cfg["enabled"])
        if "rate" in cfg:
            if effective == "level":
                raise UniFiError(
                    f"Port {idx} sets storm control by level (a share of the link), not by rate, so a rate would be "
                    "ignored. Give a level instead, or pass storm_control.mode=rate to switch the port to rates."
                )
            if not isinstance(cfg["rate"], int) or not 1 <= cfg["rate"] <= MAX_RATE:
                raise UniFiError(f"storm_control.{kind}.rate must be a whole number from 1 to {MAX_RATE}.")
            e[f"stormctrl_{short}_rate"] = cfg["rate"]
        if "level" in cfg:
            if effective == "rate":
                raise UniFiError(
                    f"Port {idx} sets storm control by rate, not by level, so a level would be ignored. Give a rate "
                    "instead, or pass storm_control.mode=level to switch the port to levels."
                )
            if not isinstance(cfg["level"], int) or not 1 <= cfg["level"] <= 100:
                raise UniFiError(f"storm_control.{kind}.level must be a whole percentage from 1 to 100.")
            e[f"stormctrl_{short}_level"] = cfg["level"]
    e["stormctrl_type"] = effective
    if effective != current:
        missing = [
            kind
            for kind, short in STORM.items()
            if e.get(f"stormctrl_{short}_enabled") and e.get(f"stormctrl_{short}_{effective}") is None
        ]
        if missing:
            raise UniFiError(
                f"Switching port {idx} to storm control by {effective} needs a {effective} for every enabled kind: "
                f"{', '.join(missing)}."
            )


# ----------------------------------------------------------------------------------------------- validation
def make_validate(ack: bool, console_ip: str | None):
    def validate(
        action: str,
        before: dict[str, Any] | None,
        after: dict[str, Any],
        others: list[dict[str, Any]],
        ctx: dict[str, list[dict[str, Any]]],
    ) -> Findings:
        f = Findings()
        b = before or {}
        ports = changed_ports(b, after)
        if len(ports) != 1:
            f.errors.append(f"Expected exactly one port to change, found {len(ports)}.")
            return f
        idx = ports[0]
        be, ae = _entry_map(b.get("port_overrides")).get(idx), _entry_map(after.get("port_overrides")).get(idx)
        kind, what = classify(b, idx, others, ctx.get("clients", []), console_ip)
        row = _port_row(b, idx) or {}
        keys = sorted({k for k in set(be or {}) | set(ae or {}) if not same((be or {}).get(k), (ae or {}).get(k))})
        f.warnings.append(
            f"{b.get('name')} port {idx} ({row.get('name')}): {kind}, {what}. Changing: {', '.join(keys) or 'nothing'}."
        )
        risky = [k for k in keys if k in RISKY]
        turning_off = is_disabled(ae) and not is_disabled(be)
        turning_on = is_disabled(be) and ae is not None and not is_disabled(ae)
        if turning_off:
            if kind in ("uplink", "infrastructure"):
                f.errors.append(
                    f"Port {idx} is {what}. Disabling it is refused here, with or without acknowledge_infrastructure: "
                    "do it in the UI if it is really meant."
                )
                return f
            f.warnings.append(
                f"Port {idx} is switched off: {what if kind == 'client' else 'nothing is connected now'}"
                + (" loses its connection at once." if kind == "client" else ".")
            )
            risky = []  # handled above: client and unused ports only
        if turning_on:
            f.warnings.append(f"Port {idx} is switched back on, untagged on its native network.")
            risky = []
        if (be or {}).get("portconf_id"):
            f.warnings.append(
                f"Port {idx} uses the port profile {_profile_name(ctx.get('profiles', []), (be or {})['portconf_id'])}; "
                "the profile supplies its other settings."
            )
        if ae is None:
            f.warnings.append(
                "Reset: the port's saved settings are removed and the port returns to the switch defaults."
            )
        elif be is None:
            f.warnings.append(
                "This port has no saved settings yet; a new entry is added with the values the UI uses for a client port."
            )
        if risky and kind in ("uplink", "infrastructure"):
            if not ack:
                f.errors.append(
                    f"Infrastructure stop: port {idx} is {what}. Changing {', '.join(risky)} could strand it (and possibly the "
                    "console). Only the name can be changed here without acknowledge_infrastructure=true."
                )
            else:
                f.warnings.append(f"Acknowledged: changing {', '.join(risky)} on {what}.")
        if kind == "client" and risky:
            f.warnings.append(
                f"The port has link ({what}); the change takes effect at once and may drop that device briefly."
            )
        if (ae or {}).get("poe_mode") == "off" and (be or {}).get("poe_mode") != "off" and row.get("poe_enable"):
            f.warnings.append(
                f"PoE is being switched off on a port that is delivering {row.get('poe_power')} W to {what}."
            )
        if "native_networkconf_id" in keys and kind in ("client", "infrastructure", "uplink"):
            old = next(
                (
                    n.get("name")
                    for n in ctx.get("networks", [])
                    if n.get("_id") == (be or {}).get("native_networkconf_id")
                ),
                "?",
            )
            new = next(
                (
                    n.get("name")
                    for n in ctx.get("networks", [])
                    if n.get("_id") == (ae or {}).get("native_networkconf_id")
                ),
                "?",
            )
            f.warnings.append(f"The native VLAN moves from {old} to {new}: the device on this port changes network.")
        if "stp_bpdu_guard_enabled" in keys and (ae or {}).get("stp_bpdu_guard_enabled") and kind != "unused":
            f.warnings.append(
                "BPDU guard shuts the port down if it receives spanning-tree frames; do not enable it on a port that leads to another switch."
            )
        if "stp_edge_state" in keys and (ae or {}).get("stp_edge_state") == "enabled" and kind != "unused":
            f.warnings.append(
                "An edge port starts forwarding as soon as it has link, without waiting for spanning tree. Only use it on a "
                "port with a single end device; a switch or anything that bridges behind it can cause a loop."
            )
        if "stp_uplink" in keys:
            f.warnings.append(
                "STP Uplink changes how spanning tree treats this port, which can move the ports it blocks; check the "
                "topology after the change."
            )
        if (
            "stormctrl_type" in keys
            and be is not None
            and (be.get("stormctrl_type") or "rate") != (ae or {}).get("stormctrl_type")
        ):
            f.warnings.append(
                f"Storm control on this port switches from {be.get('stormctrl_type') or 'rate'} to "
                f"{(ae or {}).get('stormctrl_type')}; the thresholds of the old kind stop applying."
            )
        if any(k.startswith("stormctrl_") and k.endswith("_rate") for k in keys):
            f.warnings.append(
                "Storm-control rate units are not confirmed on this console (existing values are 100 to 1000); check the result in the UI."
            )
        return f

    return validate


# ----------------------------------------------------------------------------------------------- verification and restore
def _as_stored(requested: dict[str, Any], stored: dict[str, Any]) -> dict[str, Any]:
    """The console drops an empty excluded_networkconf_ids instead of storing it (seen live, 2026-12-10)."""
    if requested.get("excluded_networkconf_ids") == [] and "excluded_networkconf_ids" not in stored:
        return {k: v for k, v in requested.items() if k != "excluded_networkconf_ids"}
    return requested


def verify(plan: Plan, rows: list[dict[str, Any]], stored: dict[str, Any] | None) -> list[dict[str, Any]]:
    if stored is None:
        return []
    out: list[dict[str, Any]] = []
    b, a, s = (_entry_map((x or {}).get("port_overrides")) for x in (plan.before, plan.after, stored))
    target = changed_ports(plan.before, plan.after)
    for i in sorted(set(b) | set(s)):
        if i in target:
            continue
        if not same(b.get(i), s.get(i)):
            out.append({"field": f"port {i} (not meant to change)", "requested": b.get(i), "stored": s.get(i)})
    for i in target:
        if a.get(i) is None:
            if s.get(i) is not None:
                out.append({"field": f"port {i}", "requested": "no saved settings", "stored": s.get(i)})
        elif s.get(i) is None or not covers(s[i], _as_stored(a[i], s[i])):
            out.append({"field": f"port {i}", "requested": a[i], "stored": s.get(i)})
    return out


def restore_ok(plan: Plan, rows: list[dict[str, Any]], new_id: str | None) -> bool:
    cur = next((r for r in rows if str(r.get("_id")) == str(plan.ident)), None)
    if cur is None:
        return False
    b, s = _entry_map((plan.before or {}).get("port_overrides")), _entry_map(cur.get("port_overrides"))
    return set(b) == set(s) and all(same(b[i], s[i]) for i in b)


def rollback(plan: Plan, new_id: str | None) -> dict[str, Any]:
    idx = (changed_ports(plan.before, plan.after) or [0])[0]
    be = _entry_map((plan.before or {}).get("port_overrides")).get(idx)
    ae = _entry_map((plan.after or {}).get("port_overrides")).get(idx) or {}
    dev = (plan.before or {}).get("name")
    if be is None:
        return {"tool": TOOL, "arguments": {"action": "update", "target": dev, "port": idx, "reset": True}}
    args: dict[str, Any] = {"action": "update", "target": dev, "port": idx}
    if is_disabled(ae) and not is_disabled(be):
        args.update(
            {"enabled": True, "native_network": be.get("native_networkconf_id"), "tagged_vlans": _tagging_of(be)}
        )
        if be.get("name") != ae.get("name"):
            args["name"] = be.get("name")
        return {"tool": TOOL, "arguments": args}
    if is_disabled(be) and not is_disabled(ae):
        args["enabled"] = False
        if be.get("name") != ae.get("name"):
            args["name"] = be.get("name")
        return {"tool": TOOL, "arguments": args}
    for k in sorted({k for k in set(be) | set(ae) if not same(be.get(k), ae.get(k))}):
        if k == "name":
            args["name"] = be.get(k)
        elif k == "poe_mode":
            args["poe_mode"] = be.get(k)
        elif k == "native_networkconf_id":
            args["native_network"] = be.get(k)
        elif k == "excluded_networkconf_ids":
            args["blocked_networks"] = list(be.get(k) or [])
        elif k == "isolation":
            args["isolation"] = bool(be.get(k))
        elif k == "stp_bpdu_guard_enabled":
            args["bpdu_guard"] = bool(be.get(k))
        elif k == "flow_control_enabled":
            args["flow_control"] = bool(be.get(k))
        elif k == "port_keepalive_enabled":
            args["keepalive"] = bool(be.get(k))
        elif k == "lldpmed_enabled":
            args["lldpmed"] = bool(be.get(k))
        elif k == "stp_uplink":
            args["stp_uplink"] = bool(be.get(k))
        elif k == "stp_edge_state":
            if be.get(k) is not None:
                args["stp_edge"] = be.get(k)
        elif k == "stormctrl_type":
            if be.get(k) is not None:
                args.setdefault("storm_control", {})["mode"] = be.get(k)
        elif k.startswith("stormctrl_"):
            # stormctrl_<bcast|mcast|ucast>_<enabled|rate|level>; stormctrl_type has only two parts (handled above).
            parts = k.split("_", 2)
            kind = {v: n for n, v in STORM.items()}.get(parts[1]) if len(parts) == 3 else None
            if kind:
                field = parts[2]
                args.setdefault("storm_control", {}).setdefault(kind, {})[field] = be.get(k)
    return {"tool": TOOL, "arguments": args}


# ----------------------------------------------------------------------------------------------- health guard
PROVISIONING = 5  # device state while it applies new settings; it returns to 1 (connected) when done


def make_guard() -> Guard:
    baseline: set[str] = set()

    async def states(engine: Any) -> dict[str, tuple[str, int | None]]:
        rows = await engine._read_list("listDevicesBasic")
        return {
            str(r.get("mac")).lower(): (str(r.get("name") or r.get("mac")), r.get("state"))
            for r in rows
            if r.get("adopted", True)
        }

    async def before(engine: Any) -> str | None:
        baseline.clear()
        baseline.update(m for m, (_n, st) in (await states(engine)).items() if st == 1)
        return None

    async def after(engine: Any, phase: str) -> str | None:
        settings = engine.api.settings
        if phase == "change" and settings.dns_probe_force_fail:
            return "forced failure (UNIFI_CONSOLE_DNS_PROBE_FORCE_FAIL is set; test switch)"
        window = max(float(settings.dns_probe_window), 1.0)
        interval = min(2.0, window / 3)
        start = time.monotonic()
        deadline = start + window
        # A gateway re-provisions for about 30 s after a network edit and an AP for about 20 s after a radio change
        # (seen live, 2026-12-10). A device still provisioning when the window ends is waited for, up to this limit,
        # instead of being counted as lost.
        limit = deadline + max(float(settings.provision_wait), 0.0)
        good = 0
        while True:
            now = await states(engine)
            lost = {m: now.get(m, (m, None)) for m in sorted(baseline) if now.get(m, (m, None))[1] != 1}
            good = good + 1 if not lost else 0
            if good >= 2:
                return None
            t = time.monotonic()
            if t >= deadline:
                if not lost:
                    return None
                settling = all(st == PROVISIONING for _n, st in lost.values())
                if not settling or t >= limit:
                    names = ", ".join(
                        f"{n} (still provisioning after {t - start:.0f} s)" if st == PROVISIONING else n
                        for n, st in lost.values()
                    )
                    return f"device(s) no longer connected: {names}"
            await asyncio.sleep(interval)

    return Guard(describe=GUARD_TEXT, before=before, after=after)


# ----------------------------------------------------------------------------------------------- spec and tool
SPEC = EntitySpec(
    key=KEY,
    label="switch",
    tier="C",
    list_op="listDevicesDetailed",
    update_op="updateDeviceSettings",
    whole_object=False,
    name_field="name",
    match_fields=("mac",),
    ignore=IGNORE,
    # The device record carries live counters (_uptime, total_used_power, satisfaction...) that change on every read, so
    # the fingerprint covers only the switch's identity. What is being changed is covered by the body: the whole
    # port_overrides array as it would be sent, so an edit to any port in the meantime still refuses a stale preview.
    fingerprint_keys=("_id", "mac"),
    body_keys=("port_overrides",),
    prepare_ctx=prepare_ctx,
    context_ops=(
        ("networks", "listNetworkConfig"),
        ("clients", "listActiveClientsLegacy"),
        ("profiles", "listPortProfiles"),
    ),
    focus=focus,
    verify=verify,
    restore_ok=restore_ok,
    rollback=rollback,
    guard=None,
)


class StormRate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    rate: int | None = Field(
        default=None, description=f"1 to {MAX_RATE}, for a port set by rate; the unit is not confirmed on this console."
    )
    level: int | None = Field(default=None, description="1 to 100 (percent of the link), for a port set by level.")


class StormControl(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["rate", "level"] | None = Field(
        default=None,
        description="Switch the port between thresholds by rate and by level; every enabled kind then needs a value.",
    )
    broadcast: StormRate | None = None
    multicast: StormRate | None = None
    unicast: StormRate | None = None


class SwitchPortInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    action: Literal["update"] = Field(default="update", description="Only update exists.")
    target: str = Field(..., description="The switch: name, MAC or id.")
    port: int = Field(..., description="Port number on that switch.")
    name: str | None = Field(default=None, description="The port's label.")
    poe_mode: Literal["auto", "off"] | None = None
    native_network: str | None = Field(default=None, description="Native VLAN: network name or id.")
    blocked_networks: list[str] | None = Field(
        default=None, description="Networks blocked on a port in customize mode (replaces the list)."
    )
    isolation: bool | None = None
    bpdu_guard: bool | None = None
    flow_control: bool | None = None
    storm_control: StormControl | None = None
    keepalive: bool | None = None
    lldpmed: bool | None = None
    stp_uplink: bool | None = Field(default=None, description="STP Uplink, as in the UI's port settings.")
    stp_edge: Literal["auto", "enabled", "disabled"] | None = Field(
        default=None, description="STP edge port: auto (the switch decides), enabled or disabled."
    )
    enabled: bool | None = Field(
        default=None,
        description="false disables the port; true switches a disabled port back on and needs native_network and "
        "tagged_vlans.",
    )
    tagged_vlans: Literal["allow_all", "block_all"] | None = Field(
        default=None, description="With enabled=true: tag every VLAN (allow_all) or none (block_all)."
    )
    reset: bool = Field(
        default=False, description="Remove the saved settings of a port this tool added (only if still untouched)."
    )
    acknowledge_infrastructure: bool = Field(
        default=False, description="Accept risky changes on an uplink, gateway, switch, AP or console port."
    )
    approval_note: str | None = Field(
        default=None, description="Required with confirm=true: where the approval for this tier C change was given."
    )
    confirm: bool = Field(
        default=False, description="false (default) returns a read-only preview. true applies and needs fingerprint."
    )
    fingerprint: str | None = Field(
        default=None, description="From the preview of exactly this change; required with confirm=true."
    )

    def changes(self) -> dict[str, Any]:
        out: dict[str, Any] = {"port": self.port}
        for k in FRIENDLY[1:-1]:
            v = getattr(self, k)
            if v is None:
                continue
            out[k] = v.model_dump(exclude_none=True) if isinstance(v, BaseModel) else v
        if self.reset:
            out["reset"] = True
        return out


def register(mcp: MCPServer, engine: WriteEngine) -> None:
    @mcp.tool(
        name=TOOL,
        annotations={
            "title": "Change one switch port",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    )
    async def unifi_console_switch_port(params: SwitchPortInput) -> str:
        """Preview, then apply, a change to ONE port of ONE switch. Tier C: a wrong setting on an uplink, AP or console port can strand it.

        Two steps, always: confirm=false returns a read-only preview (only that port's before/after, how the port is classified:
        uplink, infrastructure, client or unused, what is connected, warnings, errors, a fingerprint); then call again with the
        same fields plus confirm=true, that fingerprint and an approval_note. The console needs the whole port list on every save,
        so the tool sends every other port back exactly as read and checks afterwards that none of them changed. Risky fields (PoE,
        VLANs, isolation, BPDU guard, flow control, storm control, STP Uplink, STP edge) on uplink and infrastructure ports are
        refused unless acknowledge_infrastructure=true; a name change is always allowed. After a change every device that was
        connected must still be connected, otherwise the previous settings are put back automatically, once. Storm control takes
        rates on a port set by rate and levels (percent) on one set by level; storm_control.mode switches between them.
        enabled=false disables a client or unused port (refused on uplink and infrastructure ports whatever is acknowledged);
        enabled=true switches it back on and needs native_network and tagged_vlans (allow_all or block_all). Port profiles
        and the other switch settings are not offered. On a port that uses a port profile only name and
        poe_mode can change. Applying is refused when the server is read-only (UNIFI_CONSOLE_READ_ONLY=true). Every write is journalled.
        """
        try:
            console_ip = None
            try:
                console_ip = socket.gethostbyname(engine.api.settings.host)
            except OSError:
                pass
            spec = replace(
                SPEC, validate_ctx=make_validate(params.acknowledge_infrastructure, console_ip), guard=make_guard()
            )
            result = await engine.execute(
                spec,
                action="update",
                target=params.target,
                changes=params.changes(),
                confirm=params.confirm,
                fingerprint=params.fingerprint,
                approval_note=params.approval_note,
            )
            return json.dumps(result, separators=(",", ":"), default=str)
        except Exception as exc:  # noqa: BLE001 - converted to an actionable message
            return error_text(exc)
