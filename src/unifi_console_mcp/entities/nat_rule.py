"""Custom NAT rules (v2 `nat`, Settings > Routing > NAT). Tier C: a rule rewrites the source or destination address of
traffic through the gateway, so a wrong one can cut matching clients off the internet, an exclusion can expose their
own addresses, and a DNAT rule can redirect their traffic to another host.

Built from UI captures on 11.0/11.1 (November and December 2026, `firewalls.har`, `firewalls2.har` and
`nat-dnat.har`): create (HTTP 201), whole-rule updates including switching on and off, delete (HTTP 200, empty body).
Types `MASQUERADE` and `SNAT` (translate the source of traffic leaving `out_interface`) and `DNAT` (translate the
destination of traffic arriving on `in_interface`; the DNAT body has no `out_interface`), IPv4 and IPv6, protocols
`all`, `tcp`, `tcp_udp` and `dccp`, and filter types `NONE`, `ADDRESS_AND_PORT`, `IID_AND_PORT` and `NETWORK_CONF`
(`network_conf_id`, a network's subnet) were all exercised.

Live on 11.1.61 (2026-12-08): a new rule needs a `rule_index` no other rule has (HTTP 400 `duplicate rule_index`
otherwise), so a create takes the next free one, as the UI does; and a filter address of `192.0.2.1/32` was refused
(`Invalid IP Address, Subnet or Range`), so a single host is given without a prefix length.

The console keeps only what the PUT carries: a PUT without `port` cleared the stored translated port. So clearing
`port` or `ip_address` is done by passing an empty string, which this tool leaves out of the body. The UI creates a
rule switched on; this tool creates it switched off unless `enabled=true`.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import replace
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel, ConfigDict, Field

from ..api import error_text
from ..client import UniFiError
from ..writes import VOLATILE, ActionOp, EntitySpec, Findings, Plan, WriteEngine, same

KEY = "nat_rule"
TOOL = "unifi_console_nat_rule"

TYPES = ("MASQUERADE", "SNAT", "DNAT")
PROTOCOLS = ("all", "tcp", "tcp_udp", "dccp")  # the values seen in captures
FILTER_TYPES = ("NONE", "ADDRESS_AND_PORT", "IID_AND_PORT", "NETWORK_CONF")
FILTER_KEYS = (
    "filter_type",
    "address",
    "address_matching_type",
    "iid",
    "port",
    "invert_address",
    "invert_port",
    "firewall_group_ids",
    "network_conf_id",
)
CLEARABLE = ("ip_address", "port")  # an empty string removes the field from the rule
VERSIONS = {"IPV4": 4, "IPV6": 6}
_PORT = re.compile(r"^\d{1,5}(-\d{1,5})?$")

# What the UI sends for a new rule, except `enabled` (the UI creates every rule switched on) and `rule_index`, which
# `prepare_ctx` sets to the next free index.
DEFAULTS = {
    "enabled": False,
    "rule_index": 0,
    "is_predefined": False,
    "ip_version": "IPV4",
    "protocol": "all",
    "source_filter": {"filter_type": "NONE"},
    "destination_filter": {"filter_type": "NONE"},
    "setting_preference": "manual",
    "logging": False,
    "exclude": False,
    "pppoe_use_base_interface": False,
}


def _find_network(nets: list[dict[str, Any]], ref: str) -> dict[str, Any]:
    hits = [n for n in nets if str(n.get("_id")) == ref] or [n for n in nets if n.get("name") == ref]
    hits = hits or [n for n in nets if str(n.get("name") or "").lower() == ref.lower()]
    if len(hits) != 1:
        raise UniFiError(
            f"{'No' if not hits else 'More than one'} network matches '{ref}'. "
            f"Known networks: {', '.join(str(n.get('name')) for n in nets)}."
        )
    return hits[0]


def _filter(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise UniFiError(
            "A filter is an object such as {'filter_type': 'ADDRESS_AND_PORT', 'address': '192.0.2.0/24'}."
        )
    unknown = sorted(set(raw) - set(FILTER_KEYS))
    if unknown:
        raise UniFiError(f"Unknown filter field(s): {', '.join(unknown)}. Allowed: {', '.join(FILTER_KEYS)}.")
    out = {k: v for k, v in raw.items() if v is not None and v != ""}
    out.setdefault("filter_type", "NONE")
    return out


def _iface_key(kind: Any) -> str:
    """DNAT matches the interface traffic arrives on; MASQUERADE and SNAT the one it leaves through."""
    return "in_interface" if kind == "DNAT" else "out_interface"


def prepare_ctx(
    action: str, before: dict[str, Any] | None, changes: dict[str, Any], ctx: dict[str, list[dict[str, Any]]]
) -> dict[str, Any]:
    """Resolves interface and network names, normalises the filters and gives a new rule the next free rule_index."""
    out = dict(changes)
    nets = ctx.get("networks", [])
    kind = out.get("type") or (before or {}).get("type")
    if "interface" in out:
        out[_iface_key(kind)] = str(_find_network(nets, str(out.pop("interface")).strip())["_id"])
    for name in ("source_filter", "destination_filter"):
        if name in out:
            out[name] = _filter(out[name])
            ref = out[name].get("network_conf_id")
            if out[name].get("filter_type") == "NETWORK_CONF" and ref:
                out[name]["network_conf_id"] = str(_find_network(nets, str(ref).strip())["_id"])
    if action == "create":
        used = [int(r.get("rule_index") or 0) for r in ctx.get("rules", [])]
        out["rule_index"] = max(used) + 1 if used else 0
    for name in CLEARABLE:
        if name in out:
            out[name] = str(out[name]).strip()
    return out


def _body(before: dict[str, Any] | None, after: dict[str, Any] | None, effective: dict[str, Any]) -> dict[str, Any]:
    """The whole rule, without fields cleared with an empty string: the console drops what the PUT leaves out."""
    return {k: v for k, v in (after or {}).items() if not (k in CLEARABLE and v == "")}


def _ports_ok(text: str) -> bool:
    for part in str(text).split(","):
        part = part.strip()
        if not _PORT.match(part):
            return False
        nums = [int(n) for n in part.split("-")]
        if not all(1 <= n <= 65535 for n in nums) or nums != sorted(nums):
            return False
    return True


def _check_filter(
    label: str, flt: dict[str, Any], version: int | None, protocol: str, groups: set[str], f: Findings
) -> None:
    kind = flt.get("filter_type")
    if kind not in FILTER_TYPES:
        f.errors.append(f"{label}: filter_type must be NONE, ADDRESS_AND_PORT, IID_AND_PORT or NETWORK_CONF.")
        return
    if kind != "NETWORK_CONF" and flt.get("network_conf_id"):
        f.errors.append(f"{label}: network_conf_id needs filter_type NETWORK_CONF.")
    if kind == "NETWORK_CONF":
        if not flt.get("network_conf_id"):
            f.errors.append(f"{label}: NETWORK_CONF needs network_conf_id: a network, by name or id.")
        extra = [k for k in ("address", "iid") if flt.get(k)]
        if extra:
            f.errors.append(f"{label}: NETWORK_CONF matches a network's subnet and takes no {', '.join(extra)}.")
    if kind == "NONE":
        extra = [k for k in ("address", "iid", "port") if flt.get(k)]
        if extra:
            f.errors.append(f"{label}: filter_type NONE takes no {', '.join(extra)}.")
        return
    if kind == "IID_AND_PORT":
        if version != 6:
            f.errors.append(f"{label}: IID_AND_PORT (an IPv6 interface identifier) needs ip_version IPV6.")
        iid, _, mask = str(flt.get("iid") or "").partition("/")
        try:
            ipaddress.IPv6Address(iid)
            if mask:
                ipaddress.IPv6Address(mask)
        except ValueError:
            f.errors.append(f"{label}: iid '{flt.get('iid')}' is not an IPv6 interface identifier such as ::10.")
        if flt.get("address"):
            f.errors.append(f"{label}: IID_AND_PORT takes iid, not address.")
    if kind == "ADDRESS_AND_PORT":
        if flt.get("iid"):
            f.errors.append(f"{label}: ADDRESS_AND_PORT takes address, not iid.")
        if flt.get("address"):
            try:
                net = ipaddress.ip_network(str(flt["address"]), strict=False)
            except ValueError:
                f.errors.append(f"{label}: '{flt['address']}' is not an IP address or subnet.")
            else:
                if version and net.version != version:
                    f.errors.append(f"{label}: '{flt['address']}' is IPv{net.version} but the rule is IPv{version}.")
                elif "/" in str(flt["address"]) and net.num_addresses == 1:
                    f.errors.append(
                        f"{label}: give a single host as '{net.network_address}', without a prefix length "
                        "(the console refuses /32)."
                    )
        if not (flt.get("address") or flt.get("port") or flt.get("firewall_group_ids")):
            f.errors.append(f"{label}: ADDRESS_AND_PORT needs an address, a port or firewall_group_ids.")
    if flt.get("port"):
        if protocol == "all":
            f.errors.append(f"{label}: a port needs protocol tcp, tcp_udp or dccp, not all.")
        elif not _ports_ok(flt["port"]):
            f.errors.append(f"{label}: port '{flt['port']}' is not a port, range or list such as 443 or 8000-8100.")
    for gid in flt.get("firewall_group_ids") or []:
        if str(gid) not in groups:
            f.errors.append(f"{label}: firewall group {gid} does not exist (see unifi_console_network_list).")


def _describe_filter(flt: dict[str, Any], nets: dict[str, dict[str, Any]] | None = None) -> str:
    if flt.get("filter_type") in (None, "NONE"):
        return "any address"
    parts = []
    if flt.get("network_conf_id"):
        name = (nets or {}).get(str(flt["network_conf_id"]), {}).get("name") or flt["network_conf_id"]
        parts.append(("not " if flt.get("invert_address") else "") + f"network {name}")
    if flt.get("address"):
        parts.append(("not " if flt.get("invert_address") else "") + str(flt["address"]))
    if flt.get("iid"):
        parts.append(("not " if flt.get("invert_address") else "") + f"interface id {flt['iid']}")
    if flt.get("firewall_group_ids"):
        parts.append(f"{len(flt['firewall_group_ids'])} firewall group(s)")
    if flt.get("port"):
        parts.append(("not " if flt.get("invert_port") else "") + f"port {flt['port']}")
    return " ".join(parts) or "any address"


def validate(
    action: str,
    before: dict[str, Any] | None,
    after: dict[str, Any],
    others: list[dict[str, Any]],
    ctx: dict[str, list[dict[str, Any]]],
) -> Findings:
    f = Findings()
    nets = {str(n.get("_id")): n for n in ctx.get("networks", [])}
    if action == "delete":
        if (before or {}).get("is_predefined"):
            f.errors.append("This NAT rule is predefined by the console and cannot be deleted here.")
        elif (before or {}).get("enabled"):
            f.warnings.append(
                "Traffic this rule translated falls back to the gateway's default NAT once it is deleted."
            )
        return f
    if (before or {}).get("is_predefined"):
        f.errors.append("This NAT rule is predefined by the console and cannot be changed here.")
        return f

    name = str(after.get("description") or "").strip()
    if not name:
        f.errors.append("A name (description) is required.")
    elif any(r.get("description") == name for r in others):
        f.warnings.append(f"Another NAT rule is already called '{name}'; names are easier to manage when unique.")

    kind = after.get("type")
    if kind not in TYPES:
        f.errors.append("type must be MASQUERADE, SNAT or DNAT.")
    elif before and (before.get("type") == "DNAT") != (kind == "DNAT"):
        f.errors.append("A rule cannot change between DNAT and MASQUERADE/SNAT; delete it and create a new one.")
    version = VERSIONS.get(str(after.get("ip_version")))
    if version is None:
        f.errors.append("ip_version must be IPV4 or IPV6.")
    protocol = str(after.get("protocol"))
    if protocol not in PROTOCOLS:
        f.errors.append(f"protocol must be one of: {', '.join(PROTOCOLS)}.")

    key = _iface_key(kind)
    iface = nets.get(str(after.get(key) or ""))
    if iface is None:
        where = "arrives on" if kind == "DNAT" else "leaves through (normally a WAN)"
        f.errors.append(f"interface is required: the network the traffic {where}, by name or id.")
    elif kind == "DNAT" and iface.get("purpose") == "wan":
        f.warnings.append(
            f"'{iface.get('name')}' is a WAN: for inbound traffic from the internet a port forward "
            "(unifi_console_port_forward) is the usual tool."
        )
    elif kind != "DNAT" and iface.get("purpose") != "wan":
        f.warnings.append(
            f"'{iface.get('name')}' is not a WAN. NAT rules normally go out through a WAN; check this is intended."
        )

    address = str(after.get("ip_address") or "")
    port = str(after.get("port") or "")
    if kind in ("SNAT", "DNAT"):
        if not address:
            side = "destination" if kind == "DNAT" else "source"
            f.errors.append(f"{kind} needs ip_address: the address to translate the {side} to.")
        else:
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                f.errors.append(f"ip_address '{address}' is not an IP address.")
            else:
                if version and ip.version != version:
                    f.errors.append(f"ip_address {address} is IPv{ip.version} but the rule is IPv{version}.")
    elif kind == "MASQUERADE" and (address or port):
        f.errors.append(
            "MASQUERADE uses the interface's own address: clear ip_address and port (pass an empty string)."
        )
    if port:
        if protocol == "all":
            f.errors.append("A translated port needs protocol tcp, tcp_udp or dccp, not all. Clear it with port=''.")
        elif not _PORT.match(port) or not _ports_ok(port):
            f.errors.append(f"port '{port}' is not a port or range such as 8080 or 8000-8100.")

    groups = {str(g.get("_id")) for g in ctx.get("groups", [])}
    src = after.get("source_filter") or {"filter_type": "NONE"}
    dst = after.get("destination_filter") or {"filter_type": "NONE"}
    _check_filter("source_filter", src, version, protocol, groups, f)
    _check_filter("destination_filter", dst, version, protocol, groups, f)

    if f.errors:
        return f
    if not after.get("enabled"):
        f.warnings.append("The rule is switched off, so it has no effect yet.")
        return f
    what = "the interface's own address" if kind == "MASQUERADE" else address + (f" port {port}" if port else "")
    flow = (
        f"{'IPv4' if version == 4 else 'IPv6'} {protocol if protocol != 'all' else ''} traffic from "
        f"{_describe_filter(src, nets)} to {_describe_filter(dst, nets)} "
        f"{'arriving on' if kind == 'DNAT' else 'leaving through'} {(iface or {}).get('name')}"
    ).replace("  ", " ")
    if after.get("exclude"):
        f.warnings.append(f"Once applied, {flow} is exempt from NAT: its addresses are left as they are.")
    elif kind == "DNAT":
        f.warnings.append(f"Once applied, {flow} has its destination translated to {what}.")
    else:
        f.warnings.append(f"Once applied, {flow} has its source translated to {what}.")
    f.warnings.append("A wrong NAT rule can cut the matching clients off the internet until it is changed back.")
    return f


def verify(plan: Plan, rows: list[dict[str, Any]], stored: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Cleared fields must be gone, and each filter must hold exactly the match that was sent (the console adds defaults)."""
    if stored is None or plan.action == "delete":
        return []
    out = []
    for key in CLEARABLE:
        if key in plan.changes:
            wanted = plan.changes[key]
            got = stored.get(key)
            ok = not got if wanted == "" else same(got, wanted)
            if not ok:
                out.append({"field": key, "requested": wanted or "(cleared)", "stored": got})
    for key in ("source_filter", "destination_filter"):
        if key not in plan.changes:
            continue
        wanted, got = plan.changes[key], stored.get(key) or {}
        bad = [k for k, v in wanted.items() if not same(got.get(k), v)]
        bad += [k for k in ("address", "iid", "port") if k not in wanted and got.get(k)]
        if bad:
            out.append({"field": key, "requested": wanted, "stored": got})
    return out


def rollback(plan: Plan, new_id: str | None) -> dict[str, Any] | None:
    """Switching on or off is undone with the opposite action, which the tool accepts; the rest as the engine does."""
    if plan.action in ("enable", "disable"):
        return {"action": "disable" if (plan.before or {}).get("enabled") is False else "enable", "target": plan.ident}
    return WriteEngine._rollback(replace(plan, spec=replace(plan.spec, rollback=None)), new_id)


SPEC = EntitySpec(
    key=KEY,
    label="NAT rule",
    tier="C",
    list_op="listNatRules",
    create_op="createNatRule",
    update_op="updateNatRule",
    delete_op="deleteNatRule",
    whole_object=True,
    name_field="description",
    defaults=DEFAULTS,
    ignore=VOLATILE,
    prepare_ctx=prepare_ctx,
    validate_ctx=validate,
    context_ops=(("networks", "listNetworkConfig"), ("groups", "listFirewallGroups"), ("rules", "listNatRules")),
    action_ops={
        "create": ActionOp("createNatRule", body=_body),
        "update": ActionOp("updateNatRule", body=_body),
    },
    empty_values={"ip_address": "", "port": ""},
    verify=verify,
    verify_skip=frozenset({"source_filter", "destination_filter", *CLEARABLE}),
    rollback=rollback,
)


class NatRuleInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    action: Literal["create", "update", "enable", "disable", "delete"] = Field(
        ...,
        description="create a rule (switched off unless enabled=true), change it, switch it on or off, or delete it.",
    )
    target: str | None = Field(default=None, description="Existing rule: its _id or exact name. Not used by create.")
    description: str | None = Field(default=None, description="Rule name; the UI calls it the description.")
    enabled: bool | None = Field(
        default=None,
        description="create only; a new rule is switched off unless this is true. Use enable/disable for existing rules.",
    )
    type: Literal["MASQUERADE", "SNAT", "DNAT"] | None = Field(
        default=None,
        description="MASQUERADE: source becomes the interface's own address. SNAT: source becomes ip_address. "
        "DNAT: destination becomes ip_address (and port). Cannot be changed between DNAT and the others.",
    )
    ip_version: Literal["IPV4", "IPV6"] | None = Field(default=None, description="Default IPV4.")
    protocol: Literal["all", "tcp", "tcp_udp", "dccp"] | None = Field(
        default=None, description="Default all. Ports (translated or in a filter) need tcp, tcp_udp or dccp."
    )
    interface: str | None = Field(
        default=None,
        description="By name or id: MASQUERADE/SNAT, the network traffic leaves through (normally a WAN); DNAT, the "
        "network it arrives on.",
    )
    out_interface: str | None = Field(default=None, description="Raw network id; replay only. Prefer interface.")
    in_interface: str | None = Field(default=None, description="Raw network id (DNAT); replay only. Prefer interface.")
    ip_address: str | None = Field(
        default=None, description="SNAT/DNAT: the address to translate to, of the rule's IP version. '' clears it."
    )
    port: str | None = Field(
        default=None, description="SNAT/DNAT: translated port or range, e.g. '8080'. '' clears it."
    )
    source_filter: dict[str, Any] | None = Field(
        default=None,
        description="Which traffic, by source. {filter_type: NONE} (default) matches all; ADDRESS_AND_PORT takes "
        "address (an IP without prefix length, or a subnet), port and firewall_group_ids; IID_AND_PORT (IPv6) takes "
        "iid such as '::10/::ffff:ffff:ffff:ffff'; NETWORK_CONF takes network_conf_id (a network by name or id) and "
        "port. invert_address / invert_port negate. Replaces the whole filter.",
    )
    destination_filter: dict[str, Any] | None = Field(
        default=None, description="Which traffic, by destination; same fields as source_filter."
    )
    exclude: bool | None = Field(default=None, description="Exempt the matching traffic from NAT instead.")
    logging: bool | None = Field(default=None, description="Log matching traffic.")
    confirm: bool = Field(
        default=False,
        description="false (default) returns a read-only preview. true applies the change and needs fingerprint.",
    )
    fingerprint: str | None = Field(
        default=None, description="From the preview of exactly this change; required with confirm=true."
    )
    approval_note: str | None = Field(
        default=None, description="Required with confirm=true: where the approval for this tier C change was given."
    )

    def changes(self) -> dict[str, Any]:
        skip = {"action", "target", "confirm", "fingerprint", "approval_note"}
        return {k: v for k, v in self.model_dump().items() if k not in skip and v is not None}


def register(mcp: MCPServer, engine: WriteEngine) -> None:
    @mcp.tool(
        name=TOOL,
        annotations={
            "title": "Create, change or delete a NAT rule",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    )
    async def unifi_console_nat_rule(params: NatRuleInput) -> str:
        """Preview, then apply, a change to the gateway's custom NAT rules (masquerade, source NAT or destination NAT).

        Two steps, always: call with confirm=false to get a read-only preview (before, after, diff, warnings, a
        fingerprint); call again with the same fields plus confirm=true, that fingerprint and an approval_note (tier C) to
        apply. The rule is re-read first, so a stale preview is refused. A rule names its type (MASQUERADE; SNAT or DNAT
        with ip_address and optionally port), the interface (the one traffic leaves through, or for DNAT arrives on), the
        IP version and protocol, and which traffic it matches (source_filter and destination_filter), or exempts that
        traffic from NAT (exclude=true). For inbound traffic from the internet, unifi_console_port_forward is the usual
        tool. A new rule gets the next free rule_index and is created switched off unless
        enabled=true; use enable or disable to switch an existing one. The console keeps only what it is sent, so updates
        send the whole rule; clear ip_address or port with an empty string. Applying is refused when the server is
        read-only (UNIFI_CONSOLE_READ_ONLY=true). After applying, the rule is read back and the result reports verified
        true/false, the diff, and the exact rollback call. Every write is journalled.
        """
        try:
            changes = params.changes()
            if params.action in ("enable", "disable", "delete") and changes:
                return json.dumps({"ok": False, "error": f"{params.action} takes no field values."})
            if params.action != "create" and params.enabled is not None:
                return json.dumps(
                    {"ok": False, "error": "Use the enable or disable action to switch an existing rule on or off."}
                )
            if params.action == "create" and not (
                params.description and params.type and (params.interface or params.out_interface or params.in_interface)
            ):
                return json.dumps({"ok": False, "error": "create needs description, type and interface."})
            result = await engine.execute(
                SPEC,
                action=params.action,
                target=params.target,
                changes=changes,
                confirm=params.confirm,
                fingerprint=params.fingerprint,
                approval_note=params.approval_note,
            )
            return json.dumps(result, separators=(",", ":"), default=str)
        except Exception as exc:  # noqa: BLE001 - converted to an actionable message
            return error_text(exc)
