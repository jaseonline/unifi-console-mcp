"""Policy-based routes (v2 `trafficroutes`, Settings > Routing > Policy-Based Routing). Tier C: a route moves clients'
traffic onto another WAN or VPN, and its kill switch drops that traffic while the link is down.

Captured from the UI on 11.1.61 (December 2026): create (HTTP 201), whole-object updates including switching on and off,
delete (HTTP 200, empty body). `matching_target` INTERNET, DOMAIN, REGION and IP and targets ALL_CLIENTS, NETWORK and
CLIENT were all exercised. When the matching target changes the UI empties the lists the new target does not use; so
does this tool. The UI cannot create a route switched off; this tool does (`enabled: false`), which the console accepts
and stores as sent (verified live on 11.1.61, December 2026).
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
from ..writes import VOLATILE, EntitySpec, Findings, Plan, WriteEngine

KEY = "traffic_route"
TOOL = "unifi_console_traffic_route"

EXIT_PURPOSES = frozenset({"wan", "vpn-client", "site-vpn"})
LISTS = {"INTERNET": (), "DOMAIN": ("domains",), "REGION": ("regions",), "IP": ("ip_addresses", "ip_ranges")}
ALL_LISTS = ("domains", "regions", "ip_addresses", "ip_ranges")
_MAC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_HOST = re.compile(r"^(?=.{1,253}$)(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_REGION = re.compile(r"^[A-Z]{2}$")

# What the UI sends for a new route, except `enabled`: the UI has no way to create one switched off.
DEFAULTS = {
    "enabled": False,
    "kill_switch_enabled": True,
    "next_hop": "",
    "matching_target": "INTERNET",
    "target_devices": [],
    "domains": [],
    "regions": [],
    "ip_addresses": [],
    "ip_ranges": [],
}


def _version(text: str) -> str | None:
    try:
        return f"v{ipaddress.ip_network(text, strict=False).version}"
    except ValueError:
        return None


def _domain(item: Any) -> dict[str, Any]:
    if isinstance(item, dict):
        return {
            "domain": item.get("domain"),
            "ports": item.get("ports", []),
            "port_ranges": item.get("port_ranges", []),
        }
    return {"domain": str(item).strip().lower(), "ports": [], "port_ranges": []}


def _address(item: Any) -> dict[str, Any]:
    if isinstance(item, dict):
        text = str(item.get("ip_or_subnet") or "")
        return {
            "ip_or_subnet": text,
            "ip_version": item.get("ip_version") or _version(text),
            "ports": item.get("ports", []),
            "port_ranges": item.get("port_ranges", []),
        }
    text = str(item).strip()
    return {"ip_or_subnet": text, "ip_version": _version(text), "ports": [], "port_ranges": []}


def _range(item: Any) -> dict[str, Any]:
    if isinstance(item, dict):
        return {
            "ip_start": item.get("ip_start"),
            "ip_stop": item.get("ip_stop"),
            "ip_version": item.get("ip_version") or _version(str(item.get("ip_start") or "")),
        }
    start, _, stop = str(item).partition("-")
    return {"ip_start": start.strip(), "ip_stop": stop.strip(), "ip_version": _version(start.strip())}


def _find_network(nets: list[dict[str, Any]], ref: str) -> dict[str, Any]:
    hits = [n for n in nets if str(n.get("_id")) == ref] or [n for n in nets if n.get("name") == ref]
    hits = hits or [n for n in nets if str(n.get("name") or "").lower() == ref.lower()]
    if len(hits) != 1:
        raise UniFiError(
            f"{'No' if not hits else 'More than one'} network matches '{ref}'. "
            f"Known networks: {', '.join(str(n.get('name')) for n in nets)}."
        )
    return hits[0]


def prepare_ctx(
    action: str, before: dict[str, Any] | None, changes: dict[str, Any], ctx: dict[str, list[dict[str, Any]]]
) -> dict[str, Any]:
    """Resolves network names, builds `target_devices` from the convenience fields and normalises the match lists."""
    out = dict(changes)
    nets = ctx.get("networks", [])
    if "interface" in out:
        net = _find_network(nets, str(out.pop("interface")).strip())
        if net.get("purpose") not in EXIT_PURPOSES:
            raise UniFiError(
                f"'{net.get('name')}' is not a WAN or VPN network, so traffic cannot be routed through it."
            )
        out["network_id"] = str(net["_id"])
    all_clients = out.pop("all_clients", None)
    networks = out.pop("target_networks", None)
    clients = out.pop("target_clients", None)
    if all_clients or networks is not None or clients is not None:
        if all_clients and (networks or clients):
            raise UniFiError("all_clients cannot be combined with target_networks or target_clients.")
        if all_clients:
            out["target_devices"] = [{"type": "ALL_CLIENTS"}]
        else:
            targets: list[dict[str, Any]] = [
                {"type": "NETWORK", "network_id": str(_find_network(nets, str(n).strip())["_id"])}
                for n in networks or []
            ]
            targets += [{"type": "CLIENT", "client_mac": str(m).strip().lower()} for m in clients or []]
            out["target_devices"] = targets
    if "domains" in out:
        out["domains"] = [_domain(d) for d in out["domains"]]
    if "ip_addresses" in out:
        out["ip_addresses"] = [_address(a) for a in out["ip_addresses"]]
    if "ip_ranges" in out:
        out["ip_ranges"] = [_range(r) for r in out["ip_ranges"]]
    if "regions" in out:
        out["regions"] = [str(r).strip().upper() for r in out["regions"]]
    target = out.get("matching_target") or (before or {}).get("matching_target") or DEFAULTS["matching_target"]
    if "matching_target" in out and target in LISTS:  # as the UI does: empty the lists the new target does not use
        for name in ALL_LISTS:
            if name not in LISTS[target]:
                out[name] = []
    return out


def _target_text(after: dict[str, Any], nets: dict[str, dict[str, Any]]) -> str:
    parts = []
    for t in after.get("target_devices") or []:
        if t.get("type") == "ALL_CLIENTS":
            return "every client"
        if t.get("type") == "NETWORK":
            parts.append(f"network {nets.get(str(t.get('network_id')), {}).get('name', t.get('network_id'))}")
        elif t.get("type") == "CLIENT":
            parts.append(f"client {t.get('client_mac')}")
    return ", ".join(parts) or "no one"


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
        if (before or {}).get("enabled"):
            f.warnings.append(
                f"Traffic from {_target_text(before or {}, nets)} goes back to the normal route once this is deleted."
            )
        return f

    name = str(after.get("description") or "").strip()
    if not name:
        f.errors.append("A name is required.")
    elif len(name) > 128:
        f.errors.append("The name is longer than 128 characters.")
    elif any(r.get("description") == name for r in others):
        f.errors.append(f"Another policy-based route is already called '{name}'. Names must be unique.")

    link = nets.get(str(after.get("network_id") or ""))
    if link is None:
        f.errors.append("interface is required: the WAN or VPN network to send the traffic through, by name or id.")
    elif link.get("purpose") not in EXIT_PURPOSES:
        f.errors.append(f"'{link.get('name')}' is not a WAN or VPN network.")
    link_name = (link or {}).get("name", after.get("network_id"))

    target = after.get("matching_target")
    if target not in LISTS:
        f.errors.append("matching_target must be INTERNET, DOMAIN, REGION or IP.")
    elif target != "INTERNET" and not any(after.get(n) for n in LISTS[target]):
        need = {"DOMAIN": "domains", "REGION": "regions", "IP": "ip_addresses or ip_ranges"}[target]
        f.errors.append(f"matching_target {target} needs at least one entry in {need}.")

    for d in after.get("domains") or []:
        if not _HOST.match(str(d.get("domain") or "")):
            f.errors.append(f"'{d.get('domain')}' is not a domain name such as example.com.")
        for p in d.get("ports") or []:
            if not (isinstance(p, int) and 1 <= p <= 65535):
                f.errors.append(f"Port {p} for {d.get('domain')} is not between 1 and 65535.")
    for r in after.get("regions") or []:
        if not _REGION.match(str(r)):
            f.errors.append(f"Region '{r}' is not a two-letter country code such as GB.")
    for a in after.get("ip_addresses") or []:
        version = _version(str(a.get("ip_or_subnet") or ""))
        if version is None:
            f.errors.append(f"'{a.get('ip_or_subnet')}' is not an IP address or subnet.")
        elif a.get("ip_version") != version:
            f.errors.append(f"'{a.get('ip_or_subnet')}' is {version}, not {a.get('ip_version')}.")
        for p in a.get("ports") or []:
            if not (isinstance(p, int) and 1 <= p <= 65535):
                f.errors.append(f"Port {p} for {a.get('ip_or_subnet')} is not between 1 and 65535.")
    for r in after.get("ip_ranges") or []:
        try:
            lo, hi = ipaddress.ip_address(str(r.get("ip_start"))), ipaddress.ip_address(str(r.get("ip_stop")))
        except ValueError:
            f.errors.append(f"IP range {r.get('ip_start')}-{r.get('ip_stop')} is not two IP addresses.")
            continue
        if lo.version != hi.version or lo > hi:  # type: ignore[operator]  # same IP version once past the first check
            f.errors.append(f"IP range {lo}-{hi} must run from the lower to the higher address of one IP version.")

    targets = after.get("target_devices") or []
    if not targets:
        f.errors.append("Say who the route applies to: all_clients, target_networks or target_clients.")
    for t in targets:
        kind = t.get("type")
        if kind == "NETWORK":
            net = nets.get(str(t.get("network_id")))
            if net is None:
                f.errors.append(f"Target network {t.get('network_id')} does not exist.")
            elif net.get("purpose") in EXIT_PURPOSES:
                f.errors.append(f"Target network '{net.get('name')}' is a WAN or VPN network, not a local one.")
        elif kind == "CLIENT":
            if not _MAC.match(str(t.get("client_mac") or "")):
                f.errors.append(f"'{t.get('client_mac')}' is not a MAC address such as 00:11:22:33:44:55.")
        elif kind != "ALL_CLIENTS":
            f.errors.append(f"Target type {kind} is not ALL_CLIENTS, NETWORK or CLIENT.")
    if any(t.get("type") == "ALL_CLIENTS" for t in targets) and len(targets) > 1:
        f.errors.append("ALL_CLIENTS cannot be combined with other targets.")

    if f.errors:
        return f
    who = _target_text(after, nets)
    what = {"INTERNET": "all internet traffic", "DOMAIN": "traffic to the listed domains"}.get(
        str(target), "traffic to the listed regions" if target == "REGION" else "traffic to the listed addresses"
    )
    if not after.get("enabled"):
        f.warnings.append("The route is switched off, so it has no effect yet.")
        return f
    f.warnings.append(f"Once applied, {what} from {who} goes out through {link_name}.")
    if after.get("kill_switch_enabled"):
        if who == "every client" and target == "INTERNET":
            f.warnings.append(
                f"Kill switch: while {link_name} is down, EVERY client loses internet access, including this console's "
                "users. Consider limiting the targets or turning the kill switch off."
            )
        else:
            f.warnings.append(
                f"Kill switch: while {link_name} is down, this traffic is dropped instead of using the normal route."
            )
    return f


def rollback(plan: Plan, new_id: str | None) -> dict[str, Any] | None:
    """Switching on or off is undone with the opposite action, which the tool accepts; the rest as the engine does."""
    if plan.action in ("enable", "disable"):
        return {"action": "disable" if (plan.before or {}).get("enabled") is False else "enable", "target": plan.ident}
    return WriteEngine._rollback(replace(plan, spec=replace(plan.spec, rollback=None)), new_id)


SPEC = EntitySpec(
    key=KEY,
    label="policy-based route",
    tier="C",
    list_op="listTrafficRoutes",
    create_op="createTrafficRoute",
    update_op="updateTrafficRoute",
    delete_op="deleteTrafficRoute",
    whole_object=True,
    name_field="description",
    defaults=DEFAULTS,
    ignore=VOLATILE,
    prepare_ctx=prepare_ctx,
    validate_ctx=validate,
    context_ops=(("networks", "listNetworkConfig"),),
    rollback=rollback,
)


class TrafficRouteInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    action: Literal["create", "update", "enable", "disable", "delete"] = Field(
        ...,
        description="create a route (switched off unless enabled=true), change it, switch it on or off, or delete it.",
    )
    target: str | None = Field(default=None, description="Existing route: its _id or exact name. Not used by create.")
    description: str | None = Field(default=None, description="Route name (unique); the UI calls it the description.")
    enabled: bool | None = Field(
        default=None,
        description="create only; a new route is switched off unless this is true. Use enable/disable for existing routes.",
    )
    interface: str | None = Field(
        default=None, description="WAN or VPN client network the traffic goes out through, by name or id."
    )
    kill_switch_enabled: bool | None = Field(
        default=None, description="Drop the traffic while that network is down. Default true, as in the UI."
    )
    matching_target: Literal["INTERNET", "DOMAIN", "REGION", "IP"] | None = Field(
        default=None, description="Which traffic: all internet traffic, or the listed domains, regions or IPs."
    )
    domains: list[str | dict[str, Any]] | None = Field(
        default=None, description="With DOMAIN: domain names, e.g. ['example.com']."
    )
    regions: list[str] | None = Field(default=None, description="With REGION: two-letter country codes, e.g. ['GB'].")
    ip_addresses: list[str | dict[str, Any]] | None = Field(
        default=None, description="With IP: addresses or subnets, e.g. ['192.0.2.10', '198.51.100.0/24']."
    )
    ip_ranges: list[str | dict[str, Any]] | None = Field(
        default=None, description="With IP: ranges, e.g. ['192.0.2.10-192.0.2.50']."
    )
    all_clients: bool | None = Field(default=None, description="Apply to every client.")
    target_networks: list[str] | None = Field(
        default=None, description="Apply to clients on these local networks, by name or id."
    )
    target_clients: list[str] | None = Field(default=None, description="Apply to these clients, by MAC address.")
    network_id: str | None = Field(default=None, description="Raw network id; replay only. Prefer interface.")
    target_devices: list[dict[str, Any]] | None = Field(
        default=None, description="Raw targets; replay only. Prefer all_clients, target_networks and target_clients."
    )
    next_hop: str | None = Field(default=None, description="Raw field; empty in every capture. Replay only.")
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
            "title": "Create, change or delete a policy-based route",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    )
    async def unifi_console_traffic_route(params: TrafficRouteInput) -> str:
        """Preview, then apply, a change to the console's policy-based routes (send chosen traffic through a WAN or VPN).

        Two steps, always: call with confirm=false to get a read-only preview (before, after, diff, warnings, a
        fingerprint); call again with the same fields plus confirm=true, that fingerprint and an approval_note (tier C) to
        apply. The route is re-read first, so a stale preview is refused. A route names the link (`interface`, a WAN or VPN
        client network), who it applies to (all_clients, target_networks or target_clients), which traffic
        (matching_target INTERNET, or DOMAIN with domains, REGION with regions, IP with ip_addresses / ip_ranges) and
        whether its kill switch drops that traffic while the link is down (default true, as in the UI). A new route is
        created switched off unless enabled=true; use enable or disable to switch an existing one. The console only
        accepts the whole route, so updates send all of it. Applying is refused when the server is read-only
        (UNIFI_CONSOLE_READ_ONLY=true). After applying, the route is read back and the result reports verified true/false,
        the diff, and the exact rollback call. Every write is journalled.
        """
        try:
            changes = params.changes()
            if params.action in ("enable", "disable", "delete") and changes:
                return json.dumps({"ok": False, "error": f"{params.action} takes no field values."})
            if params.action != "create" and params.enabled is not None:
                return json.dumps(
                    {"ok": False, "error": "Use the enable or disable action to switch an existing route on or off."}
                )
            if params.action == "create" and not (
                params.description
                and (params.interface or params.network_id)
                and (params.all_clients or params.target_networks or params.target_clients or params.target_devices)
            ):
                return json.dumps(
                    {
                        "ok": False,
                        "error": "create needs description, interface and a target (all_clients, target_networks or "
                        "target_clients).",
                    }
                )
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
