"""Static routes on the gateway (legacy `rest/routing`). Tier C: a route can send a subnet somewhere else or drop it.

Captured from the UI on 11.1.61 (December 2026): create, edit, switch on and off, delete. The UI sends the whole route
on every save, `enabled` included. Three types: `nexthop-route` (via `static-route_nexthop`), `interface-route` (out
through a WAN or VPN network, `static-route_interface`) and `blackhole` (drop). When the type changes the console keeps
the old type's field stored; the type alone decides which applies. The UI cannot create a route switched off; this tool
does (`enabled: false`), which the console accepts (verified live on 11.1.61, December 2026).
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel, ConfigDict, Field

from ..api import error_text
from ..client import UniFiError
from ..writes import EntitySpec, Findings, Plan, WriteEngine

KEY = "static_route"
TOOL = "unifi_console_static_route"

NET = "static-route_network"
TYPE = "static-route_type"
HOP = "static-route_nexthop"
IFACE = "static-route_interface"
TYPES = {"nexthop": "nexthop-route", "interface": "interface-route", "blackhole": "blackhole"}
FRIENDLY_TYPES = {v: k for k, v in TYPES.items()}
GATEWAY_TYPES = frozenset({"ugw", "udm", "uxg"})
EXIT_PURPOSES = frozenset({"wan", "vpn-client", "site-vpn"})

DEFAULTS = {"enabled": False, "type": "static-route", "gateway_type": "default"}


def _local_subnets(nets: list[dict[str, Any]]) -> list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    out = []
    for n in nets:
        if n.get("purpose") in EXIT_PURPOSES or not n.get("ip_subnet"):
            continue
        try:
            out.append((str(n.get("name")), ipaddress.ip_interface(str(n["ip_subnet"])).network))
        except ValueError:
            continue
    return out


def _network(nets: list[dict[str, Any]], ref: str) -> dict[str, Any]:
    hits = [n for n in nets if str(n.get("_id")) == ref] or [n for n in nets if n.get("name") == ref]
    hits = hits or [n for n in nets if str(n.get("name") or "").lower() == ref.lower()]
    if len(hits) != 1:
        known = ", ".join(str(n.get("name")) for n in nets if n.get("purpose") in EXIT_PURPOSES)
        raise UniFiError(
            f"{'No' if not hits else 'More than one'} network matches '{ref}'. WAN and VPN networks: {known or 'none'}."
        )
    return hits[0]


def prepare_ctx(
    action: str, before: dict[str, Any] | None, changes: dict[str, Any], ctx: dict[str, list[dict[str, Any]]]
) -> dict[str, Any]:
    """Turns the tool's field names into the console's, resolves the interface network and, on create, the gateway."""
    out = dict(changes)
    if "destination" in out:
        out[NET] = str(out.pop("destination")).strip()
    if "route_type" in out:
        out[TYPE] = TYPES[out.pop("route_type")]
    if "next_hop" in out:
        out[HOP] = str(out.pop("next_hop")).strip()
    if "interface" in out:
        net = _network(ctx.get("networks", []), str(out.pop("interface")).strip())
        if net.get("purpose") not in EXIT_PURPOSES:
            raise UniFiError(f"'{net.get('name')}' is not a WAN or VPN network, so a route cannot leave through it.")
        out[IFACE] = str(net["_id"])
    if action == "create":
        gateways = [d for d in ctx.get("devices", []) if d.get("type") in GATEWAY_TYPES and d.get("mac")]
        if len(gateways) != 1:
            raise UniFiError(
                f"Expected one gateway on the site to hold the route, found {len(gateways)}. Nothing was changed."
            )
        out["gateway_device"] = str(gateways[0]["mac"]).lower()
    return out


def _parse_net(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(text, strict=True)
    except ValueError:
        return None


def validate(
    action: str,
    before: dict[str, Any] | None,
    after: dict[str, Any],
    others: list[dict[str, Any]],
    ctx: dict[str, list[dict[str, Any]]],
) -> Findings:
    f = Findings()
    if action == "delete":
        if (before or {}).get("enabled"):
            f.warnings.append(
                f"Traffic to {(before or {}).get(NET)} will follow the normal routing table once the route is gone."
            )
        return f

    name = str(after.get("name") or "").strip()
    if not name:
        f.errors.append("A name is required.")
    elif len(name) > 128:
        f.errors.append("The name is longer than 128 characters.")
    elif any(r.get("name") == name for r in others):
        f.errors.append(f"Another static route is already called '{name}'. Names must be unique.")

    dest_text = str(after.get(NET) or "").strip()
    dest = _parse_net(dest_text)
    if not dest_text:
        f.errors.append("destination is required: the subnet to route, e.g. 198.51.100.0/24.")
    elif dest is None:
        try:
            fixed = ipaddress.ip_network(dest_text, strict=False)
            f.errors.append(f"destination {dest_text} has host bits set; did you mean {fixed}?")
        except ValueError:
            f.errors.append(f"destination {dest_text} is not a subnet in CIDR form, e.g. 198.51.100.0/24.")
    elif dest.prefixlen == 0:
        f.errors.append("A static default route (0.0.0.0/0 or ::/0) would take over all internet traffic; refused.")

    kind = after.get(TYPE)
    if kind not in FRIENDLY_TYPES:
        f.errors.append("route_type must be nexthop, interface or blackhole.")
    elif kind == "nexthop-route":
        hop_text = str(after.get(HOP) or "").strip()
        try:
            hop = ipaddress.ip_address(hop_text)
        except ValueError:
            f.errors.append("A nexthop route needs next_hop: the IP address of the router to send the traffic to.")
        else:
            if dest is not None and hop.version != dest.version:
                f.errors.append("next_hop and destination are different IP versions.")
            elif dest is not None and hop in dest:
                f.errors.append("next_hop lies inside the destination subnet, so it cannot be reached through it.")
            elif not any(
                hop in sub for _, sub in _local_subnets(ctx.get("networks", [])) if sub.version == hop.version
            ):
                f.warnings.append(
                    f"next_hop {hop} is not inside any local network, so the gateway may not be able to reach it."
                )
    elif kind == "interface-route":
        ids = {str(n.get("_id")): n for n in ctx.get("networks", [])}
        net = ids.get(str(after.get(IFACE) or ""))
        if net is None:
            f.errors.append("An interface route needs interface: a WAN or VPN network, by name or id.")
        elif net.get("purpose") not in EXIT_PURPOSES:
            f.errors.append(f"'{net.get('name')}' is not a WAN or VPN network.")

    if dest is not None and kind in FRIENDLY_TYPES:
        for lan, sub in _local_subnets(ctx.get("networks", [])):
            if sub.version == dest.version and sub.overlaps(dest):
                if kind == "blackhole":
                    f.errors.append(
                        f"A blackhole route for {dest} would drop traffic to the local network {lan} ({sub})."
                    )
                else:
                    f.warnings.append(
                        f"{dest} overlaps the local network {lan} ({sub}); traffic to it may leave the gateway instead."
                    )
        for r in others:
            other = _parse_net(str(r.get(NET) or ""))
            if other is not None and other.version == dest.version and other.overlaps(dest):
                f.warnings.append(
                    f"{dest} overlaps the static route '{r.get('name')}' ({other}); the more specific route wins."
                )

    if not f.errors:
        if after.get("enabled"):
            what = {
                "nexthop-route": f"sent to {after.get(HOP)}",
                "interface-route": "sent out through that network",
                "blackhole": "dropped",
            }.get(str(kind), "routed")
            f.warnings.append(f"While the route is on, traffic to {dest} is {what}. It takes effect at once.")
        else:
            f.warnings.append("The route is switched off, so it has no effect yet.")
    return f


def _friendly(obj: dict[str, Any], keys: list[str] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k in keys if keys is not None else list(obj):
        if k not in obj:
            continue
        v = obj[k]
        if k == NET:
            out["destination"] = v
        elif k == TYPE:
            out["route_type"] = FRIENDLY_TYPES.get(v, v)
        elif k == HOP:
            out["next_hop"] = v
        elif k == IFACE:
            out["interface"] = v
        elif k == "name":
            out["name"] = v
        elif k == "enabled":
            out["enabled"] = v
    return out


def rollback(plan: Plan, new_id: str | None) -> dict[str, Any] | None:
    before = plan.before or {}
    if plan.action == "create":
        return {"action": "delete", "target": new_id}
    if plan.action == "delete":
        out = _friendly(before, ["name", NET, TYPE, HOP, IFACE, "enabled"])
        kind = before.get(TYPE)
        if kind != "nexthop-route":
            out.pop("next_hop", None)
        if kind != "interface-route":
            out.pop("interface", None)
        return {"action": "create", "changes": out}
    if plan.action in ("enable", "disable"):
        return {"action": "disable" if before.get("enabled") is False else "enable", "target": plan.ident}
    return {"action": "update", "target": plan.ident, "changes": _friendly(before, list(plan.changes))}


SPEC = EntitySpec(
    key=KEY,
    label="static route",
    tier="C",
    list_op="listStaticRoutes",
    create_op="createStaticRoute",
    update_op="updateStaticRoute",
    delete_op="deleteStaticRoute",
    whole_object=True,
    defaults=DEFAULTS,
    prepare_ctx=prepare_ctx,
    validate_ctx=validate,
    context_ops=(("networks", "listNetworkConfig"), ("devices", "listDevicesDetailed")),
    rollback=rollback,
)


class StaticRouteInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    action: Literal["create", "update", "enable", "disable", "delete"] = Field(
        ...,
        description="create a route (switched off unless enabled=true), change it, switch it on or off, or delete it.",
    )
    target: str | None = Field(default=None, description="Existing route: its _id or exact name. Not used by create.")
    name: str | None = Field(default=None, description="Route name (unique).")
    enabled: bool | None = Field(
        default=None,
        description="create only; a new route is switched off unless this is true. Use enable/disable for existing routes.",
    )
    destination: str | None = Field(default=None, description="Subnet to route, in CIDR form, e.g. 198.51.100.0/24.")
    route_type: Literal["nexthop", "interface", "blackhole"] | None = Field(
        default=None,
        description="nexthop: send to next_hop. interface: send out through a WAN or VPN network. blackhole: drop.",
    )
    next_hop: str | None = Field(default=None, description="With route_type nexthop: the router's IP address.")
    interface: str | None = Field(
        default=None, description="With route_type interface: the WAN or VPN network, by name or id."
    )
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
        keys = ("name", "enabled", "destination", "route_type", "next_hop", "interface")
        return {k: getattr(self, k) for k in keys if getattr(self, k) is not None}


def register(mcp: MCPServer, engine: WriteEngine) -> None:
    @mcp.tool(
        name=TOOL,
        annotations={
            "title": "Create, change or delete a static route",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    )
    async def unifi_console_static_route(params: StaticRouteInput) -> str:
        """Preview, then apply, a change to the gateway's static routes.

        Two steps, always: call with confirm=false to get a read-only preview (before, after, diff, warnings, a
        fingerprint); call again with the same fields plus confirm=true, that fingerprint and an approval_note (tier C) to
        apply. The route is re-read first, so a stale preview is refused. A route sends a destination subnet to a next hop
        (route_type nexthop, next_hop), out through a WAN or VPN network (interface) or drops it (blackhole). A new route is
        created switched off unless enabled=true; use enable or disable to switch an existing one. Default routes, and
        blackhole routes over a local network, are refused. Applying is refused when the server is read-only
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
            if params.action == "create" and not (params.name and params.destination and params.route_type):
                return json.dumps({"ok": False, "error": "create needs name, destination and route_type."})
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
