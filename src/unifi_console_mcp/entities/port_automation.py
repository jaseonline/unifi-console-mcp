"""Port automations (v2 `port-automations`, Settings > Profiles > Port Automations). Tier C: an automation applies a port
profile to a switch port as soon as a matching device connects there, so it can move devices onto another network
without anyone touching the port.

Built from UI captures on 11.1.61 (December 2026, `Port-Automations.har`): create (HTTP 201), whole-automation updates
including pausing and resuming (HTTP 200), delete (HTTP 204). The UI sends the automation without `id` and `index`, and
leaves `port_range` out when the scope is a device tag or every switch (the console then stores `null`). The UI creates
an automation switched on; this tool creates it paused unless `enabled=true` (pausing an existing one was captured;
creating one paused is not yet verified live).

Which profiles an automation may use comes from the UI's own checks (UI text, not verified against the console): the
profile must leave the port enabled, have no MAC address filter and no 802.1X client authentication, and must not have
both no native network and every tagged network blocked. This tool refuses those profiles the same way.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import replace
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel, ConfigDict, Field

from ..api import error_text
from ..client import UniFiError
from ..writes import VOLATILE, EntitySpec, Findings, Plan, WriteEngine

KEY = "port_automation"
TOOL = "unifi_console_port_automation"

_MAC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_OUI = re.compile(r"^[0-9a-f]{6}$")

DEFAULTS: dict[str, Any] = {
    "enabled": False,
    "match": {"vendor_ids": [], "mac_ouis": []},
    "scope": {"switch_macs": [], "device_tag_ids": []},
}


def _one(rows: list[dict[str, Any]], ref: str, keys: tuple[str, ...], label: str) -> dict[str, Any]:
    want = ref.strip()
    for key in keys:
        hits = [r for r in rows if str(r.get(key) or "") == want]
        hits = hits or [r for r in rows if str(r.get(key) or "").lower() == want.lower()]
        if len(hits) == 1:
            return hits[0]
        if len(hits) > 1:
            raise UniFiError(f"More than one {label} matches '{ref}'. Use its id.")
    names = ", ".join(str(r.get("name") or r.get("_id")) for r in rows) or "(none)"
    raise UniFiError(f"No {label} matches '{ref}'. Known: {names}.")


def _oui(text: Any) -> str:
    return re.sub(r"[^0-9a-f]", "", str(text).lower())


def prepare_ctx(
    action: str, before: dict[str, Any] | None, changes: dict[str, Any], ctx: dict[str, list[dict[str, Any]]]
) -> dict[str, Any]:
    """Resolves profile, switch and tag names and builds `match` and `scope` from the convenience fields."""
    out = dict(changes)
    if "port_profile" in out:
        prof = _one(ctx.get("profiles", []), str(out.pop("port_profile")), ("_id", "name"), "port profile")
        out["port_profile_id"] = str(prof["_id"])

    old_match = dict((before or {}).get("match") or DEFAULTS["match"])
    vendors, ouis = out.pop("vendor_ids", None), out.pop("mac_ouis", None)
    if vendors is not None or ouis is not None:
        match = dict(out.get("match") or old_match)
        if vendors is not None:
            match["vendor_ids"] = [int(v) for v in vendors]
        if ouis is not None:
            match["mac_ouis"] = [_oui(o) for o in ouis]
        match.setdefault("vendor_ids", [])
        match.setdefault("mac_ouis", [])
        out["match"] = match

    switches, tags = out.pop("switches", None), out.pop("device_tags", None)
    every = out.pop("all_switches", None)
    lo, hi = out.pop("from_port", None), out.pop("to_port", None)
    if any(v is not None for v in (switches, tags, every, lo, hi)):
        old = dict((before or {}).get("scope") or DEFAULTS["scope"])
        if every and (switches or tags):
            raise UniFiError("all_switches cannot be combined with switches or device_tags.")
        if switches and tags:
            raise UniFiError("Choose switches or device_tags, not both.")
        if every:
            macs, tag_ids = [], []
        elif switches is not None or tags is not None:
            devs = ctx.get("devices", [])
            macs = [str(_one(devs, str(s), ("mac", "name"), "device")["mac"]).lower() for s in switches or []]
            tag_ids = [str(_one(ctx.get("tags", []), str(t), ("_id", "name"), "device tag")["_id"]) for t in tags or []]
        else:
            macs, tag_ids = list(old.get("switch_macs") or []), list(old.get("device_tag_ids") or [])
        scope: dict[str, Any] = {"switch_macs": macs, "device_tag_ids": tag_ids}
        old_range = old.get("port_range") if macs and macs == list(old.get("switch_macs") or []) else None
        if lo is not None or hi is not None:
            base = old_range or {}
            scope["port_range"] = {
                "from_port": int(lo if lo is not None else base.get("from_port", hi)),
                "to_port": int(hi if hi is not None else base.get("to_port", lo)),
            }
        elif old_range:
            scope["port_range"] = old_range
        out["scope"] = scope
    return out


def _profile_problems(prof: dict[str, Any]) -> list[str]:
    """The UI's rules for which profiles an automation may apply."""
    out = []
    if prof.get("forward") == "disabled" or prof.get("op_mode") == "disabled":
        out.append("it disables the port")
    if prof.get("port_security_enabled"):
        out.append("it has a MAC address filter")
    if prof.get("dot1x_ctrl") not in (None, "", "force_authorized"):
        out.append("it uses 802.1X client authentication")
    if not prof.get("native_networkconf_id") and prof.get("tagged_vlan_mgmt") == "block_all":
        out.append("it has no native network and blocks every tagged network")
    return out


def _scope_text(scope: dict[str, Any], devs: dict[str, dict[str, Any]], tags: dict[str, dict[str, Any]]) -> str:
    if scope.get("switch_macs"):
        names = ", ".join(str(devs.get(m, {}).get("name") or m) for m in scope["switch_macs"])
        rng = scope.get("port_range")
        where = f"ports {rng['from_port']}-{rng['to_port']}" if rng else "any port"
        return f"{where} of {names}"
    if scope.get("device_tag_ids"):
        return "any port of the switches tagged " + ", ".join(
            str(tags.get(t, {}).get("name") or t) for t in scope["device_tag_ids"]
        )
    return "any port of any switch"


def validate(
    action: str,
    before: dict[str, Any] | None,
    after: dict[str, Any],
    others: list[dict[str, Any]],
    ctx: dict[str, list[dict[str, Any]]],
) -> Findings:
    f = Findings()
    profiles = {str(p.get("_id")): p for p in ctx.get("profiles", [])}
    devs = {str(d.get("mac") or "").lower(): d for d in ctx.get("devices", [])}
    tags = {str(t.get("_id")): t for t in ctx.get("tags", [])}
    if action == "delete":
        if (before or {}).get("enabled"):
            f.warnings.append(
                "Profiles this automation already applied stay on their ports; new devices are no longer matched."
            )
        return f

    name = str(after.get("name") or "")
    if not name.strip():
        f.errors.append("A name is required.")
    elif any(unicodedata.category(c) == "Cc" for c in name):
        f.errors.append("The name must not contain control characters.")
    elif any(r.get("name") == name for r in others):
        f.warnings.append(
            f"Another port automation is already called '{name}'; names are easier to manage when unique."
        )

    prof = profiles.get(str(after.get("port_profile_id") or ""))
    if prof is None:
        f.errors.append("port_profile is required: the port profile to apply, by name or id.")
    else:
        problems = _profile_problems(prof)
        if problems:
            f.errors.append(
                f"Port profile '{prof.get('name')}' cannot be used by an automation: {'; '.join(problems)} (UI rule)."
            )

    match = after.get("match") or {}
    vendors, ouis = match.get("vendor_ids") or [], match.get("mac_ouis") or []
    if not vendors and not ouis:
        f.errors.append("Give at least one vendor_ids entry or MAC OUI (mac_ouis) to match.")
    for v in vendors:
        if not (isinstance(v, int) and v > 0):
            f.errors.append(f"Vendor id {v!r} is not a positive number from the fingerprint database.")
    for o in ouis:
        if not _OUI.match(str(o)):
            f.errors.append(f"MAC OUI '{o}' is not the first six hex digits of a MAC address, such as ab:cd:ef.")

    scope = after.get("scope") or {}
    macs, tag_ids = scope.get("switch_macs") or [], scope.get("device_tag_ids") or []
    if macs and tag_ids:
        f.errors.append("Choose switches or device_tags, not both.")
    for mac in macs:
        dev = devs.get(str(mac).lower())
        if not _MAC.match(str(mac)):
            f.errors.append(f"'{mac}' is not a MAC address.")
        elif dev is None:
            f.errors.append(f"No adopted device has MAC {mac}.")
        elif dev.get("type") != "usw":
            f.errors.append(f"{dev.get('name') or mac} is not a switch.")
    for tid in tag_ids:
        if tid not in tags:
            f.errors.append(f"Device tag {tid} does not exist.")
    rng = scope.get("port_range")
    if rng:
        if not macs:
            f.errors.append("A port range needs switches; with device_tags or all switches every port is used.")
        lo, hi = rng.get("from_port"), rng.get("to_port")
        if not (isinstance(lo, int) and isinstance(hi, int) and 1 <= lo <= hi):
            f.errors.append("from_port and to_port must be port numbers with from_port no higher than to_port.")
        else:
            for mac in macs:
                dev = devs.get(str(mac).lower()) or {}
                count = len(dev.get("port_table") or [])
                if count and hi > count:
                    f.errors.append(f"{dev.get('name') or mac} has {count} ports, so to_port {hi} is out of range.")

    if f.errors:
        return f
    if not after.get("enabled"):
        f.warnings.append("The automation is paused, so it has no effect yet.")
        return f
    who = []
    if ouis:
        who.append(f"MAC OUI {', '.join(ouis)}")
    if vendors:
        who.append(f"vendor id {', '.join(str(v) for v in vendors)}")
    f.warnings.append(
        f"Once applied, a device with {' or '.join(who)} that connects to {_scope_text(scope, devs, tags)} gets port "
        f"profile '{(prof or {}).get('name')}'. A changed native network can briefly interrupt that device."
    )
    if vendors:
        f.warnings.append("Vendor matching needs Traffic Identification; with it off only MAC OUIs match (UI text).")
    earlier = [
        r for r in others if r.get("enabled") and (before is None or (r.get("index", 0) < before.get("index", 0)))
    ]
    if earlier:
        f.warnings.append(
            f"Automations are tried in order and the first match wins; {len(earlier)} enabled one(s) come before this one."
        )
    return f


def verify(plan: Plan, rows: list[dict[str, Any]], stored: dict[str, Any] | None) -> list[dict[str, Any]]:
    """A scope sent without `port_range` must come back without one (the console stores `null`)."""
    scope = plan.changes.get("scope")
    if stored is None or plan.action == "delete" or not isinstance(scope, dict) or "port_range" in scope:
        return []
    got = (stored.get("scope") or {}).get("port_range")
    return [{"field": "scope.port_range", "requested": None, "stored": got}] if got else []


def rollback(plan: Plan, new_id: str | None) -> dict[str, Any] | None:
    """Pausing and resuming are undone with the opposite action; the rest as the engine does."""
    if plan.action in ("enable", "disable"):
        return {"action": "disable" if (plan.before or {}).get("enabled") is False else "enable", "target": plan.ident}
    return WriteEngine._rollback(replace(plan, spec=replace(plan.spec, rollback=None)), new_id)


SPEC = EntitySpec(
    key=KEY,
    label="port automation",
    tier="C",
    list_op="listPortAutomations",
    create_op="createPortAutomation",
    update_op="updatePortAutomation",
    delete_op="deletePortAutomation",
    id_field="id",
    name_field="name",
    whole_object=True,
    defaults=DEFAULTS,
    ignore=VOLATILE | {"index"},
    body_drop=frozenset({"id", "index"}),
    prepare_ctx=prepare_ctx,
    validate_ctx=validate,
    context_ops=(
        ("profiles", "listPortProfiles"),
        ("devices", "listDevicesDetailed"),
        ("tags", "listControllerDeviceTags"),
    ),
    loose_verify=True,
    verify=verify,
    rollback=rollback,
)


class PortAutomationInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    action: Literal["create", "update", "enable", "disable", "delete"] = Field(
        ...,
        description="create an automation (paused unless enabled=true), change it, resume (enable) or pause (disable) "
        "it, or delete it.",
    )
    target: str | None = Field(
        default=None, description="Existing automation: its id or exact name. Not used by create."
    )
    name: str | None = Field(default=None, description="Automation name.")
    enabled: bool | None = Field(
        default=None,
        description="create only; a new automation is paused unless this is true. Use enable/disable afterwards.",
    )
    port_profile: str | None = Field(default=None, description="Port profile to apply, by name or _id.")
    vendor_ids: list[int] | None = Field(
        default=None,
        description="Device vendors to match: ids from the fingerprint database (getFingerprintDatabase, vendor_ids). "
        "Replaces the list.",
    )
    mac_ouis: list[str] | None = Field(
        default=None, description="MAC OUIs to match, e.g. ['ab:cd:ef'] (sent as 'abcdef'). Replaces the list."
    )
    switches: list[str] | None = Field(default=None, description="Only these switches, by name or MAC.")
    device_tags: list[str] | None = Field(
        default=None, description="Only the switches in these device tags, by name or id."
    )
    all_switches: bool | None = Field(default=None, description="Every switch (the default for a new automation).")
    from_port: int | None = Field(
        default=None, description="With switches: first port of the range. Default every port."
    )
    to_port: int | None = Field(default=None, description="With switches: last port of the range.")
    port_profile_id: str | None = Field(default=None, description="Raw profile id; replay only. Prefer port_profile.")
    match: dict[str, Any] | None = Field(
        default=None, description="Raw match; replay only. Prefer vendor_ids/mac_ouis."
    )
    scope: dict[str, Any] | None = Field(
        default=None, description="Raw scope; replay only. Prefer switches, device_tags, all_switches and the ports."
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
        skip = {"action", "target", "confirm", "fingerprint", "approval_note"}
        return {k: v for k, v in self.model_dump().items() if k not in skip and v is not None}


def register(mcp: MCPServer, engine: WriteEngine) -> None:
    @mcp.tool(
        name=TOOL,
        annotations={
            "title": "Create, change or delete a port automation",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    )
    async def unifi_console_port_automation(params: PortAutomationInput) -> str:
        """Preview, then apply, a change to the console's port automations (apply a port profile when a matching device
        connects to a switch port).

        Two steps, always: call with confirm=false to get a read-only preview (before, after, diff, warnings, a
        fingerprint); call again with the same fields plus confirm=true, that fingerprint and an approval_note (tier C) to
        apply. The automation is re-read first, so a stale preview is refused. An automation names the port profile to
        apply, what to match (vendor_ids from the fingerprint database and/or mac_ouis) and where (switches with an
        optional from_port/to_port range, device_tags, or all_switches). Automations are tried in order and the first
        match wins. Profiles that disable the port, filter MAC addresses, use 802.1X or block every network are refused, as
        in the UI. A new automation is created paused unless enabled=true; use enable or disable to resume or pause one.
        The console only accepts the whole automation, so updates send all of it. Applying is refused when the server is
        read-only (UNIFI_CONSOLE_READ_ONLY=true). After applying, the automation is read back and the result reports
        verified true/false, the diff, and the exact rollback call. Every write is journalled.
        """
        try:
            changes = params.changes()
            if params.action in ("enable", "disable", "delete") and changes:
                return json.dumps({"ok": False, "error": f"{params.action} takes no field values."})
            if params.action != "create" and params.enabled is not None:
                return json.dumps(
                    {
                        "ok": False,
                        "error": "Use the enable or disable action to resume or pause an existing automation.",
                    }
                )
            if params.action == "create" and not (
                params.name
                and (params.port_profile or params.port_profile_id)
                and (params.vendor_ids or params.mac_ouis or params.match)
            ):
                return json.dumps({"ok": False, "error": "create needs name, port_profile and vendor_ids or mac_ouis."})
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
