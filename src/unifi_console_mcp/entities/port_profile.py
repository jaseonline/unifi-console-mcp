"""Switch port profiles (legacy `rest/portconf`). Tier C while any port uses the profile, tier A otherwise.

Captured from the UI on 11.1.61 (December 2026): create, eleven edits (native network, tagged networks, PoE, speed and
duplex, storm control by level and by rate, STP uplink, rename), and an edit to a profile a port used. The UI sends the
whole profile on every save. Saving a profile that ports use changes those ports at once: the UI sends no device write,
the console pushes the profile to the switches itself.

`forward` is worked out by the console from `tagged_vlan_mgmt` (auto -> all, custom -> customize, block_all -> native).
With custom and block_all the console ignores any `forward` sent and stores the matching value (verified live on
11.1.61). With auto it is stored as `customize` after a save that sends `forward` (stale `native` in a UI save, or the
matching `all`) and also after one that leaves it out once the profile holds `customize`; only the UI's create, which
leaves it out, got `all`. With no exclusions `customize` still tags every network, so for auto both values are
accepted. This tool never sends `forward`, and checks the stored value on read-back.
The console drops empty lists and empty strings (`excluded_networkconf_ids: []`, `voice_networkconf_id: ""`) instead
of storing them, so those count as matching an absent field. With `custom`, `excluded_networkconf_ids`
lists the networks that are NOT tagged; `tagged_networks` takes the networks to tag and works the exclusions out.
Delete is refused while a port uses the profile (the console answers 400 `api.err.ObjectReferredByDevice`) or a
port automation names it (400 `api.err.ObjectReferredBy`, captured from the UI). Port automations are read through
`reference_ops`: the preview lists them, and an edit warns that devices they place get the change. A console without
port automations may answer 404 for the list, which counts as none.
"""

from __future__ import annotations

import json
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel, ConfigDict, Field

from ..api import error_text
from ..client import UniFiError
from ..writes import EntitySpec, Findings, Plan, WriteEngine

KEY = "port_profile"
TOOL = "unifi_console_port_profile"

FORWARD = {"auto": "all", "custom": "customize", "block_all": "native"}
# What the console may store for each mode (auto: `customize` after an edit, see above).
FORWARD_STORED = {"auto": ("all", "customize"), "custom": ("customize",), "block_all": ("native",)}
NOT_LOCAL = frozenset({"wan", "vpn-client", "site-vpn", "remote-user-vpn"})
POE_MODES = frozenset({"auto", "off", "pasv24", "passthrough"})
SPEEDS = frozenset({10, 100, 1000, 2500, 5000, 10000})
STORM = ("bcast", "mcast", "ucast")
STORM_NAMES = {"bcast": "broadcast", "mcast": "multicast", "ucast": "unicast"}
# Fields the console leaves out of the stored profile when they are empty.
EMPTY_DROPPED = frozenset({"excluded_networkconf_ids", "multicast_router_networkconf_ids", "voice_networkconf_id"})

# What the UI sends for a new profile, apart from `name` and `native_networkconf_id`.
DEFAULTS: dict[str, Any] = {
    "op_mode": "switch",
    "poe_mode": "auto",
    "port_security_enabled": False,
    "port_security_mac_address": [],
    "tagged_vlan_mgmt": "auto",
    "multicast_router_networkconf_ids": [],
    "autoneg": True,
    "setting_preference": "auto",
    "dot1x_idle_timeout": 300,
    "dot1x_identity_scope": "all",
    "dot1x_identity_ulp_user_ids": [],
    "dot1x_identity_ulp_user_group_ids": [],
    "voice_networkconf_id": "",
    "stormctrl_bcast_enabled": False,
    "stormctrl_mcast_enabled": False,
    "stormctrl_ucast_enabled": False,
    "stp_port_mode": True,
    "stp_edge_state": "disabled",
    "stp_bpdu_guard_enabled": False,
    "stp_uplink": False,
    "lldpmed_enabled": True,
    "flow_control_enabled": True,
    "eee_enabled": False,
    "qos_profile": {"qos_policies": [], "qos_profile_mode": "custom"},
    "precision_time_protocol_enabled": True,
    "dot1x_ctrl": "force_authorized",
    "egress_rate_limit_kbps_enabled": False,
    "isolation": False,
    "lldpmed_notify_enabled": False,
    "port_keepalive_enabled": False,
    "multicast_router_mode": "NONE",
    "excluded_networkconf_ids": [],
    "link_debounce_auto": True,
}

# Profile fields the tool edits directly (and that a rollback may name).
FIELDS = (
    "name",
    "native_networkconf_id",
    "tagged_vlan_mgmt",
    "excluded_networkconf_ids",
    "poe_mode",
    "autoneg",
    "speed",
    "full_duplex",
    "stormctrl_type",
    *(f"stormctrl_{k}_{s}" for k in STORM for s in ("enabled", "level", "rate")),
    "isolation",
    "stp_port_mode",
    "stp_edge_state",
    "stp_bpdu_guard_enabled",
    "stp_uplink",
    "lldpmed_enabled",
    "port_keepalive_enabled",
    "eee_enabled",
    "flow_control_enabled",
    "egress_rate_limit_kbps_enabled",
    "egress_rate_limit_kbps",
)


def _local(nets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [n for n in nets if n.get("purpose") not in NOT_LOCAL]


def _find_network(nets: list[dict[str, Any]], ref: str) -> dict[str, Any]:
    local = _local(nets)
    hits = [n for n in local if str(n.get("_id")) == ref] or [n for n in local if n.get("name") == ref]
    hits = hits or [n for n in local if str(n.get("name") or "").lower() == ref.lower()]
    if len(hits) != 1:
        raise UniFiError(
            f"{'No' if not hits else 'More than one'} local network matches '{ref}'. "
            f"Local networks: {', '.join(str(n.get('name')) for n in local)}."
        )
    return hits[0]


def ports_using(devices: list[dict[str, Any]], profile_id: str | None) -> list[str]:
    """'Switch name port N' for every port override that carries the profile's id."""
    out: list[str] = []
    if not profile_id:
        return out
    for d in devices:
        for e in d.get("port_overrides") or []:
            if isinstance(e, dict) and str(e.get("portconf_id") or "") == profile_id:
                out.append(f"{d.get('name') or d.get('mac')} port {e.get('port_idx')}")
    return out


def prepare_ctx(
    action: str, before: dict[str, Any] | None, changes: dict[str, Any], ctx: dict[str, list[dict[str, Any]]]
) -> dict[str, Any]:
    out = dict(changes)
    nets = ctx.get("networks", [])
    if "native_network" in out:
        out["native_networkconf_id"] = str(_find_network(nets, str(out.pop("native_network")).strip())["_id"])
    tagged = out.pop("tagged_networks", None)
    if tagged is not None:
        if tagged == "all":
            out["tagged_vlan_mgmt"] = "auto"
        elif tagged == "none":
            out["tagged_vlan_mgmt"] = "block_all"
        else:
            wanted = {str(_find_network(nets, str(n).strip())["_id"]) for n in tagged}
            native = out.get("native_networkconf_id") or (before or {}).get("native_networkconf_id")
            out["tagged_vlan_mgmt"] = "custom"
            out["excluded_networkconf_ids"] = sorted(
                str(n["_id"]) for n in _local(nets) if str(n["_id"]) not in wanted and str(n["_id"]) != native
            )
    mode = out.get("tagged_vlan_mgmt") or (before or {}).get("tagged_vlan_mgmt") or DEFAULTS["tagged_vlan_mgmt"]
    if "tagged_vlan_mgmt" in out and mode != "custom":
        out["excluded_networkconf_ids"] = []
    if "speed" in out and "autoneg" not in out:
        out["autoneg"] = False
    if out.get("autoneg") is False and "full_duplex" not in out and "full_duplex" not in (before or {}):
        out["full_duplex"] = True
    return out


def make_validate(tier: str):
    def validate(
        action: str,
        before: dict[str, Any] | None,
        after: dict[str, Any],
        others: list[dict[str, Any]],
        ctx: dict[str, list[dict[str, Any]]],
    ) -> Findings:
        f = Findings()
        used = ports_using(ctx.get("devices", []), str((before or {}).get("_id") or "") or None)
        listing = "; ".join(used[:12]) + (f" and {len(used) - 12} more" if len(used) > 12 else "")
        if used and tier != "C":
            f.errors.append("A port started using this profile after the preview was planned. Run the preview again.")
        if action == "delete":
            if used:
                f.errors.append(
                    f"{len(used)} port(s) use this profile: {listing}. Move them to another profile or to their own "
                    "settings first (unifi_console_switch_port); the console refuses the delete otherwise."
                )
            return f

        name = str(after.get("name") or "").strip()
        if not name:
            f.errors.append("A name is required.")
        elif any(r.get("name") == name for r in others):
            f.errors.append(f"Another port profile is already called '{name}'. Names must be unique.")

        nets = {str(n.get("_id")): n for n in ctx.get("networks", [])}
        native = nets.get(str(after.get("native_networkconf_id") or ""))
        if native is None:
            f.errors.append("native_network is required: the untagged network, by name or id.")
        elif native.get("purpose") in NOT_LOCAL:
            f.errors.append(f"'{native.get('name')}' is not a local network, so it cannot be a port's native network.")

        mode = after.get("tagged_vlan_mgmt")
        if mode not in FORWARD:
            f.errors.append("tagged_vlan_mgmt must be auto (all), custom or block_all (none).")
        excluded = after.get("excluded_networkconf_ids") or []
        unknown = [i for i in excluded if str(i) not in nets]
        if unknown:
            f.errors.append(
                f"excluded_networkconf_ids names networks that do not exist: {', '.join(map(str, unknown))}."
            )
        if mode == "custom" and native is not None and str(native.get("_id")) in map(str, excluded):
            f.warnings.append(f"The native network {native.get('name')} is also in the excluded (not tagged) list.")

        if after.get("poe_mode") not in POE_MODES:
            f.errors.append("poe_mode must be auto, off, pasv24 or passthrough.")
        if after.get("poe_mode") in ("pasv24", "passthrough"):
            f.warnings.append(
                f"poe_mode {after.get('poe_mode')} can damage a device that does not expect it; this mode has not been "
                "captured from the UI."
            )
        if after.get("autoneg") is False:
            if after.get("speed") not in SPEEDS:
                f.errors.append(f"With autonegotiation off, speed must be one of {sorted(SPEEDS)} (Mbit/s).")
            if not isinstance(after.get("full_duplex"), bool):
                f.errors.append("With autonegotiation off, full_duplex must be true or false.")

        enabled = [k for k in STORM if after.get(f"stormctrl_{k}_enabled")]
        if enabled:
            kind = after.get("stormctrl_type")
            if kind not in ("level", "rate"):
                f.errors.append(
                    "Storm control needs stormctrl_type: level (percent of the link) or rate (packets per second)."
                )
            for k in enabled:
                value = after.get(f"stormctrl_{k}_{kind}")
                if kind == "level" and not (isinstance(value, int) and 1 <= value <= 100):
                    f.errors.append(
                        f"stormctrl_{k}_level must be 1 to 100 for {STORM_NAMES[k]} storm control by level."
                    )
                if kind == "rate" and not (isinstance(value, int) and value >= 1):
                    f.errors.append(
                        f"stormctrl_{k}_rate must be a whole number of at least 1 for {STORM_NAMES[k]} storm control by rate."
                    )
        if after.get("stp_edge_state") not in ("auto", "enabled", "disabled"):
            f.errors.append("stp_edge_state must be auto, enabled or disabled.")
        if after.get("stp_port_mode") is False and (before or {}).get("stp_port_mode") is not False:
            f.warnings.append("Turning STP off on these ports removes loop protection.")
        if after.get("isolation") and not (before or {}).get("isolation"):
            f.warnings.append("Port isolation stops devices on these ports from reaching each other or other ports.")

        if used:
            f.warnings.append(f"{len(used)} port(s) use this profile and change as soon as it is applied: {listing}.")
            if before and after.get("native_networkconf_id") != before.get("native_networkconf_id") and native:
                old = nets.get(str(before.get("native_networkconf_id")), {}).get(
                    "name", before.get("native_networkconf_id")
                )
                f.warnings.append(
                    f"Untagged devices on those ports move from {old} to {native.get('name')}, get new addresses and may "
                    "lose access. If one of them is this console's uplink, the console may become unreachable."
                )
            if before and (
                mode != before.get("tagged_vlan_mgmt") or excluded != (before.get("excluded_networkconf_ids") or [])
            ):
                f.warnings.append(
                    "The tagged networks on those ports change; a switch or access point behind one of them may lose "
                    "networks it carries."
                )
            if after.get("poe_mode") == "off" and (before or {}).get("poe_mode") != "off":
                f.warnings.append(
                    "PoE goes off on those ports: devices powered by them (access points, cameras) shut down."
                )
        return f

    return validate


def verify(plan: Plan, rows: list[dict[str, Any]], stored: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Fields the console drops when empty, compared with that allowed; and the `forward` it works out itself."""
    if stored is None or plan.action == "delete":
        return []
    out = []
    for key in EMPTY_DROPPED:
        if key not in plan.changes:
            continue
        wanted, got = plan.changes[key], stored.get(key)
        if not (wanted in ([], "") and got in (None, [], "")) and got != wanted:
            out.append({"field": key, "requested": wanted, "stored": got})
    mode = str(stored.get("tagged_vlan_mgmt"))
    expected = FORWARD.get(mode)
    if expected and stored.get("forward") not in FORWARD_STORED[mode]:
        out.append(
            {"field": "forward (worked out by the console)", "requested": expected, "stored": stored.get("forward")}
        )
    return out


def rollback(plan: Plan, new_id: str | None) -> dict[str, Any] | None:
    before = plan.before or {}
    if plan.action == "create":
        return {"action": "delete", "target": new_id}
    if plan.action == "delete":
        return {"action": "create", "changes": {k: before[k] for k in FIELDS if k in before}}
    return {
        "action": "update",
        "target": plan.ident,
        "changes": {k: before[k] for k in plan.changes if k in FIELDS and k in before},
    }


def _spec(tier: str) -> EntitySpec:
    return EntitySpec(
        key=KEY,
        label="port profile",
        tier=tier,
        list_op="listPortProfiles",
        create_op="createPortProfile",
        update_op="updatePortProfile",
        delete_op="deletePortProfile",
        whole_object=True,
        defaults=DEFAULTS,
        prepare_ctx=prepare_ctx,
        validate_ctx=make_validate(tier),
        context_ops=(("networks", "listNetworkConfig"), ("devices", "listDevicesDetailed")),
        body_drop=frozenset({"forward"}),
        reference_ops=(("listPortAutomations", "port automation"),),
        optional_references=frozenset({"listPortAutomations"}),
        verify_skip=EMPTY_DROPPED,
        verify=verify,
        rollback=rollback,
    )


SPEC_FREE = _spec("A")
SPEC_IN_USE = _spec("C")


class PortProfileInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    action: Literal["create", "update", "delete"] = Field(
        ..., description="create a profile, change one (including a rename), or delete one no port uses."
    )
    target: str | None = Field(default=None, description="Existing profile: its _id or exact name. Not used by create.")
    name: str | None = Field(default=None, description="Profile name (unique). On update, renames the profile.")
    native_network: str | None = Field(default=None, description="Untagged (native) network, by name or id.")
    tagged_networks: Literal["all", "none"] | list[str] | None = Field(
        default=None,
        description="Tagged networks: 'all', 'none', or a list of network names or ids to tag (every other is excluded).",
    )
    poe_mode: Literal["auto", "off", "pasv24", "passthrough"] | None = Field(
        default=None, description="PoE on the ports."
    )
    autoneg: bool | None = Field(default=None, description="Autonegotiate link speed. Setting speed turns this off.")
    speed: int | None = Field(
        default=None, description="Fixed link speed in Mbit/s (10, 100, 1000, 2500, 5000, 10000)."
    )
    full_duplex: bool | None = Field(default=None, description="With a fixed speed: full duplex (default true).")
    stormctrl_type: Literal["level", "rate"] | None = Field(
        default=None, description="Storm control by level (percent of the link) or by rate (packets per second)."
    )
    stormctrl_bcast_enabled: bool | None = None
    stormctrl_bcast_level: int | None = None
    stormctrl_bcast_rate: int | None = None
    stormctrl_mcast_enabled: bool | None = None
    stormctrl_mcast_level: int | None = None
    stormctrl_mcast_rate: int | None = None
    stormctrl_ucast_enabled: bool | None = None
    stormctrl_ucast_level: int | None = None
    stormctrl_ucast_rate: int | None = None
    isolation: bool | None = Field(default=None, description="Port isolation.")
    stp_port_mode: bool | None = Field(default=None, description="Spanning tree on the ports (default true).")
    stp_edge_state: Literal["auto", "enabled", "disabled"] | None = Field(default=None, description="STP edge port.")
    stp_bpdu_guard_enabled: bool | None = Field(default=None, description="Shut a port that receives a BPDU.")
    stp_uplink: bool | None = Field(default=None, description="Mark the ports as STP uplinks.")
    lldpmed_enabled: bool | None = None
    port_keepalive_enabled: bool | None = None
    eee_enabled: bool | None = Field(default=None, description="Energy-Efficient Ethernet.")
    flow_control_enabled: bool | None = None
    egress_rate_limit_kbps_enabled: bool | None = None
    egress_rate_limit_kbps: int | None = Field(default=None, ge=1)
    native_networkconf_id: str | None = Field(
        default=None, description="Raw network id; replay only. Prefer native_network."
    )
    tagged_vlan_mgmt: Literal["auto", "custom", "block_all"] | None = Field(
        default=None, description="Raw tagging mode; replay only. Prefer tagged_networks."
    )
    excluded_networkconf_ids: list[str] | None = Field(
        default=None, description="Raw list of networks NOT tagged (with custom); replay only."
    )
    confirm: bool = Field(
        default=False,
        description="false (default) returns a read-only preview. true applies the change and needs fingerprint.",
    )
    fingerprint: str | None = Field(
        default=None, description="From the preview of exactly this change; required with confirm=true."
    )
    approval_note: str | None = Field(
        default=None,
        description="Required with confirm=true when ports use the profile (tier C): where the approval was given.",
    )

    def changes(self) -> dict[str, Any]:
        skip = {"action", "target", "confirm", "fingerprint", "approval_note"}
        return {k: v for k, v in self.model_dump().items() if k not in skip and v is not None}


async def choose_spec(engine: WriteEngine, action: str, target: str | None) -> EntitySpec:
    """Tier C when any port uses the profile, tier A otherwise. A new profile is used by no port."""
    if action == "create" or not target:
        return SPEC_FREE
    profiles = await engine._read_list("listPortProfiles")
    hits = [p for p in profiles if str(p.get("_id")) == target] or [p for p in profiles if p.get("name") == target]
    if len(hits) != 1:
        return SPEC_FREE  # the engine reports the unknown or ambiguous target
    devices = await engine._read_list("listDevicesDetailed")
    return SPEC_IN_USE if ports_using(devices, str(hits[0].get("_id"))) else SPEC_FREE


def register(mcp: MCPServer, engine: WriteEngine) -> None:
    @mcp.tool(
        name=TOOL,
        annotations={
            "title": "Create, change or delete a switch port profile",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    )
    async def unifi_console_port_profile(params: PortProfileInput) -> str:
        """Preview, then apply, a change to the console's switch port profiles.

        Two steps, always: call with confirm=false to get a read-only preview (before, after, diff, warnings, the ports
        that use the profile, a fingerprint); call again with the same fields plus confirm=true and that fingerprint to
        apply. A profile that ports use is tier C: those ports change the moment it is applied, so applying also needs an
        approval_note. The profile is re-read first, so a stale preview is refused. Set the native network
        (native_network), the tagged networks (tagged_networks: 'all', 'none' or a list), PoE, a fixed speed and duplex,
        storm control (stormctrl_type level or rate with the _enabled and _level or _rate fields), STP and the other port
        options. `forward` is never sent: the console works it out from the tagging, and the read-back checks it. Delete is refused
        while a port uses the profile (move those ports with unifi_console_switch_port first) or a port automation names it
        (change the automation in the UniFi UI; no tool writes them). The preview lists such automations under used_by.
        Assigning a profile to a port is not done here. Applying is refused when the server is read-only (UNIFI_CONSOLE_READ_ONLY=true). After applying,
        the profile is read back and the result reports verified true/false, the diff, and the exact rollback call. Every
        write is journalled.
        """
        try:
            changes = params.changes()
            if params.action == "delete" and changes:
                return json.dumps({"ok": False, "error": "delete takes no field values."})
            if params.action == "create" and not (
                params.name and (params.native_network or params.native_networkconf_id)
            ):
                return json.dumps({"ok": False, "error": "create needs name and native_network."})
            spec = await choose_spec(engine, params.action, params.target)
            result = await engine.execute(
                spec,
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
