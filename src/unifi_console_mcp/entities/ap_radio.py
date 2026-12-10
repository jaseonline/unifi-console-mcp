"""Access point radios (legacy `rest/device/{id}`, the whole `radio_table` array). Tier C.

Captured 2026-12-10 (`AP-radio.har`, Network 11.1 with an AC Pro): the UI saves the device settings panel with PUT
`rest/device/{device _id}`, and `radio_table` is sent whole, one entry per radio, each with only the keys the UI edits:
`name`, `radio` (ng = 2.4 GHz, na = 5 GHz, 6e = 6 GHz), `channel`, `ht` (width, MHz), `tx_power_mode`, `tx_power`,
`min_rssi_enabled`, `min_rssi`, `antenna_gain`, `antenna_id`, `vwire_enabled` and `hard_noise_floor_enabled`.
  * `tx_power_mode` takes auto, high, medium, low, custom or disabled. `tx_power` (dBm) is sent only with custom.
    disabled switches the radio off.
  * `min_rssi` is sent only while `min_rssi_enabled` is true.
The stored entry also carries read-only facts (`max_txpower`, `min_txpower`, `nss`, `radio_caps`, ...), which are not
sent. This tool sends only `radio_table` (the console accepts partial device bodies, as `unifi_console_device` relies on;
a radio-only body has not been seen from the UI, so the first live use should be checked). It changes ONE radio of ONE
access point per call and proves afterwards that the other radios did not change.

Channels are checked against the country's list in the `radio_ai` setting (`channels_ng`, `channels_na`, `channels_6e`)
when it can be read. Automatic channel selection is not offered: its stored value was not captured.

Why tier C: a channel or width change makes every client on that radio reconnect, turning a radio off disconnects them,
and an access point that carries a wireless (mesh) uplink can strand the devices behind it. Turning a radio off needs
`acknowledge_radio_off=true`; any change on a radio that carries a mesh uplink needs `acknowledge_infrastructure=true`.
Safety net: the switch port tool's health guard. Every adopted device that was connected must still be connected after
the change, otherwise the previous array is put back once.
"""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel, ConfigDict, Field

from ..api import error_text
from ..client import UniFiError
from ..writes import EntitySpec, Findings, Plan, RestoreStep, WriteEngine, covers, same
from .switch_port import make_guard

KEY = "ap_radio"
TOOL = "unifi_console_ap_radio"
BANDS = {"2.4": "ng", "5": "na", "6": "6e"}
BAND_NAMES = {v: k + " GHz" for k, v in BANDS.items()}
WIDTHS = {"ng": (20, 40), "na": (20, 40, 80), "6e": (20, 40, 80, 160)}
POWER_MODES = ("auto", "high", "medium", "low", "custom", "disabled")
# The keys the UI writes for one radio; everything else in a stored entry is read-only.
WRITE_KEYS = (
    "name",
    "radio",
    "channel",
    "ht",
    "tx_power_mode",
    "tx_power",
    "min_rssi_enabled",
    "min_rssi",
    "antenna_gain",
    "antenna_id",
    "vwire_enabled",
    "hard_noise_floor_enabled",
)
MIN_RSSI = (-95, -60)
IGNORE = frozenset(
    {
        "site_id",
        "radio_table_stats",
        "vap_table",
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
        "num_sta",
        "port_table",
    }
)


# ----------------------------------------------------------------------------------------------- helpers
def write_entry(stored: dict[str, Any]) -> dict[str, Any]:
    """The entry as the UI writes it: its own keys only, tx_power with custom only, min_rssi while enabled only."""
    out = {k: copy.deepcopy(stored[k]) for k in WRITE_KEYS if k in stored}
    if out.get("tx_power_mode") != "custom":
        out.pop("tx_power", None)
    if not out.get("min_rssi_enabled"):
        out.pop("min_rssi", None)
    return out


def _by_band(arr: list[dict[str, Any]] | None) -> dict[str, dict[str, Any]]:
    return {str(e["radio"]): e for e in (arr or []) if isinstance(e, dict) and e.get("radio")}


def changed_radios(before: dict[str, Any] | None, after: dict[str, Any] | None) -> list[str]:
    b = {k: write_entry(v) for k, v in _by_band((before or {}).get("radio_table")).items()}
    a = {k: write_entry(v) for k, v in _by_band((after or {}).get("radio_table")).items()}
    return sorted(k for k in set(b) | set(a) if not same(b.get(k), a.get(k)))


def focus(before: dict[str, Any] | None, after: dict[str, Any] | None):
    bands = changed_radios(before, after)
    b, a = _by_band((before or {}).get("radio_table")), _by_band((after or {}).get("radio_table"))
    if len(bands) == 1:
        band = bands[0]
        return (write_entry(b[band]) if band in b else None), (write_entry(a[band]) if band in a else None)
    return {k: write_entry(b[k]) for k in bands if k in b} or None, {
        k: write_entry(a[k]) for k in bands if k in a
    } or None


def _stats(device: dict[str, Any], band: str) -> dict[str, Any]:
    return next((s for s in device.get("radio_table_stats") or [] if s.get("radio") == band), {})


def mesh_children(device: dict[str, Any], others: list[dict[str, Any]]) -> list[str]:
    mac = str(device.get("mac") or "").lower()
    return [
        str(d.get("name") or d.get("mac"))
        for d in others
        if str((d.get("uplink") or {}).get("uplink_mac") or "").lower() == mac
        and (d.get("uplink") or {}).get("type") == "wireless"
    ]


# ----------------------------------------------------------------------------------------------- prepare
def make_prepare(radio_ai: dict[str, Any] | None):
    """prepare_ctx with the country's channel lists from the radio_ai setting (None when it could not be read)."""

    def prepare(
        action: str, before: dict[str, Any] | None, changes: dict[str, Any], ctx: dict[str, list[dict[str, Any]]]
    ) -> dict[str, Any]:
        return prepare_ctx(action, before, changes, {**ctx, "radio_ai": [radio_ai] if radio_ai else []})

    return prepare


def prepare_ctx(
    action: str, before: dict[str, Any] | None, changes: dict[str, Any], ctx: dict[str, list[dict[str, Any]]]
) -> dict[str, Any]:
    if action != "update" or before is None:
        raise UniFiError("Only update exists for radios: there is nothing to create or delete.")
    if before.get("type") != "uap":
        raise UniFiError(f"'{before.get('name')}' is not an access point (type {before.get('type')}).")
    band = BANDS.get(str(changes.get("band")))
    if band is None:
        raise UniFiError(f"band must be one of {', '.join(BANDS)} (GHz).")
    table = _by_band(before.get("radio_table"))
    if band not in table:
        raise UniFiError(
            f"{before.get('name')} has no {BAND_NAMES[band]} radio. Radios: "
            f"{', '.join(BAND_NAMES.get(b, b) for b in table) or 'none'}."
        )
    wanted = {k: v for k, v in changes.items() if k != "band"}
    if not wanted:
        raise UniFiError("Nothing to change: pass channel, width, tx_power_mode, tx_power or min_rssi.")
    # The whole array goes back as the UI would write it; only the chosen radio changes.
    arr = [write_entry(e) for e in before.get("radio_table") or [] if isinstance(e, dict)]
    e = next(x for x in arr if x.get("radio") == band)
    stored = table[band]
    if "channel" in wanted:
        ch = wanted["channel"]
        if not isinstance(ch, int) or isinstance(ch, bool) or ch < 1:
            raise UniFiError("channel must be a channel number (automatic selection is not offered here).")
        allowed = [str(x) for x in ((ctx.get("radio_ai") or [{}])[0].get(f"channels_{band}") or [])]
        if allowed and str(ch) not in allowed:
            raise UniFiError(
                f"Channel {ch} is not allowed on {BAND_NAMES[band]} in this country. Allowed: {', '.join(allowed)}."
            )
        e["channel"] = ch
    if "width" in wanted:
        if wanted["width"] not in WIDTHS[band]:
            raise UniFiError(
                f"width on {BAND_NAMES[band]} must be one of {', '.join(str(w) for w in WIDTHS[band])} MHz."
            )
        e["ht"] = wanted["width"]
    mode = wanted.get("tx_power_mode")
    if "tx_power" in wanted and (mode or e.get("tx_power_mode")) != "custom":
        raise UniFiError("tx_power only applies with tx_power_mode=custom.")
    if mode is not None:
        if mode not in POWER_MODES:
            raise UniFiError(f"tx_power_mode must be one of {', '.join(POWER_MODES)}.")
        e["tx_power_mode"] = mode
        if mode != "custom":
            e.pop("tx_power", None)
        elif "tx_power" not in wanted and "tx_power" not in e:
            raise UniFiError("tx_power_mode=custom needs tx_power (dBm).")
    if "tx_power" in wanted:
        lo, hi = int(stored.get("min_txpower") or 1), int(stored.get("max_txpower") or 30)
        v = wanted["tx_power"]
        if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
            raise UniFiError(f"tx_power on this radio must be a whole number of dBm from {lo} to {hi}.")
        e["tx_power"] = v
    if "min_rssi" in wanted:
        v = wanted["min_rssi"]
        if v is None or v is False:
            e["min_rssi_enabled"] = False
            e.pop("min_rssi", None)
        elif not isinstance(v, int) or isinstance(v, bool) or not MIN_RSSI[0] <= v <= MIN_RSSI[1]:
            raise UniFiError(
                f"min_rssi must be a whole number of dBm from {MIN_RSSI[0]} to {MIN_RSSI[1]}, or null to switch it off."
            )
        else:
            e["min_rssi_enabled"] = True
            e["min_rssi"] = v
            e.setdefault("hard_noise_floor_enabled", False)
    return {"radio_table": arr}


# ----------------------------------------------------------------------------------------------- validation
def make_validate(ack_off: bool, ack_infra: bool, channels_known: bool = True):
    def validate(
        action: str,
        before: dict[str, Any] | None,
        after: dict[str, Any],
        others: list[dict[str, Any]],
        ctx: dict[str, list[dict[str, Any]]],
    ) -> Findings:
        f = Findings()
        b = before or {}
        bands = changed_radios(b, after)
        if len(bands) != 1:
            f.errors.append(f"Expected exactly one radio to change, found {len(bands)}.")
            return f
        band = bands[0]
        be = write_entry(_by_band(b.get("radio_table")).get(band) or {})
        ae = write_entry(_by_band(after.get("radio_table")).get(band) or {})
        keys = sorted(k for k in set(be) | set(ae) if not same(be.get(k), ae.get(k)))
        clients = _stats(b, band).get("num_sta")
        who = f"{clients} client(s)" if isinstance(clients, int) else "its clients"
        f.warnings.append(f"{b.get('name')} {BAND_NAMES.get(band, band)}: changing {', '.join(keys)}.")
        if "channel" in keys and not channels_known:
            f.warnings.append(
                "The country's channel list (radio_ai setting) could not be read, so the channel was not checked against it."
            )
        if ae.get("tx_power_mode") == "disabled" and be.get("tx_power_mode") != "disabled":
            msg = f"tx_power_mode=disabled switches the {BAND_NAMES.get(band, band)} radio off and disconnects {who}."
            if ack_off:
                f.warnings.append("Acknowledged: " + msg)
            else:
                f.errors.append(msg + " Repeat with acknowledge_radio_off=true if that is intended.")
        elif {"channel", "ht"} & set(keys):
            f.warnings.append(f"A channel or width change makes {who} on this radio reconnect.")
        children = mesh_children(b, others)
        if children:
            msg = f"{b.get('name')} is the wireless uplink of {', '.join(children)}; a radio change can strand them."
            if ack_infra:
                f.warnings.append("Acknowledged: " + msg)
            else:
                f.errors.append("Infrastructure stop: " + msg + " Repeat with acknowledge_infrastructure=true.")
        if ae.get("ht") == 40 and band == "ng" and be.get("ht") != 40:
            f.warnings.append(
                "40 MHz on 2.4 GHz overlaps most of the band; 20 MHz is usual where neighbouring networks are heard."
            )
        if ae.get("min_rssi_enabled") and (not be.get("min_rssi_enabled") or be.get("min_rssi") != ae.get("min_rssi")):
            f.warnings.append(
                f"Minimum RSSI {ae.get('min_rssi')} dBm disconnects clients heard more weakly than that, which can leave "
                "devices at the edge of coverage with no access point."
            )
        return f

    return validate


# ----------------------------------------------------------------------------------------------- verification and restore
def verify(plan: Plan, rows: list[dict[str, Any]], stored: dict[str, Any] | None) -> list[dict[str, Any]]:
    if stored is None:
        return []
    out: list[dict[str, Any]] = []
    b, a, s = (_by_band((x or {}).get("radio_table")) for x in (plan.before, plan.after, stored))
    target = changed_radios(plan.before, plan.after)
    for band in sorted(set(b) | set(s)):
        want = write_entry((a if band in target else b).get(band) or {})
        got = write_entry(s.get(band) or {})
        if not covers(got, want):
            label = f"radio {band}" + ("" if band in target else " (not meant to change)")
            out.append({"field": label, "requested": want, "stored": got})
    return out


def restore_ok(plan: Plan, rows: list[dict[str, Any]], new_id: str | None) -> bool:
    cur = next((r for r in rows if str(r.get("_id")) == str(plan.ident)), None)
    if cur is None:
        return False
    b, s = _by_band((plan.before or {}).get("radio_table")), _by_band(cur.get("radio_table"))
    return set(b) == set(s) and all(covers(write_entry(s[k]), write_entry(b[k])) for k in b)


def restore(plan: Plan, new_id: str | None) -> list[RestoreStep]:
    """The guard's restore: the previous radios as the UI writes them (never the read-only facts of the stored entries)."""
    arr = [write_entry(e) for e in (plan.before or {}).get("radio_table") or [] if isinstance(e, dict)]
    return [RestoreStep("updateDeviceSettings", {"radio_table": arr}, {"id": plan.ident})]


def rollback(plan: Plan, new_id: str | None) -> dict[str, Any]:
    band = (changed_radios(plan.before, plan.after) or ["ng"])[0]
    be = write_entry(_by_band((plan.before or {}).get("radio_table")).get(band) or {})
    ae = write_entry(_by_band((plan.after or {}).get("radio_table")).get(band) or {})
    args: dict[str, Any] = {
        "action": "update",
        "target": (plan.before or {}).get("name"),
        "band": next(k for k, v in BANDS.items() if v == band),
    }
    if be.get("channel") != ae.get("channel"):
        args["channel"] = be.get("channel")
    if be.get("ht") != ae.get("ht"):
        args["width"] = be.get("ht")
    if be.get("tx_power_mode") != ae.get("tx_power_mode") or be.get("tx_power") != ae.get("tx_power"):
        args["tx_power_mode"] = be.get("tx_power_mode")
        if be.get("tx_power_mode") == "custom":
            args["tx_power"] = be.get("tx_power")
    if be.get("min_rssi_enabled") != ae.get("min_rssi_enabled") or be.get("min_rssi") != ae.get("min_rssi"):
        args["min_rssi"] = be.get("min_rssi") if be.get("min_rssi_enabled") else None
    if ae.get("tx_power_mode") == "disabled":
        pass  # switching a radio back on needs no acknowledgement
    return {"tool": TOOL, "arguments": args}


# ----------------------------------------------------------------------------------------------- spec and tool
SPEC = EntitySpec(
    key=KEY,
    label="access point",
    tier="C",
    list_op="listDevicesDetailed",
    update_op="updateDeviceSettings",
    whole_object=False,
    name_field="name",
    match_fields=("mac",),
    ignore=IGNORE,
    # Live counters on the device record change on every read; the body (the whole radio array as it would be sent)
    # covers what is being changed, so a radio edited meanwhile still refuses a stale preview.
    fingerprint_keys=("_id", "mac"),
    body_keys=("radio_table",),
    # The stored array carries read-only facts the write never sends, so `verify` compares radio by radio instead.
    verify_skip=frozenset({"radio_table"}),
    restore=restore,
    prepare_ctx=prepare_ctx,
    focus=focus,
    verify=verify,
    restore_ok=restore_ok,
    rollback=rollback,
    guard=None,
)


class ApRadioInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    action: Literal["update"] = Field(default="update", description="Only update exists.")
    target: str = Field(..., description="The access point: name, MAC or id.")
    band: Literal["2.4", "5", "6"] = Field(..., description="Which radio, in GHz.")
    channel: int | None = Field(default=None, description="Channel number, from the country's allowed list.")
    width: int | None = Field(
        default=None, description="Channel width, MHz: 20 or 40 on 2.4 GHz; 20, 40 or 80 on 5 GHz."
    )
    tx_power_mode: Literal["auto", "high", "medium", "low", "custom", "disabled"] | None = Field(
        default=None, description="Transmit power. custom needs tx_power; disabled switches the radio off."
    )
    tx_power: int | None = Field(default=None, description="dBm, with tx_power_mode=custom; within the radio's range.")
    min_rssi: int | None = Field(
        default=None,
        description="Minimum RSSI in dBm (-95 to -60) to switch it on or change it. To switch it off pass "
        "min_rssi_off=true.",
    )
    min_rssi_off: bool = Field(default=False, description="Switch minimum RSSI off.")
    acknowledge_radio_off: bool = Field(
        default=False, description="Needed for tx_power_mode=disabled: the radio goes off and its clients drop."
    )
    acknowledge_infrastructure: bool = Field(
        default=False, description="Needed when this access point is the wireless uplink of another device."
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
        out: dict[str, Any] = {"band": self.band}
        for k in ("channel", "width", "tx_power_mode", "tx_power", "min_rssi"):
            if getattr(self, k) is not None:
                out[k] = getattr(self, k)
        if self.min_rssi_off:
            if self.min_rssi is not None:
                raise UniFiError("Pass min_rssi or min_rssi_off, not both.")
            out["min_rssi"] = None
        return out


def register(mcp: MCPServer, engine: WriteEngine) -> None:
    @mcp.tool(
        name=TOOL,
        annotations={
            "title": "Change one access point radio",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    )
    async def unifi_console_ap_radio(params: ApRadioInput) -> str:
        """Preview, then apply, a change to ONE radio of ONE access point: channel, width, transmit power, minimum RSSI. Tier C.

        Two steps, always: confirm=false returns a read-only preview (that radio's before/after, the clients on it, warnings,
        errors, a fingerprint); then call again with the same fields plus confirm=true, that fingerprint and an approval_note.
        The console needs every radio on each save, so the others are sent back exactly as read and checked afterwards.
        Channels are checked against the country's allowed list; automatic channel selection is not offered. tx_power (dBm)
        goes with tx_power_mode=custom; tx_power_mode=disabled turns the radio off and needs acknowledge_radio_off=true.
        min_rssi switches minimum RSSI on at that level, min_rssi_off=true switches it off. A change on an access point that is
        another device's wireless uplink needs acknowledge_infrastructure=true. After a change every device that was connected
        must still be connected, otherwise the previous settings are put back automatically, once. Applying is refused when the
        server is read-only (UNIFI_CONSOLE_READ_ONLY=true). Every write is journalled.
        """
        try:
            radio_ai = None
            try:
                got = await engine._read_list("getSiteSetting", {"key": "radio_ai"})
                radio_ai = got[0] if got else None
            except Exception:  # noqa: BLE001 - the preview says the channel could not be checked
                radio_ai = None
            spec = replace(
                SPEC,
                prepare_ctx=make_prepare(radio_ai),
                validate_ctx=make_validate(
                    params.acknowledge_radio_off, params.acknowledge_infrastructure, radio_ai is not None
                ),
                guard=make_guard(),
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
