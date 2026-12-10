"""Channel AI Optimization (the `radio_ai` setting group, Settings > Control Plane > Scheduled Operations). Tier B.

Captured 2026-12-10 (`Channel-AI-Optimization.har`, Network 11.1): POST `set/setting/radio_ai` with the whole group as read,
including `_id`, `site_id` and `key`. The switch is `enabled`, the start time is `cron_expr` (daily, `0 <hour> * * *`)
and the bands are `radios` (ng = 2.4 GHz, na = 5 GHz, 6e = 6 GHz). Each UI save also re-posts `device_supervision` and
`test_and_commit` unchanged; this tool does not, because nothing in them changes. The channel and width allow-lists,
excluded and high-priority devices are sent back exactly as read and are not offered here.

Why tier B: the optimisation runs at night and moves access points to new channels, which makes their clients
reconnect; turning it off only stops future runs.
"""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel, ConfigDict, Field

from ..api import error_text
from ..client import UniFiError
from ..writes import EntitySpec, Findings, Plan, WriteEngine

KEY, TOOL = "channel_ai", "unifi_console_channel_ai"
BANDS = {"2.4": "ng", "5": "na", "6": "6e"}
_DAILY = re.compile(r"^0 (\d{1,2}) \* \* \*$")


def _hour(cron: Any) -> int | None:
    m = _DAILY.match(str(cron or "").strip())
    return int(m.group(1)) if m and int(m.group(1)) < 24 else None


def prepare(action: str, before: dict[str, Any] | None, changes: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if "enabled" in changes:
        out["enabled"] = bool(changes["enabled"])
    if "start_hour" in changes:
        h = changes["start_hour"]
        if not isinstance(h, int) or isinstance(h, bool) or not 0 <= h <= 23:
            raise UniFiError("start_hour must be a whole hour from 0 to 23.")
        out["cron_expr"] = f"0 {h} * * *"
    if "bands" in changes:
        bands = list(dict.fromkeys(changes["bands"]))
        bad = [b for b in bands if b not in BANDS]
        if bad or not bands:
            raise UniFiError(f"bands must be one or more of {', '.join(BANDS)} (GHz).")
        want = [BANDS[b] for b in bands]
        stored = list((before or {}).get("radios") or [])
        # Keep the stored order when the set is the same, so re-choosing the same bands is no change.
        out["radios"] = stored if sorted(stored) == sorted(want) else want
    if not out:
        raise UniFiError("Nothing to change: pass enabled, start_hour or bands.")
    return out


def validate(
    action: str, before: dict[str, Any] | None, after: dict[str, Any], others: list[dict[str, Any]]
) -> Findings:
    f = Findings()
    b = before or {}
    if "cron_expr" in after and _hour(after.get("cron_expr")) is None:
        f.warnings.append(
            f"The stored schedule '{after.get('cron_expr')}' is not a plain daily time; it is kept as it is unless "
            "start_hour is given."
        )
    if after.get("enabled") and not b.get("enabled"):
        f.warnings.append(
            "Channel AI Optimization moves access points to new channels at the scheduled time; their clients reconnect "
            "then. It also overrides channels set by hand on the bands it covers."
        )
    if not after.get("enabled") and b.get("enabled"):
        f.warnings.append("Optimization stops; the channels it last chose stay as they are.")
    hour = _hour(after.get("cron_expr"))
    if after.get("enabled") and hour is not None and 7 <= hour <= 22:
        f.warnings.append(f"The run starts at {hour:02d}:00, when clients are likely to be in use.")
    return f


def focus(before: dict[str, Any] | None, after: dict[str, Any] | None):
    pick = lambda row: None if row is None else {k: row.get(k) for k in ("enabled", "cron_expr", "radios")}
    return pick(before), pick(after)


def rollback(plan: Plan, new_id: str | None) -> dict[str, Any]:
    b = plan.before or {}
    args: dict[str, Any] = {"action": "update"}
    for k in plan.changes:
        if k == "enabled":
            args["enabled"] = bool(b.get("enabled"))
        elif k == "cron_expr" and _hour(b.get("cron_expr")) is not None:
            args["start_hour"] = _hour(b.get("cron_expr"))
        elif k == "radios":
            args["bands"] = [n for n, v in BANDS.items() for r in b.get("radios") or [] if r == v]
    return {"tool": TOOL, "arguments": args}


SPEC = EntitySpec(
    key=KEY,
    label="Channel AI Optimization setting",
    tier="B",
    list_op="getSiteSetting",
    update_op="updateSiteSetting",
    whole_object=True,
    id_field="_id",
    name_field="key",
    prepare=prepare,
    validate=validate,
    focus=focus,
    rollback=rollback,
    singleton=True,
    list_path_params={"key": "radio_ai"},
    fixed_path_params={"key": "radio_ai"},
)


class ChannelAiInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    action: Literal["update"] = Field(default="update", description="Only update exists: this is one settings group.")
    target: str | None = Field(
        default=None, description="Leave empty. Accepted only so a rollback call can be replayed."
    )
    enabled: bool | None = Field(default=None, description="The Channel AI Optimization switch.")
    start_hour: int | None = Field(default=None, description="Daily start time, hour 0 to 23 (console time).")
    bands: list[Literal["2.4", "5", "6"]] | None = Field(
        default=None, description="Bands to optimise, in GHz. Replaces the list."
    )
    confirm: bool = Field(
        default=False,
        description="false (default) returns a read-only preview. true applies the change and needs fingerprint.",
    )
    fingerprint: str | None = Field(
        default=None, description="From the preview of exactly this change; required with confirm=true."
    )

    def changes(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in ("enabled", "start_hour", "bands") if getattr(self, k) is not None}


def register(mcp: MCPServer, engine: WriteEngine) -> None:
    @mcp.tool(
        name=TOOL,
        annotations={
            "title": "Change Channel AI Optimization",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    )
    async def unifi_console_channel_ai(params: ChannelAiInput) -> str:
        """Preview, then apply, a change to Channel AI Optimization: on or off, its daily start hour and the bands it covers.

        Two steps, always: call with confirm=false to get a read-only preview (before, after, diff, warnings, a fingerprint);
        call again with the same fields plus confirm=true and that fingerprint to apply. Fields: enabled, start_hour (0 to
        23), bands (2.4, 5, 6 GHz; replaces the list). The rest of the group (channel and width allow-lists, excluded and
        high-priority devices) is sent back exactly as read. When it runs, access points move to new channels and their
        clients reconnect. Applying is refused when the server is read-only (UNIFI_CONSOLE_READ_ONLY=true). The group is read
        back and verified. Every write is journalled.
        """
        try:
            changes = params.changes()
            if not changes:
                return json.dumps({"ok": False, "error": "Nothing to change: pass enabled, start_hour or bands."})
            result = await engine.execute(
                SPEC,
                action="update",
                target=params.target,
                changes=changes,
                confirm=params.confirm,
                fingerprint=params.fingerprint,
            )
            return json.dumps(result, separators=(",", ":"), default=str)
        except Exception as exc:  # noqa: BLE001 - converted to an actionable message
            return error_text(exc)
