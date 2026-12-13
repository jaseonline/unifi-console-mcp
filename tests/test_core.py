from __future__ import annotations

import dataclasses
import json

import httpx
import pytest

from unifi_console_mcp.api import Api
from unifi_console_mcp.client import AuthError, UniFiClient, UniFiError
from unifi_console_mcp.redact import fit, redact
from unifi_console_mcp.registry import DOWNLOADS, READ_ONLY_POSTS, SAFE_WRITES, Registry


@pytest.fixture(scope="module")
def registry() -> Registry:
    return Registry()


# ---------------------------------------------------------------- registry
def test_registry_covers_undocumented_apis(registry):
    apis = {o.api for o in registry.all()}
    assert apis == {"integration", "controller", "unifi_os", "site_manager"}
    assert len(registry.all()) > 150


def test_tags_name_resources_not_apis(registry):
    """Tags group one resource across APIs; the API lives in x-unifi-api, so no tag may carry an API prefix."""
    tags = {o.tag for o in registry.all()}
    assert not any("·" in t for t in tags), tags
    assert {o.api for o in registry.all() if o.tag == "Devices"} == {"integration", "controller", "site_manager"}


def test_every_operation_names_a_known_api(tmp_path):
    """A missing x-unifi-api must fail loudly, not silently drop the operation."""
    spec = tmp_path / "spec.json"
    spec.write_text(
        json.dumps({"info": {}, "paths": {"/x": {"get": {"operationId": "noApi", "tags": ["Devices"]}}}}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="noApi"):
        Registry(spec)


@pytest.mark.parametrize(
    ("tag", "expected_api"),
    [("Integration", "integration"), ("UniFi OS", "unifi_os"), ("controller", "controller")],
)
def test_tag_filter_matches_api_names(registry, tag, expected_api):
    found = registry.search(tag=tag, access="all")
    assert found and {o.api for o in found} == {expected_api}


def test_tag_filter_accepts_old_combined_form(registry):
    combined = registry.search(tag="Controller · Devices", access="all")
    assert combined and all(o.api == "controller" and o.tag == "Devices" for o in combined)


def test_tag_filter_matches_secondary_tags(tmp_path):
    """Listing and sorting use the first tag; the filter matches any of them."""
    op = {"operationId": "radios", "tags": ["WiFi", "Devices"], "x-unifi-api": "controller"}
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps({"info": {}, "paths": {"/r": {"get": op}}}), encoding="utf-8")
    reg = Registry(spec)
    (found,) = reg.all()
    assert found.tag == "WiFi" and found.tags == ("WiFi", "Devices")
    assert [o.operation_id for o in reg.search(tag="Devices", access="all")] == ["radios"]
    assert [o.operation_id for o in reg.search(tag="WiFi", access="all")] == ["radios"]


def test_policy_ids_exist_in_spec(registry):
    """Drift guard: every operationId named in the access policy must still exist in the spec."""
    for op_id in READ_ONLY_POSTS | SAFE_WRITES | DOWNLOADS:
        registry.get(op_id)


def test_no_destructive_operation_is_callable(registry):
    for op in registry.all():
        if op.destructive:
            assert op.access in ("blocked", "safe_write"), op.operation_id


def test_every_write_is_blocked_unless_allowlisted(registry):
    for op in registry.all():
        if op.method in ("PUT", "DELETE", "PATCH"):
            assert op.access == "blocked", op.operation_id


def test_port_automations_are_readable_but_their_writes_are_blocked(registry):
    assert registry.get("listPortAutomations").access == "read"
    assert registry.get("listControllerDeviceTags").access == "read"
    for op_id in ("createPortAutomation", "updatePortAutomation", "deletePortAutomation"):
        assert registry.get(op_id).access == "blocked", op_id


def test_build_path_defaults_site_and_quotes(registry):
    op = registry.get("getDeviceDetail")
    assert (
        op.build_path({"mac": "aa:bb:cc:dd:ee:ff"}, "default")
        == "/proxy/network/api/s/default/stat/device/aa%3Abb%3Acc%3Add%3Aee%3Aff"
    )
    with pytest.raises(ValueError):
        op.build_path({}, "default")


def test_unknown_operation_suggests(registry):
    with pytest.raises(KeyError) as exc:
        registry.get("systemlog")
    assert "querySystemLog" in str(exc.value)


# ----------------------------------------------------------------- redact
def test_redact_removes_x_fields_and_secrets():
    data = {
        "name": "ap",
        "x_passphrase": "hunter2",
        "nested": [{"x_authkey": "abc", "ok": 1}],
        "wifi_password": "p",
        "empty": {"x_aes_gcm": ""},
        "key": "mgmt",
    }
    out = redact(data)
    assert out["x_passphrase"] == "[redacted]" and out["wifi_password"] == "[redacted]"
    assert out["nested"][0]["x_authkey"] == "[redacted]"
    assert out["key"] == "mgmt" and out["name"] == "ap"
    assert "hunter2" not in json.dumps(out)


def test_redact_hides_console_user_nfc_token():
    out = redact({"data": [{"username": "u", "nfc_token": "04A1B2C3", "nfc_display_id": "1234"}]})
    assert out["data"][0]["nfc_token"] == "[redacted]"
    assert out["data"][0]["nfc_display_id"] == "1234" and out["data"][0]["username"] == "u"


def test_redact_leaves_boolean_flags_visible():
    data = {
        "private_preshared_keys_enabled": False,
        "x_ssh_enabled": True,
        "private_preshared_keys": [{"password": "hunter2", "networkconf_id": "n1"}],
        "psk_length": 12,
    }
    out = redact(data)
    assert out["private_preshared_keys_enabled"] is False and out["x_ssh_enabled"] is True
    assert out["private_preshared_keys"] == "[redacted]"
    # Only booleans are exempt; other secret-named values are still hidden.
    assert out["psk_length"] == "[redacted]"
    assert "hunter2" not in json.dumps(out)


def test_fit_truncates_lists_on_item_boundaries():
    items = [{"i": i, "pad": "x" * 100} for i in range(500)]
    text, meta = fit(items, 5_000)
    assert len(text) <= 5_000 and meta["truncated"] and meta["total"] == 500
    assert json.loads(text)[-1]["i"] == meta["returned"] - 1
    assert meta["next_offset"] == meta["returned"]


# ----------------------------------------------------------------- client
async def test_login_get_post_and_csrf(settings, console):
    console.routes[("GET", "/x")] = {"a": 1}
    console.routes[("POST", "/y")] = {"b": 2}
    client = UniFiClient(settings, transport=httpx.MockTransport(console))
    r = await client.request("GET", "/x")
    assert r.json() == {"a": 1} and console.logins == 1
    assert "x-csrf-token" not in console.requests[-1].headers
    await client.request("POST", "/y", send_body=True, json_body={})
    assert console.requests[-1].headers["x-csrf-token"] == "csrf-1"
    await client.request("POST", "/y", send_body=True, json_body={})
    assert console.requests[-1].headers["x-csrf-token"] == "csrf-2"  # rotated
    info = client.session_info()
    assert info["csrf_rotations"] == 1 and info["token_lifetime_s"] == 3600
    assert "TOKEN" not in json.dumps(info)
    await client.aclose()


async def test_relogin_once_on_401(settings, console):
    console.routes[("GET", "/x")] = {"a": 1}
    client = UniFiClient(settings, transport=httpx.MockTransport(console))
    await client.request("GET", "/x")
    console.expire_next = True
    r = await client.request("GET", "/x")
    assert r.status_code == 200 and console.logins == 2
    assert client.session_info()["relogins_after_401"] == 1
    await client.aclose()


async def test_login_failure_backoff_protects_account(settings, console):
    console.login_status = 401
    client = UniFiClient(settings, transport=httpx.MockTransport(console))
    for _ in range(2):
        with pytest.raises(AuthError, match="Wrong username or password"):
            await client.request("GET", "/x")
    with pytest.raises(AuthError, match="paused to avoid locking"):
        await client.request("GET", "/x")
    assert console.logins == 2  # third attempt never reached the console
    await client.aclose()


async def test_login_499_with_mfa_code_explains_mfa(settings):
    def refuse(request):
        return httpx.Response(499, json={"code": "MFA_AUTH_REQUIRED", "message": "MFA Authentication Required"})

    client = UniFiClient(settings, transport=httpx.MockTransport(refuse))
    with pytest.raises(AuthError, match="HTTP 499.*requires MFA.*console code: MFA_AUTH_REQUIRED"):
        await client.request("GET", "/x")
    await client.aclose()


async def test_login_499_without_body_gets_generic_hint(settings):
    client = UniFiClient(settings, transport=httpx.MockTransport(lambda request: httpx.Response(499)))
    with pytest.raises(AuthError, match="HTTP 499.*needs MFA or is temporarily locked") as info:
        await client.request("GET", "/x")
    assert "console code" not in str(info.value)
    await client.aclose()


async def test_login_error_code_that_is_free_text_is_not_echoed(settings):
    def refuse(request):
        return httpx.Response(401, json={"code": "please enter secret-ish text here", "message": "nope"})

    client = UniFiClient(settings, transport=httpx.MockTransport(refuse))
    with pytest.raises(AuthError, match="Wrong username or password") as info:
        await client.request("GET", "/x")
    assert "secret-ish" not in str(info.value) and "console code" not in str(info.value)
    await client.aclose()


async def test_literal_null_body_is_sent(settings, console):
    console.routes[("POST", "/n")] = {}
    client = UniFiClient(settings, transport=httpx.MockTransport(console))
    await client.request("POST", "/n", send_body=True, json_body=None)
    assert console.requests[-1].content == b"null"
    await client.aclose()


# -------------------------------------------------------------------- api
def make_api(settings, console, registry):
    client = UniFiClient(settings, transport=httpx.MockTransport(console))
    return Api(settings, registry, client)


async def test_config_write_is_refused(settings, console, registry):
    api = make_api(settings, console, registry)
    with pytest.raises(UniFiError, match="changes configuration"):
        await api.run("updateSiteSetting", path_params={"key": "lcm"}, body={"a": 1}, confirm=True)
    assert not console.requests  # refused before any network call


async def test_safe_write_needs_flag_and_confirm(settings, console, registry):
    api = make_api(settings, console, registry)
    with pytest.raises(UniFiError, match="read-only"):
        await api.run("createConsoleBackup", query={"destination": "local"}, confirm=True)
    on = dataclasses.replace(settings, enable_writes=True)
    api = make_api(on, console, registry)
    with pytest.raises(UniFiError, match="confirm=true"):
        await api.run("createConsoleBackup", query={"destination": "local"})
    console.routes[("POST", "/api/backup/now")] = lambda r: httpx.Response(204)
    res = await api.run("createConsoleBackup", query={"destination": "local"}, confirm=True)
    assert res.status == 204 and console.requests[-1].content == b""


async def test_read_only_post_runs_and_redacts(settings, console, registry):
    api = make_api(settings, console, registry)
    console.routes[("POST", "/proxy/network/v2/api/site/default/system-log/critical")] = [
        {"x_secret": "s", "event": "E"}
    ]
    res = await api.run("querySystemLog", body={"severities": ["HIGH"]})
    assert res.data == [{"x_secret": "[redacted]", "event": "E"}]


async def test_download_saves_to_disk_and_requires_confirm(settings, console, registry):
    api = make_api(settings, console, registry)
    with pytest.raises(UniFiError, match="confirm=true"):
        await api.run("downloadBackup")
    console.routes[("GET", "/api/backup/download")] = lambda r: httpx.Response(
        200,
        content=b"BACKUPBYTES",
        headers={"filename": "unifi_os_backup_1_abc.unifi", "content-type": "application/octet-stream"},
    )
    res = await api.run("downloadBackup", confirm=True)
    assert res.download.path.read_bytes() == b"BACKUPBYTES"
    text = api.render(res)
    assert "BACKUPBYTES" not in text and "unifi_os_backup_1_abc.unifi" in text


async def test_cloud_backup_download_needs_confirm_and_delete_is_refused(settings, console, registry):
    api = make_api(settings, console, registry)
    key = "unifi_os_backup_1_abc_v2.tar.crypted"
    query = {"deviceId": "DEV:1", "filename": key, "fileKey": key}
    with pytest.raises(UniFiError, match="confirm=true") as refused:
        await api.run("downloadCloudBackup", query=query)
    assert "encrypted" in str(refused.value) and "plain text" not in str(refused.value)
    console.routes[("GET", "/api/cloud/backup/download")] = lambda r: httpx.Response(
        200,
        content=b"CLOUDBYTES",
        headers={
            "filename": "unifi_os_backup_1_abc_v2.unifi",
            "content-type": "application/octet-stream",
        },
    )
    res = await api.run("downloadCloudBackup", query=query, confirm=True)
    assert res.download.path.read_bytes() == b"CLOUDBYTES"
    assert res.download.path.name.endswith("unifi_os_backup_1_abc_v2.unifi")
    warning = json.loads(api.render(res))["saved_file"]["warning"]
    assert warning.startswith("Encrypted backup") and "plain text" not in warning
    assert console.requests[-1].url.params["fileKey"] == key
    # Deleting off-site backups is documented in the spec but never sent, with or without confirm.
    before = len(console.requests)
    with pytest.raises(UniFiError, match="x-destructive"):
        await api.run("deleteCloudBackups", body={"fileKeys": [key]}, confirm=True)
    assert len(console.requests) == before


async def test_403_message_points_at_permissions(settings, console, registry):
    api = make_api(settings, console, registry)
    console.routes[("GET", "/proxy/users/api/v2/keys")] = lambda r: httpx.Response(403, json={})
    with pytest.raises(UniFiError, match="Control Plane = Admin"):
        await api.run("listApiKeys")


async def test_error_inside_http_200_envelope_is_surfaced(settings, console, registry):
    api = make_api(settings, console, registry)
    console.routes[("GET", "/proxy/users/api/v2/keys")] = {
        "code": 403,
        "codeS": "NO_PERMISSION",
        "msg": "denied",
        "error": {},
    }
    with pytest.raises(UniFiError, match="NO_PERMISSION.*Control Plane"):
        await api.run("listApiKeys")
    console.routes[("GET", "/proxy/users/api/v2/keys")] = {
        "code": 0,
        "codeS": "SUCCESS",
        "msg": "success",
        "data": [{"id": "k"}],
    }
    res = await api.run("listApiKeys")
    assert res.data == [{"id": "k"}]


def test_legacy_env_names_still_read(monkeypatch):
    """UNIFI_EXT_* (pre-rename) is a fallback; UNIFI_CONSOLE_* wins when both are set."""
    from unifi_console_mcp.config import Settings

    monkeypatch.setenv("UNIFI_LOCAL_HOST", "console.test")
    monkeypatch.delenv("UNIFI_CONSOLE_ENABLE_WRITES", raising=False)
    monkeypatch.setenv("UNIFI_EXT_ENABLE_WRITES", "true")
    assert Settings.from_env().enable_writes is True
    monkeypatch.setenv("UNIFI_CONSOLE_ENABLE_WRITES", "false")
    assert Settings.from_env().enable_writes is False


def test_probed_read_endpoints_are_reads():
    """Operations added from the 2026-10-17 live probe must be readable, and the POST queries must not need writes."""
    from unifi_console_mcp.registry import Registry

    reg = Registry()
    ids = [
        "getSelfSites",
        "listDynamicDns",
        "listActiveRoutes",
        "listHotspotVouchers",
        "getClientRecord",
        "getSpectrumScan",
        "listRogueAps",
        "listMacAclRules",
        "listNatRules",
        "listQosRules",
        "listStaticDns",
        "listNetworkMemberGroups",
        "getNetworkMemberGroup",
        "listIpsCategories",
        "getTrafficFlowStatistics",
        "getCyberSecureSummary",
        "getSystemLogCount",
    ]
    for op_id in ids:
        assert reg.get(op_id).access == "read", op_id
    assert reg.get("listRogueAps").method == "POST"
    assert reg.get("getSystemLogCount").method == "POST"


def test_har_derived_reads_are_reads():
    from unifi_console_mcp.registry import Registry

    reg = Registry()
    ids = [
        "listTrafficPolicyObjects",
        "listPortForwardStats",
        "listStaticDnsDevices",
        "getPortAnomaliesForPort",
        "getDohAvailableServerNames",
        "getDohDefaults",
        "getIpsSuricataSettings",
        "getIpsAdvancedFilteringDefaults",
        "getSslInspectionSetting",
        "getSslInspectionSettingDefaults",
        "listSslInspectionCertificates",
        "getActiveSslInspectionCertificate",
        "getClient24hrSatisfaction",
        "getClientApStats",
        "getClientConnectionLog",
        "listDeviceWirelessLinks",
        "listPowerSupervisorLinks",
        "listDeviceReplacementCandidates",
        "listFirewallAppBlocks",
        "listContentFilteringCategories",
        "getFirewallPolicyDefaults",
        "getFirewallZoneDefaults",
        "getGlobalSwitchSettingDefaults",
        "getPortMacTables",
        "queryPortSystemLogs",
    ]
    for i in ids:
        assert reg.get(i).access == "read", i
    assert reg.get("getPortMacTables").method == "POST"
    assert reg.get("queryPortSystemLogs").method == "POST"


def test_second_har_reads_are_reads():
    from unifi_console_mcp.registry import Registry

    reg = Registry()
    for i in [
        "listDdnsServices",
        "getWanDefaults",
        "getWanLoadBalancingConfiguration",
        "getWanLoadBalancingStatus",
        "getWlanDefaults",
        "getWlanCapabilities",
        "listVpnConnections",
        "getControllerFirewallPolicy",
    ]:
        assert reg.get(i).access == "read", i
