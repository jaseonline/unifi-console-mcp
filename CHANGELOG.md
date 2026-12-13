# Changelog

All notable changes to this project. Versions follow `__version__` in `src/unifi_console_mcp/__init__.py`.

## Unreleased

- OpenAPI spec: controller (`/api/s/{site}`) responses are now plain objects with `meta` and `data`, not `allOf` of `LegacyEnvelope` and a `data` override. The new `LegacyMeta` schema describes `meta.rc` and `meta.msg`. Counters, byte totals and epoch timestamps have `minimum: 0`, and controller MAC fields refer to `MacAddress`. The responses themselves are unchanged. The Redocly agent-readiness score goes from 64.4 to 67.9.
- OpenAPI spec, request side:
  - Request-body examples for the 16 write operations that had none, from the bodies their descriptions record. They appear in the API reference; `unifi_console_describe_operation` returns the body schema, not its examples. A new test checks that every request example in the spec, single or named, matches its schema.
  - About 230 property descriptions, mainly in the bodies the typed tools send: networks, port profiles and port overrides, SSIDs, zone firewall policies, connection-tracking timeouts, global switch settings, static routes, QoS rules, schedules and traffic routes.
  - Ranges the tools already enforce: VLAN 1 to 4094 and DHCP lease 60 to 31,536,000 seconds. Schedule times must be `HH:MM`.
  - Meanings inferred from field names are marked as not verified.
- OpenAPI spec, response side:
  - Response examples for 27 read operations, taken from read-only calls to a live console and trimmed to one or two records. Every MAC, ID, address and name is replaced with a documentation placeholder. `LegacyOk` has an example too. The other flagged responses have no body, or the console had no records to show.
  - Fields those reads returned that the schemas lacked are now described: traffic-flow filter hosts, alarm-rule execution counts and notification channels, the built-in AP group marker, and `not_reported` in client satisfaction history.
  - `listCloudBackups` no longer says its backups come newest first: a captured reply shows them unsorted.
  - A new test checks that every response example in the spec matches its schema. The Redocly agent-readiness score goes from 68.8 to 70.0.
- `unifi_console_describe_operation` takes `include_response` (default `false`). When it is set, the result also has `response`: the success status, its schema with references inlined three levels deep, and the spec's example where it has one. The example uses placeholders, not live data. An agent can see which fields a read returns before it picks `fields`, and the response descriptions in the spec now reach the agent, not only the API reference. Without the option, the output is unchanged.
- Cloud backups:
  - New `downloadCloudBackup` downloads one backup stored in the UI cloud. Like `downloadBackup`, it is a sensitive read: it runs only through `unifi_console_call_operation` with `confirm=true`, and saves the file to the download folder. Its confirm prompt and saved-file warning say the archive is encrypted, not plain text.
  - `deleteCloudBackups` is in the spec, marked destructive and blocked. No tool sends it, because these are the off-site copies a restore depends on.
  - Both come from browser captures by the console owner.

## 0.4.1

- `scripts/` is split by what a script can do: `read/` (read-only checks and probes), `live/` (the `*_live_check.py` write checks), `writes/` (backups, recovery and one-off writes) and `har/` (capture helpers). Run them from the repository root as before, with the new path, for example `uv run scripts/live/port_forward_live_check.py`. The tests for scripts moved to `tests/scripts/`.
- MCPB manifest: the pinned certificate fingerprint field says colons are optional (the server strips them), and the manifest names its JSON schema. The text lives in `mcpb/gen_manifest.py`.

## 0.4.0

- The device health guard used by the network, switch port and AP radio tools no longer restores a change because a device is still provisioning when its window ends. A gateway re-provisions for about 30 seconds after a network edit, as long as the default window, so every network edit was being put back. A device in state 5 is now waited for, up to `UNIFI_CONSOLE_PROVISION_WAIT` seconds (default 120); a device that is really down still fails at the window.
- New typed write tools from UI captures on 2026-12-10: `unifi_console_ap_radio` (one radio of one access point:
  channel, width, transmit power mode and custom power, minimum RSSI; tier C) and `unifi_console_channel_ai`
  (Channel AI Optimization on or off, start hour and bands; tier B). Entity keys `ap_radio` and `channel_ai`. The
  radio tool sends only `radio_table`, each entry with the keys the UI writes, checks channels against the country
  list in the `radio_ai` setting, needs `acknowledge_radio_off` to turn a radio off and `acknowledge_infrastructure` on
  an access point that is another device's wireless uplink, and restores the previous radios if a device drops off.
- `unifi_console_switch_port` disables and re-enables ports (`enabled`). A disable is saved as the UI saves it (empty
  native network, `block_all`, port security on, no `forward`); it is refused on uplink and infrastructure ports
  whatever is acknowledged, on a port profile, and on custom tagging or port security it could not put back. Enabling
  needs `native_network` and `tagged_vlans` (`allow_all` or `block_all`), because the UI's own re-enable tags every
  VLAN; the rollback of a disable puts the old network and tagging back.
- Verified live on 2026-12-10: an AP radio change sent as `radio_table` alone, and a port enabled and disabled again. The port tool now refuses an enable or disable of a port already in that state (it said "found 0" ports), and its read-back allows for the console dropping an empty `excluded_networkconf_ids`.
- Spec: `RadioTableWrite` and `radio_table` on `DeviceSettingsWrite`; the `disablePort` example now shows the
  captured shape.
- `unifi_console_network` sets a network's IPv6 DNS servers with `dhcp_dns_v6` (up to four, `dhcpdv6_dns_1..4`,
  which turns `dhcpdv6_dns_auto` off); an empty list turns automatic DNS back on and leaves the stored addresses as
  they are. The mapping to the UI's "Auto DNS Server" switch was verified live on 2026-12-10. The rest of IPv6 is
  still not offered.
- `unifi_console_device` update sets a switch's STP version (`stp_version`: stp or rstp, tier C), jumbo frames
  (`jumbo_frames`) and flow control (`flow_control`), as the device settings panel saves them. They take effect only on
  a switch listed in the `global_switch` setting's `switch_exclusions` (live: all three switches); the preview warns
  when the site-wide settings decide instead, or could not be read.
- `unifi_console_switch_port` adds STP Uplink (`stp_uplink`), STP edge (`stp_edge`: auto, enabled or disabled) and
  storm control by level: `storm_control.<kind>.level` (1 to 100 percent) on a port set by level, and
  `storm_control.mode` to switch a port between rates and levels (every enabled kind then needs a value). All are
  refused on uplink and infrastructure ports without `acknowledge_infrastructure=true`, and the preview warns when
  edge mode goes on for a port with link. Field names from `port-management.har`.
- `unifi_console_syslog` no longer refuses every write on a console that stores the `gateway`, `access_points`,
  `switches` or `firewall_default_policy` categories (Network 11.1). It knows those four and accepts any category the
  console already holds. Because `contents` replaces the whole list, a write that leaves out a category the console
  sends now is refused unless `acknowledge_removal=true`, so firewall logging cannot be dropped by accident.
- The weekly maintenance workflow calls `jaseonline/repo-template`'s reusable workflow, which now checks Python
  dependencies with `uv` and audits `uv.lock` with `pip-audit` instead of assuming npm. The public repo's copy calls
  the same reusable workflow. It may run only the commands the prompt names, and refuses anything else
  (repo-template v1.8.1).
- New typed write tools built from UI captures: `unifi_console_nat_rule` (custom NAT rules: masquerade, source NAT
  and destination NAT, source and destination filters, NAT exemptions) and `unifi_console_port_automation` (apply a
  port profile when a device of a chosen vendor or MAC OUI connects to chosen switch ports). Both are tier C. New NAT
  rules start disabled and new automations start paused. The NAT tool gives a new rule the next free `rule_index`
  (the console refuses a duplicate), puts a DNAT rule on `in_interface`, matches a network's subnet with the
  `NETWORK_CONF` filter, refuses a single host written with a prefix length (`/32`, which the console refuses), and
  clears `ip_address` or `port` when passed an empty string, because the console drops what a PUT leaves out. The
  automation tool resolves profile, switch and device tag names, sends neither `id` nor `index`, and refuses the port
  profiles the UI refuses. Entity keys `nat_rule` and `port_automation`.
- Live checks (Network 11.1.61, 2026-12-08): a port automation created paused and deleted through the tool (201,
  then 204, both read back); the NAT rule tool's first live create was refused for `rule_index` 0 and a `/32` address,
  both now fixed. After the fix a masquerade rule went through create, subnet update, on, off and delete, and a DNAT
  rule through create and delete, all read back. `getDevicePortHistoryTimeline` honours optional `start` and `end`; client fingerprints use table `0`
  of `getFingerprintDatabase`, and `computed_dev_id` is the device the UI shows.
- Spec, from UI captures on 2026-12-08: DNAT and the `NETWORK_CONF` NAT filter; DHCP option create and delete; RADIUS
  user batch add and delete; controller-format ACL rule create, update, batch update and batch delete, with
  `DhcpOption`, `RadiusUser`, `MacAclRule` and `WanSlaMonitor` schemas; WAN SLA monitor create and delete; writes for
  the global network config, SSL inspection, console notifications, console system settings (`PATCH /api/system`)
  and marking critical System Log entries read; the `queryPortSystemLogs` reply; the `dpi`, `ntp` and `super_mgmt`
  setting groups. The new writes are blocked: no tool sends them.
- Spec: `listRoutes` (v2 `routes`), the gateway's live routing table with origin, distance, table and next hops, from
  UI captures on 11.1.61; `listActiveRoutes` (`stat/routing`, always empty here) is now described as the legacy
  endpoint. Also `listBgpConfigs`, `listPendingPortAutomations` (both empty when captured, so item fields are not known)
  and `refreshSession` (`/api/auth/refresh`, excluded from the tools like login and logout).
- Spec: reply schemas from captures for `createControllerFirewallPolicy`, `updateControllerFirewallPolicy`,
  `batchUpdateFirewallPolicies` and `updateSiteSetting`. Twelve QoS, client group, traffic object, static DNS and
  firewall policy writes now list only the success status the write journal saw on the live console, instead of two
  alternatives. The Scope paragraph no longer calls static routes and dynamic DNS out of scope.
- Spec: descriptions for static and policy-based routes, port profiles, QoS rules, static DNS records and port forwards
  now carry the rules and warnings from the UI's English strings (Network 11.1.61), each marked "UI text, not verified
  live". `StaticDnsRecord.weight` notes where the UI's wording disagrees with RFC 2782.
- `unifi_console_port_profile` also checks port automations: the preview lists any that name the profile under
  `used_by`, an edit warns that they get the change, and delete is refused up front instead of failing at the console
  with `api.err.ObjectReferredBy`. A console that answers 404 for the list has no port automations. The write engine
  gains `EntitySpec.optional_references` for reference lists like this.
- Spec: port automations from UI captures on 11.1.61. `listPortAutomations` (readable) and
  `createPortAutomation`, `updatePortAutomation` and `deletePortAutomation` (blocked: no typed tool), with
  `PortAutomation` and `PortAutomationWrite` schemas; the controller `listControllerDeviceTags`; and the Device
  Identification Delay (`port_automation_identification_wait_minutes`) in `SettingGlobalSwitch`. `deletePortProfile`
  documents the second refusal, `api.err.ObjectReferredBy` from a port automation. `listSiteFeatures` types
  `enabled` and `limitations` and lists the flags that gate operations in the spec.
- New typed write tools from UI captures on 11.1.61: `unifi_console_port_profile` (switch port profiles: create, edit,
  rename, delete), `unifi_console_static_route` (next-hop, interface and blackhole routes) and
  `unifi_console_traffic_route` (policy-based routes through a WAN or VPN). Static and policy-based routes are tier C
  and are created switched off, which the UI itself cannot do; the console accepts it (verified live on 11.1.61). A port
  profile is tier C while any port uses it, because saving it changes those ports at once; the preview names them, and
  delete is refused while one does. The port profile tool never sends `forward`: the console works it out from
  `tagged_vlan_mgmt`, and with `auto` stores `customize` whenever `forward` is sent (verified live on 11.1.61). The
  read-back checks the stored value and accepts `all` or `customize` for `auto`.
  Entity keys `port_profile`, `static_route` and `traffic_route`.
- Spec: `updatePortProfile`, `createStaticRoute`, `updateStaticRoute`, `deleteStaticRoute`, `createTrafficRoute`,
  `updateTrafficRoute` and `deleteTrafficRoute`, with `StaticRoute` and `TrafficRoute` schemas; `listStaticRoutes` and
  `listTrafficRoutes` now return them. `PortProfile` documents speed and duplex, storm-control rates and that
  `excluded_networkconf_ids` lists the networks not tagged. `listTrafficRules` is described as legacy: Network 11 has
  no page for traffic rules.
- **Behaviour change: writes are now on by default.** Before, an unset `UNIFI_CONSOLE_ENABLE_WRITES` meant read-only and
  every entity also had to be listed in `UNIFI_CONSOLE_WRITE_ENTITIES`. Now configuration writes are allowed unless you
  set `UNIFI_CONSOLE_READ_ONLY=true`, and individual entities are switched off with
  `UNIFI_CONSOLE_DISABLE_ENTITIES=wan,doh`. Every write still needs a preview, `confirm=true` and the preview's
  fingerprint, is journalled and read back, and tier C changes still need an `approval_note`. To keep the old
  behaviour, set `UNIFI_CONSOLE_READ_ONLY=true`.
- The old variables still work for one release and print a deprecation note at startup: `UNIFI_CONSOLE_ENABLE_WRITES=false`
  (or an unparsable value) means read-only, `ENABLE_WRITES=true` is ignored, and a non-empty `UNIFI_CONSOLE_WRITE_ENTITIES`
  still restricts writes to those entities. They will be removed in a later release. The MCPB install form gains
  "Read-only mode" and "Entities switched off"; the old fields stay, marked deprecated.
- `unifi_console_switch_port`: the preview fingerprint included live device counters (`_uptime`, `total_used_power`), so
  applying was refused with "differs from the preview you confirmed". It now covers only the device identity and the
  `port_overrides` array.
- `unifi_console_switch_port`: building the rollback after a storm-control change raised `ValueError: not enough values
  to unpack` when the change also added `stormctrl_type`, after the write had already gone through.
- Writes: a read-back that does not match is repeated up to four times, one second apart, before it is reported as a
  mismatch, because the console can apply a change just after it answers.

- Spec: port management reads from a UI capture. New `getPortProfileDefaults`, `listMclagGroups`,
  `getDevicePortHistoryTimeline` and `getDevicePortHistoryTimestamps`. `listPortProfiles` now returns a typed
  `PortProfile`; `getPortHistoryTimeline` and `getPortMacTables` have typed responses; `getStatsSeries` documents
  `wanBySiteByDevice` (`byNetworkGroup`). `PortOverride` gains `portconf_id` (profile assignment), `forward: native`,
  storm control by `level` (`stormctrl_*_level`), `port_poe` and `trusted_port_mac`; devices gain
  `port_system_overrides`. Port profile writes (`createPortProfile`, `deletePortProfile`) and `resetPortAutoEdge`
  are documented but blocked.
- Spec: re-checked against the console's Integration API document, now UniFi Network 11.1.61 (was 11.0.81). New
  Hotspot guest reads `listHotspotGuests` and `getHotspotGuest` (the guest's `personalWifiPassword` is redacted
  as a whole). The guest writes `unauthorizeHotspotGuests`, `unauthorizeHotspotGuest`, `issuePersonalWifiPassword`
  and `revokePersonalWifiPassword` are documented but blocked. New enum values: device state `U5G_INCORRECT_TOPOLOGY`
  and PoE port state `LIMITED`. Radios gain `txPowerMode`. PoE `standard`/`type`, switch stack unit `role`, MC-LAG
  peer `role` and network reference `resourceType` are now enums, not examples. Site-to-site tunnel types gain
  `WIREGUARD`, and tunnel metadata documents `origin: DERIVED` with `source: SDWAN`.
- Spec: five reads from earlier UI captures: `listMdnsServicePresets` (the mDNS reflector's service catalogue),
  `getLanDefaults`, `listMagicSiteToSiteVpnConfigs`, `getShadowModeInfo` and `getFingerprintDatabase` (the lookup
  tables behind a client's `fingerprint` IDs). Typed responses, from a read-only pass on the live console, for
  `listSiteSettings`, `getSiteSetting`, `listWlanConfigLegacy`, `listBandwidthProfiles`, `listRadiusProfilesLegacy`,
  `listScheduledTasks`, `getCurrentChannels`, `getSiteWarnings`, `getZoneMatrix`, `getSyslogSettings`,
  `getFirmwareUpdates` and `getAlarmManifest`. Those last three had their response content written into the
  description string, so the spec gave them no schema at all; `getDohAvailableServerNames` had an empty schema.
- Spec: typed request bodies for the writes the typed tools send. Networks (`LegacyNetworkConf`, now with the fields
  create and update send, and the `group/networkconf` enable body), Wi-Fi (`WlanConfLegacy`), firewall policies
  (`FirewallPolicyUi`, where `hits` and `last_hit` are read-only, plus the batch enable and reorder bodies), QoS rules
  (`QosRule`), traffic policy objects (`TrafficPolicyObject`) and app blocks (`FirewallAppBlock`), with a shared
  `ControllerSchedule`. `listQosRules`, `listTrafficPolicyObjects` and `listFirewallAppBlocks` return the same schemas.
  `getAppTrafficRate` takes an empty object.
- Tests: every request body a fake console receives is now checked against its `requestBody` schema in the spec. The
  check found five places where the spec did not match what the tools send: `systemCommand` allowed only `backup`
  (the logging-levels tool sends `set-param`); `createFirewallGroup` refused the `_id: null` the UI sends and
  `updateFirewallGroup` demanded the whole list although the console merges a partial update; and the DoH `state`
  enum and two `state` examples held the YAML boolean `false` instead of the string `off`.
- `unifi_console_switch_port`: on a port that uses a port profile (`portconf_id`) only `name` and `poe_mode` can be
  changed, and reset is refused. Anything else used to be written into the profile entry, where the profile most
  likely overrides it while the change looks applied. The preview names the profile. Storm-control rates are refused on a port whose
  storm control is set by level, where the switch would ignore them.
- Docs: README, MCPB README and the public README and getting-started guide still described writes as off by default
  and needing `UNIFI_CONSOLE_WRITE_ENTITIES`; they now describe `UNIFI_CONSOLE_READ_ONLY` and
  `UNIFI_CONSOLE_DISABLE_ENTITIES`.
- Spec: 28 operations from a UI capture. Console user management reads (`searchConsoleUsers`, `getConsoleUser`,
  `getConsoleSelf`, `listUserGroups`, `listUserGroupMembers`, `listIdentityAssignments`, `listGroupAssignments`,
  `getIdentityServicesStatus`, `getUserInvitationStatus`); user and role writes (`createConsoleUser`,
  `updateConsoleUser`, `deleteConsoleUser`, `setConsoleUserRole`, `deactivateConsoleUser`, `activateConsoleUser`,
  `createRole`, `updateRole`), documented but blocked; and Network reads (`listDhcpOptions`, `listDpiAppRules`,
  `listDpiGroups`, `listCountryCodes`, `listHotspotPackages`, `getHotspotInfo`, `listVpnUsers`, `listRadiusUsers`,
  `listTestConfigs`, `suggestNetworkSubnets`, `listTimezones`).
- Spec: NAT rule writes from UI captures (`createNatRule`, `updateNatRule`, `deleteNatRule`), documented but blocked,
  and a `NatRule` schema for `listNatRules` (type, IP version, protocol, outbound interface, translated address and
  port, source and destination filters).
- Spec: eight reads from a UI capture: `getNetworkAppInfo` (signed-in admin, their sites, the console),
  `getRemoteManagementStatus`, `getDegradationStatus`, `listDeviceModels`, `listIdentityUsersGroups`,
  `listWireguardUsers`, `listOspfRouters` and `listControllerSwitchStacks`. Firewall policies document
  `match_ip_sec_type` and the `USER_IDENTITY` target with `ulp_user_ids` and `ulp_user_group_ids`.
- `unifi_console_firewall_policy`: the rollback call after deleting a policy with an IID or `USER_IDENTITY` endpoint,
  or after changing such a target, would have left the target out, and a create without one matches everything. Those
  cases now return the stored policy and a note instead of a call. Changing a target also clears the `ulp_*` lists.
- Redaction hides `nfc_token` (the UniFi Access card credential on console user records).
- Spec: operations are regrouped by function into 40 tags (was 20), e.g. Backup, Firmware, Logs, Ports & PoE, WAN,
  VPN, DoH, Firewall policies, Groups, SSL inspection, Device management. The largest tag is now 17 operations (Firewall
  was 60, Networks 44, Devices 38). `x-tagGroups` nests them under nine sections for Redocly-style viewers. Each
  operation keeps one tag; `getRadioIsolationMatrix` loses a stray `Controller` tag left from the old naming.
- `unifi_console_list_operations` tag filter matches any of an operation's tags, not only the first; listing and
  sorting still use the first. `unifi_console_describe_operation` returns `tags` alongside `tag`.
- A failed login now says what the console reported: HTTP 499 gets its own hint (usually MFA required or a temporary
  lock), and the console's error code is appended when it is a plain identifier, e.g. `MFA_AUTH_REQUIRED`.
- `unifi_console_firewall_policy_hits` accepts `offset`, so the `meta.next_offset` it returns can be followed. Before, a
  page could not be continued, and because the default sort is hits ascending, the busiest rules were the ones a short
  page left out.
- Credentials (username, password, API key, Site Manager API key) are also read from a password-manager credential cache in
  the OS credential store (service "unifi-mcp-cache", entries `"unifi-mcp/<field>"`). Order: filled-in form field, cache, then
  system variables, so a stale variable cannot override a rotated secret. Needs the optional `keyring` package; set
  UNIFI_CONSOLE_KEYRING=off to skip it.
- Spec: response schemas for 12 controller v2 reads that had none, captured live on 2026-11-08 (SSL inspection defaults
  and certificates, client 24-hour satisfaction, per-AP session time and connection log, content-filtering categories,
  WLAN defaults, single firewall policy). Four returned empty on this site (wireless links, power-supervisor links,
  per-port anomalies, replacement candidates), so only their outer shape is recorded.
- Redaction no longer hides boolean fields whose names look secret, so flags such as `private_preshared_keys_enabled`
  are visible. Every other secret-named value is still redacted.
- Spec: system-defined firewall policies have a composite `_id` (two zone UUIDs plus the index) and
  `getControllerFirewallPolicy` returns 404 for them; it works only for custom policies.
- Spec: every operation now has a description (76 were missing), and 7 summaries no longer contain `/`, `"` or `>`.
  Raised by an APIMatic audit; its remaining findings are false positives, APIMatic-only extensions or field names the
  API dictates.
- Spec: `deviceManagerCommand` documents `upgrade-external` (install firmware from a `url`), used by the UI for custom
  updates and for Revert with the URL from `getFirmwareRevertOptions`. No tool exposes it. `listScheduledTasks` now
  describes the weekly upgrade and nightly `radio-ai` tasks seen on a single-site console.

## 0.2.0

- Claude Desktop extension (MCP Bundle, `uv` server type) with a settings form; blank fields fall back to environment
  variables, including persistent Windows user and system variables read from the registry.
- `unifi_console_read_operation`: a read-only generic tool, annotated so a client can allow it without prompting.
- `UNIFI_CONSOLE_LOG_LEVEL` sets the server log level (stderr only).
- Spec tags now name the resource (`Devices`, `Firewall`, ...) instead of `API · Resource`, so one resource's
  operations from every API sit together in a viewer. Each operation's API is in a new `x-unifi-api` extension
  (`integration`, `controller`, `unifi_os`, `site_manager`), which the registry now uses instead of the tag prefix.
  `unifi_console_list_operations` and `unifi_console_describe_operation` return an `api` field, and the `tag` filter
  matches either the resource or the API (`Controller · Devices` still works).
- Site Manager (`api.ui.com`), read-only: hosts, sites, devices, ISP metrics and SD-WAN across every console on the UI
  account, through the generic tools. Uses its own key (`UNIFI_SITE_MANAGER_API_KEY`, new settings-form field) and its
  own HTTP client with full certificate checks. Server-side paging comes back as `next_token`; a 429 reports
  `Retry-After` without retrying. Paths follow the official v1.0.0 spec (ISP metrics and SD-WAN moved from `/ea/` to
  `/v1/`). The Connector proxy is left out because it would bypass the write gates.

## 0.1.0

- First release: generic tools over the console's OpenAPI spec, curated read tools, and typed write tools with
  preview, confirm, verify and rollback, all off by default.
