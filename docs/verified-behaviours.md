# Verified behaviours

Findings from live testing on a Cloud Key Gen2 Plus running Network 11.0.81 (October 2026). They may differ on otherversions. Where a finding explains a design choice in a tool, it says so.

## Login and session

* A local-only account logs in once, no MFA. Session lifetime follows the login's `rememberMe` flag: false is 2 hours, true is 30 days. The server uses false and logs in again once on a 401.
* No CSRF token rotation was seen across reads or a state-changing POST. The client still follows `x-updated-csrf-token` if it ever changes.
* Some calls return **HTTP 200 with an error inside the body** (for example the API-key list without permission). The server turns these into actionable errors.

## Permissions

* Control Plane View is not enough for backups, support files, firmware, syslog settings or API keys (`403`).
* Backups needed more than Control Plane Admin on a custom role; the full Super Admin role worked.
* The console's user directory (`/proxy/users/api/v2/users/search`, user groups, identity assignments) lists every user, not only administrators, including deactivated ones. The spec documents the user and role writes (create, update, role, deactivate, delete) from UI captures, but they are **blocked**: no tool can change console users or roles. User records include the UniFi Access card credential (`nfc_token`), which is redacted.

## Support files and backups

* The support-file download answers `423 Locked` while the file is being built; poll until it returns 200 (about 90 s).
* Backup creation returns 204 and the backup appears in the list within seconds.
* Cloud backups (from browser captures by the console owner): `listCloudBackups` returns them unsorted. `POST /api/cloud/backup/delete` with `{"fileKeys": [...]}` deletes several in one call and returns 204 with no body. The server documents the delete but never sends it. `downloadCloudBackup` takes `deviceId`, `filename` and `fileKey` from the list. It returns `application/octet-stream` and names the file in a `Filename` header, the backup's `filename` with `.tar.crypted` replaced by `.unifi`.

## Writes: general

* Creating on a v2 endpoint returns 201; deleting a single item on some v2 endpoints is still a **POST** to a `batch-delete` route with a JSON array of ids (204), not a DELETE. NAT rules are an exception: the UI deletes one with a plain `DELETE nat/{id}` (200, no body).
* The console accepts some values that make no sense (for example Dynamic DNS on a `wan2` interface of a one-WAN site, or MAC addresses it has never seen in a client group), so the tools validate more strictly than the console.
* A fixed IP applies when the client renews its lease.

## Application blocks

* The console keeps **one collection** at `firewall-app-blocks`. Every write is a `POST` of the complete array: an entry without `_id` is created, one with its `_id` is updated, one left out is deleted, and `[]` deletes everything. The UI sends one request for all the changes made before Apply, so the tool does too.
* The UI posts every list on every entry, including stale ones; the tool sends `[]` for the lists that do not apply.
* Schedule modes seen: `ALWAYS`, `EVERY_DAY`, `EVERY_WEEK`, `ONE_TIME_ONLY`, `CUSTOM`. All-day shapes for daily and one-time schedules, a network block for specific applications, and the mapping from application ids to the DPI lists are **not verified**.
* The console generates a `simple_app_block` firewall policy for each block (`origin_id` is the block's `_id`); the tool checks for it after applying.
* **Verified live** with `scripts/live/app_block_live_check.py` (dry run and `--run`, all checks passed): create, schedule change, rename, category switch, several changes in one request, rollback replay, and restoring the original set exactly. The items above marked not verified are still open.

## Devices

* Locate, restart and adopt are `POST cmd/devmgr` with the device **MAC** (`set-locate`, `unset-locate`, `restart` with `reboot_type: "hard"`, `adopt` with `client: "web"`). There is no soft reset. Remove is `POST cmd/sitemgr` with a list of MACs and `cmd: "delete-device"`.
* Disable, enable and settings changes are `PUT rest/device/{_id}` with the device `_id`, not the MAC. **Partial bodies are accepted**: `{"disabled": true}`, or `{"name": ..., "mgmt_network_id": ...}`, changed the device without the rest of the form. The `_id` changes after a remove and re-adopt, so the tool always reads it live.
* A restart is checked by watching the device leave and return (or its uptime drop); adopt and remove by the adopted flag.
* Firmware updates cannot run while scheduled upgrades are on, so they are not offered.
* Captured from the UI, not run by this server: a custom firmware update or a Revert is `POST cmd/devmgr` with `cmd: "upgrade-external"`, the device MAC and the image `url`. Revert takes the URL from `fw-revert-options` (`previous_firmware_url`). The console answers `rc: ok` with empty `data` as soon as the upgrade starts.
* **Reverting the Network application is not app-only.** Reverting Network 11.0.97 to 11.0.81 in UniFi OS restores the backup taken with the earlier version (here 3 November), so every configuration change made since that backup is lost. Device firmware Revert has not been tested and may behave differently.
* **Verified live** with `scripts/live/device_live_check.py` on a small switch with two clients: locate on and off, rename and back (a partial `PUT` carrying only the name), LED override off and back, disable then enable (the device reconnected), and a hard restart (seen leaving and returning). Remove and adopt have also been run live (as two separate runs on the same switch) and passed. Removing a device drops its saved settings, so the script snapshots them first and restores the name, LED, SNMP and STP priority after adopt. A re-adopted switch comes back on a **dynamic** management address, not its previous static one; the script lists that, and the per-port settings, as not restored.

## Traffic objects and QoS

* Traffic objects use the v2 `object-oriented-network-config` resource. QoS limits are stored in **kbit/s**.
* The console rejects **PRIORITIZE with a limit or burst switched on** (`Invalid QoS rule objective`, HTTP 400). The traffic object tool switches both off when the mode becomes PRIORITIZE and refuses to set one in that mode.
* Dashboard **QoS rules** are a separate resource (`qos-rules`). An update must send the whole rule including `_id` and `index`; bursts are `OFF`, `SHORT` or `LONG`; the console drops `port_matching_type` from a client source but keeps it on an application destination, so the tool does not send it on the source.

## DNS over HTTPS

* A DoH save works with only the DoH POST. States are off, auto, manual (predefined) and custom.
* Auto sends the resolver names `cloudflare` and `google` and clears the custom list. A custom entry is a DNS stamp.
* The gateway answers REFUSED for some random names under certain domains but NXDOMAIN under others, so the safety probe tries several zones and only fails when none gets a good answer.

## Networks and Wi-Fi

* Editing a network makes the gateway re-provision (about 20 seconds).
* DHCP DNS servers are the keys `dhcpd_dns_1` to `dhcpd_dns_4`.
* **Verified live** (Network 11.1.61, 2026-12-10): `dhcpdv6_dns_auto` is the UI's IPv6 "Auto DNS Server" switch. With it false the UI lists `dhcpdv6_dns_1` onwards as the DNS servers; set back to true, the stored addresses stay but are not used.
* On that console the gateway re-provisioned for about 30 seconds after a network edit (state 5, then 1). That is as long as the default health-guard window, so the guard reported the gateway as lost and restored the change; with a 120 second window (`UNIFI_CONSOLE_DNS_PROBE_WINDOW`) the same change passed. The guard now waits for a device that is still provisioning (state 5) when the window ends, for up to `UNIFI_CONSOLE_PROVISION_WAIT` seconds (default 120), so the change is no longer restored.

## Access point radios and switch ports

* **Verified live** (2026-12-10): a `PUT rest/device/{_id}` carrying only `radio_table` (write-shaped entries) changes one radio's transmit power and leaves the other radio as it was. The access point re-provisions for about 20 seconds.
* The console stores a port disabled in the UI with `forward: "disabled"` as well as the empty native network and `block_all`. A disable sent without `forward` is stored with `forward: "disabled"` added; an enable without it gets `forward: "native"` (with `block_all`). An empty `excluded_networkconf_ids` is not stored, so the tool's read-back allows for it. Verified on an unused port, enabled and disabled again; its saved settings ended identical to the start.

## Firewall policies

* A new policy can be created disabled; enabling and disabling go through a batch call; reordering uses `batch-reorder`; deletion uses `batch-delete`.
* Editing or deleting a policy can regenerate its automatic return policy; verified only on an empty zone pair.
* In the controller policy list, custom policies have a UUID `_id`, but system-defined ones have a composite id: the source zone UUID, the destination zone UUID and the index run together (`2147483647` for the default block, `30000` and up for system allow rules). Fetching one policy by id works only for custom policies; a composite id returns 404 (checked November 2026). Read system policies from the list instead.
* A policy endpoint can match identity users and groups (`matching_target: USER_IDENTITY` with `ulp_user_ids` and `ulp_user_group_ids`), seen in a UI capture. The tool keeps such a target, and an IID one, as read but cannot set either, so after deleting such a policy, or changing such a target, it returns the stored policy and a note instead of a rollback call: replaying one without the target would match more traffic.

## Static and policy-based routes

* The UI cannot create either kind of route switched off, but the console accepts `enabled: false` on create, so both tools create routes switched off. Verified live on Network 11.1.61 (December 2026): a blackhole static route (`POST rest/routing`, 200) and a domain-matching policy-based route (`POST trafficroutes`, 201) both read back switched off. The console added only `managed_by` and `external_id` to the static route, and stored the policy-based route exactly as sent. Deleting each (`DELETE rest/routing/{id}`, `DELETE trafficroutes/{id}`, 200) removed it.
* Enabled routes on real traffic, interface and next-hop static routes, and the kill switch are **not verified**.

## Port profiles

* `forward` is worked out by the console from `tagged_vlan_mgmt`, never taken from the request. Verified live on Network 11.1.61 (December 2026) with an unused profile: tagging only some networks stored `customize` and tagging none stored `native`, with no `forward` sent. With all networks tagged (`auto`), a create that sent the matching `forward: all` was stored as `customize`, and a later save without `forward` kept `customize`. Only the UI's create, which leaves `forward` out, has been seen to store `all`. With no exclusions `customize` still tags every network, so the port profile tool never sends `forward` and accepts either value for `auto`.
* The console does not store an empty `excluded_networkconf_ids`, `multicast_router_networkconf_ids` or `voice_networkconf_id`; it drops the field instead.
* Create, rename, tagging changes and delete were run live through `unifi_console_port_profile`. Editing a profile that ports use, and PoE, speed and storm-control changes, are **not verified** live.

## NAT rules

Captured from the UI on Network 11.0 and 11.1 (November and December 2026) and checked live on 11.1.61.

* A new rule needs a `rule_index` that no other rule has: a create with a duplicate is refused with `400 api.err.NatRuleInvalidParameters` "duplicate rule_index". The UI sends the next free index.
* A filter address of `192.0.2.1/32` was refused with "Invalid IP Address, Subnet or Range"; a single host goes without a prefix length. A subnet (`192.0.2.0/24`) is accepted.
* Run live through `unifi_console_nat_rule`: a masquerade rule created switched off (201), its filter changed to a subnet, switched on and off (200 each) and deleted (200); and a DNAT rule on a LAN with a `NETWORK_CONF` destination filter, created switched off (201) and deleted (200). Every step read back as sent.
* DNAT rules use `in_interface` (the network traffic arrives on) and carry no `out_interface`. The `NETWORK_CONF` filter matches a network's subnet by `network_conf_id`, and can be inverted.

## Port automations

Captured from the UI on Network 11.1.61 (December 2026). `unifi_console_port_automation` created one paused and deleted it live (201, then 204), both read back.

* The resource is `v2 port-automations`, keyed by `id` (not `_id`). Create answers 201, a whole-object update 200 and delete 204. The console adds `index`, the first-match order; the UI never sends it.
* With the scope moved off a single switch the UI leaves out `port_range`, and the console stores `null`.
* Deleting a port profile that an automation uses is refused with `400 api.err.ObjectReferredBy` and `meta.type: PortAutomation`.
* The Device Identification Delay is `port_automation_identification_wait_minutes` in the `global_switch` setting group. It is absent until first saved, so its default is not known.

## Clients

* The console accepts a partial fixed-IP update without the network id, and accepts `name` without `display_name`.
* Client live fields (last seen, last IP, uplink) change while connected and are excluded from the fingerprint.

## Still unverified

Enabled QoS or traffic objects on real traffic; overlapping enabled QoS rules; firewall policies on real zone pairs; switch storm-control units; WAN identity changes; data retention writes on consoles not in manual mode; SNAT and IPv6 NAT rules through the tool; a DNAT rule switched on or with a translated port; port automation updates and an automation that is switched on.
Site Manager (`api.ui.com`) reads answered 200 on 2026-12-08 but listed no hosts, sites or SD-WAN configs for the configured key, so item shapes are still from the official v1.0.0 spec and a fake.
