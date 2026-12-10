# Write tools

All are refused when `UNIFI_CONSOLE_READ_ONLY=true` or when the entity key is listed in `UNIFI_CONSOLE_DISABLE_ENTITIES`.
"Proven live" means the tool was run against a real console using throwaway objects (or one nominated client restored afterwards); see [verified behaviours](verified-behaviours.md) for what was found.

| Tool (entity key) | Edits | Tier | Notes |
| --- | --- | --- | --- |
| `unifi_console_port_forward` (`port_forward`) | Port forward rules | A | New rules start disabled. Optional source IP/CIDR limit. Enabling states what becomes reachable. |
| `unifi_console_network_list` (`network_list`) | Port, IPv4, IPv6 and domain lists | A | Member helpers; deletion blocked while a policy uses the list. |
| `unifi_console_client` (`client`) | Alias, note, fixed IP, local DNS name | A | Checks the address is free, in range, and not the gateway. |
| `unifi_console_client_command` (`client`) | Block, unblock, forget, reconnect | A | Refuses UniFi device MACs; forget needs the client offline. |
| `unifi_console_static_dns` (`static_dns`) | Static DNS records (A, AAAA, CNAME, MX, SRV, TXT) | A | Warns about names outside `UNIFI_HOME_DOMAIN`, which override public DNS. |
| `unifi_console_client_group` (`client_group`) | Client groups | A | Add/remove member helpers. |
| `unifi_console_dynamic_dns` (`dynamic_dns`) | Dynamic DNS entries | B | Token only from `UNIFI_DDNS_<NAME>`; every update must supply it again. |
| `unifi_console_traffic_object` (`traffic_object`) | Traffic management objects: QoS limits/priority, schedules, internet block, route via WAN or VPN | B | Network or client targets. App, domain and region matchers are not edited. |
| `unifi_console_qos_rule` (`qos_rule`) | Dashboard QoS rules | B | Client source, application destination, limit or prioritise via a WAN/VPN link. New rules start disabled. |
| `unifi_console_app_block` (`app_block`) | Application blocks (Simple App Blocking) | B | Block applications or categories for clients or networks on a schedule. Several changes go in one request. A new block is live at once, so it needs a schedule. Blocking a whole protected network needs `approval_note`. |
| `unifi_console_device` (`device`) | UniFi devices (access points, switches, gateway) | A to C | Locate, restart, disable, enable, update (name, LED, SNMP, STP priority, a switch's jumbo frames and flow control; STP version, management network and IP are tier C; the switch settings apply only to a switch excluded from the site-wide switch settings, and the preview warns otherwise), adopt and remove. Changed fields only. Restart of a switch or the gateway, disable and remove are tier C; remove also needs `acknowledge_removal`. The device running the console is refused. No firmware updates. |
| `unifi_console_doh` (`doh`) | DNS over HTTPS mode and resolvers | C | DNS probe before and after, with automatic restore. Off, Auto, Predefined and Custom. |
| `unifi_console_firewall_policy` (`firewall_policy`) | Custom zone-based firewall policies: create, edit, enable/disable, reorder, delete | C | New policies start disabled; automatic restore on DNS failure. |
| `unifi_console_switch_port` (`switch_port`) | One port of one switch per call | C | Lock-out guard with automatic restore. On a port that uses a port profile only the name and PoE mode change. STP Uplink and STP edge (auto, enabled, disabled) are offered. Storm control takes rates or levels (percent) to match how the port is set; `storm_control.mode` switches between them. `enabled=false` disables a client or unused port as the UI does (refused on uplink and infrastructure ports even when acknowledged, and on custom tagging or port security it could not put back); `enabled=true` needs `native_network` and `tagged_vlans`, because the UI's own re-enable tags every VLAN. |
| `unifi_console_ap_radio` (`ap_radio`) | One radio of one access point per call: channel, width, transmit power, minimum RSSI | C | Sends only `radio_table`, with the keys the UI writes; the other radios go back as read and are checked. Channels are checked against the country list in `radio_ai`; automatic channel selection is not offered. Turning a radio off needs `acknowledge_radio_off`; an access point that is a wireless uplink needs `acknowledge_infrastructure`. Health guard with automatic restore. |
| `unifi_console_channel_ai` (`channel_ai`) | Channel AI Optimization: on or off, daily start hour, bands | B | Sends the whole `radio_ai` group back as read; the channel and width allow-lists are not offered. |
| `unifi_console_wifi` (`wifi`) | SSIDs | C | Passphrases from `UNIFI_WIFI_<NAME>`; warns when clients would disconnect. |
| `unifi_console_network` (`network`) | Networks / VLANs, DHCP, DNS servers (IPv4 and IPv6) | C | WAN networks are refused (use the WAN tool). `dhcp_dns_v6` sets the IPv6 DNS servers and turns Auto DNS Server off; an empty list turns it back on and keeps the stored addresses. The rest of IPv6 is not offered. |
| `unifi_console_wan` (`wan`) | WAN network settings (update only) | C | Gateway re-provision guard, internet probe, automatic restore. |
| `unifi_console_syslog` (`syslog`) | Syslog debug and content flags | B | `contents` replaces the list: dropping a category the console sends now needs `acknowledge_removal=true`. Categories the console already holds are accepted even if the tool does not list them. |
| `unifi_console_data_retention` (`data_retention`) | Data retention (manual mode) | B | The settings object holds an API key that is redacted everywhere. |
| `unifi_console_logging_levels` (`logging_levels`) | Per-service debug levels | B | The console has no read for this, so `verified` is null; rollback is the defaults. |
| `unifi_console_port_profile` (`port_profile`) | Switch port profiles: create, edit, rename, delete | A, or C while ports use it | Native and tagged networks, PoE, speed and duplex, storm control, STP. Never sends `forward`: the console works it out from the tagging, and the read-back checks it. The preview lists the ports that change and the port automations that name the profile; delete is refused while a port or a port automation uses it. Assigning a profile to a port is not done here. |
| `unifi_console_static_route` (`static_route`) | Static routes: next hop, interface (WAN or VPN) or blackhole | C | New routes start disabled. Default routes and blackhole routes over a local network are refused; overlaps and unreachable next hops are warned about. |
| `unifi_console_traffic_route` (`traffic_route`) | Policy-based routes: send all internet traffic, domains, regions or IPs from chosen clients or networks through a WAN or VPN | C | New routes start disabled. Warns when the kill switch would cut every client off while the link is down. Updates send the whole route. |
| `unifi_console_nat_rule` (`nat_rule`) | Custom NAT rules: masquerade or source NAT of outgoing traffic, destination NAT of incoming traffic, with source and destination filters (address, port, firewall group, IPv6 interface id or a network's subnet), or an exemption from NAT | C | New rules start disabled and take the next free `rule_index`. DNAT goes on the interface traffic arrives on; on a WAN the preview points to port forwards. A rule cannot switch between DNAT and the other types. Updates send the whole rule; an empty `ip_address` or `port` clears it. Predefined rules are left alone. |
| `unifi_console_port_automation` (`port_automation`) | Port automations: apply a port profile when a device of a chosen vendor or MAC OUI connects to chosen switch ports | C | New automations start paused (create and delete run live). Resolves profile, switch and device tag names. Refuses profiles the UI refuses (port disabled, MAC filter, 802.1X, no network at all). Warns how many enabled automations are tried first. |

## Not offered

- VPN and tunnels
- Device adoption/restart/upgrade
- Backup restore
- Hotspot and vouchers
- RADIUS
- User and admin management
- Gateway-wide settings (UPnP, MSS, timeouts)
- SSL inspection writes
- Device-type override
- Assigning a port profile to a port and resetting STP auto-edge detection

Use another tool for these, or see [adding an entity](adding-an-entity.md).
