# Getting started

## 1. Create a dedicated account

In the console, create a **local-only** user (no cloud sign-in, no MFA) for the server. Do not reuse your own admin account. Give it:

* **Network:** Admin if you want configuration writes; View is enough for read-only use.
* **Control Plane:** View for most reads. Backups, support files, API keys, firmware and syslog settings need it raised to Admin, and backups also needed the wider role that includes `system.management.location` in testing. Raise it only for those calls. A `403` message tells you when this is the cause.

## 2. Pin the certificate

The console uses a self-signed certificate. Prefer pinning it to turning verification off:

```bash
openssl s_client -connect 192.168.1.2:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

```powershell
$hostAddr = '192.168.1.2'
$port     = 443

$tcp = [System.Net.Sockets.TcpClient]::new($hostAddr, $port)
$ssl = [System.Net.Security.SslStream]::new($tcp.GetStream(), $false, { $true })
try {
    $ssl.AuthenticateAsClient($hostAddr)
    $hash = $ssl.RemoteCertificate.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256)
    ($hash -split '(..)' -ne '') -join ':'
}
finally {
    $ssl.Dispose(); $tcp.Dispose()
}
```

Set `UNIFI_CONSOLE_CERT_SHA256` to the fingerprint without colons.

## 3. Set the environment

Put the variables from the README in the `env` block of your MCP client's server entry, not in a shell session (a value in a terminal does not reach a server started by a desktop app). Restart the client after changes.

On Windows you can instead set them as persistent user variables (`setx` or System Properties): the server reads the user, then system, environment from the registry for any variable its own environment lacks.

**Using the Claude Desktop extension instead?** Build and install the bundle as described in [mcpb/README.md](../mcpb/README.md) and fill in its settings form. A filled field wins; a blank field falls back to the same environment variables, so you can keep secrets out of the form and in your environment if you prefer. The form's **Log level** field (or `UNIFI_CONSOLE_LOG_LEVEL`) set to `DEBUG` adds detail to the client's MCP log.

## 4. Check read access first

Ask the client to run `unifi_console_session_status`, then `unifi_console_list_operations`. If these work, reads are configured correctly.

## 5. Read-only mode and switching entities off

Writes are on by default. Set `UNIFI_CONSOLE_READ_ONLY=true` to refuse them all, or switch off individual entities with `UNIFI_CONSOLE_DISABLE_ENTITIES`.
Previews still work when writes are refused; they state why applying would be refused. Take a console backup first (`unifi_console_backup`).

Entity keys: `port_forward`, `network_list`, `client`, `static_dns`, `client_group`, `dynamic_dns`, `traffic_object`,`qos_rule`, `app_block`, `device`, `doh`, `firewall_policy`, `switch_port`, `wifi`, `network`, `wan`, `syslog`, `data_retention`, `logging_levels`, `port_profile`, `static_route`, `traffic_route`. Client commands (block, unblock, forget, reconnect) share the `client` switch.

## 6. Running the live checks (optional)

`scripts/live/*_live_check.py` prove a tool on a real console using throwaway objects. Run one without `--run` first: it prints its plan and touches nothing. Scripts that need a real client take its MAC address as an argument or from an environment variable named in the script; use a harmless device.
