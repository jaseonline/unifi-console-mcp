<!-- markdownlint-disable MD033 MD041 -- centred banner image above the text, kept as HTML for its size and alignment -->
<!-- recheck-disable-next-line first-line-h1 -->
<p align="center"><img src=".github/unifi-console-mcp.svg" alt="unifi-console-mcp" width="640" height="320" /></p>
<!-- markdownlint-restore -->

[![CI](https://img.shields.io/github/actions/workflow/status/jaseonline/unifi-console-mcp/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/jaseonline/unifi-console-mcp/actions/workflows/ci.yml)
![Version 0.4.1](https://img.shields.io/badge/version-0.4.1-blue?style=flat-square)
![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![MCP SDK 2.x](https://img.shields.io/badge/MCP%20SDK-2.x-555555?style=flat-square)
[![API reference](https://img.shields.io/badge/API%20reference-Redoc-informational?style=flat-square)](https://jaseonline.github.io/unifi-console-mcp/api/)
[![Licence: MIT](https://img.shields.io/badge/Licence-MIT-green?style=flat-square)](LICENSE)

**unifi-console-mcp** lets an AI assistant such as Claude read and safely change a UniFi network. It is an [MCP](https://modelcontextprotocol.io) server: a small program that Claude Desktop or Claude Code starts in the background and calls through a set of named tools.

It talks to the same private API the UniFi web interface uses, which covers far more than Ubiquiti's supported Integration API. The list of things it can call comes from an OpenAPI description of that API (`src/unifi_console_mcp/openapi.yaml`, 377 operations), so it can grow without new code for every endpoint. Changes to your network go through typed tools that always show a preview first and wait for your approval.

> [!WARNING]
> **Read this first.** Ubiquiti does not document or support this API, and any update can change it. The write tools were proven live on **one console (Cloud Key Gen2 Plus) on Network 11.0.81**, and the newer ones (port profiles, routes, NAT rules, port automations, AP radios) on **Network 11.1.61**. Anything else is untested. Writes are **on by default**, so an assistant can change DNS, firewall rules and the WAN. Start in read-only mode (`UNIFI_CONSOLE_READ_ONLY=true`), use a dedicated account, keep a backup, and read every preview before you approve it. Provided as-is, without warranty.

## Contents

- [What it can do](#what-it-can-do)
- [How it fits together](#how-it-fits-together)
- [Before you start](#before-you-start)
- [Set up](#set-up)
- [Try it](#try-it)
- [Configuration](#configuration)
- [MCP Bundle: build, install, release](#mcp-bundle-build-install-release)
- [Scripts](#scripts)
- [Development](#development)
- [Documentation](#documentation)
- [Licence](#licence)

## What it can do

The server offers 40 tools in three groups.

**Generic tools** reach every operation in the spec without one tool per operation:

| Tool | What it does |
| --- | --- |
| `unifi_console_list_operations` | Search the spec by words, tag or access level |
| `unifi_console_describe_operation` | Show an operation's parameters, body and warnings; with `include_response`, its response schema and example |
| `unifi_console_read_operation` | Run one read. Marked read-only, so a client can allow it without asking each time |
| `unifi_console_call_operation` | Downloads (backups, support files) and a few safe writes such as "create a backup". It refuses configuration changes |

**Curated read tools** give compact answers to common questions: `session_status` (who am I, which version), `system_log` (with a critical view for loops and storms), `firewall_policy_hits` (find unused rules), `poe_overview`, `switch_port_detail`, `backup`, `support_file`, `gateway_config` (what the controller actually sent the gateway) and `access_review` (admins, roles, API keys). Every name starts with `unifi_console_`.

**Typed write tools** change one kind of thing each: port forwards, network lists, clients, static DNS, client groups, Dynamic DNS, traffic objects, QoS rules, application blocks, devices, DNS over HTTPS, firewall policies, switch ports, port profiles, port automations, static and policy-based routes, NAT rules, Wi-Fi, networks and VLANs, the WAN, AP radios, Channel AI, syslog, data retention and logging levels. What each one can and cannot change: [write tools](docs/write-tools.md).

### How a change stays safe

Every change takes two calls:

1. **Preview** (`confirm=false`). Nothing is changed. You get the object before and after, the difference, warnings, what else is affected, and a fingerprint of the preview.
2. **Apply** (`confirm=true` with that fingerprint). The server reads the object again and refuses if it changed since the preview, records the attempt in a journal file, sends the change, reads it back to check it, and returns the exact call that undoes it.

Riskier areas (DNS over HTTPS, firewall, switch ports, routes, NAT, AP radios and similar) also need an `approval_note` saying who approved it. The riskiest (WAN, DNS over HTTPS, networks, switch ports, AP radios) check that the network still works afterwards and put the old settings back automatically if it does not. Passwords, keys and other secrets are removed from every result. Full design: [write safety](docs/write-safety.md).

## How it fits together

```mermaid
flowchart LR
    client["MCP client<br/>(Claude Desktop, Claude Code, ...)"] -- stdio --> tools
    subgraph server["unifi-console-mcp"]
        tools["Generic, curated and<br/>typed write tools"]
        spec[("openapi.yaml")]
        writes["Write engine<br/>preview, confirm, verify"]
        journal[("Change journal")]
        redact["Redaction"]
        spec --> tools
        tools --> writes --> journal
        tools --> redact
    end
    tools -- "HTTPS, local account<br/>or Integration key" --> console["UniFi console<br/>UniFi OS, Network,<br/>Integration API"]
    tools -- "HTTPS, read-only" --> cloud["Site Manager<br/>api.ui.com"]
```

The client starts the server and talks to it over stdio (standard input and output, no network port). The server reads the spec at start-up to build the generic tools. Changes go through the write engine, which journals every attempt. Everything returned to the client passes through redaction first.

## Before you start

You need:

- **A UniFi console** (Cloud Key, UniFi OS gateway or similar) reachable from your computer over HTTPS.
- **A dedicated local account** on the console for the server: local-only, no MFA, with the least role that does what you need. Backups and support files need more; see [getting started](docs/getting-started.md#1-create-a-dedicated-account).
- **[uv](https://docs.astral.sh/uv/)**, the Python package manager. It fetches Python 3.12+ itself if you do not have it.
- **Claude Desktop** or **Claude Code** (or another MCP client).
- **Node.js**, only if you want to build the MCP Bundle or run the spec and Markdown linters.

Install uv on Windows (PowerShell) if you do not have it:

```powershell
winget install --id=astral-sh.uv -e
```

## Set up

### 1. Get the code and install it

```powershell
git clone https://github.com/jaseonline/unifi-console-mcp.git
cd unifi-console-mcp
uv sync                   # creates .venv and installs the dependencies
uv run pytest -q          # optional: unit tests against a fake console, no network needed
```

### 2. Pin the console's certificate

The console uses a self-signed certificate. Rather than switch checking off, pin its SHA-256 fingerprint. With OpenSSL installed (Git for Windows includes it), replace the address and run:

```bash
openssl s_client -connect 192.168.1.2:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

Use the value without the colons as `UNIFI_CONSOLE_CERT_SHA256` below.

### 3. Store the settings

On Windows, set them once as **persistent user variables**. The server reads them from the registry even when the client did not pass them on, so neither the Claude Desktop nor the Claude Code entry needs to repeat them. Replace the values, then restart the client:

```powershell
setx UNIFI_LOCAL_HOST "192.168.1.2"
setx UNIFI_MCP_USERNAME "your-local-account"
setx UNIFI_MCP_PASSWORD "your-password"
setx UNIFI_CONSOLE_CERT_SHA256 "FINGERPRINT-WITHOUT-COLONS"
setx UNIFI_CONSOLE_READ_ONLY "true"     # start read-only; set to false when you trust it
```

`setx` affects new processes only: open a new terminal and restart Claude afterwards. On macOS or Linux, put the same names in the `env` block of the client entry instead (shown below). Every variable is listed under [Configuration](#configuration).

### 4. Add it to Claude Desktop

**Option A: MCP Bundle (easiest).** Build the `.mcpb` file (see [MCP Bundle](#mcp-bundle-build-install-release)), then double-click it, or use Claude Desktop > Settings > Extensions > Advanced > Install Extension. Claude Desktop shows a settings form and keeps the password and keys in the operating system's secure storage. Leave a field blank to use the variable from step 3.

**Option B: config file.** Open `%APPDATA%\Claude\claude_desktop_config.json` (Claude Desktop > Settings > Developer > Edit Config) and add the server inside `mcpServers`. Use the full path of your clone, with doubled backslashes:

```json
{
  "mcpServers": {
    "unifi-console": {
      "command": "uv",
      "args": ["--directory", "C:\\path\\to\\unifi-console-mcp", "run", "unifi-console-mcp"]
    }
  }
}
```

On macOS or Linux add `"env": { "UNIFI_LOCAL_HOST": "...", "UNIFI_MCP_USERNAME": "...", ... }` next to `args`. Quit and reopen Claude Desktop. Use one option, not both, or the tools are registered twice.

### 5. Or add it to Claude Code

From the repository root in PowerShell, register the server for your user (all projects):

```powershell
claude mcp add --scope user --transport stdio unifi-console -- uv --directory "$PWD" run unifi-console-mcp
claude mcp list            # should show unifi-console as connected
```

On macOS or Linux, run the same line in bash, and pass the settings with `--env NAME=value` before `unifi-console` (for example `--env UNIFI_LOCAL_HOST=192.168.1.2`). Inside Claude Code, `/mcp` shows the server and its tools.

> [!TIP]
> If Claude Desktop is already running the server, a second `uv run` can fail with `os error 32` because the program file is in use. Add `--no-sync` after `run` in the Claude Code entry (`... run --no-sync unifi-console-mcp`), or quit Claude Desktop while you update.

## Try it

Ask Claude something like **"Is anything wrong with my network?"**. It will typically call:

```text
unifi_console_session_status                 # console, Network version, signed-in role
unifi_console_system_log  min_severity=HIGH  # last 24 hours, high and very high only
unifi_console_poe_overview                   # PoE budget per switch
```

A change always comes back as a preview first. Read it, then tell Claude to apply it; the second call carries the fingerprint and your approval.

## Configuration

Settings are environment variables. The names that come first in a row are preferred; the others are still read. Where both are set, a filled-in MCP Bundle form field wins, then the process environment, then (Windows only) your persistent user and then system variables.

### Connection and sign-in

| Variable | Meaning | Default |
| --- | --- | --- |
| `UNIFI_LOCAL_HOST` | Console address, for example `192.168.1.2` | required |
| `UNIFI_LOCAL_PORT` / `UNIFI_NETWORK_PORT` | HTTPS port | `443` |
| `UNIFI_DEFAULT_SITE` / `UNIFI_NETWORK_SITE` | Site name | `default` |
| `UNIFI_MCP_USERNAME` / `UNIFI_MCP_PASSWORD` | Dedicated local account, no MFA | none |
| `UNIFI_MCP_API_KEY` | Integration API key, only for Integration operations | none |
| `UNIFI_SITE_MANAGER_API_KEY` | Key from unifi.ui.com > API, for the read-only cloud operations on `api.ui.com` | none |
| `UNIFI_CONSOLE_CERT_SHA256` | Pinned certificate fingerprint (recommended) | none |
| `UNIFI_LOCAL_VERIFY_SSL` | `false` skips certificate checks (not recommended) | `true` |
| `UNIFI_CONSOLE_KEYRING` | `off` skips the Windows Credential Manager cache (service `unifi-mcp-cache`). When on, it is checked for the username, password and keys after a Bundle form field and before the variables above | on |

### Safety settings

| Variable | Meaning | Default |
| --- | --- | --- |
| `UNIFI_CONSOLE_READ_ONLY` | `true` refuses every write | `false` |
| `UNIFI_CONSOLE_DISABLE_ENTITIES` | Comma-separated entities to switch off, for example `wan,doh` | none |
| `UNIFI_CONSOLE_DNS_PROBE_SERVER` | DNS server the DNS-over-HTTPS safety check asks, `host` or `host:port` | the console's gateway |
| `UNIFI_CONSOLE_DNS_PROBE_WINDOW` | Seconds that check keeps retrying before it counts as failed | `30` |
| `UNIFI_CONSOLE_PROVISION_WAIT` | Extra seconds to wait for a device still provisioning before it counts as lost | `120` |
| `UNIFI_CONSOLE_INTERNET_PROBE` | TCP endpoints the WAN safety check must reach | `1.1.1.1:443,9.9.9.9:443` |
| `UNIFI_CONSOLE_DNS_PROBE_FORCE_FAIL` | Test switch: forces the DNS check to fail to prove the automatic restore | `false` |

### Files and output

| Variable | Meaning | Default |
| --- | --- | --- |
| `UNIFI_CONSOLE_JOURNAL_DIR` | Change journal, one JSON line per attempt and result | `~/.unifi-console-mcp/journal` |
| `UNIFI_CONSOLE_DOWNLOAD_DIR` | Where backups and support files are saved (never returned to the chat) | `~/.unifi-console-mcp/downloads` |
| `UNIFI_CONSOLE_MAX_CHARS` | Largest result sent back; longer ones are cut with a hint on how to narrow | `40000` |
| `UNIFI_CONSOLE_SPEC_PATH` | Use a spec file other than the bundled one | bundled |
| `UNIFI_CONSOLE_LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING`, `ERROR` or `CRITICAL`; logs go to the client's MCP log, never the chat | `INFO` |

Wi-Fi passphrases and Dynamic DNS tokens come only from `UNIFI_WIFI_<NAME>` and `UNIFI_DDNS_<NAME>` variables. They are never accepted as tool arguments and never appear in previews or the journal.

The old `UNIFI_CONSOLE_ENABLE_WRITES` and `UNIFI_CONSOLE_WRITE_ENTITIES` still work but are deprecated; use `UNIFI_CONSOLE_READ_ONLY` and `UNIFI_CONSOLE_DISABLE_ENTITIES`.

## MCP bundle: build, install, release

An MCP Bundle (`.mcpb`) packs the server into one file that Claude Desktop installs with a double-click and a settings form. It ships the source and `uv.lock`; `uv` builds the environment on first launch (about a minute). Details: [mcpb/README.md](mcpb/README.md).

### Build and test

```powershell
npm install -g @anthropic-ai/mcpb    # once: the bundle tool
uv run mcpb/build.py                 # writes dist\unifi-console-mcp-<version>.mcpb
uv run mcpb/smoke_test.py            # unpacks it and starts it the way Claude Desktop would
```

`uv run mcpb/build.py --check` stops after validation without packing. The build refreshes `mcpb/manifest.json` from the live tool list; commit it if it changed (`tests/test_mcpb.py` fails if it is stale).

> [!CAUTION]
> A bundle contains everything in `src/` of the tree it was built from. Only share one built from a clean clone of this repo. Bundles are not signed.

### Release a new version

The version lives in two files that must match. From the repository root, on a branch:

```powershell
$v = "0.4.1"   # the new version
git switch -c "release-$v"
(Get-Content -Raw pyproject.toml) -replace '(?m)^version = "[^"]*"', "version = `"$v`"" | Set-Content -NoNewline pyproject.toml
(Get-Content -Raw src\unifi_console_mcp\__init__.py) -replace '__version__ = "[^"]*"', "__version__ = `"$v`"" | Set-Content -NoNewline src\unifi_console_mcp\__init__.py
uv lock                          # records the new version in uv.lock
uv run --no-sync mcpb/build.py   # regenerates mcpb/manifest.json and builds the bundle
uv run --no-sync mcpb/smoke_test.py
uv run --no-sync pytest -q
```

Then, by hand, move the `## Unreleased` notes in `CHANGELOG.md` under a new `## 0.4.1` heading. Commit, open a pull request, and once it is merged, tag and publish:

```powershell
git add pyproject.toml uv.lock src/unifi_console_mcp/__init__.py mcpb/manifest.json CHANGELOG.md
git commit -m "Release $v"
git push -u origin "release-$v"
gh pr create --fill
# after the PR is merged:
git switch main; git pull
git tag "v$v"; git push origin "v$v"
gh release create "v$v" "dist\unifi-console-mcp-$v.mcpb" --title "v$v" --notes "See CHANGELOG.md"
```

`--no-sync` stops `uv` rebuilding the program file while Claude Desktop is using it.

## Scripts

Everything in `scripts/` is run by hand from the repository root; tests never touch a real console. The scripts are grouped by what they can do: `read/`, `live/`, `writes/` and `har/`, matching the headings below. Most write scripts show their plan and change nothing unless you add `--run`.

> [!IMPORTANT]
> These scripts talk to a **real console**, and several change it. The live checks were written for one specific network and name its devices and ports. Read a script before running it against yours.

**Read-only checks**, in `scripts/read/` (change nothing):

| Script | What it does |
| --- | --- |
| `smoke_stdio.py` | Starts the server and lists its tools. No console needed |
| `probe.py` | Logs in once and records response shapes, sizes and timings, never values |
| `probe_endpoints.py` | Tries candidate endpoints not yet in the spec and records their shape |
| `probe_remember.py` | Compares session lifetime for the two login modes (two logins) |
| `live_check.py` | Runs the curated read tools against the console and shows what a model would receive |
| `gateway_config_live_check.py` | Runs `gateway_config` on the newest support file (`--refresh` builds a new one, about 90 s) |
| `write_gate_live_check.py` | Proves the write gates refuse what they should, without applying anything |

**Live write checks**, in `scripts/live/` (`*_live_check.py` for app blocks, client groups, clients, devices, DoH, Dynamic DNS, firewall policies, network lists, networks, port forwards, QoS rules, static DNS, switch ports, traffic objects, the WAN and Wi-Fi). Each proves one write tool end to end, mostly on throwaway objects prefixed `zz-` that it removes afterwards; the docstring at the top says exactly what it touches. Run without `--run` first to see the plan:

```powershell
uv run scripts/live/port_forward_live_check.py          # prints the plan, touches nothing
uv run scripts/live/port_forward_live_check.py --run    # performs it
```

`gap_closure_live_check.py` covers a batch of smaller settings the same way.

**Writes and recovery**, in `scripts/writes/`:

| Script | What it does |
| --- | --- |
| `live_writes.py` | Creates one console backup and one support file and downloads both. Needs writes on and Control Plane = Admin |
| `doh_restore.py` | Emergency: puts DNS over HTTPS back to the values before the last journalled change, if the automatic restore did not |
| `remove_static_dns_record.py` | Deletes one static DNS record by `_id` and name, through the normal preview and confirm |
| `partial_write_test.py` | Finds out how the console treats an update that leaves fields out |

**Capture helpers**, in `scripts/har/` (no console): `har_extract.py` pulls the API calls out of a browser HAR capture so a new feature can be added to the spec (`uv run --with ijson scripts/har/har_extract.py capture.har out.json`). The other `har_*.py` files are narrower one-off views used while capturing specific features. How captures become tools: [adding an entity](docs/adding-an-entity.md).

On Windows, set `$env:PYTHONIOENCODING = "utf-8"` first if names on your console contain non-ASCII characters.

## Development

```powershell
uv run --no-sync pytest -q                                   # about 800 tests against a fake console (around 12 minutes)
uvx ruff check; uvx ruff format --check                      # Python lint and format
uvx mypy@2.3.1 --ignore-missing-imports --explicit-package-bases src scripts tests tools mcpb   # types, as CI runs it
npx @redocly/cli lint src/unifi_console_mcp/openapi.yaml     # spec lint: keep at 0 errors, 0 warnings
npx @redocly/cli recheck README.md                           # Markdown lint for the files you changed
```

The test suite checks every request a tool sends against that operation's schema in the spec, so a tool cannot send something the spec does not describe. If that check fails, fix the spec or the tool, not the check.

To try the tools by hand in a browser, start the MCP Inspector:

```powershell
npx @modelcontextprotocol/inspector uv run --no-sync unifi-console-mcp
```

**The spec is the source of truth.** `src/unifi_console_mcp/openapi.yaml` defines every operation the server can call; nothing is generated from it. `registry.py` decides which operations are reads, safe writes or blocked, by operationId, so keep operationIds stable. Contribution rules: [CONTRIBUTING.md](CONTRIBUTING.md).

## Documentation

| Page | Read it when |
| --- | --- |
| [Getting started](docs/getting-started.md) | Setting up for the first time: account, permissions, certificate, read-only mode |
| [Write safety](docs/write-safety.md) | You want to know what protects your network when writes are on |
| [Write tools](docs/write-tools.md) | You want to know what each typed tool can and cannot change |
| [Verified behaviours](docs/verified-behaviours.md) | Something behaves oddly; console quirks found by live testing, and what is still unverified |
| [Adding an entity](docs/adding-an-entity.md) | Extending the server to another console feature |
| [MCP Bundle](mcpb/README.md) | Building, installing and debugging the Claude Desktop extension |
| [API reference](https://jaseonline.github.io/unifi-console-mcp/api/) | Browsing every operation in the spec |
| [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) | Releases, contribution rules, reporting a vulnerability |

`evals/unifi_console_eval.xml` holds ten read-only questions with answers checked against a live console, for testing how well a model uses the tools.

## Licence

[MIT](LICENSE)
