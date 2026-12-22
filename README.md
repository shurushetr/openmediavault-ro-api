# `openmediavault-ro-api` — Read-Only API & MCP Server for OpenMediaVault 7 & 8

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![CI Lint & Security Tests](https://github.com/shurushetr/openmediavault-ro-api/actions/workflows/ci.yml/badge.svg)](https://github.com/shurushetr/openmediavault-ro-api/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/shurushetr/openmediavault-ro-api)](https://github.com/shurushetr/openmediavault-ro-api/releases/latest)
[![OpenMediaVault](https://img.shields.io/badge/OpenMediaVault-7%20(Sandworm)%20%7C%208%20(Synchrony)-5aa3e8)](https://www.openmediavault.org/)
[![MCP Compatible](https://img.shields.io/badge/MCP%202025--03--26-13%20Tools%20%2B%208%20Resources-10a37f)](https://modelcontextprotocol.io/)

Give AI coding assistants (**Claude Desktop, Claude Code, Cursor, Google Antigravity, VS Code Copilot, Windsurf, Cline**), dashboards, and infrastructure auditors **safe, strictly read-only visibility** into your OpenMediaVault NAS—**without** giving them your `admin` password, SSH root access, or permission to modify anything.

> [!NOTE]
> **Compatibility & Upgrade Support:** `v1.1.1-1` supports both **OpenMediaVault 7 (`sandworm` / Debian 12 `bookworm` / PHP 8.2)** and **OpenMediaVault 8 (`synchrony` / Debian 13 `trixie` / PHP 8.4)**. `/ro-api.php` is served natively by OMV's own PHP-FPM location block, eliminating HTTP `502` socket mismatches across OMV 7 -> 8 in-place upgrades.

---

## Why Use `openmediavault-ro-api`?

By default, OpenMediaVault's web RPC gateway (`/rpc.php` -> `OMV\Rpc\Proxy\Json::handle()`) enforces an administrator browser session (`OMV\Session::validateAuthentication()`, `OMV_ROLE_ADMINISTRATOR`) for every RPC service except `Session::login`. Giving an AI agent or dashboard your `admin` credentials grants full permission to format disks, delete shared folders, or change passwords.

`openmediavault-ro-api` installs as a native `.deb` plugin inside OpenMediaVault 7 (`sandworm`) / 8 (`synchrony`) and provides a **dedicated, session-free, server-enforced Read-Only endpoint (`/ro-api.php` -> `RoApi::query`)**:

- **Strictly Read-Only by Design:** Exposes zero `set`, `delete`, `applyChanges`, or shell-execution methods to token clients. Even its dynamic plugin inspector (`omv_inspect_rpc`) enforces a server-side allowlist that permits only read-only getters (`get*`, `enumerate*`, `list*`, `is*`, `has*`, `status*`).
- **Hardened HTTP Endpoint (OMV 8.9.4+ Parity):** Requires `Content-Type: application/json` on `POST` (returning HTTP `415` otherwise to block cross-site form/plain-text CSRF), rejects `?token=` URL query parameters (`400`) to prevent NGINX access-log leakage, enforces header-first token auth (`Authorization: Bearer` / `X-OMV-RO-Token`), caps `POST` bodies at 64 KiB, and emits `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`.
- **Automatic Password & Secret Redaction:** Every response is scrubbed inside `omv-engined` *before* it leaves your NAS—including key/value pair records from `EnvVars` and `BorgBackup`. Local user/group audits (`section=users`) use an explicit field allowlist that strips passwords, shadow hashes, aging metadata, emails, and raw SSH public keys.
- **Full OMV 7 & OMV 8 `omv-extras` Support:** Audits both core OpenMediaVault services and plugins across OMV 7 and OMV 8 (**WriteCache**, **EnvVars**, **CollectdDisk / Disk Stats**, Docker Compose, MergerFS, SnapRAID, ZFS, KVM/Libvirt, WireGuard, BorgBackup, RemoteMount, LUKS, MD RAID, iSCSI, CPU Temp, Flashmemory, MinIO, and more).
- **MCP `2025-03-26` Native:** Negotiates `2025-03-26` / `2024-11-05`, annotates all 13 tools with `readOnlyHint: true`, exposes 8 `omv://` JSON resources (`resources/list` + `resources/read`), and ships an inline `_agent_feedback` block plus HTTP `502` PHP-FPM socket mismatch guidance.
- **Native OMV Workbench & Service Integration:** Integrates with **`Services` -> `Read-Only API`**, **`Diagnostics` -> `Services` -> `Overview`** (`Engined\Module\RoApi`), and **`Diagnostics` -> `System Logs` -> `Logs` -> `Read-Only API`**.
- **Safe Uninstall Guarantee:** Removing or purging the plugin **never** deletes your saved settings in `/etc/openmediavault/config.xml`.

<!-- SCREENSHOT 1 PLACEHOLDER -->
<!--
![OpenMediaVault Read-Only API Settings](docs/images/01-omv-ro-api-settings-overview.png)
-->

---

## Quick Start (3 Minutes)

> [!IMPORTANT]
> **Upgrading from `1.0.x` (and OMV 7 -> 8):** Run `apt-get update && apt-get upgrade` (or update in `System -> Update Management`); `postinst` automatically removes the legacy `php8.2-fpm` NGINX override and reloads NGINX while preserving `/etc/openmediavault/config.xml`. Three `v1.1.0` security defaults apply to custom callers: `?token=` query strings are rejected (`400`, use `Authorization: Bearer` or `X-OMV-RO-Token`), `POST` requires `Content-Type: application/json` (`415`), and `omv-ro-mcp.py` defaults to `OMV_VERIFY_SSL=true` on `https://` hosts (configure `SSL_CERT_FILE` or `OMV_VERIFY_SSL=false` for self-signed LAN certificates).

### Step 1: Install the Plugin in OpenMediaVault 7 or 8 (100% Web UI)

1. In the OpenMediaVault Web UI, go to **`System` -> `Plugins`**, search for **`openmediavault-apt`**, install it if not already installed, and apply the yellow configuration banner.
2. Go to **`System` -> `Update Management` -> `Settings` -> `Other Software`** and click **`Create`** (`+`):
   - **Enabled:** Checked
   - **Types:** `deb`
   - **URIs:** `https://raw.githubusercontent.com/shurushetr/openmediavault-ro-api/main/repo`
   - **Suites:** `synchrony` *(for OMV 8 / Debian 13 `trixie`)* or `sandworm` *(for OMV 7 / Debian 12 `bookworm`)* — `trixie`, `bookworm`, and `stable` suites are also published.
   - **Components:** `main`
   - **GPG Key:** Paste the armored public key below (also in [`repo/openmediavault-ro-api.asc`](repo/openmediavault-ro-api.asc)):
     ```text
     -----BEGIN PGP PUBLIC KEY BLOCK-----
     .
     mQGNBGriB+gBDADfqpceOsbvpiLtz3bKevGsEogPcxqlWbcgMcc+1TDwcbszVMvw
     yrHV/jGHHySg9l6tSXyWXjTmafFBNVNWV5rdl01fe1Mh7aqnNDIUVdUdsPJ/Hz+r
     XpmZyYLffNzuHRXSb/sX9fpKq09JmGVR4WCwAeVh37XmBHr52KMUHC8RcD7pyJ6m
     0eGB3jrD59bB9WKR1tO7YFm1weovCJZ5w1uFlktPJKEPuQOt0OQzaBRXfdMUQ5oR
     oN+ZzlKIu3IjxGe1KfDoa5mH/YUy4ZLYZN6GSb0s/h/FAWcjxGKqYnW2FK61A86j
     guLa3BE/c3Jp3BLlDPbxTPIibc8CWkVnN4butH/B4PpcExrs34VJBHY70P2ONB+5
     zvLf0Mqb77RKQhC5OxkiDo3kEow9f7mbkSarNQ1PzyhrKPqcdUbaJBpIdgfbj1Bx
     xSErt7If/H0WxWN9yZ/zBPCunN7GSyn9NwuVow95kzAW65k48XPLZwAqa6lwS2tQ
     U0SlxyQHVSMTqgEAEQEAAbRKb3Blbm1lZGlhdmF1bHQtcm8tYXBpIEFyY2hpdmUg
     QXV0b21hdGljIFNpZ25pbmcgS2V5IDxzaHVydXNoZXRyQGdtYWlsLmNvbT6JAc8E
     EwEKADkWIQSftxLpC+uLfVr21YgWTCYuvkdKHQUCauIH6AMbLwQFCwkIBwIGFQoJ
     CAsCBBYCAwECHgECF4AACgkQFkwmLr5HSh3I1AwAiNlXLe3J97XolLTsPEUWVsYG
     S0qvfKqatnzBZnleM/b4nAq1JH4AOMoMj9y1j6XYD2a9wRPKUhPcNZZcv0iUDCZs
     wq8Wm5pDlQttNtU3hzetvos35r4DftNQ6GvNQMM4RSOKm1KohdDcBsSLukLa8d9f
     Q7ICV+dcOrFyymQhY8mOV4RJmXcc/EEQwbB/EjiVNUWkO9QCyEde1fOjiPsnVxlW
     jxvocc7jCaGnu7q2eogZy0P20qICaozHJnicLd9ua/IN98K8nzUi6sbC01Mm85YB
     xyW2YX5mqPSkcwDhvlDgFPQe7HGA5sHevcRH9GecvhGNJp1opIHr8EfQoPDsThxs
     /ZPcuwmPCL1QT9fKK7WG7PPjSjXdwaniCEA1YL8G2pq6613lMg4B0/MyTIIJJ/Xa
     Z5BEFXGh0oT5bdti0S5DRcV0jl/6lYM4mS4PUwLMlWAw4Sam9zzAxpW1I9NHuNWV
     yD1l1dKHjouqna8Z517V5WLO2pcqZp0+aq1XgAH1
     =F5zG
     -----END PGP PUBLIC KEY BLOCK-----
     ```
3. Click **Save** and apply the yellow configuration banner.
4. Go to **`System` -> `Plugins`**, click **`Check for new plugins`** (`🔍`), search for **`openmediavault-ro-api`**, select it, and click **`Install`** (`⬇`).

<!-- SCREENSHOT 2 PLACEHOLDER -->
<!--
![Installing openmediavault-ro-api in System -> Plugins](docs/images/02-omv-plugin-install.png)
-->

---

### Step 2: Copy Your Auto-Generated Read-Only Token

1. In the OpenMediaVault Web UI, go to **`Services` -> `Read-Only API`**.
2. Ensure **`Enabled`** is checked.
3. Under **`Read-Only API token`**, click the **eye icon** to reveal your auto-generated 64-character token and copy it.
   - *Tip:* To generate a brand-new token at any time, check **"Generate new random 256-bit token on save"** and click **Save**.
4. Check **`Allowed client IPs / subnets`** (defaults to standard loopback and private LAN ranges: `127.0.0.1, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16`).

<!-- SCREENSHOT 3 PLACEHOLDER -->
<!--
![Copying the Read-Only API Token and Scope Checkboxes](docs/images/03-omv-token-and-scopes.png)
-->

---

### Step 3: Download the Companion MCP Script (Linux & Windows)

The companion MCP server ([**`mcp/omv-ro-mcp.py`**](mcp/omv-ro-mcp.py)) runs on your workstation (Linux, Windows, or macOS) and requires only **Python 3.8+** standard library—**zero `pip install` dependencies**.

#### Linux (Bash / Zsh)
```bash
mkdir -p ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/shurushetr/openmediavault-ro-api/main/mcp/omv-ro-mcp.py -o ~/.local/bin/omv-ro-mcp.py
chmod +x ~/.local/bin/omv-ro-mcp.py
```

#### Windows (PowerShell)
```powershell
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.local\bin" | Out-Null
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/shurushetr/openmediavault-ro-api/main/mcp/omv-ro-mcp.py" -OutFile "$env:USERPROFILE\.local\bin\omv-ro-mcp.py"
```

#### Quick Connectivity Smoke Test (Optional)
Verify your NAS endpoint, token, and enabled scopes directly from the terminal before restarting your AI client (run `omv-ro-mcp.py --help` for all options):

```bash
OMV_HOST="http://192.168.1.50" OMV_RO_API_TOKEN="YOUR_64_CHAR_TOKEN" \
  python3 ~/.local/bin/omv-ro-mcp.py --test diagnostics
```

---

### Step 4: Configure Your AI Assistant (Linux & Windows Guides)

Choose your AI client below and replace:
- `http://192.168.1.50` with your OpenMediaVault IP or URL
- `YOUR_64_CHAR_TOKEN` with the Read-Only API token from Step 2
- `yourname` with your Linux or Windows username

<details open>
<summary><b>1. Claude Desktop (Linux & Windows)</b></summary>

**Config File Location:**
- **Linux:** `~/.config/Claude/claude_desktop_config.json`
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json` (press `Win + R`, paste `%APPDATA%\Claude`, and press Enter)

**Linux Configuration:**
```json
{
  "mcpServers": {
    "omv-ro": {
      "command": "python3",
      "args": ["/home/yourname/.local/bin/omv-ro-mcp.py"],
      "env": {
        "OMV_HOST": "http://192.168.1.50",
        "OMV_RO_API_TOKEN": "YOUR_64_CHAR_TOKEN"
      }
    }
  }
}
```

**Windows Configuration:**
```json
{
  "mcpServers": {
    "omv-ro": {
      "command": "python",
      "args": ["C:\\Users\\yourname\\.local\\bin\\omv-ro-mcp.py"],
      "env": {
        "OMV_HOST": "http://192.168.1.50",
        "OMV_RO_API_TOKEN": "YOUR_64_CHAR_TOKEN"
      }
    }
  }
}
```
Restart Claude Desktop. You will see the 13 annotated `omv_*` tools and 8 `omv://` resources.
</details>

<details>
<summary><b>2. Claude Code CLI (Linux & Windows)</b></summary>

**Linux (Bash):**
```bash
claude mcp add omv-ro \
  -e OMV_HOST="http://192.168.1.50" \
  -e OMV_RO_API_TOKEN="YOUR_64_CHAR_TOKEN" \
  -- python3 "$HOME/.local/bin/omv-ro-mcp.py"
```

**Windows (PowerShell):**
```powershell
claude mcp add omv-ro `
  -e OMV_HOST="http://192.168.1.50" `
  -e OMV_RO_API_TOKEN="YOUR_64_CHAR_TOKEN" `
  -- python "$env:USERPROFILE\.local\bin\omv-ro-mcp.py"
```
Verify with `claude mcp list`.
</details>

<details>
<summary><b>3. Cursor IDE (Linux & Windows)</b></summary>

Open **Cursor Settings** -> **MCP** -> **Add new global MCP server**, or edit:
- **Linux:** `~/.cursor/mcp.json`
- **Windows:** `%USERPROFILE%\.cursor\mcp.json`

**Linux Configuration:**
```json
{
  "mcpServers": {
    "omv-ro": {
      "command": "python3",
      "args": ["/home/yourname/.local/bin/omv-ro-mcp.py"],
      "env": {
        "OMV_HOST": "http://192.168.1.50",
        "OMV_RO_API_TOKEN": "YOUR_64_CHAR_TOKEN"
      }
    }
  }
}
```

**Windows Configuration:**
```json
{
  "mcpServers": {
    "omv-ro": {
      "command": "python",
      "args": ["C:\\Users\\yourname\\.local\\bin\\omv-ro-mcp.py"],
      "env": {
        "OMV_HOST": "http://192.168.1.50",
        "OMV_RO_API_TOKEN": "YOUR_64_CHAR_TOKEN"
      }
    }
  }
}
```
</details>

<details>
<summary><b>4. Google Antigravity (AGY) & Gemini CLI (Linux & Windows)</b></summary>

**Config File Location:**
- **Linux:** `~/.gemini/config/mcp_config.json` (Antigravity) or `~/.gemini/settings.json` (Gemini CLI)
- **Windows:** `%USERPROFILE%\.gemini\config\mcp_config.json` (Antigravity) or `%USERPROFILE%\.gemini\settings.json` (Gemini CLI)

**Linux Configuration:**
```json
{
  "mcpServers": {
    "omv-ro": {
      "command": "python3",
      "args": ["/home/yourname/.local/bin/omv-ro-mcp.py"],
      "env": {
        "OMV_HOST": "http://192.168.1.50",
        "OMV_RO_API_TOKEN": "YOUR_64_CHAR_TOKEN"
      }
    }
  }
}
```

**Windows Configuration:**
```json
{
  "mcpServers": {
    "omv-ro": {
      "command": "python",
      "args": ["C:\\Users\\yourname\\.local\\bin\\omv-ro-mcp.py"],
      "env": {
        "OMV_HOST": "http://192.168.1.50",
        "OMV_RO_API_TOKEN": "YOUR_64_CHAR_TOKEN"
      }
    }
  }
}
```
</details>

<details>
<summary><b>5. VS Code — GitHub Copilot Agent Mode / Cline / Roo Code (Linux & Windows)</b></summary>

For **VS Code Copilot Agent Mode**, add to `.vscode/mcp.json` (or your User `settings.json` under `"mcp": { "servers": { ... } }`):

**Linux Configuration:**
```json
{
  "servers": {
    "omv-ro": {
      "type": "stdio",
      "command": "python3",
      "args": ["/home/yourname/.local/bin/omv-ro-mcp.py"],
      "env": {
        "OMV_HOST": "http://192.168.1.50",
        "OMV_RO_API_TOKEN": "YOUR_64_CHAR_TOKEN"
      }
    }
  }
}
```

**Windows Configuration:**
```json
{
  "servers": {
    "omv-ro": {
      "type": "stdio",
      "command": "python",
      "args": ["C:\\Users\\yourname\\.local\\bin\\omv-ro-mcp.py"],
      "env": {
        "OMV_HOST": "http://192.168.1.50",
        "OMV_RO_API_TOKEN": "YOUR_64_CHAR_TOKEN"
      }
    }
  }
}
```

For **Cline / Roo Code**, open **MCP Servers** -> **Configure MCP Servers** (`cline_mcp_settings.json`) and use the same `mcpServers` block as Claude Desktop above.
</details>

<details>
<summary><b>6. Windsurf IDE (Linux & Windows)</b></summary>

**Config File Location:**
- **Linux:** `~/.codeium/windsurf/mcp_config.json`
- **Windows:** `%USERPROFILE%\.codeium\windsurf\mcp_config.json`

Use the same `mcpServers` JSON block shown in the Claude Desktop / Cursor section above (`"command": "python3"` on Linux, `"command": "python"` on Windows).
</details>

<details>
<summary><b>Security Tip: Keep Your Token Out of <code>mcp_config.json</code> (Local Token File on Linux & Windows)</b></summary>

If you don't want your token stored in plaintext inside your IDE's MCP config file, store it in a user-restricted token file and pass `OMV_RO_API_TOKEN_FILE`:

**Linux:**
```bash
mkdir -p ~/.config/omv-ro
printf "%s" "YOUR_64_CHAR_TOKEN" > ~/.config/omv-ro/token
chmod 600 ~/.config/omv-ro/token
```

**Windows (PowerShell):**
```powershell
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.config\omv-ro" | Out-Null
Set-Content -NoNewline -Path "$env:USERPROFILE\.config\omv-ro\token" -Value "YOUR_64_CHAR_TOKEN"
icacls "$env:USERPROFILE\.config\omv-ro\token" /inheritance:r /grant:r "$($env:USERNAME):R"
```

Then reference `OMV_RO_API_TOKEN_FILE` in your MCP config (works on both Linux and Windows). If `OMV_HOST` uses `https://` with a self-signed LAN certificate, configure `SSL_CERT_FILE` or explicitly set `"OMV_VERIFY_SSL": "false"` (TLS verification defaults to `"true"`):

```json
"env": {
  "OMV_HOST": "http://192.168.1.50",
  "OMV_RO_API_TOKEN_FILE": "~/.config/omv-ro/token"
}
```
</details>

---

## Available MCP Tools (13 Read-Only Tools) & MCP Resources

All 13 tools are annotated with MCP `2025-03-26` read-only hints (`{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}`) so compatible MCP clients can safely auto-approve read-only queries.

| MCP Tool | API Section | What It Audits |
| :--- | :--- | :--- |
| **`omv_get_overview`** | `overview` | Hostname, OMV/kernel version, CPU/RAM/load, uptime, NTP settings, pending config changes (`isDirty`), service states, WebGUI & SSH settings. |
| **`omv_get_disks_and_smart`** | `disks` | Physical block devices (`DiskMgmt`), temperatures, S.M.A.R.T. health assessments, attributes, and self-test logs (optional `devicefile` filter). |
| **`omv_get_storage_and_filesystems`** | `storage` | Filesystems, mount points (`/etc/fstab`), disk usage/capacity, Linux MD RAID (`MdMgmt` + `/proc/mdstat`), and ZFS pool status (`zpool status`). |
| **`omv_get_shares_and_exports`** | `shares` | Shared folders, filesystem snapshots, SMB/CIFS shares, and NFS exports (with passwords redacted). |
| **`omv_get_users_and_groups`** | `users` | Redacted local users (`UserMgmt.getUserList`) and groups (`UserMgmt.getGroupList`) for SMB/NFS UID/GID ownership audits. Passwords, shadow hashes, aging metadata, emails, and raw SSH public keys are stripped server-side. |
| **`omv_get_ups_and_power`** | `ups` | NUT / UPS configuration, live `upsc` telemetry, redacted `/etc/nut/*.conf` files, standby/power schedules, and cron jobs. |
| **`omv_get_network_and_services`** | `network` | Network interfaces, DNS/gateway, proxy settings, TLS & SSH certificate metadata, and service status. |
| **`omv_get_apt_and_plugins`** | `apt` | Installed `openmediavault-*` plugins, APT repository settings, and pending package upgrades. |
| **`omv_get_omv_extras`** | `omv_extras` | Auto-detects and audits installed **`omv-extras`** & official OMV 7/8 plugins: **WriteCache** (`openmediavault-writecache`), **EnvVars** (`openmediavault-envvars`, with secret env values redacted), **CollectdDisk** (`openmediavault-diskstats`), **Compose/Docker**, **MergerFS**, **SnapRAID**, **ZFS**, **KVM/Libvirt**, **WireGuard**, **BorgBackup**, **RemoteMount**, **LUKS**, **MD RAID (`MdMgmt`)**, **MinIO**, **APT Sources (`AptMgmt`)**, **iSCSI/TGT**, **CpuTemp**, **Autoshutdown**, **Flashmemory**, **Rsnapshot**, **UsbBackup**, **Symlinks**, **ResetPerms**, **Scripts**, **ClamAV**, **Bcache**, **Podman**, **FTP/SFTP**, and **MiniDLNA**. |
| **`omv_inspect_rpc`** | `rpc_inspect` | **Dynamic Read-Only Plugin Inspector:** Call with empty arguments to discover *all* registered RPC services in `omv-engined` and their read-only methods, or pass `rpc_service` + `rpc_method` to query any newly installed plugin while the server blocks all mutating/exec methods. |
| **`omv_get_redacted_config_xml`** | `config_xml` | Complete `/etc/openmediavault/config.xml` tree parsed as JSON with server-side recursive secret redaction. |
| **`omv_get_logs`** | `logs` | Reads up to 500 redacted log lines from `roapi`, `syslog`, `daemon`, `messages`, `auth`, `smartd`, `smb`, `rsync`, `writecache`, `nut`, `engined`, `nginx`, or `nfs`. |
| **`omv_get_diagnostics`** | `diagnostics` | **Agent Self-Diagnostic & Feedback Tool:** Returns plugin version/config state, enabled vs. disabled scopes, Infisical sync health, live latency probes across 10 core OMV RPC services, and recent Read-Only API log entries. |

### Available MCP Resources (`resources/list` + `resources/read`)

| Resource URI | MIME Type | Backing Section |
| :--- | :--- | :--- |
| `omv://overview` | `application/json` | `overview` |
| `omv://storage/disks` | `application/json` | `disks` |
| `omv://storage/filesystems` | `application/json` | `storage` |
| `omv://shares` | `application/json` | `shares` |
| `omv://users` | `application/json` | `users` |
| `omv://ups` | `application/json` | `ups` |
| `omv://network` | `application/json` | `network` |
| `omv://diagnostics` | `application/json` | `diagnostics` |

---

## Agentic Feedback Loop & Native OMV Log Viewer

### 1. Inline `_agent_feedback` on Every Response
Every API call includes an `_agent_feedback` block so AI agents immediately see execution timing, enabled scopes, and whether any sub-RPC degraded:

```json
"_agent_feedback": {
  "plugin_version": "1.1.1-1",
  "section": "omv_extras",
  "client_ip": "192.168.1.100",
  "timestamp": "2026-12-20T12:00:00-05:00",
  "duration_ms": 22.4,
  "partial_errors_count": 0,
  "partial_errors": [],
  "enabled_scopes": [
    "overview", "disks", "storage", "shares", "users", "ups", "network",
    "apt", "omv_extras", "rpc_inspect", "config_xml", "logs", "diagnostics"
  ],
  "disabled_scopes": [],
  "troubleshooting_hint": "All sub-RPC calls succeeded."
}
```

### 2. Native OMV Web UI Log Viewer (`Diagnostics` -> `System Logs` -> `Logs`)
You can inspect all Read-Only API activity directly inside the OpenMediaVault Web UI under **`Diagnostics` -> `System Logs` -> `Logs` -> `Read-Only API`** (backed by `/var/log/openmediavault-ro-api.log` with automatic 1 MiB rotation).

<!-- SCREENSHOT 4 PLACEHOLDER -->
<!--
![OpenMediaVault Diagnostics -> System Logs -> Read-Only API](docs/images/04-omv-diagnostics-system-logs-roapi.png)
-->

---

## Workbench UI Reference (`Services` -> `Read-Only API`)

### Section 1: General & Access Control
| UI Field | XML Key | Default | Description |
| :--- | :--- | :--- | :--- |
| **Enabled** | `enable` | `true` | Master switch for `/ro-api.php` (`RoApi::query`). |
| **Read-Only API token** | `apitoken` | Auto-generated 256-bit hex | Bearer token required to query the API. |
| **Generate new random 256-bit token on save** | `regeneratetoken` | `false` | Generates a fresh 64-character CSPRNG hex token when saving and resets the checkbox to `false`. |
| **Allowed client IPs / subnets** | `allowedips` | `127.0.0.1, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16` | Comma-separated IPv4/IPv6 addresses or CIDR blocks allowed to query the API (`*` allows any IP with a valid token). |
| **Invalid token delay (ms)** | `faildelayms` | `200` (`0`–`5000`) | Brute-force rate-limit delay when an invalid token or unauthorized IP is rejected. |
| **Syslog audit logging** | `auditlog` | `errors_only` | `errors_only` (unauthorized/rejected requests), `all` (every query + rejections), or `off`. |
| **Comment** | `comment` | *(empty)* | Optional note (e.g., which dashboard or MCP agent uses this token). |

### Section 2: Allowed Read-Only Data Scopes & Redaction
Granularly enable or disable any of the 13 read-only scopes (`allow_overview`, `allow_disks`, `allow_storage`, `allow_shares`, `allow_users`, `allow_ups`, `allow_network`, `allow_apt`, `allow_omv_extras`, `allow_rpc_inspect`, `allow_configxml`, `allow_logs`, `allow_diagnostics`) or add custom comma-separated key substrings to **`Redacted key patterns`** (`redactpatterns`).

### Section 3: Optional Infisical Universal Auth Token Sync
For homelabs and teams using [**Infisical**](https://infisical.com) (Cloud or self-hosted), check **"Pull token from Infisical"** (`infisicalenable`) to have OpenMediaVault automatically fetch and cache (`/run/openmediavault-ro-api.cache`, `0600`) the expected token using a read-only Machine Identity (`infisicalurl`, `infisicalprojectid`, `infisicalenv`, `infisicalpath`, `infisicalsecretkey`, `infisicalclientid`, `infisicalclientsecret`, `infisicalcachettl`, `infisicalverifyssl`, `infisicalfallback`).

<!-- SCREENSHOT 5 PLACEHOLDER -->
<!--
![Optional Infisical Universal Auth Settings in OMV](docs/images/05-omv-infisical-sync-settings.png)
-->

On the MCP client side, if you use the Infisical CLI, you can omit `OMV_RO_API_TOKEN` from your MCP config and pass `INFISICAL_PROJECT_ID` instead:

```json
"env": {
  "INFISICAL_PROJECT_ID": "your-infisical-project-uuid",
  "INFISICAL_ENV": "prod",
  "INFISICAL_PATH": "/omv"
}
```

---

## Direct HTTP API Usage (Without MCP)

You can also query `/ro-api.php` directly from any script, monitoring tool, or dashboard via HTTP `POST` (requiring `Content-Type: application/json`) or `GET` using `Authorization: Bearer` or `X-OMV-RO-Token` headers. Passing `?token=` in URL query parameters is rejected with HTTP `400` to prevent access-log token leakage.

#### Linux (`curl` — POST JSON-RPC or GET with Bearer Header)
```bash
# Option 1: Simple GET with Authorization: Bearer header
curl -sS "http://192.168.1.50/ro-api.php?section=overview" \
  -H "Authorization: Bearer YOUR_64_CHAR_TOKEN" | jq .

# Option 2: JSON-RPC POST body
curl -sS -X POST "http://192.168.1.50/ro-api.php" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_64_CHAR_TOKEN" \
  -d '{
    "service": "RoApi",
    "method": "query",
    "params": {
      "section": "overview"
    }
  }' | jq .
```

#### Windows (`PowerShell`)
```powershell
$headers = @{
  Authorization = "Bearer YOUR_64_CHAR_TOKEN"
}
Invoke-RestMethod -Method Get -Uri "http://192.168.1.50/ro-api.php?section=overview" -Headers $headers | ConvertTo-Json -Depth 6
```

---

## Repository Structure (Canonical OpenMediaVault 7 / 8 Plugin Layout)

```text
openmediavault-ro-api/
├── debian/                                                       # Debian packaging (debhelper / dpkg-buildpackage)
│   ├── changelog
│   ├── control                                                   # Section: utils, XB-Plugin-Section: utilities
│   ├── copyright
│   ├── install                                                   # Maps srv/, usr/, var/ into package root
│   ├── openmediavault-ro-api.postinst                            # Runs omv-confdbadm create & cleans legacy nginx override
│   ├── openmediavault-ro-api.postrm                              # Non-destructive removal (preserves config.xml)
│   ├── openmediavault-ro-api.triggers                            # activate-noawait update-workbench / restart-engined
│   └── rules
├── srv/salt/omv/deploy/roapi/
│   ├── init.sls                                                  # SaltStack entry point required by OMV 8 omv.deploy
│   └── default.sls                                               # SaltStack deployment state (omv-salt deploy run roapi)
├── usr/share/openmediavault/
│   ├── confdb/create.d/conf.service.roapi.sh                     # Seeds /config/services/roapi in config.xml
│   ├── datamodels/
│   │   ├── conf.service.roapi.json                               # Config database JSON schema
│   │   └── rpc.roapi.json                                        # RPC parameter validation schemas
│   ├── engined/
│   │   ├── inc/90roapi-logfile.inc                               # LogFileSpec registration for System Logs UI
│   │   ├── module/roapi.inc                                      # Engined\Module\RoApi (IServiceStatus)
│   │   └── rpc/roapi.inc                                         # OMVRpcServiceRoApi (get, set, query)
│   └── workbench/
│       ├── component.d/omv-services-roapi-form-page.yaml         # Services -> Read-Only API form
│       ├── log.d/roapi.yaml                                      # Diagnostics -> System Logs -> Read-Only API
│       ├── navigation.d/services.roapi.yaml                      # Workbench sidebar navigation item
│       └── route.d/services.roapi.yaml                           # Angular Workbench route definition
├── var/www/openmediavault/ro-api.php                             # Session-free token-authenticated HTTP entry point
├── mcp/omv-ro-mcp.py                                             # Zero-dependency Python MCP 2025-03-26 server
├── tests/
│   ├── test_omv_ro_mcp.py                                        # Pure stdlib Python unit tests for MCP server
│   └── test_roapi_security.php                                   # PHP 8.2/8.4 negative AuthZ & redaction test suite
├── scripts/build-apt-repo.sh                                     # Builds GPG-signed Debian APT repository (DEB822)
└── build-deb.sh                                                  # Standalone .deb builder
```

---

## Building & Testing from Source

On Debian / Ubuntu (or WSL2 on Windows):

```bash
# Run MCP Python tests (stdlib only)
python3 -m unittest discover -s tests -v

# Run PHP negative AuthZ & redaction tests (PHP 8.2 or 8.4)
php -d error_reporting=E_ALL -d display_errors=1 tests/test_roapi_security.php

# Build .deb package
./build-deb.sh
# Output: dist/openmediavault-ro-api_1.1.1-1_all.deb

# Build signed Debian APT repository (dists/sandworm, bookworm, synchrony, trixie, stable)
./scripts/build-apt-repo.sh dist/openmediavault-ro-api_1.1.1-1_all.deb dist/apt-repo
```

Or using standard Debian build tools:

```bash
dpkg-buildpackage -us -uc -b
```

---

## License

Released under the [GNU General Public License v3.0 or later (GPL-3.0+)](LICENSE), matching upstream OpenMediaVault.
