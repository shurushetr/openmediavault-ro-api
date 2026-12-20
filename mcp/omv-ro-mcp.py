#!/usr/bin/env python3
"""
OpenMediaVault Read-Only MCP Server (omv-ro-mcp)
================================================
Companion Model Context Protocol (MCP 2025-03-26 / 2024-11-05) server for
`openmediavault-ro-api`. Exposes 13 strictly read-only tools with MCP tool
annotations, 8 `omv://` JSON resources, and structured agentic diagnostics
without requiring OMV administrator credentials, SSH access, or third-party
Python packages (pure Python 3.8+ standard library).

Configuration (Environment Variables — No Infisical Required):
  - OMV_HOST               : Base URL or IP of the OpenMediaVault server (e.g., "http://192.168.1.50")
  - OMV_RO_API_TOKEN       : 64-character hex Read-Only API token configured in OMV
  - OMV_RO_API_TOKEN_FILE  : Optional path to a chmod 0600 file containing the token (alternative
                             to putting OMV_RO_API_TOKEN directly in mcp_config.json)
  - OMV_VERIFY_SSL         : Enforce TLS certificate verification for https:// hosts (default: "true";
                             set to "false" or set SSL_CERT_FILE for self-signed LAN certificates)

Optional Zero-Knowledge Infisical CLI Runtime Injection:
  If `OMV_RO_API_TOKEN` / `OMV_RO_API_TOKEN_FILE` are not set and `INFISICAL_PROJECT_ID`
  is provided, `omv-ro-mcp` automatically invokes `infisical run` in a child
  process so secrets never appear in your MCP client config file.
    - INFISICAL_PROJECT_ID : Infisical Project ID
    - INFISICAL_ENV        : Infisical Environment slug (default: "prod")
    - INFISICAL_PATH       : Infisical secret folder path (default: "/omv")
"""

from __future__ import annotations

import json
import os
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SERVER_NAME = "omv-ro"
SERVER_VERSION = "1.1.0"
LATEST_PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-03-26", "2024-11-05")

MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB ceiling to prevent memory/context flooding
MAX_ERROR_BODY_BYTES = 65536
_TOKEN_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")

READ_ONLY_TOOL_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "omv_get_overview",
        "section": "overview",
        "description": (
            "Read OpenMediaVault system overview, version, hostname, uptime, CPU/memory utilization, "
            "and pending configuration dirty-state (`isDirty`)."
        ),
        "properties": {},
    },
    {
        "name": "omv_get_disks_and_smart",
        "section": "disks",
        "description": (
            "Read physical block devices (`DiskMgmt.enumerateDevices`) and S.M.A.R.T. health/temperature "
            "assessments (`Smart.getList`), plus per-drive S.M.A.R.T. attributes and self-test logs."
        ),
        "properties": {
            "devicefile": {
                "type": "string",
                "description": "Optional specific device path (e.g. '/dev/sda' or '/dev/nvme0n1').",
            }
        },
    },
    {
        "name": "omv_get_storage_and_filesystems",
        "section": "storage",
        "description": (
            "Read all mounted and configured filesystems (`FileSystemMgmt.enumerateFilesystems`), "
            "fstab mount points (`FsTab.enumerateEntries`), `/proc/mdstat`, and ZFS pool status."
        ),
        "properties": {},
    },
    {
        "name": "omv_get_shares_and_exports",
        "section": "shares",
        "description": (
            "Read all OpenMediaVault shared folders (`ShareMgmt.enumerateSharedFolders`), filesystem snapshots, "
            "SMB/CIFS shares, and NFS exports (with passwords automatically redacted)."
        ),
        "properties": {},
    },
    {
        "name": "omv_get_users_and_groups",
        "section": "users",
        "description": (
            "Read redacted OpenMediaVault local user accounts (`UserMgmt.getUserList`) and groups "
            "(`UserMgmt.getGroupList`) for SMB/NFS UID and GID ownership auditing. Passwords, shadow "
            "hashes, shadow aging fields, emails, and raw SSH public keys are stripped server-side."
        ),
        "properties": {},
    },
    {
        "name": "omv_get_ups_and_power",
        "section": "ups",
        "description": (
            "Read OpenMediaVault NUT / UPS configuration (`Nut.get`), live `upsc` telemetry (`Nut.getStats`), "
            "redacted `/etc/nut/*.conf` files, scheduled power-management jobs, and cron jobs."
        ),
        "properties": {},
    },
    {
        "name": "omv_get_network_and_services",
        "section": "network",
        "description": (
            "Read OpenMediaVault network interfaces (`Network.enumerateDevicesList`), general "
            "network settings, proxy settings, TLS/SSH certificate metadata, and service status (`Services.getStatus`)."
        ),
        "properties": {},
    },
    {
        "name": "omv_get_apt_and_plugins",
        "section": "apt",
        "description": (
            "Read installed OpenMediaVault plugins (`Plugin.enumeratePlugins`), APT repository settings, "
            "and pending APT package upgrades (`Apt.enumerateUpgraded`)."
        ),
        "properties": {},
    },
    {
        "name": "omv_get_omv_extras",
        "section": "omv_extras",
        "description": (
            "Auto-detect and audit installed OMV-Extras and official plugins across OMV 7 and OMV 8: live "
            "runtime status and settings for WriteCache, EnvVars, CollectdDisk (Disk Stats), Compose/Docker, "
            "MergerFS, SnapRAID, ZFS, KVM/Libvirt, WireGuard, BorgBackup, RemoteMount, LUKS, MD RAID, "
            "iSCSI/TGT, CpuTemp, Autoshutdown, Flashmemory, MinIO, Rsnapshot, UsbBackup, Symlinks, "
            "ResetPerms, Scripts, ClamAV, Bcache, FTP/SFTP, and redacted /config/services/* XML nodes."
        ),
        "properties": {},
    },
    {
        "name": "omv_inspect_rpc",
        "section": "rpc_inspect",
        "description": (
            "Discover all registered RPC services in omv-engined (including any newly installed OMV-Extras "
            "or third-party plugin) or call any strictly read-only RPC method (get*, enumerate*, list*, is*, "
            "has*, status*) with automatic pagination and server-side secret redaction."
        ),
        "properties": {
            "rpc_service": {
                "type": "string",
                "description": (
                    "Optional OMV RPC service name (e.g. 'WriteCache', 'EnvVars', 'CollectdDisk', 'Compose', "
                    "'Zfs', 'Mergerfs', 'SnapRaid', 'Kvm', 'Wireguard', 'BorgBackup', 'Nut', 'Smart'). Leave "
                    "empty or set to 'discover' to list all registered RPC services and allowed read-only methods."
                ),
            },
            "rpc_method": {
                "type": "string",
                "description": (
                    "Optional read-only method name on `rpc_service` (e.g. 'getContainerList', 'getSettings', "
                    "'getList'). Mutating/exec methods are strictly blocked by the server."
                ),
            },
            "rpc_params": {
                "type": "string",
                "description": (
                    "Optional JSON object string of parameters for `rpc_method` "
                    "(e.g. '{\"start\":0,\"limit\":50}'). Automatically defaults to full pagination "
                    "for *List methods when omitted."
                ),
            },
        },
    },
    {
        "name": "omv_get_redacted_config_xml",
        "section": "config_xml",
        "description": (
            "Read the complete OpenMediaVault `/etc/openmediavault/config.xml` configuration tree "
            "parsed as JSON with all passwords, tokens, private keys, and secrets redacted server-side."
        ),
        "properties": {},
    },
    {
        "name": "omv_get_logs",
        "section": "logs",
        "description": (
            "Read redacted OpenMediaVault system, daemon, S.M.A.R.T., NUT/UPS, SMB, NFS, NGINX, "
            "WriteCache, omv-engined, or Read-Only API plugin logs for agentic troubleshooting."
        ),
        "properties": {
            "logfile": {
                "type": "string",
                "description": (
                    "Log source to query: 'roapi' (default, Read-Only API audit/error log), "
                    "'syslog', 'daemon', 'messages', 'auth', 'smartd', 'smb', 'rsync', 'writecache', "
                    "'nut' (nut-server/nut-monitor/nut-driver journal), 'engined' (openmediavault-engined journal), "
                    "'nginx', or 'nfs'."
                ),
                "default": "roapi",
            },
            "limit": {
                "type": "integer",
                "description": "Maximum number of recent log entries to return (1-500, default 100).",
                "minimum": 1,
                "maximum": 500,
                "default": 100,
            },
        },
    },
    {
        "name": "omv_get_diagnostics",
        "section": "diagnostics",
        "description": (
            "Agent self-diagnostic & feedback tool: returns plugin version/configuration state, "
            "enabled vs. disabled read-only scopes, Infisical Universal Auth sync status & cache health, "
            "live latency/health probes across OMV sub-RPC services, and recent Read-Only API log entries."
        ),
        "properties": {
            "limit": {
                "type": "integer",
                "description": "Number of recent Read-Only API log entries to include (1-500, default 100).",
                "minimum": 1,
                "maximum": 500,
                "default": 100,
            }
        },
    },
]

RESOURCES: list[dict[str, str]] = [
    {
        "uri": "omv://overview",
        "name": "OpenMediaVault System Overview",
        "description": "System version, uptime, CPU/memory metrics, NTP settings, pending dirty state, and services.",
        "mimeType": "application/json",
        "section": "overview",
    },
    {
        "uri": "omv://storage/disks",
        "name": "Physical Disks & S.M.A.R.T. Health",
        "description": "Block device inventory, drive temperatures, S.M.A.R.T. attributes, and self-test logs.",
        "mimeType": "application/json",
        "section": "disks",
    },
    {
        "uri": "omv://storage/filesystems",
        "name": "Filesystems, Mounts, RAID & ZFS",
        "description": "Configured and mounted filesystems, /etc/fstab entries, MD RAID details, and ZFS pools.",
        "mimeType": "application/json",
        "section": "storage",
    },
    {
        "uri": "omv://shares",
        "name": "Shared Folders, SMB & NFS Exports",
        "description": "Shared folders, filesystem snapshots, SMB/CIFS shares, and redacted NFS exports.",
        "mimeType": "application/json",
        "section": "shares",
    },
    {
        "uri": "omv://users",
        "name": "Users & Groups (Redacted)",
        "description": "Redacted local users, UID/GID mappings, and group memberships for share ownership audits.",
        "mimeType": "application/json",
        "section": "users",
    },
    {
        "uri": "omv://ups",
        "name": "UPS / NUT Telemetry & Power",
        "description": "NUT configuration, live upsc telemetry, redacted /etc/nut configs, power schedules, and cron.",
        "mimeType": "application/json",
        "section": "ups",
    },
    {
        "uri": "omv://network",
        "name": "Network Interfaces & Services",
        "description": "Network interfaces, general/proxy settings, TLS/SSH certificate metadata, and service status.",
        "mimeType": "application/json",
        "section": "network",
    },
    {
        "uri": "omv://diagnostics",
        "name": "Read-Only API Diagnostics",
        "description": "Plugin version, scope permissions, Infisical sync health, sub-RPC probes, and recent audit logs.",
        "mimeType": "application/json",
        "section": "diagnostics",
    },
]

SECTION_BY_TOOL: dict[str, str] = {t["name"]: t["section"] for t in TOOLS}
RESOURCE_BY_URI: dict[str, dict[str, str]] = {r["uri"]: r for r in RESOURCES}


def negotiate_protocol_version(requested: Any) -> str:
    """Negotiate MCP protocol version against supported spec revisions."""
    if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS:
        return requested
    return LATEST_PROTOCOL_VERSION


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so Authorization: Bearer tokens are never replayed elsewhere."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect blocked ({msg})", headers, fp)


def normalize_omv_base_url(host: str) -> str:
    """Validate and normalize OMV_HOST to an http(s) base URL without trailing slash."""
    candidate = host.strip()
    if not candidate:
        raise ValueError("OMV_HOST is empty.")
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    parsed = urllib.parse.urlsplit(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("OMV_HOST must be an http:// or https:// URL or hostname/IP.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("OMV_HOST must not contain embedded credentials, query parameters, or fragments.")
    normalized_path = parsed.path.rstrip("/")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, normalized_path, "", ""))


def _open_http_request(req: urllib.request.Request, ctx: ssl.SSLContext, timeout: int = 20) -> Any:
    """Execute an HTTP/HTTPS request with automatic redirects disabled."""
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _NoRedirectHandler(),
    )
    return opener.open(req, timeout=timeout)


def _redact_token_from_text(text: str, token: str) -> str:
    if token and token in text:
        return text.replace(token, "***REDACTED***")
    return text


def fetch_creds_via_infisical() -> dict[str, Any]:
    """
    Retrieve OMV_HOST and OMV_RO_API_TOKEN from:
      1. Environment variables (OMV_HOST + OMV_RO_API_TOKEN)
      2. Token file (OMV_HOST + OMV_RO_API_TOKEN_FILE, e.g. ~/.config/omv-ro/token)
      3. Optional Infisical CLI runtime injection (if INFISICAL_PROJECT_ID is set)
    """
    env_file = os.path.expanduser("~/.config/environment.d/90-infisical.conf")
    if os.path.isfile(env_file):
        try:
            with open(env_file, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.split("=", 1)
                        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
        except OSError as exc:
            sys.stderr.write(f"omv-ro-mcp: warning: unable to read {env_file}: {exc}\n")

    infisical_env = os.environ.get("INFISICAL_ENV", "prod").strip() or "prod"
    infisical_path = os.environ.get("INFISICAL_PATH", "/omv").strip() or "/omv"

    host = os.environ.get("OMV_HOST", "").strip()
    token = os.environ.get("OMV_RO_API_TOKEN", "").strip()
    token_file = os.environ.get("OMV_RO_API_TOKEN_FILE", "").strip()
    credential_source = "environment" if token else ""
    token_file_error: str | None = None

    if not token and token_file:
        expanded = os.path.expandvars(os.path.expanduser(token_file))
        if not os.path.isfile(expanded):
            token_file_error = f"OMV_RO_API_TOKEN_FILE does not exist or is not a file: {expanded}"
        else:
            try:
                with open(expanded, "r", encoding="utf-8") as fh:
                    token = fh.read().strip()
                credential_source = "token_file"
            except OSError as exc:
                token_file_error = f"Failed to read OMV_RO_API_TOKEN_FILE ({expanded}): {exc}"

    if host and token:
        return {
            "host": host,
            "token": token,
            "source": credential_source or "environment",
            "infisical_env": infisical_env,
            "infisical_path": infisical_path,
        }

    project_id = os.environ.get("INFISICAL_PROJECT_ID", "").strip()
    infisical_err: str | None = None
    if project_id:
        helper_code = (
            "import json, os, sys; "
            "sys.stdout.write(json.dumps({"
            "'host': os.environ.get('OMV_HOST', ''), "
            "'token': os.environ.get('OMV_RO_API_TOKEN', '')"
            "}))"
        )
        candidate_paths = (infisical_path,) if infisical_path == "/" else (infisical_path, "/")
        for candidate_path in candidate_paths:
            cmd = [
                "infisical",
                "run",
                f"--projectId={project_id}",
                f"--env={infisical_env}",
                f"--path={candidate_path}",
                "--silent",
                "--",
                sys.executable,
                "-c",
                helper_code,
            ]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
                if proc.returncode == 0 and proc.stdout.strip():
                    data = json.loads(proc.stdout.strip())
                    if data.get("token"):
                        token = str(data["token"]).strip()
                    if data.get("host"):
                        host = str(data["host"]).strip()
                    if token and host:
                        infisical_err = None
                        break
                else:
                    infisical_err = (proc.stderr or f"infisical exited with code {proc.returncode}").strip()[:400]
            except (OSError, subprocess.SubprocessError, ValueError) as exc:
                infisical_err = str(exc)

    resolved_source = "infisical" if project_id else (credential_source or ("token_file" if token_file else "environment"))
    return {
        "host": host,
        "token": token,
        "source": resolved_source,
        "token_file_error": token_file_error,
        "infisical_error": infisical_err,
        "infisical_env": infisical_env,
        "infisical_path": infisical_path,
    }


def query_omv_ro_api(section: str, extra_params: dict[str, Any] | None = None) -> dict[str, Any]:
    """Query `/ro-api.php` via POST JSON-RPC with Bearer token header authentication only."""
    creds = fetch_creds_via_infisical()
    host = creds.get("host", "")
    token = creds.get("token", "")
    infisical_env = creds.get("infisical_env", "prod")
    infisical_path = creds.get("infisical_path", "/omv")
    if not host or not token:
        return {
            "error": "Missing OpenMediaVault Read-Only API credentials (OMV_HOST or OMV_RO_API_TOKEN).",
            "_agent_troubleshooting_feedback": {
                "failure_layer": "mcp_credentials",
                "omv_host_present": bool(host),
                "omv_ro_api_token_present": bool(token),
                "credential_source": creds.get("source"),
                "token_file_error": creds.get("token_file_error"),
                "infisical_cli_error": creds.get("infisical_error"),
                "remediation": (
                    "Ensure OMV_HOST and OMV_RO_API_TOKEN (or OMV_RO_API_TOKEN_FILE) are set in the "
                    "environment or stored in Infisical "
                    f"(env='{infisical_env}', path='{infisical_path}')."
                ),
            },
        }

    if _TOKEN_CONTROL_OR_SPACE_RE.search(token):
        return {
            "error": "Invalid OpenMediaVault Read-Only API token format (contains whitespace or control characters).",
            "_agent_troubleshooting_feedback": {
                "failure_layer": "mcp_credentials",
                "credential_source": creds.get("source"),
                "remediation": (
                    "Ensure OMV_RO_API_TOKEN (or OMV_RO_API_TOKEN_FILE) contains a single-line token "
                    "without embedded spaces, newlines, or control characters."
                ),
            },
        }

    try:
        base_url = normalize_omv_base_url(host)
    except ValueError as exc:
        return {
            "error": f"Invalid OMV_HOST configuration: {exc}",
            "_agent_troubleshooting_feedback": {
                "failure_layer": "mcp_configuration",
                "remediation": "Set OMV_HOST to a valid http:// or https:// base URL or host/IP (e.g. http://192.168.1.50).",
            },
        }

    rpc_url = f"{base_url}/ro-api.php"
    rpc_params: dict[str, Any] = {
        "section": section,
    }
    if extra_params:
        for k in ("devicefile", "logfile", "limit", "rpc_service", "rpc_method", "rpc_params"):
            if k in extra_params and extra_params[k] is not None:
                if k == "rpc_params" and isinstance(extra_params[k], dict):
                    rpc_params[k] = json.dumps(extra_params[k])
                else:
                    rpc_params[k] = extra_params[k]

    payload = json.dumps(
        {
            "service": "RoApi",
            "method": "query",
            "params": rpc_params,
            "options": None,
        }
    ).encode("utf-8")

    verify_ssl = os.environ.get("OMV_VERIFY_SSL", "true").strip().lower() not in ("0", "false", "no")
    ctx = ssl.create_default_context()
    if not verify_ssl:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": f"omv-ro-mcp/{SERVER_VERSION}",
        },
        method="POST",
    )

    try:
        with _open_http_request(req, ctx=ctx, timeout=20) as resp:
            raw_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw_bytes) > MAX_RESPONSE_BYTES:
                return {
                    "error": f"Response from {rpc_url} exceeded maximum allowed size ({MAX_RESPONSE_BYTES} bytes).",
                    "_agent_troubleshooting_feedback": {
                        "failure_layer": "response_too_large",
                        "endpoint": rpc_url,
                        "remediation": "Query a narrower section or pass a smaller 'limit' parameter.",
                    },
                }
            raw = raw_bytes.decode("utf-8", errors="replace")
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                return {
                    "error": f"Unexpected non-object JSON response from {rpc_url}.",
                    "_agent_troubleshooting_feedback": {
                        "failure_layer": "invalid_response",
                        "endpoint": rpc_url,
                        "remediation": "Verify OMV_HOST points directly to an OpenMediaVault host with openmediavault-ro-api installed.",
                    },
                }
            if parsed.get("error"):
                err_obj = parsed["error"]
                msg = err_obj.get("message", "") if isinstance(err_obj, dict) else str(err_obj)
                code = err_obj.get("code") if isinstance(err_obj, dict) else None
                return {
                    "error": err_obj,
                    "endpoint": rpc_url,
                    "_agent_troubleshooting_feedback": classify_omv_error(code, msg, section),
                }
            response_data = parsed.get("response", parsed)
            return response_data if isinstance(response_data, dict) else {"response": response_data}
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(MAX_ERROR_BODY_BYTES).decode("utf-8", errors="replace")
        except OSError as read_exc:
            body = f"(unable to read HTTP error body: {read_exc})"
        msg = _redact_token_from_text(body[:1000], token)
        try:
            parsed_err = json.loads(body)
        except ValueError:
            parsed_err = None
        if isinstance(parsed_err, dict) and parsed_err.get("error"):
            e = parsed_err["error"]
            msg = _redact_token_from_text(e.get("message", msg) if isinstance(e, dict) else str(e), token)
        return {
            "error": f"HTTP {exc.code} from {rpc_url}",
            "details": msg,
            "_agent_troubleshooting_feedback": classify_omv_error(exc.code, msg, section),
        }
    except (urllib.error.URLError, OSError, ValueError, ssl.SSLError) as exc:
        safe_exc = _redact_token_from_text(str(exc), token)
        is_tls_err = isinstance(exc, ssl.SSLError) or (
            isinstance(exc, urllib.error.URLError) and isinstance(getattr(exc, "reason", None), ssl.SSLError)
        )
        if is_tls_err:
            return {
                "error": f"TLS certificate verification failed for {rpc_url}: {safe_exc}",
                "_agent_troubleshooting_feedback": {
                    "failure_layer": "tls_verification",
                    "endpoint": rpc_url,
                    "exception": safe_exc,
                    "remediation": (
                        "TLS verification is enabled by default for https:// hosts. Configure SSL_CERT_FILE "
                        "with your CA certificate, or set OMV_VERIFY_SSL=false explicitly for self-signed LAN certificates."
                    ),
                },
            }
        return {
            "error": f"Failed to reach OpenMediaVault Read-Only API at {rpc_url}: {safe_exc}",
            "_agent_troubleshooting_feedback": {
                "failure_layer": "network_connectivity",
                "endpoint": rpc_url,
                "exception": safe_exc,
                "remediation": (
                    "Verify the OpenMediaVault host is reachable on the network, NGINX is running, "
                    "and if executing inside a network-isolated sandbox, re-run with sandbox network access enabled."
                ),
            },
        }


def classify_omv_error(code: Any, message: str, section: str) -> dict[str, Any]:
    """Classify HTTP/RPC error responses into structured agent remediation guidance."""
    msg_lower = (message or "").lower()
    if (
        code == 502
        or "502 bad gateway" in msg_lower
        or "bad gateway" in msg_lower
        or "fpm-openmediavault-webgui.sock" in msg_lower
    ):
        return {
            "failure_layer": "php_fpm_socket_mismatch",
            "http_or_rpc_code": code,
            "remediation": (
                "NGINX returned HTTP 502 Bad Gateway for `/ro-api.php`. On OpenMediaVault 7 -> 8 "
                "(PHP 8.2 -> PHP 8.4) upgrades, a legacy `1.0.x` `/etc/nginx/openmediavault-webgui.d/"
                "openmediavault-ro-api.conf` snippet can pin the old `php8.2-fpm` socket. Upgrade "
                "`openmediavault-ro-api` to `>= 1.1.0-1` (which removes the static override so OMV's "
                "native PHP-FPM location handles `/ro-api.php`), or remove that file and run "
                "`nginx -t && systemctl reload nginx` (and verify `systemctl status php*-fpm` / "
                "`omv-salt deploy run nginx phpfpm`)."
            ),
        }
    if code in (301, 302, 303, 307, 308):
        return {
            "failure_layer": "redirect_blocked",
            "http_or_rpc_code": code,
            "remediation": (
                "Automatic HTTP redirects are blocked to avoid leaking the Authorization: Bearer token. "
                "Update OMV_HOST to the final canonical http:// or https:// URL directly."
            ),
        }
    if (
        code == 404
        and (
            "is not registered in omv-engined" in msg_lower
            or "does not exist" in msg_lower
            or (section == "rpc_inspect" and "rpc " in msg_lower)
        )
    ):
        return {
            "failure_layer": "rpc_not_found",
            "requested_section": section,
            "http_or_rpc_code": code,
            "remediation": (
                "The requested OMV RPC service or method was not found on this host. Call `omv_inspect_rpc` "
                "with empty `rpc_service` to discover all registered services and allowed read-only methods."
            ),
        }
    if (
        code == 404
        or "rpc service 'roapi' not found" in msg_lower
        or "service 'roapi' not found" in msg_lower
        or "session not authenticated" in msg_lower
    ):
        return {
            "failure_layer": "plugin_not_installed",
            "http_or_rpc_code": code,
            "remediation": (
                "The `openmediavault-ro-api` plugin (`/ro-api.php`) is not installed on this OpenMediaVault host yet. "
                "Add the plugin APT repository via `openmediavault-apt` (`System -> Update Management -> Settings -> "
                "Other Software`) and install `openmediavault-ro-api` in `System -> Plugins`, or install the latest "
                "`openmediavault-ro-api` `.deb` release package via APT."
            ),
        }
    if code == 415 or "unsupported media type" in msg_lower:
        return {
            "failure_layer": "unsupported_media_type",
            "http_or_rpc_code": code,
            "remediation": (
                "The `/ro-api.php` endpoint requires `Content-Type: application/json` on POST requests. "
                "Verify no intermediate proxy strips or rewrites the `Content-Type` header."
            ),
        }
    if code == 400 and "?token=" in msg_lower:
        return {
            "failure_layer": "insecure_token_transport",
            "http_or_rpc_code": code,
            "remediation": (
                "API tokens in URL query strings (`?token=`) are rejected to prevent access-log leaks. "
                "Pass the token in the `Authorization: Bearer <token>` or `X-OMV-RO-Token` HTTP header."
            ),
        }
    if code == 401 or "invalid read-only api token" in msg_lower:
        return {
            "failure_layer": "token_authentication",
            "http_or_rpc_code": code,
            "remediation": (
                "The provided OMV_RO_API_TOKEN was rejected by OpenMediaVault. Check `Services -> Read-Only API` "
                "in the OMV Web UI (or Infisical sync settings) and check `Diagnostics -> System Logs -> Logs -> Read-Only API`."
            ),
        }
    if "client ip" in msg_lower and "not permitted" in msg_lower:
        return {
            "failure_layer": "ip_allowlist",
            "http_or_rpc_code": code,
            "remediation": (
                "Your client IP is not in the `Allowed client IPs / subnets` list in `Services -> Read-Only API`. "
                "Add your IP/subnet in the OMV Web UI."
            ),
        }
    if "scope" in msg_lower and "disabled" in msg_lower:
        return {
            "failure_layer": "scope_disabled",
            "requested_section": section,
            "http_or_rpc_code": code,
            "remediation": (
                f"The '{section}' scope is currently unchecked in `Services -> Read-Only API` in the OMV Web UI. "
                "Call `omv_get_diagnostics` to inspect `scope_permissions.enabled_scopes`."
            ),
        }
    if "read-only api is disabled" in msg_lower:
        return {
            "failure_layer": "service_disabled",
            "http_or_rpc_code": code,
            "remediation": "Enable the plugin checkbox under `Services -> Read-Only API` in the OMV Web UI.",
        }
    return {
        "failure_layer": "omv_rpc_error",
        "requested_section": section,
        "http_or_rpc_code": code,
        "remediation": (
            "Call `omv_get_diagnostics` and `omv_get_logs(logfile='roapi')` or `omv_get_logs(logfile='engined')` "
            "to inspect detailed backend error logs."
        ),
    }


def send_jsonrpc(msg: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def dispatch_request(req: dict[str, Any]) -> dict[str, Any] | None:
    """Process one decoded JSON-RPC 2.0 MCP request and return the response dict (or None for notifications)."""
    method = req.get("method")
    msg_id = req.get("id")

    if method == "notifications/initialized":
        return None

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "initialize":
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        negotiated = negotiate_protocol_version(params.get("protocolVersion"))
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {},
                    "resources": {},
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION,
                },
            },
        }

    if method == "tools/list":
        tool_defs = [
            {
                "name": t["name"],
                "description": t["description"],
                "inputSchema": {
                    "type": "object",
                    "properties": t.get("properties", {}),
                    "additionalProperties": False,
                },
                "annotations": dict(READ_ONLY_TOOL_ANNOTATIONS),
            }
            for t in TOOLS
        ]
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": tool_defs}}

    if method == "tools/call":
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        tool_name = params.get("name", "")
        tool_args = params.get("arguments") or {}
        section = SECTION_BY_TOOL.get(tool_name) if isinstance(tool_name, str) else None
        if not section:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
            }

        result = query_omv_ro_api(section, tool_args if isinstance(tool_args, dict) else None)
        is_error = "error" in result and "_agent_feedback" not in result
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(result, indent=2, sort_keys=True),
                    }
                ],
                "isError": is_error,
            },
        }

    if method == "resources/list":
        resource_defs = [
            {
                "uri": r["uri"],
                "name": r["name"],
                "description": r["description"],
                "mimeType": r["mimeType"],
            }
            for r in RESOURCES
        ]
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"resources": resource_defs}}

    if method == "resources/templates/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"resourceTemplates": []}}

    if method == "resources/read":
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        uri = params.get("uri", "")
        resource = RESOURCE_BY_URI.get(uri) if isinstance(uri, str) else None
        if not resource:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32002, "message": f"Resource not found: {uri}"},
            }

        result = query_omv_ro_api(resource["section"])
        if "error" in result and "_agent_feedback" not in result:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": -32000,
                    "message": str(result.get("error", "Failed to read OpenMediaVault resource.")),
                    "data": result,
                },
            }

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "contents": [
                    {
                        "uri": resource["uri"],
                        "mimeType": resource["mimeType"],
                        "text": json.dumps(result, indent=2, sort_keys=True),
                    }
                ]
            },
        }

    if msg_id is not None:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    return None


def handle_request(req: dict[str, Any]) -> None:
    response = dispatch_request(req)
    if response is not None:
        send_jsonrpc(response)


def print_help() -> None:
    print(
        f"""omv-ro-mcp {SERVER_VERSION} — OpenMediaVault Read-Only MCP Server (Python standard library only)

Usage:
  omv-ro-mcp.py                       Run as a stdio MCP JSON-RPC 2.0 server
  omv-ro-mcp.py --test [section] [json_params]
  omv-ro-mcp.py -t [section] [json_params]
                                      Run a single read-only query and print JSON
  omv-ro-mcp.py --help | -h           Show this help text

Environment variables:
  OMV_HOST               OpenMediaVault base URL or host/IP (e.g. http://192.168.1.50)
  OMV_RO_API_TOKEN       64-character hex Read-Only API token (sent via Authorization: Bearer)
  OMV_RO_API_TOKEN_FILE  Optional chmod 0600 file containing the token
  OMV_VERIFY_SSL         Enforce TLS certificate verification on https:// hosts (default: true)
  INFISICAL_PROJECT_ID   Optional Infisical Project ID for zero-knowledge CLI injection
  INFISICAL_ENV          Optional Infisical environment slug (default: prod)
  INFISICAL_PATH         Optional Infisical secret folder path (default: /omv)

Exit codes:
  0  Success
  1  Query, credential, or CLI usage error"""
    )


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] in ("--help", "-h"):
        print_help()
        sys.exit(0)

    if args and args[0] in ("--test", "-t"):
        if len(args) > 3:
            sys.stderr.write("omv-ro-mcp: error: too many arguments for --test. Run with --help for usage.\n")
            sys.exit(1)
        section = args[1] if len(args) > 1 else "overview"
        extra: dict[str, Any] | None = None
        if len(args) > 2:
            try:
                decoded = json.loads(args[2])
            except ValueError as exc:
                sys.stderr.write(f"omv-ro-mcp: error: invalid JSON in --test params: {exc}\n")
                sys.exit(1)
            if not isinstance(decoded, dict):
                sys.stderr.write("omv-ro-mcp: error: --test json_params must be a JSON object.\n")
                sys.exit(1)
            extra = decoded
        res = query_omv_ro_api(section, extra)
        print(json.dumps(res, indent=2, sort_keys=True))
        sys.exit(1 if ("error" in res and "_agent_feedback" not in res) else 0)

    if args:
        sys.stderr.write(f"omv-ro-mcp: error: unrecognized argument '{args[0]}'. Run with --help for usage.\n")
        sys.exit(1)

    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                raise TypeError("JSON-RPC request must be a JSON object")
            handle_request(req)
        except (ValueError, TypeError, KeyError) as exc:
            send_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
            )


if __name__ == "__main__":
    main()
