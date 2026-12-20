"""Unit tests for mcp/omv-ro-mcp.py (pure Python stdlib unittest)."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
MCP_PATH = REPO_ROOT / "mcp" / "omv-ro-mcp.py"


def load_mcp_module() -> Any:
    spec = importlib.util.spec_from_file_location("omv_ro_mcp", MCP_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load MCP module from {MCP_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


omv_mcp = load_mcp_module()


class _FakeHttpResponse:
    def __init__(self, body: Any) -> None:
        self._raw = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            return self._raw
        return self._raw[:size]

    def __enter__(self) -> Any:
        return self

    def __exit__(self, *_args: object) -> bool:
        return False


class TestMcpProtocolAndCapabilities(unittest.TestCase):
    def test_initialize_negotiates_supported_protocol_versions(self) -> None:
        for requested in ("2025-03-26", "2024-11-05"):
            resp = omv_mcp.dispatch_request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": requested},
                }
            )
            self.assertIsNotNone(resp)
            result = resp["result"]
            self.assertEqual(result["protocolVersion"], requested)
            self.assertEqual(result["serverInfo"], {"name": "omv-ro", "version": "1.1.0"})
            self.assertIn("tools", result["capabilities"])
            self.assertIn("resources", result["capabilities"])

    def test_initialize_falls_back_to_latest_for_unknown_version(self) -> None:
        resp = omv_mcp.dispatch_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": {"protocolVersion": "2099-01-01"},
            }
        )
        self.assertEqual(resp["result"]["protocolVersion"], "2025-03-26")

    def test_notifications_initialized_and_ping(self) -> None:
        self.assertIsNone(
            omv_mcp.dispatch_request({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        ping_resp = omv_mcp.dispatch_request({"jsonrpc": "2.0", "id": 3, "method": "ping"})
        self.assertEqual(ping_resp, {"jsonrpc": "2.0", "id": 3, "result": {}})


class TestToolsAndAnnotations(unittest.TestCase):
    def test_tools_list_has_13_read_only_annotated_tools(self) -> None:
        resp = omv_mcp.dispatch_request({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
        tools = resp["result"]["tools"]
        self.assertEqual(len(tools), 13)
        names = {t["name"] for t in tools}
        self.assertIn("omv_get_users_and_groups", names)

        expected_annotations = {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        }
        for tool in tools:
            self.assertEqual(tool["annotations"], expected_annotations, msg=f"Bad annotations on {tool['name']}")
            self.assertEqual(tool["inputSchema"]["type"], "object")
            self.assertFalse(tool["inputSchema"]["additionalProperties"])

    def test_tools_call_unknown_tool_returns_method_not_found(self) -> None:
        resp = omv_mcp.dispatch_request(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "omv_delete_everything", "arguments": {}},
            }
        )
        self.assertEqual(resp["error"]["code"], -32601)

    def test_tools_call_forwards_to_query(self) -> None:
        fake_payload = {"summary": {"user_count": 2}, "_agent_feedback": {"plugin_version": "1.1.0-1"}}
        with mock.patch.object(omv_mcp, "query_omv_ro_api", return_value=fake_payload) as mocked:
            resp = omv_mcp.dispatch_request(
                {
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {"name": "omv_get_users_and_groups", "arguments": {}},
                }
            )
        mocked.assert_called_once_with("users", {})
        self.assertFalse(resp["result"]["isError"])
        self.assertEqual(json.loads(resp["result"]["content"][0]["text"]), fake_payload)


    def test_tools_call_unhashable_name_returns_method_not_found(self) -> None:
        resp = omv_mcp.dispatch_request(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {"name": ["bad"], "arguments": {}},
            }
        )
        self.assertEqual(resp["id"], 13)
        self.assertEqual(resp["error"]["code"], -32601)


class TestResources(unittest.TestCase):
    EXPECTED_URIS: ClassVar[frozenset[str]] = frozenset({
        "omv://overview",
        "omv://storage/disks",
        "omv://storage/filesystems",
        "omv://shares",
        "omv://users",
        "omv://ups",
        "omv://network",
        "omv://diagnostics",
    })

    def test_resources_list_exposes_all_expected_json_resources(self) -> None:
        resp = omv_mcp.dispatch_request({"jsonrpc": "2.0", "id": 20, "method": "resources/list"})
        resources = resp["result"]["resources"]
        self.assertEqual({r["uri"] for r in resources}, self.EXPECTED_URIS)
        for res in resources:
            self.assertEqual(res["mimeType"], "application/json")
            self.assertTrue(res["name"])
            self.assertTrue(res["description"])

    def test_resources_templates_list_returns_empty_list(self) -> None:
        resp = omv_mcp.dispatch_request(
            {"jsonrpc": "2.0", "id": 21, "method": "resources/templates/list"}
        )
        self.assertEqual(resp["result"], {"resourceTemplates": []})

    def test_resources_read_valid_uri(self) -> None:
        sample = {"system_info": {"version": "8.0.0"}, "_agent_feedback": {"plugin_version": "1.1.0-1"}}
        with mock.patch.object(omv_mcp, "query_omv_ro_api", return_value=sample) as mocked:
            resp = omv_mcp.dispatch_request(
                {
                    "jsonrpc": "2.0",
                    "id": 22,
                    "method": "resources/read",
                    "params": {"uri": "omv://overview"},
                }
            )
        mocked.assert_called_once_with("overview")
        contents = resp["result"]["contents"]
        self.assertEqual(len(contents), 1)
        self.assertEqual(contents[0]["uri"], "omv://overview")
        self.assertEqual(contents[0]["mimeType"], "application/json")
        self.assertEqual(json.loads(contents[0]["text"]), sample)

    def test_resources_read_unknown_uri_returns_32002(self) -> None:
        resp = omv_mcp.dispatch_request(
            {
                "jsonrpc": "2.0",
                "id": 23,
                "method": "resources/read",
                "params": {"uri": "omv://etc/shadow"},
            }
        )
        self.assertEqual(resp["error"]["code"], -32002)

    def test_resources_read_propagates_backend_error(self) -> None:
        err_payload = {
            "error": "HTTP 502 from http://192.0.2.10/ro-api.php",
            "_agent_troubleshooting_feedback": {"failure_layer": "php_fpm_socket_mismatch"},
        }
        with mock.patch.object(omv_mcp, "query_omv_ro_api", return_value=err_payload):
            resp = omv_mcp.dispatch_request(
                {
                    "jsonrpc": "2.0",
                    "id": 24,
                    "method": "resources/read",
                    "params": {"uri": "omv://diagnostics"},
                }
            )
        self.assertEqual(resp["error"]["code"], -32000)
        self.assertEqual(
            resp["error"]["data"]["_agent_troubleshooting_feedback"]["failure_layer"],
            "php_fpm_socket_mismatch",
        )


    def test_resources_read_unhashable_uri_returns_32002(self) -> None:
        resp = omv_mcp.dispatch_request(
            {
                "jsonrpc": "2.0",
                "id": 25,
                "method": "resources/read",
                "params": {"uri": {"bad": True}},
            }
        )
        self.assertEqual(resp["id"], 25)
        self.assertEqual(resp["error"]["code"], -32002)


class TestHttpTransportAndErrorClassifier(unittest.TestCase):
    def test_query_sends_bearer_header_only_without_body_token(self) -> None:
        captured: dict[str, Any] = {}

        def fake_open(req: Any, ctx: ssl.SSLContext, timeout: int = 20) -> _FakeHttpResponse:
            captured["url"] = req.full_url
            captured["method"] = req.get_method()
            captured["headers"] = {k.lower(): v for k, v in req.header_items()}
            captured["body"] = json.loads(req.data.decode("utf-8"))
            captured["verify_mode"] = ctx.verify_mode
            captured["timeout"] = timeout
            return _FakeHttpResponse({"response": {"ok": True}, "error": None})

        fake_creds = {"host": "192.0.2.50/", "token": "a" * 64, "source": "environment"}
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(
            omv_mcp, "fetch_creds_via_infisical", return_value=fake_creds
        ), mock.patch.object(omv_mcp, "_open_http_request", side_effect=fake_open):
            res = omv_mcp.query_omv_ro_api("overview", {"rpc_params": {"start": 0}})

        self.assertEqual(res, {"ok": True})
        self.assertEqual(captured["url"], "http://192.0.2.50/ro-api.php")
        self.assertNotIn("token=", captured["url"])
        self.assertEqual(captured["method"], "POST")
        self.assertEqual(captured["headers"]["authorization"], f"Bearer {'a' * 64}")
        self.assertEqual(captured["headers"]["content-type"], "application/json")
        self.assertEqual(captured["headers"]["user-agent"], "omv-ro-mcp/1.1.0")
        self.assertNotIn("x-omv-ro-token", captured["headers"])
        self.assertNotIn("token", captured["body"]["params"])
        self.assertEqual(captured["body"]["params"]["section"], "overview")
        self.assertEqual(captured["body"]["params"]["rpc_params"], '{"start": 0}')
        self.assertEqual(captured["verify_mode"], ssl.CERT_REQUIRED)

    def test_tls_verification_can_be_disabled_explicitly_and_ssl_errors_classify(self) -> None:
        seen_modes: list[Any] = []

        def fake_open(_req: Any, ctx: ssl.SSLContext, timeout: int = 20) -> _FakeHttpResponse:
            seen_modes.append((ctx.verify_mode, ctx.check_hostname, timeout))
            return _FakeHttpResponse({"response": {"ok": True}, "error": None})

        fake_creds = {"host": "https://192.0.2.50", "token": "d" * 64, "source": "environment"}
        with mock.patch.dict(os.environ, {"OMV_VERIFY_SSL": "false"}, clear=True), mock.patch.object(
            omv_mcp, "fetch_creds_via_infisical", return_value=fake_creds
        ), mock.patch.object(omv_mcp, "_open_http_request", side_effect=fake_open):
            res = omv_mcp.query_omv_ro_api("overview")
        self.assertEqual(res, {"ok": True})
        self.assertEqual(seen_modes[0][0], ssl.CERT_NONE)
        self.assertFalse(seen_modes[0][1])

        secret_tok = "e" * 64
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(
            omv_mcp, "fetch_creds_via_infisical", return_value={"host": "https://192.0.2.50", "token": secret_tok}
        ), mock.patch.object(
            omv_mcp, "_open_http_request", side_effect=ssl.SSLError(f"cert failed for {secret_tok}")
        ):
            ssl_res = omv_mcp.query_omv_ro_api("overview")
        self.assertEqual(ssl_res["_agent_troubleshooting_feedback"]["failure_layer"], "tls_verification")
        self.assertNotIn(secret_tok, json.dumps(ssl_res))

    def test_invalid_token_whitespace_and_host_rejected_before_network(self) -> None:
        bad_tok = "abc\r\nX-Injected: 1"
        with mock.patch.object(
            omv_mcp, "fetch_creds_via_infisical", return_value={"host": "http://192.0.2.50", "token": bad_tok}
        ):
            res = omv_mcp.query_omv_ro_api("overview")
        self.assertEqual(res["_agent_troubleshooting_feedback"]["failure_layer"], "mcp_credentials")
        self.assertNotIn("X-Injected", json.dumps(res))

        for bad_host in ("file:///etc/passwd", "http://user:pass@192.0.2.50", "http://192.0.2.50?x=1"):
            with mock.patch.object(
                omv_mcp, "fetch_creds_via_infisical", return_value={"host": bad_host, "token": "a" * 64}
            ):
                host_res = omv_mcp.query_omv_ro_api("overview")
            self.assertEqual(host_res["_agent_troubleshooting_feedback"]["failure_layer"], "mcp_configuration")

    def test_oversized_and_non_dict_responses_handled_safely(self) -> None:
        fake_creds = {"host": "http://192.0.2.50", "token": "a" * 64, "source": "environment"}
        with mock.patch.object(omv_mcp, "fetch_creds_via_infisical", return_value=fake_creds), mock.patch.object(
            omv_mcp, "_open_http_request", return_value=_FakeHttpResponse(b"x" * (omv_mcp.MAX_RESPONSE_BYTES + 10))
        ):
            big_res = omv_mcp.query_omv_ro_api("overview")
        self.assertEqual(big_res["_agent_troubleshooting_feedback"]["failure_layer"], "response_too_large")

        with mock.patch.object(omv_mcp, "fetch_creds_via_infisical", return_value=fake_creds), mock.patch.object(
            omv_mcp, "_open_http_request", return_value=_FakeHttpResponse(["not", "an", "object"])
        ):
            arr_res = omv_mcp.query_omv_ro_api("overview")
        self.assertEqual(arr_res["_agent_troubleshooting_feedback"]["failure_layer"], "invalid_response")

    def test_http_502_triggers_php_fpm_socket_mismatch_feedback(self) -> None:
        http_err = urllib.error.HTTPError(
            url="http://192.0.2.50/ro-api.php",
            code=502,
            msg="Bad Gateway",
            hdrs={},
            fp=io.BytesIO(b"<html><title>502 Bad Gateway</title></html>"),
        )
        self.addCleanup(http_err.close)
        fake_creds = {"host": "http://192.0.2.50", "token": "b" * 64, "source": "environment"}
        with mock.patch.object(omv_mcp, "fetch_creds_via_infisical", return_value=fake_creds), mock.patch.object(
            omv_mcp, "_open_http_request", side_effect=http_err
        ):
            res = omv_mcp.query_omv_ro_api("overview")

        feedback = res["_agent_troubleshooting_feedback"]
        self.assertEqual(feedback["failure_layer"], "php_fpm_socket_mismatch")
        self.assertIn("1.1.0-1", feedback["remediation"])
        self.assertIn("PHP 8.4", feedback["remediation"])
        self.assertIn("php8.2-fpm", feedback["remediation"])

    def test_classify_omv_error_branches(self) -> None:
        c502 = omv_mcp.classify_omv_error(502, "", "overview")
        self.assertEqual(c502["failure_layer"], "php_fpm_socket_mismatch")

        c302 = omv_mcp.classify_omv_error(302, "Redirect blocked (Found)", "overview")
        self.assertEqual(c302["failure_layer"], "redirect_blocked")

        c404_rpc_svc = omv_mcp.classify_omv_error(
            404, "Service 'Bogus' is not registered in omv-engined.", "rpc"
        )
        self.assertEqual(c404_rpc_svc["failure_layer"], "rpc_not_found")

        c404_rpc_method = omv_mcp.classify_omv_error(
            404, "RPC method 'Compose::getBogus' does not exist.", "rpc_inspect"
        )
        self.assertEqual(c404_rpc_method["failure_layer"], "rpc_not_found")

        c404 = omv_mcp.classify_omv_error(404, "Not Found", "overview")
        self.assertEqual(c404["failure_layer"], "plugin_not_installed")
        self.assertNotIn("1.0.0-1", c404["remediation"])

        c415 = omv_mcp.classify_omv_error(415, "Unsupported Media Type", "overview")
        self.assertEqual(c415["failure_layer"], "unsupported_media_type")

        c400 = omv_mcp.classify_omv_error(
            400,
            "Passing API tokens in URL query parameters (?token=) is disabled.",
            "overview",
        )
        self.assertEqual(c400["failure_layer"], "insecure_token_transport")

        c401 = omv_mcp.classify_omv_error(401, "Invalid Read-Only API token.", "overview")
        self.assertEqual(c401["failure_layer"], "token_authentication")

        cip = omv_mcp.classify_omv_error(403, "Client IP '198.51.100.5' is not permitted.", "overview")
        self.assertEqual(cip["failure_layer"], "ip_allowlist")

        cscope = omv_mcp.classify_omv_error(403, "Read-Only scope 'users' is disabled.", "users")
        self.assertEqual(cscope["failure_layer"], "scope_disabled")

        cdisabled = omv_mcp.classify_omv_error(403, "Read-Only API is disabled.", "overview")
        self.assertEqual(cdisabled["failure_layer"], "service_disabled")

    def test_credentials_loaded_from_token_file_and_error_attribution(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tok_file = Path(tmpdir) / "token"
            tok_file.write_text("c" * 64 + "\n", encoding="utf-8")
            env = {"OMV_HOST": "http://192.0.2.50", "OMV_RO_API_TOKEN_FILE": str(tok_file)}
            with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
                os.path, "isfile", side_effect=lambda p: p == str(tok_file)
            ):
                creds = omv_mcp.fetch_creds_via_infisical()
            self.assertEqual(creds["host"], "http://192.0.2.50")
            self.assertEqual(creds["token"], "c" * 64)
            self.assertEqual(creds["source"], "token_file")

            # Direct OMV_RO_API_TOKEN wins over OMV_RO_API_TOKEN_FILE and reports "environment"
            both_env = {
                "OMV_HOST": "http://192.0.2.50",
                "OMV_RO_API_TOKEN": "e" * 64,
                "OMV_RO_API_TOKEN_FILE": str(tok_file),
            }
            with mock.patch.dict(os.environ, both_env, clear=True), mock.patch.object(
                os.path, "isfile", side_effect=lambda p: p == str(tok_file)
            ):
                both_creds = omv_mcp.fetch_creds_via_infisical()
            self.assertEqual(both_creds["token"], "e" * 64)
            self.assertEqual(both_creds["source"], "environment")

            # Missing token file populates token_file_error (not infisical_error)
            missing_env = {
                "OMV_HOST": "http://192.0.2.50",
                "OMV_RO_API_TOKEN_FILE": str(Path(tmpdir) / "does-not-exist"),
            }
            with mock.patch.dict(os.environ, missing_env, clear=True), mock.patch.object(
                os.path, "isfile", return_value=False
            ):
                missing_creds = omv_mcp.fetch_creds_via_infisical()
            self.assertIsNotNone(missing_creds["token_file_error"])
            self.assertIsNone(missing_creds["infisical_error"])

    def test_cli_flags_and_malformed_test_json(self) -> None:
        buf = io.StringIO()
        with mock.patch.object(omv_mcp.sys, "stdout", buf), self.assertRaises(SystemExit) as ctx_help:
            omv_mcp.main(["--help"])
        self.assertEqual(ctx_help.exception.code, 0)
        self.assertIn("OMV_VERIFY_SSL", buf.getvalue())

        with mock.patch.object(omv_mcp.sys, "stderr", io.StringIO()), self.assertRaises(SystemExit) as ctx_bad_flag:
            omv_mcp.main(["--unknown-flag"])
        self.assertEqual(ctx_bad_flag.exception.code, 1)

        with mock.patch.object(omv_mcp.sys, "stderr", io.StringIO()), self.assertRaises(SystemExit) as ctx_bad_json:
            omv_mcp.main(["--test", "overview", "{bad-json"])
        self.assertEqual(ctx_bad_json.exception.code, 1)


class TestStdioHttpIntegrationAndChaos(unittest.TestCase):
    """Hermetic Layer-3 integration tests: live stdio MCP subprocess <-> local HTTP stub."""

    def _start_stub_server(self) -> tuple[ThreadingHTTPServer, dict[str, Any]]:
        state: dict[str, Any] = {"mode": "ok", "requests": [], "redirect_hits": 0}

        class _StubHandler(BaseHTTPRequestHandler):
            def log_message(self, _format: str, *_args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/redirect-target":
                    state["redirect_hits"] += 1
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"response":{"leaked":true},"error":null}')
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                if self.path == "/redirect-target":
                    state["redirect_hits"] += 1
                    self.send_response(200)
                    self.end_headers()
                    return

                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                state["requests"].append(
                    {
                        "path": self.path,
                        "auth": self.headers.get("Authorization"),
                        "content_type": self.headers.get("Content-Type"),
                        "x_token": self.headers.get("X-OMV-RO-Token"),
                        "body": json.loads(raw.decode("utf-8")) if raw else {},
                    }
                )
                mode = state["mode"]
                if mode == "redirect":
                    self.send_response(302)
                    self.send_header("Location", "/redirect-target")
                    self.end_headers()
                    return
                if mode == "502":
                    self.send_response(502)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><title>502 Bad Gateway</title></html>")
                    return
                if mode == "500":
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"response":null,"error":{"code":500,"message":"simulated failure"}}')
                    return

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                req_section = state["requests"][-1]["body"].get("params", {}).get("section", "overview")
                payload = {
                    "response": {
                        "section": req_section,
                        "_agent_feedback": {"plugin_version": "1.1.0-1", "partial_errors_count": 0},
                    },
                    "error": None,
                }
                self.wfile.write(json.dumps(payload).encode("utf-8"))

        server = ThreadingHTTPServer(("127.0.0.1", 0), _StubHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server, state

    def test_live_stdio_mcp_lifecycle_redirect_block_and_error_storm(self) -> None:
        server, state = self._start_stub_server()
        port = server.server_address[1]
        token = "9" * 64
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "OMV_HOST": f"http://127.0.0.1:{port}",
            "OMV_RO_API_TOKEN": token,
        }
        proc = subprocess.Popen(
            [sys.executable, str(MCP_PATH)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        self.addCleanup(lambda: proc.kill() if proc.poll() is None else None)
        if proc.stdin is None or proc.stdout is None:
            self.fail("Subprocess stdio pipes were not created")

        def rpc(obj: Any) -> dict[str, Any]:
            proc.stdin.write(json.dumps(obj) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            self.assertTrue(line, "Expected JSON-RPC response line from MCP subprocess")
            return json.loads(line)

        # 1. Initialize + notification + ping
        init_resp = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
        self.assertEqual(init_resp["result"]["protocolVersion"], "2025-03-26")
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        proc.stdin.flush()
        self.assertEqual(rpc({"jsonrpc": "2.0", "id": 2, "method": "ping"})["result"], {})

        # 2. Real HTTP tools/call + resources/read contract check
        call_resp = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "omv_get_users_and_groups", "arguments": {}}})
        self.assertFalse(call_resp["result"]["isError"])
        self.assertEqual(state["requests"][-1]["auth"], f"Bearer {token}")
        self.assertEqual(state["requests"][-1]["content_type"], "application/json")
        self.assertIsNone(state["requests"][-1]["x_token"])
        self.assertNotIn("token", state["requests"][-1]["body"]["params"])

        res_resp = rpc({"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "omv://users"}})
        self.assertEqual(res_resp["result"]["contents"][0]["mimeType"], "application/json")

        # 3. Real HTTP 307 redirect must be blocked without leaking Bearer token to /redirect-target
        state["mode"] = "redirect"
        redir_resp = rpc({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "omv_get_overview", "arguments": {}}})
        self.assertTrue(redir_resp["result"]["isError"])
        redir_body = json.loads(redir_resp["result"]["content"][0]["text"])
        self.assertEqual(redir_body["_agent_troubleshooting_feedback"]["failure_layer"], "redirect_blocked")
        self.assertEqual(state["redirect_hits"], 0)

        # 4. Real HTTP 502 triggers php_fpm_socket_mismatch
        state["mode"] = "502"
        gw_resp = rpc({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "omv_get_overview", "arguments": {}}})
        gw_body = json.loads(gw_resp["result"]["content"][0]["text"])
        self.assertEqual(gw_body["_agent_troubleshooting_feedback"]["failure_layer"], "php_fpm_socket_mismatch")

        # 5. Failure-loop / storm check: 120 rapid malformed/unknown/HTTP-500 requests without crash
        state["mode"] = "500"
        for i in range(40):
            proc.stdin.write("{broken-json\n")
            proc.stdin.flush()
            self.assertEqual(json.loads(proc.stdout.readline())["error"]["code"], -32700)

            bad_tool = rpc({"jsonrpc": "2.0", "id": 100 + i, "method": "tools/call", "params": {"name": "omv_bad", "arguments": {}}})
            self.assertEqual(bad_tool["error"]["code"], -32601)

            err_call = rpc({"jsonrpc": "2.0", "id": 200 + i, "method": "tools/call", "params": {"name": "omv_get_overview", "arguments": {}}})
            self.assertTrue(err_call["result"]["isError"])

        # 6. Clean EOF teardown
        proc.stdin.close()
        exit_code = proc.wait(timeout=5)
        proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
        self.assertEqual(exit_code, 0)


if __name__ == "__main__":
    unittest.main()
