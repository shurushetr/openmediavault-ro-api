<?php
/**
 * This file is part of OpenMediaVault Read-Only API (openmediavault-ro-api).
 *
 * @license   https://www.gnu.org/licenses/gpl-3.0.html GPL Version 3
 * @author    shurushetr <shurushetr@gmail.com>
 * @copyright Copyright (c) 2026 shurushetr
 *
 * Dedicated session-free JSON-RPC / REST entry point for `RoApi::query`.
 *
 * Why this file exists instead of `/var/www/openmediavault/rpc.php`:
 * Upstream `/usr/share/php/openmediavault/rpc/proxy/json.inc` calls
 * `$session->validateAuthentication()` for every RPC service except
 * `Session::login`, rejecting unauthenticated calls before they ever reach
 * `omv-engined`. This entry point accepts token-authenticated Read-Only API
 * queries directly and forwards them strictly to `RoApi::query` over
 * `omv-engined` (`\OMV\Rpc\Rpc::MODE_REMOTE`).
 */

const OMV_RO_API_MAX_BODY_BYTES = 65536;

/**
 * Return mandatory security headers applied to every /ro-api.php response.
 *
 * @return array<string, string>
 */
function roapi_security_headers(): array
{
    return [
        "Content-Type" => "application/json; charset=utf-8",
        "Cache-Control" => "no-store, no-cache, must-revalidate, max-age=0",
        "Pragma" => "no-cache",
        "X-Content-Type-Options" => "nosniff",
        "X-Frame-Options" => "DENY",
        "Referrer-Policy" => "no-referrer",
        "Content-Security-Policy" => "default-src 'none'; frame-ancestors 'none'",
    ];
}

/**
 * Extract the media type without parameters (e.g. charset) in lowercase.
 */
function roapi_parse_media_type(array $server): string
{
    $raw = (string)($server['CONTENT_TYPE'] ?? $server['HTTP_CONTENT_TYPE'] ?? '');
    $parts = explode(';', $raw, 2);
    return strtolower(trim($parts[0]));
}

/**
 * Check whether a token query parameter was passed in the URL (case-insensitive).
 * Inspects both parsed $_GET keys and raw QUERY_STRING to remain fail-closed even
 * when padded past PHP's max_input_vars or encoded as %74oken= / token[]=.
 */
function roapi_has_query_token(array $get, array $server = []): bool
{
    foreach (array_keys($get) as $key) {
        if (strtolower((string)$key) === 'token') {
            return true;
        }
    }
    $rawQuery = (string)($server['QUERY_STRING'] ?? '');
    if ($rawQuery !== '') {
        foreach (explode('&', $rawQuery) as $pair) {
            if ($pair === '') {
                continue;
            }
            $namePart = explode('=', $pair, 2)[0];
            $decodedName = strtolower(trim(rawurldecode(str_replace('+', ' ', $namePart))));
            if ($decodedName === 'token' || strpos($decodedName, 'token[') === 0) {
                return true;
            }
        }
    }
    return false;
}

/**
 * Build a normalized HTTP response envelope for /ro-api.php.
 *
 * Enforces:
 * - Strict security headers on every response
 * - Rejection of ?token= query parameters (HTTP 400) to prevent access-log leaks
 * - Content-Type: application/json requirement on POST (HTTP 415, OMV 8.9.4-1 parity)
 * - Bounded 64 KiB POST body size (HTTP 413)
 * - Header-first token precedence (Authorization: Bearer -> X-OMV-RO-Token -> legacy JSON body)
 * - Strict RoApi::query routing (HTTP 403 on any other service/method)
 * - Unconditional _client_ip override from REMOTE_ADDR
 *
 * @param array<string, mixed> $server
 * @param array<string, mixed> $get
 * @param string $rawBody
 * @param callable $rpcCaller fn(array $params): mixed
 * @return array{status: int, headers: array<string, string>, body: ?array<string, mixed>}
 */
function roapi_handle_http_request(array $server, array $get, string $rawBody, callable $rpcCaller): array
{
    $headers = roapi_security_headers();
    $errorResponse = static function (int $httpStatus, int $code, string $message) use ($headers): array {
        return [
            "status" => $httpStatus,
            "headers" => $headers,
            "body" => [
                "response" => null,
                "error" => [
                    "code" => $code,
                    "message" => $message,
                ],
            ],
        ];
    };

    try {
        $method = strtoupper((string)($server['REQUEST_METHOD'] ?? 'GET'));
        if ($method === 'OPTIONS') {
            return [
                "status" => 204,
                "headers" => $headers,
                "body" => null,
            ];
        }

        if (!in_array($method, ['POST', 'GET'], true)) {
            return $errorResponse(405, 405, "Method not allowed. Use POST or GET.");
        }

        // WHY: Tokens in URL query strings leak into NGINX access logs, proxy logs,
        // and browser history. Fail closed before reading or logging any query values.
        if (roapi_has_query_token($get, $server)) {
            return $errorResponse(
                400,
                400,
                "Passing API tokens in URL query parameters (?token=) is disabled to prevent access-log leakage. Send the token via the 'Authorization: Bearer <token>' or 'X-OMV-RO-Token' HTTP header."
            );
        }

        $params = [];
        if ($method === 'POST') {
            // WHY: Require application/json on POST to match OMV 8.9.4-1 CSRF hardening;
            // cross-origin HTML forms and text/plain requests cannot set application/json
            // without a CORS preflight.
            if (roapi_parse_media_type($server) !== 'application/json') {
                return $errorResponse(
                    415,
                    415,
                    "Unsupported Media Type. POST requests must use 'Content-Type: application/json'."
                );
            }

            if (strlen($rawBody) > OMV_RO_API_MAX_BODY_BYTES) {
                return $errorResponse(
                    413,
                    413,
                    sprintf("Request body exceeds maximum allowed size (%d bytes).", OMV_RO_API_MAX_BODY_BYTES)
                );
            }

            if (trim($rawBody) !== '') {
                $decoded = json_decode($rawBody, true);
                if (!is_array($decoded)) {
                    return $errorResponse(400, 400, "Invalid JSON request body.");
                }
                // Enforce RoApi::query allow-list whenever service/method appear in the payload,
                // even if params is omitted or null.
                if (array_key_exists('service', $decoded) && $decoded['service'] !== null && $decoded['service'] !== '') {
                    if (!is_string($decoded['service']) || !in_array($decoded['service'], ['RoApi', 'RoApiProxy'], true)) {
                        return $errorResponse(
                            403,
                            403,
                            "Only service 'RoApi' method 'query' is permitted on /ro-api.php."
                        );
                    }
                }
                if (array_key_exists('method', $decoded) && $decoded['method'] !== null && $decoded['method'] !== '') {
                    if (!is_string($decoded['method']) || $decoded['method'] !== 'query') {
                        return $errorResponse(
                            403,
                            403,
                            "Only method 'query' is permitted on /ro-api.php."
                        );
                    }
                }
                // Accept both standard OMV JSON-RPC envelope {"service":"RoApi","method":"query","params":{...}}
                // and direct parameter objects {"section":"overview"}
                if (array_key_exists('params', $decoded)) {
                    if ($decoded['params'] !== null && !is_array($decoded['params'])) {
                        return $errorResponse(400, 400, "Invalid 'params' field in JSON request body; expected object.");
                    }
                    $params = is_array($decoded['params']) ? $decoded['params'] : [];
                } else {
                    unset($decoded['service'], $decoded['method'], $decoded['options']);
                    $params = $decoded;
                }
            }
        }

        // Merge allowed GET query parameters if not already present in POST body (never 'token')
        foreach (['section', 'devicefile', 'logfile', 'limit', 'rpc_service', 'rpc_method', 'rpc_params'] as $key) {
            if (!isset($params[$key]) && array_key_exists($key, $get)) {
                if (!is_scalar($get[$key])) {
                    return $errorResponse(
                        400,
                        400,
                        sprintf("Query parameter '%s' must be a scalar value.", $key)
                    );
                }
                $valStr = trim((string)$get[$key]);
                if ($key === 'limit') {
                    if (!ctype_digit($valStr) || (int)$valStr < 1) {
                        return $errorResponse(400, 400, "Query parameter 'limit' must be a positive integer.");
                    }
                    $params[$key] = (int)$valStr;
                } else {
                    $params[$key] = (string)$get[$key];
                }
            }
        }

        // Header-first token extraction: Authorization: Bearer -> X-OMV-RO-Token -> legacy JSON body fallback
        $headerToken = '';
        $authHeader = trim((string)($server['HTTP_AUTHORIZATION'] ?? $server['REDIRECT_HTTP_AUTHORIZATION'] ?? ''));
        if (preg_match('/^Bearer\s+(\S+)$/i', $authHeader, $matches)) {
            $headerToken = $matches[1];
        } elseif (!empty($server['HTTP_X_OMV_RO_TOKEN'])) {
            $headerToken = trim((string)$server['HTTP_X_OMV_RO_TOKEN']);
        }

        if ($headerToken !== '') {
            $params['token'] = $headerToken;
        } elseif (isset($params['token']) && !is_string($params['token'])) {
            $params['token'] = '';
        }

        // Always overwrite _client_ip from the server transport peer (empty fails closed)
        $params['_client_ip'] = trim((string)($server['REMOTE_ADDR'] ?? ''));

        $response = $rpcCaller($params);

        return [
            "status" => 200,
            "headers" => $headers,
            "body" => [
                "response" => $response,
                "error" => null,
            ],
        ];
    } catch (\Throwable $e) {
        $code = (int)$e->getCode();
        if ($code >= 400 && $code < 500) {
            return $errorResponse($code, $code, $e->getMessage());
        }
        return $errorResponse(
            500,
            500,
            "Internal server error while processing Read-Only API request."
        );
    }
}

if (!defined('OMV_RO_API_LIBRARY_ONLY')) {
    try {
        require_once("openmediavault/autoloader.inc");
        require_once("openmediavault/globals.inc");
        require_once("openmediavault/functions.inc");

        $rawBody = '';
        if (strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET')) === 'POST') {
            $body = file_get_contents("php://input", false, null, 0, OMV_RO_API_MAX_BODY_BYTES + 1);
            $rawBody = is_string($body) ? $body : '';
        }

        $result = roapi_handle_http_request(
            $_SERVER,
            $_GET,
            $rawBody,
            static function (array $params) {
                $context = [
                    "username" => "admin",
                    "role" => OMV_ROLE_ADMINISTRATOR,
                ];
                return \OMV\Rpc\Rpc::call(
                    "RoApi",
                    "query",
                    $params,
                    $context,
                    \OMV\Rpc\Rpc::MODE_REMOTE,
                    true
                );
            }
        );
    } catch (\Throwable $e) {
        $result = [
            "status" => 500,
            "headers" => roapi_security_headers(),
            "body" => [
                "response" => null,
                "error" => [
                    "code" => 500,
                    "message" => "Internal server error while initializing Read-Only API endpoint.",
                ],
            ],
        ];
    }

    foreach ($result['headers'] as $name => $value) {
        header($name . ": " . $value);
    }
    http_response_code($result['status']);
    if ($result['body'] !== null) {
        $encoded = json_encode($result['body'], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        if ($encoded === false) {
            http_response_code(500);
            echo '{"response":null,"error":{"code":500,"message":"Failed to encode Read-Only API JSON response."}}';
        } else {
            echo $encoded;
        }
    }
}
