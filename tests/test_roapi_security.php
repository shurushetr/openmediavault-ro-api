<?php
/**
 * Negative AuthZ, redaction, OMV 8 runtime parity, and endpoint hardening tests
 * for openmediavault-ro-api. Runs on PHP 8.2 and PHP 8.4 with zero external deps.
 */

declare(strict_types=1);

namespace {
    define('OMV_ROLE_ADMINISTRATOR', 1);
    define('OMV_RO_API_LIBRARY_ONLY', true);

    // Fail tests immediately on any PHP 8.2 / 8.4 deprecation, warning, or notice.
    set_error_handler(static function (int $severity, string $message, string $file, int $line): bool {
        if ($severity === E_DEPRECATED || $severity === E_USER_DEPRECATED) {
            throw new \ErrorException($message, 0, $severity, $file, $line);
        }
        if ((error_reporting() & $severity) !== 0) {
            throw new \ErrorException($message, 0, $severity, $file, $line);
        }
        return false;
    });
}

namespace OMV {
    class HttpErrorException extends \RuntimeException
    {
        private int $httpStatusCode;

        public function __construct(int $httpStatusCode, string $message = "")
        {
            $this->httpStatusCode = $httpStatusCode;
            parent::__construct($message, $httpStatusCode);
        }

        public function getHttpStatusCode(): int
        {
            return $this->httpStatusCode;
        }
    }

    class Environment
    {
        public static function get(string $key, $default = null)
        {
            return $default;
        }
    }
}

namespace OMV\Config {
    class Database
    {
        public static array $mockConfig = [];
        private static ?Database $instance = null;

        public static function getInstance(): Database
        {
            if (self::$instance === null) {
                self::$instance = new self();
            }
            return self::$instance;
        }

        public function getAssoc(string $id): array
        {
            return self::$mockConfig;
        }
    }
}

namespace OMV\Rpc {
    abstract class ServiceAbstract
    {
        protected array $registeredMethods = [];

        protected function registerMethod(string $name): void
        {
            $this->registeredMethods[$name] = true;
        }

        public function hasMethod(string $name): bool
        {
            return isset($this->registeredMethods[$name]);
        }

        protected function validateMethodContext(array $context, array $required): void
        {
            if (($context['role'] ?? 0) !== ($required['role'] ?? OMV_ROLE_ADMINISTRATOR)) {
                throw new \OMV\HttpErrorException(403, "Forbidden context");
            }
        }

        protected function validateMethodParams(array $params, string $schemaId): void
        {
            // Schema validation is enforced by OMV's DataModel validator at runtime.
        }

        protected function getAdminContext(): array
        {
            return ["username" => "admin", "role" => OMV_ROLE_ADMINISTRATOR];
        }
    }

    class FakePluginService
    {
        private string $name;
        private array $methods;

        public function __construct(string $name, array $methods)
        {
            $this->name = $name;
            $this->methods = $methods;
        }

        public function getName(): string
        {
            return $this->name;
        }

        public function hasMethod(string $method): bool
        {
            return in_array($method, $this->methods, true);
        }
    }

    class ServiceManager
    {
        public static array $services = [];
        private static ?ServiceManager $instance = null;

        public static function getInstance(): ServiceManager
        {
            if (self::$instance === null) {
                self::$instance = new self();
            }
            return self::$instance;
        }

        public function getService(string $name)
        {
            return self::$services[$name] ?? false;
        }
    }

    class Rpc
    {
        public const MODE_LOCAL = 1;
        public const MODE_REMOTE = 2;

        /** @var callable|null */
        public static $handler = null;

        public static function call(
            string $service,
            string $method,
            $params,
            array $context,
            int $mode = self::MODE_LOCAL,
            bool $restore = false
        ) {
            if (is_callable(self::$handler)) {
                return (self::$handler)($service, $method, $params, $context);
            }
            throw new \RuntimeException("Unmocked RPC call: {$service}::{$method}");
        }
    }
}

namespace {
    require_once dirname(__DIR__) . '/var/www/openmediavault/ro-api.php';
    require_once dirname(__DIR__) . '/usr/share/openmediavault/engined/rpc/roapi.inc';

    $failures = 0;
    $assertions = 0;

    function assertTrue(bool $cond, string $label): void
    {
        global $failures, $assertions;
        $assertions++;
        if (!$cond) {
            $failures++;
            fwrite(STDERR, "FAIL: {$label}\n");
        }
    }

    function assertSame($expected, $actual, string $label): void
    {
        global $failures, $assertions;
        $assertions++;
        if ($expected !== $actual) {
            $failures++;
            fwrite(
                STDERR,
                "FAIL: {$label}\n  expected: " . json_encode($expected) . "\n  actual:   " . json_encode($actual) . "\n"
            );
        }
    }

    function invokePrivate(object $obj, string $method, array $args = [])
    {
        $rm = new \ReflectionMethod($obj, $method);
        return $rm->invokeArgs($obj, $args);
    }

    // -------------------------------------------------------------------------
    // 1. /ro-api.php endpoint security tests
    // -------------------------------------------------------------------------
    $noopCaller = static function (array $params): array {
        return ["captured" => $params];
    };

    // 1a. Reject POST without Content-Type: application/json (HTTP 415)
    foreach (['', 'text/plain', 'application/x-www-form-urlencoded'] as $badCt) {
        $res = roapi_handle_http_request(
            [
                'REQUEST_METHOD' => 'POST',
                'CONTENT_TYPE' => $badCt,
                'HTTP_AUTHORIZATION' => 'Bearer ' . str_repeat('a', 64),
                'REMOTE_ADDR' => '192.0.2.10',
            ],
            [],
            json_encode(['section' => 'overview']),
            $noopCaller
        );
        assertSame(415, $res['status'], "POST with Content-Type='{$badCt}' must return 415");
        assertSame('DENY', $res['headers']['X-Frame-Options'], "415 includes X-Frame-Options: DENY");
        assertSame('no-referrer', $res['headers']['Referrer-Policy'], "415 includes Referrer-Policy: no-referrer");
        assertSame('nosniff', $res['headers']['X-Content-Type-Options'], "415 includes X-Content-Type-Options: nosniff");
    }

    // 1b. Accept POST with Content-Type: application/json; charset=utf-8
    $res = roapi_handle_http_request(
        [
            'REQUEST_METHOD' => 'POST',
            'CONTENT_TYPE' => 'application/json; charset=utf-8',
            'HTTP_AUTHORIZATION' => 'Bearer ' . str_repeat('b', 64),
            'REMOTE_ADDR' => '192.0.2.20',
        ],
        [],
        json_encode(['service' => 'RoApi', 'method' => 'query', 'params' => ['section' => 'users', '_client_ip' => '127.0.0.1']]),
        $noopCaller
    );
    assertSame(200, $res['status'], "POST with application/json; charset=utf-8 succeeds");
    assertSame('192.0.2.20', $res['body']['response']['captured']['_client_ip'], "_client_ip is overwritten by REMOTE_ADDR");
    assertSame(str_repeat('b', 64), $res['body']['response']['captured']['token'], "Bearer header populates token");

    // 1c. Reject ?token= and ?TOKEN= in query string (HTTP 400), including raw QUERY_STRING encodings
    foreach (['token', 'TOKEN', 'Token'] as $qKey) {
        $res = roapi_handle_http_request(
            [
                'REQUEST_METHOD' => 'GET',
                'HTTP_AUTHORIZATION' => 'Bearer ' . str_repeat('c', 64),
                'REMOTE_ADDR' => '192.0.2.30',
            ],
            ['section' => 'overview', $qKey => 'leaked-query-secret'],
            '',
            $noopCaller
        );
        assertSame(400, $res['status'], "GET with ?{$qKey}= must fail closed with 400");
        assertTrue(
            strpos((string)$res['body']['error']['message'], 'leaked-query-secret') === false,
            "400 error message must never echo query token"
        );
    }
    foreach (['%74oken=leaked', 'token[]=leaked', 'section=overview&TOKEN=leaked'] as $rawQs) {
        $resRawQs = roapi_handle_http_request(
            ['REQUEST_METHOD' => 'GET', 'QUERY_STRING' => $rawQs, 'REMOTE_ADDR' => '192.0.2.30'],
            [],
            '',
            $noopCaller
        );
        assertSame(400, $resRawQs['status'], "Raw QUERY_STRING '{$rawQs}' must fail closed with 400");
    }

    // 1c-2. OPTIONS returns 204; non-scalar query params and invalid limit return 400
    $resOpts = roapi_handle_http_request(['REQUEST_METHOD' => 'OPTIONS'], [], '', $noopCaller);
    assertSame(204, $resOpts['status'], "OPTIONS returns 204");
    assertSame(null, $resOpts['body'], "OPTIONS body is null");

    $resArrQuery = roapi_handle_http_request(
        ['REQUEST_METHOD' => 'GET', 'REMOTE_ADDR' => '192.0.2.31'],
        ['section' => ['overview']],
        '',
        $noopCaller
    );
    assertSame(400, $resArrQuery['status'], "Non-scalar GET ?section[]= returns 400");

    $resBadLimit = roapi_handle_http_request(
        ['REQUEST_METHOD' => 'GET', 'REMOTE_ADDR' => '192.0.2.31'],
        ['section' => 'logs', 'limit' => 'abc'],
        '',
        $noopCaller
    );
    assertSame(400, $resBadLimit['status'], "Non-numeric GET ?limit=abc returns 400");

    // 1d. Header-first precedence, trailing whitespace on Bearer, X-OMV-RO-Token, legacy body fallback, missing REMOTE_ADDR
    $resHeaderWins = roapi_handle_http_request(
        [
            'REQUEST_METHOD' => 'POST',
            'CONTENT_TYPE' => 'application/json',
            'HTTP_AUTHORIZATION' => 'Bearer header-token-12345678901234567890   ',
            'HTTP_X_OMV_RO_TOKEN' => 'x-header-token-12345678901234567890',
            'REMOTE_ADDR' => '192.0.2.40',
        ],
        [],
        json_encode(['section' => 'overview', 'token' => 'body-token-12345678901234567890']),
        $noopCaller
    );
    assertSame(
        'header-token-12345678901234567890',
        $resHeaderWins['body']['response']['captured']['token'],
        "Authorization: Bearer (even with trailing spaces) takes precedence"
    );

    $resXHeader = roapi_handle_http_request(
        [
            'REQUEST_METHOD' => 'GET',
            'HTTP_X_OMV_RO_TOKEN' => 'x-header-only-token-1234567890123456',
        ],
        ['section' => 'overview'],
        '',
        $noopCaller
    );
    assertSame(
        'x-header-only-token-1234567890123456',
        $resXHeader['body']['response']['captured']['token'],
        "X-OMV-RO-Token header populates token"
    );
    assertSame(
        '',
        $resXHeader['body']['response']['captured']['_client_ip'],
        "Missing REMOTE_ADDR yields empty _client_ip (never fails open to 127.0.0.1)"
    );

    $resBodyFallback = roapi_handle_http_request(
        [
            'REQUEST_METHOD' => 'POST',
            'CONTENT_TYPE' => 'application/json',
            'REMOTE_ADDR' => '192.0.2.41',
        ],
        [],
        json_encode(['section' => 'overview', 'token' => 'legacy-body-token-123456789012345678']),
        $noopCaller
    );
    assertSame(
        'legacy-body-token-123456789012345678',
        $resBodyFallback['body']['response']['captured']['token'],
        "Legacy JSON body params.token fallback remains supported"
    );

    $resNonStringTok = roapi_handle_http_request(
        ['REQUEST_METHOD' => 'POST', 'CONTENT_TYPE' => 'application/json', 'REMOTE_ADDR' => '192.0.2.42'],
        [],
        json_encode(['section' => 'overview', 'token' => ['array_bypass']]),
        $noopCaller
    );
    assertSame('', $resNonStringTok['body']['response']['captured']['token'], "Non-string body token coerced to empty");

    $resBadJson = roapi_handle_http_request(
        ['REQUEST_METHOD' => 'POST', 'CONTENT_TYPE' => 'application/json', 'REMOTE_ADDR' => '192.0.2.42'],
        [],
        '{not-json',
        $noopCaller
    );
    assertSame(400, $resBadJson['status'], "Malformed JSON body returns 400");

    // 1e. Reject oversized POST body (HTTP 413), bad methods (405), and non-RoApi services/methods (403) even without params
    $resBig = roapi_handle_http_request(
        ['REQUEST_METHOD' => 'POST', 'CONTENT_TYPE' => 'application/json', 'REMOTE_ADDR' => '192.0.2.50'],
        [],
        str_repeat('x', OMV_RO_API_MAX_BODY_BYTES + 1),
        $noopCaller
    );
    assertSame(413, $resBig['status'], "Oversized POST body returns 413");

    $resDelete = roapi_handle_http_request(['REQUEST_METHOD' => 'DELETE'], [], '', $noopCaller);
    assertSame(405, $resDelete['status'], "DELETE returns 405");

    foreach ([
        ['service' => 'System', 'method' => 'reboot', 'params' => []],
        ['service' => 'System', 'method' => 'reboot'],
        ['service' => 'System', 'method' => 'reboot', 'params' => null],
        ['service' => 'RoApi', 'method' => 'set', 'params' => []],
        ['service' => 'RoApi', 'method' => 'set'],
    ] as $idx => $badEnvelope) {
        $resBadEnv = roapi_handle_http_request(
            ['REQUEST_METHOD' => 'POST', 'CONTENT_TYPE' => 'application/json', 'REMOTE_ADDR' => '192.0.2.51'],
            [],
            json_encode($badEnvelope),
            $noopCaller
        );
        assertSame(403, $resBadEnv['status'], "Disallowed service/method envelope #{$idx} returns 403");
    }

    // 1f. Sanitize unexpected 500 exceptions while preserving 4xx HttpErrorException messages
    $res500 = roapi_handle_http_request(
        ['REQUEST_METHOD' => 'GET', 'REMOTE_ADDR' => '127.0.0.1'],
        ['section' => 'overview'],
        '',
        static function (array $params): void {
            throw new \RuntimeException("Sensitive internal path /etc/openmediavault/config.xml failed");
        }
    );
    assertSame(500, $res500['status'], "Unexpected RuntimeException returns 500");
    assertTrue(
        strpos((string)$res500['body']['error']['message'], '/etc/openmediavault') === false,
        "500 error response never leaks internal paths"
    );

    // -------------------------------------------------------------------------
    // 2. OMVRpcServiceRoApi unit & negative AuthZ tests
    // -------------------------------------------------------------------------
    $svc = new \OMVRpcServiceRoApi();

    // 2a. Read-only RPC method filter (word boundaries, secret/raw-file blocks, *Bg blocks)
    assertTrue(invokePrivate($svc, 'isReadOnlyRpcMethod', ['WriteCache', 'getSettings']), "Allow WriteCache::getSettings");
    assertTrue(invokePrivate($svc, 'isReadOnlyRpcMethod', ['EnvVars', 'getList']), "Allow EnvVars::getList");
    assertTrue(invokePrivate($svc, 'isReadOnlyRpcMethod', ['CollectdDisk', 'enumerate']), "Allow CollectdDisk::enumerate");
    assertTrue(invokePrivate($svc, 'isReadOnlyRpcMethod', ['Compose', 'getContainerList']), "Allow Compose::getContainerList");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['UserMgmt', 'getUserList']), "Block raw UserMgmt in rpc_inspect (use section=users)");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['CertificateMgmt', 'get']), "Block CertificateMgmt in rpc_inspect");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['Compose', 'getFile']), "Block Compose::getFile");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['Compose', 'getGlobalEnv']), "Block Compose::getGlobalEnv");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['LogFile', 'getContent']), "Block LogFile::getContent");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['System', 'getDiagnosticReport']), "Block System::getDiagnosticReport");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['Wireguard', 'getClientConfig']), "Block Wireguard::getClientConfig");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['System', 'getInfoBg']), "Block *Bg background RPC");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['Custom', 'issueToken']), "Block issue* prefix without word boundary");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['Custom', 'hashData']), "Block hash* prefix without word boundary");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['Custom', 'listenPort']), "Block listen* prefix without word boundary");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['Custom', 'getPrivateKey']), "Block camelCase getPrivateKey");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['Custom', 'getPasswords']), "Block plural getPasswords");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['RoApi', 'get']), "Block RoApi::get");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['Session', 'login']), "Block Session::login");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['Exec', 'getOutput']), "Block Exec::getOutput");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['UserMgmt', 'setUser']), "Block UserMgmt::setUser");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['UserMgmt', 'deleteUser']), "Block UserMgmt::deleteUser");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['UserMgmt', 'authUser']), "Block UserMgmt::authUser");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['Config', 'applyChanges']), "Block Config::applyChanges");
    assertTrue(!invokePrivate($svc, 'isReadOnlyRpcMethod', ['WriteCache', 'doFlush']), "Block WriteCache::doFlush");

    // 2b. Redaction of nested keys, EnvVars/BorgBackup/key-value pairs, multiline strings, and quoted logs
    $patterns = invokePrivate($svc, 'parseRedactPatterns', ['']);
    $syntheticPem = "-----BEGIN " . "RSA PRIVATE KEY-----\nSYNTHETIC_PEM_BODY_12345\n-----END " . "RSA PRIVATE KEY-----";
    $redacted = invokePrivate($svc, 'redactSecrets', [[
        'password' => 'topsecret',
        'passno' => '2',
        'client_credentials_configured' => false,
        'passwordauthentication' => true,
        'auth' => 'dXNlcjpwYXNz',
        'auth_header' => 'Bearer secret-hdr',
        'auth-header' => 'secret-dash-hdr',
        'auth_headers' => 'secret-plural-hdr',
        'authorization' => 'Basic dXNlcjpwYXNz',
        'basic_auth' => 'user:secret',
        'redis_auth' => 'redis-secret',
        'proxy_auth' => 'proxy-secret',
        'docker_auth' => 'base64-docker-secret',
        'available_sources' => [
            'auth' => 'spoofed-secret-outside-logs',
        ],
        'nested' => ['privatekey' => 'synthetic-key-material', 'safe' => 'hello'],
        'env_vars' => [
            ['name' => 'OMV_DB_PASSWORD', 'value' => 'hunter2'],
            ['name' => 'OMV_API_KEY', 'value' => 'k_live_999'],
            ['name' => 'DB_PASS', 'value' => 'pass123'],
            ['name' => 'API_KEYS', 'value' => 'k1,k2'],
            ['name' => 'TOKEN_VALUE', 'value' => 'tok-val'],
            ['name' => 'PRIVATE_KEY_PEM', 'value' => 'pem-data'],
            ['name' => 'DATABASE_URL', 'value' => 'postgres://u:p@db/app'],
            ['name' => 'OMV_NGINX_SITE_WEBGUI_FASTCGI_READ_TIMEOUT', 'value' => '60s'],
        ],
        'kv_records' => [
            ['key' => 'API_SECRET', 'value' => 'kv-secret-val'],
        ],
        'borg_vars' => [
            ['envname' => 'BORG_PASSPHRASE', 'envvalue' => 'my-borg-pass'],
        ],
        'wireguard_conf' => "[Interface]\nPrivateKey = " . str_repeat('a', 12) . "=\nPresharedKey = " . str_repeat('b', 12) . "=\n",
        'pem_blob' => $syntheticPem,
    ], $patterns]);
    assertSame('***REDACTED***', $redacted['password'], "Top-level password redacted");
    assertSame('2', $redacted['passno'], "Benign fstab passno field preserved");
    assertSame(false, $redacted['client_credentials_configured'], "Boolean metadata flag preserved");
    assertSame(true, $redacted['passwordauthentication'], "Boolean SSH auth flag preserved");
    assertSame('***REDACTED***', $redacted['auth'], "Bare auth secret redacted");
    assertSame('***REDACTED***', $redacted['auth_header'], "auth_header redacted");
    assertSame('***REDACTED***', $redacted['auth-header'], "auth-header redacted");
    assertSame('***REDACTED***', $redacted['auth_headers'], "auth_headers redacted");
    assertSame('***REDACTED***', $redacted['authorization'], "authorization header redacted");
    assertSame('***REDACTED***', $redacted['basic_auth'], "basic_auth redacted");
    assertSame('***REDACTED***', $redacted['redis_auth'], "redis_auth redacted");
    assertSame('***REDACTED***', $redacted['proxy_auth'], "proxy_auth redacted");
    assertSame('***REDACTED***', $redacted['docker_auth'], "docker_auth redacted");
    assertSame('***REDACTED***', $redacted['available_sources']['auth'], "Spoofed available_sources.auth redacted outside section=logs");
    assertSame('***REDACTED***', $redacted['nested']['privatekey'], "Nested privatekey redacted");
    assertSame('hello', $redacted['nested']['safe'], "Benign field preserved");
    assertSame('***REDACTED***', $redacted['env_vars'][0]['value'], "EnvVars PASSWORD value redacted");
    assertSame('***REDACTED***', $redacted['env_vars'][1]['value'], "EnvVars API_KEY value redacted");
    assertSame('***REDACTED***', $redacted['env_vars'][2]['value'], "EnvVars DB_PASS value redacted");
    assertSame('***REDACTED***', $redacted['env_vars'][3]['value'], "EnvVars API_KEYS value redacted");
    assertSame('***REDACTED***', $redacted['env_vars'][4]['value'], "EnvVars TOKEN_VALUE value redacted");
    assertSame('***REDACTED***', $redacted['env_vars'][5]['value'], "EnvVars PRIVATE_KEY_PEM value redacted");
    assertSame('***REDACTED***', $redacted['env_vars'][6]['value'], "EnvVars DATABASE_URL value redacted");
    assertSame('60s', $redacted['env_vars'][7]['value'], "Non-secret EnvVars value preserved");
    assertSame('***REDACTED***', $redacted['kv_records'][0]['value'], "Generic key+value secret record redacted");
    assertSame('***REDACTED***', $redacted['borg_vars'][0]['envvalue'], "BorgBackup PASSPHRASE envvalue redacted");
    assertTrue(strpos($redacted['wireguard_conf'], str_repeat('a', 12)) === false, "Inline WireGuard PrivateKey scrubbed");
    assertTrue(strpos($redacted['wireguard_conf'], str_repeat('b', 12)) === false, "Inline WireGuard PresharedKey scrubbed");
    assertTrue(strpos($redacted['pem_blob'], 'SYNTHETIC_PEM_BODY_12345') === false, "Inline PEM private key scrubbed");

    $sanitizedLog = invokePrivate($svc, 'sanitizeLogString', [
        'password="quoted-secret" Authorization: Bearer abc+def/123== Basic dXNlcjpwYXNz X-OMV-RO-Token: tok999',
    ]);
    assertTrue(strpos($sanitizedLog, 'quoted-secret') === false, "Quoted password redacted in logs");
    assertTrue(strpos($sanitizedLog, 'abc+def/123==') === false, "RFC 6750 Bearer token redacted in logs");
    assertTrue(strpos($sanitizedLog, 'dXNlcjpwYXNz') === false, "Basic auth redacted in logs");
    assertTrue(strpos($sanitizedLog, 'tok999') === false, "X-OMV-RO-Token redacted in logs");

    // 2c. UserMgmt explicit allow-list projection
    $projectedUser = invokePrivate($svc, 'sanitizeUserRecord', [[
        'name' => 'alice',
        'uid' => 1001,
        'gid' => 100,
        'comment' => 'Media share user',
        'dir' => '/home/alice',
        'shell' => '/usr/sbin/nologin',
        'groups' => ['users', 'media'],
        'system' => false,
        'disallowusermod' => true,
        'email' => 'alice@example.com',
        'password' => '$6$rounds=5000$fakehash',
        'shadow' => '$y$j9T$fakeshadow',
        'lastchanged' => '20174',
        'sshpubkeys' => ['ssh-ed25519 AAAA... alice@laptop'],
    ]]);
    assertSame('alice', $projectedUser['name'], "User name kept");
    assertSame(1001, $projectedUser['uid'], "User uid kept");
    assertSame(1, $projectedUser['sshpubkeys_count'], "User sshpubkeys reduced to count");
    foreach (['password', 'shadow', 'lastchanged', 'email', 'sshpubkeys'] as $stripped) {
        assertTrue(!array_key_exists($stripped, $projectedUser), "User field '{$stripped}' must be stripped");
    }

    // 2d. IPv4 + IPv6 CIDR allowlist, IPv4-mapped IPv6, fail-closed loopback/empty, Infisical URL & HTTP status guard
    assertTrue(invokePrivate($svc, 'isIpAllowed', ['192.168.1.42', '192.168.1.0/24']), "IPv4 CIDR allow");
    assertTrue(!invokePrivate($svc, 'isIpAllowed', ['192.168.2.42', '192.168.1.0/24']), "IPv4 CIDR deny");
    assertTrue(invokePrivate($svc, 'isIpAllowed', ['fd12:3456::1', 'fd00::/8']), "IPv6 CIDR allow");
    assertTrue(!invokePrivate($svc, 'isIpAllowed', ['2001:db8::1', 'fd00::/8']), "IPv6 CIDR deny");
    assertTrue(invokePrivate($svc, 'isIpAllowed', ['fd00::0001', 'fd00::1']), "Canonical IPv6 exact match");
    assertTrue(invokePrivate($svc, 'isIpAllowed', ['::ffff:192.168.1.42', '192.168.1.0/24']), "IPv4-mapped IPv6 allow");
    assertTrue(invokePrivate($svc, 'isIpAllowed', ['::ffff:c0a8:012a', '192.168.1.0/24']), "Hex IPv4-mapped IPv6 allow");
    assertTrue(!invokePrivate($svc, 'isIpAllowed', ['127.0.0.1', '192.168.1.0/24']), "Loopback denied when omitted from allowedips");
    assertTrue(!invokePrivate($svc, 'isIpAllowed', ['::1', '192.168.1.0/24']), "IPv6 loopback denied when omitted from allowedips");
    assertTrue(!invokePrivate($svc, 'isIpAllowed', ['', '127.0.0.1, 192.168.1.0/24']), "Empty client IP fails closed");
    assertTrue(!invokePrivate($svc, 'matchCidr', ['192.168.1.1', '192.168.1.0', 33]), "Out-of-range IPv4 prefix rejected");
    assertTrue(!invokePrivate($svc, 'matchCidr', ['fd00::1', 'fd00::', 129]), "Out-of-range IPv6 prefix rejected");
    assertTrue(invokePrivate($svc, 'matchCidr', ['192.168.1.1', '0.0.0.0', 0]), "IPv4 /0 matches");
    assertTrue(invokePrivate($svc, 'matchCidr', ['fd00::1', 'fd00::1', 128]), "IPv6 /128 matches");

    assertTrue(invokePrivate($svc, 'validateInfisicalBaseUrl', ['https://app.infisical.com']), "Allow https Infisical URL");
    assertTrue(!invokePrivate($svc, 'validateInfisicalBaseUrl', ['file:///etc/shadow']), "Block file:// Infisical URL");
    assertTrue(!invokePrivate($svc, 'validateInfisicalBaseUrl', ['php://filter/resource=/etc/passwd']), "Block php:// Infisical URL");
    assertTrue(!invokePrivate($svc, 'validateInfisicalBaseUrl', ['https://user:pass@app.infisical.com']), "Block embedded creds in Infisical URL");
    assertTrue(!invokePrivate($svc, 'validateInfisicalBaseUrl', ['https://app.infisical.com?x=1']), "Block query in Infisical URL");
    assertTrue(!invokePrivate($svc, 'validateInfisicalBaseUrl', ['https://app.infisical.com#frag']), "Block fragment in Infisical URL");
    assertSame(200, invokePrivate($svc, 'extractHttpCode', [['HTTP/1.1 302 Found', 'HTTP/1.1 200 OK']]), "extractHttpCode returns final HTTP status");

    // 2e. Full query() AuthZ denial matrix & OMV 8 runtime parity
    $validToken = str_repeat('f', 64);
    \OMV\Config\Database::$mockConfig = [
        'enable' => true,
        'apitoken' => $validToken,
        'allowedips' => '192.0.2.0/24',
        'faildelayms' => 0,
        'auditlog' => 'off',
        'allow_users' => true,
        'allow_omv_extras' => true,
        'redactpatterns' => 'password,passwd,secret,token,apitoken,privatekey,passphrase,shadow,psk,key',
    ];
    $adminCtx = ['username' => 'admin', 'role' => OMV_ROLE_ADMINISTRATOR];

    // Invalid token -> 401
    $caught = null;
    try {
        $svc->query(['token' => 'wrong', 'section' => 'users', '_client_ip' => '192.0.2.10'], $adminCtx);
    } catch (\OMV\HttpErrorException $e) {
        $caught = $e->getHttpStatusCode();
    }
    assertSame(401, $caught, "Invalid token throws 401");

    // Disallowed IP -> 403
    $caught = null;
    try {
        $svc->query(['token' => $validToken, 'section' => 'users', '_client_ip' => '198.51.100.9'], $adminCtx);
    } catch (\OMV\HttpErrorException $e) {
        $caught = $e->getHttpStatusCode();
    }
    assertSame(403, $caught, "Disallowed IP throws 403");

    // Disabled allow_users scope -> 403
    \OMV\Config\Database::$mockConfig['allow_users'] = false;
    $caught = null;
    try {
        $svc->query(['token' => $validToken, 'section' => 'users', '_client_ip' => '192.0.2.10'], $adminCtx);
    } catch (\OMV\HttpErrorException $e) {
        $caught = $e->getHttpStatusCode();
    }
    assertSame(403, $caught, "Disabled allow_users scope throws 403");

    // Enabled allow_users -> 200 with redacted UserMgmt output
    \OMV\Config\Database::$mockConfig['allow_users'] = true;
    \OMV\Rpc\Rpc::$handler = static function (string $service, string $method, $params, array $ctx) {
        if ($service === 'UserMgmt' && $method === 'getUserList') {
            return [
                'total' => 1,
                'data' => [[
                    'name' => 'bob',
                    'uid' => 1002,
                    'gid' => 100,
                    'groups' => ['users'],
                    'password' => '$6$should-never-leak',
                    'email' => 'bob@example.com',
                    'sshpubkeys' => ['ssh-ed25519 AAAA...'],
                ]],
            ];
        }
        if ($service === 'UserMgmt' && $method === 'getGroupList') {
            return [
                'total' => 1,
                'data' => [['name' => 'users', 'gid' => 100, 'members' => ['bob'], 'system' => false, 'comment' => '']],
            ];
        }
        if ($service === 'WriteCache' && $method === 'getSettings') {
            return ['enable' => true, 'status' => 'tmpfs 1G 12M'];
        }
        if ($service === 'WriteCache' && $method === 'getCompressionAlgorithms') {
            return [['value' => 'zstd', 'text' => 'zstd']];
        }
        if ($service === 'EnvVars' && $method === 'getList') {
            return [
                'total' => 2,
                'data' => [
                    ['name' => 'OMV_SECRET_TOKEN', 'value' => 'raw-secret-value'],
                    ['name' => 'OMV_WEBGUI_PORT', 'value' => '80'],
                ],
            ];
        }
        if ($service === 'CollectdDisk' && $method === 'enumerate') {
            return [['devicefile' => '/dev/sda', 'root' => true]];
        }
        throw new \RuntimeException("Unexpected RPC {$service}::{$method}");
    };

    $usersResp = $svc->query(['token' => $validToken, 'section' => 'users', '_client_ip' => '192.0.2.10'], $adminCtx);
    assertSame(1, $usersResp['summary']['user_count'], "Users section returns user_count=1");
    assertSame('bob', $usersResp['users']['data'][0]['name'], "Users section returns projected user");
    assertTrue(!array_key_exists('password', $usersResp['users']['data'][0]), "Users section strips password");
    assertSame('1.1.1-1', $usersResp['_agent_feedback']['plugin_version'], "Plugin version synced to 1.1.1-1");

    // OMV 8 omv_extras parity: WriteCache + EnvVars + CollectdDisk active, Flashmemory + MinIO absent
    \OMV\Rpc\ServiceManager::$services = [
        'WriteCache' => new \OMV\Rpc\FakePluginService('WriteCache', ['getSettings', 'getCompressionAlgorithms']),
        'EnvVars' => new \OMV\Rpc\FakePluginService('EnvVars', ['getList']),
        'CollectdDisk' => new \OMV\Rpc\FakePluginService('CollectdDisk', ['enumerate']),
    ];
    $extrasResp = $svc->query(['token' => $validToken, 'section' => 'omv_extras', '_client_ip' => '192.0.2.10'], $adminCtx);
    assertSame(0, $extrasResp['_agent_feedback']['partial_errors_count'], "OMV 8 omv_extras has zero partial errors");
    assertTrue(in_array('WriteCache', $extrasResp['detected_plugin_rpc_services'], true), "WriteCache detected");
    assertTrue(in_array('EnvVars', $extrasResp['detected_plugin_rpc_services'], true), "EnvVars detected");
    assertTrue(in_array('CollectdDisk', $extrasResp['detected_plugin_rpc_services'], true), "CollectdDisk detected");
    assertTrue(in_array('Flashmemory', $extrasResp['not_installed_catalog_services'], true), "Absent Flashmemory skipped cleanly");
    assertTrue(in_array('MinIO', $extrasResp['not_installed_catalog_services'], true), "Absent MinIO skipped cleanly");
    assertSame(
        '***REDACTED***',
        $extrasResp['live_plugin_runtime']['EnvVars']['getList']['data'][0]['value'],
        "EnvVars secret value redacted end-to-end"
    );
    assertSame(
        '80',
        $extrasResp['live_plugin_runtime']['EnvVars']['getList']['data'][1]['value'],
        "EnvVars non-secret value preserved end-to-end"
    );
    assertSame(null, $extrasResp['config_xml_services'], "omv_extras respects allow_configxml fail-closed when unset");

    // 2f. Additional negative AuthZ / fail-closed tests
    // Missing _client_ip -> 403
    $caught = null;
    try {
        $svc->query(['token' => $validToken, 'section' => 'users'], $adminCtx);
    } catch (\OMV\HttpErrorException $e) {
        $caught = $e->getHttpStatusCode();
    }
    assertSame(403, $caught, "Missing _client_ip fails closed with 403");

    // Non-admin RPC context -> 403
    $caught = null;
    try {
        $svc->query(['token' => $validToken, 'section' => 'users', '_client_ip' => '192.0.2.10'], ['username' => 'guest', 'role' => 0]);
    } catch (\OMV\HttpErrorException $e) {
        $caught = $e->getHttpStatusCode();
    }
    assertSame(403, $caught, "Non-admin RPC context throws 403");

    // Service disabled -> 403
    \OMV\Config\Database::$mockConfig['enable'] = false;
    $caught = null;
    try {
        $svc->query(['token' => $validToken, 'section' => 'users', '_client_ip' => '192.0.2.10'], $adminCtx);
    } catch (\OMV\HttpErrorException $e) {
        $caught = $e->getHttpStatusCode();
    }
    assertSame(403, $caught, "Disabled plugin throws 403");
    \OMV\Config\Database::$mockConfig['enable'] = true;

    // Missing sensitive scope allow_rpc_inspect fails closed -> 403
    $caught = null;
    try {
        $svc->query(['token' => $validToken, 'section' => 'rpc_inspect', '_client_ip' => '192.0.2.10'], $adminCtx);
    } catch (\OMV\HttpErrorException $e) {
        $caught = $e->getHttpStatusCode();
    }
    assertSame(403, $caught, "Missing allow_rpc_inspect fails closed with 403");

    // rpc_inspect enforces owning scope (allow_shares=false blocks SMB::getSettings)
    \OMV\Config\Database::$mockConfig['allow_rpc_inspect'] = true;
    \OMV\Config\Database::$mockConfig['allow_shares'] = false;
    \OMV\Rpc\ServiceManager::$services['SMB'] = new \OMV\Rpc\FakePluginService('SMB', ['getSettings']);
    $caught = null;
    try {
        $svc->query([
            'token' => $validToken,
            'section' => 'rpc_inspect',
            'rpc_service' => 'SMB',
            'rpc_method' => 'getSettings',
            '_client_ip' => '192.0.2.10',
        ], $adminCtx);
    } catch (\OMV\HttpErrorException $e) {
        $caught = $e->getHttpStatusCode();
    }
    assertSame(403, $caught, "rpc_inspect enforces owning scope flag (allow_shares=false blocks SMB)");

    // Invalid devicefile traversal -> 400
    \OMV\Config\Database::$mockConfig['allow_disks'] = true;
    $caught = null;
    try {
        $svc->query(['token' => $validToken, 'section' => 'disks', 'devicefile' => '/dev/../../etc/passwd', '_client_ip' => '192.0.2.10'], $adminCtx);
    } catch (\OMV\HttpErrorException $e) {
        $caught = $e->getHttpStatusCode();
    }
    assertSame(400, $caught, "Traversal devicefile throws 400");

    // section=logs preserves static available_sources.auth description while keeping global auth redaction intact
    \OMV\Config\Database::$mockConfig['allow_logs'] = true;
    $logsResp = $svc->query(['token' => $validToken, 'section' => 'logs', 'logfile' => 'roapi', '_client_ip' => '192.0.2.10'], $adminCtx);
    assertSame(
        'Authentication log (LogFile::getList id=auth)',
        $logsResp['available_sources']['auth'],
        "section=logs preserves static available_sources.auth description"
    );

    // Invalid section -> 400
    $caught = null;
    try {
        $svc->query(['token' => $validToken, 'section' => 'nonexistent_scope', '_client_ip' => '192.0.2.10'], $adminCtx);
    } catch (\OMV\HttpErrorException $e) {
        $caught = $e->getHttpStatusCode();
    }
    assertSame(400, $caught, "Unsupported section throws 400");

    if ($failures > 0) {
        fwrite(STDERR, "\nPHP security test suite failed: {$failures} failure(s) out of {$assertions} assertions.\n");
        exit(1);
    }
    echo "PHP security test suite passed ({$assertions} assertions).\n";
}
