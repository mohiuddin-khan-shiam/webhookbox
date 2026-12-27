<?php

declare(strict_types=1);

use WebhookBox\Config;
use WebhookBox\Database;
use WebhookBox\HttpRouter;
use WebhookBox\ReplayClient;
use WebhookBox\SignatureVerifier;
use WebhookBox\View;
use WebhookBox\WebhookRepository;

// Serve static assets directly when using PHP's built-in development server.
if (PHP_SAPI === 'cli-server') {
    $requestPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
    if (is_string($requestPath) && $requestPath !== '/') {
        $candidate = __DIR__ . $requestPath;
        $realCandidate = realpath($candidate);
        $realBase = realpath(__DIR__);
        if (is_file($candidate) && $realCandidate !== false && $realBase !== false && str_starts_with($realCandidate, $realBase . DIRECTORY_SEPARATOR)) {
            return false;
        }
    }
}

$rootDir = dirname(__DIR__);
require_once $rootDir . '/vendor/autoload.php';

$dotEnv = Config::loadDotEnv($rootDir . '/.env');
$config = Config::fromEnvironment($dotEnv);

$dbPath = $config->databasePath;
if ($dbPath !== ':memory:' && !str_starts_with($dbPath, '/') && preg_match('/^[A-Za-z]:[\\\\\/]/', $dbPath) !== 1) {
    $dbPath = $rootDir . '/' . $dbPath;
}

$isHttps = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== '' && strtolower((string) $_SERVER['HTTPS']) !== 'off';
session_name($config->sessionCookieName);
ini_set('session.use_strict_mode', '1');
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'httponly' => true,
    'samesite' => 'Lax',
    'secure' => $isHttps,
]);
session_start();

$database = Database::fromPath($dbPath);
$repository = new WebhookRepository($database);
$verifier = new SignatureVerifier($config->stripeToleranceSeconds);
$replayClient = new ReplayClient($config->replayTimeoutSeconds, $config->allowInsecureReplay);
$view = new View();
$router = new HttpRouter($config, $repository, $verifier, $replayClient, $view);

/** @var array<string, string> $headers */
$headers = [];
foreach ($_SERVER as $key => $value) {
    if (!is_string($value)) {
        continue;
    }

    if (str_starts_with($key, 'HTTP_')) {
        $headerName = str_replace('_', '-', substr($key, 5));
        $headers[$headerName] = $value;
    } elseif ($key === 'CONTENT_TYPE') {
        $headers['Content-Type'] = $value;
    } elseif ($key === 'CONTENT_LENGTH') {
        $headers['Content-Length'] = $value;
    }
}

/** @var array<string, string> $query */
$query = [];
foreach ($_GET as $k => $v) {
    if (is_scalar($v)) {
        $query[(string) $k] = (string) $v;
    }
}

/** @var array<string, string> $post */
$post = [];
foreach ($_POST as $k => $v) {
    if (is_scalar($v)) {
        $post[(string) $k] = (string) $v;
    }
}

$rawBody = file_get_contents('php://input');
if ($rawBody === false) {
    $rawBody = '';
}

$response = $router->dispatch(
    method: (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'),
    path: (string) ($_SERVER['REQUEST_URI'] ?? '/'),
    query: $query,
    post: $post,
    headers: $headers,
    rawBody: $rawBody,
    remoteAddr: (string) ($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1'),
    session: $_SESSION,
);

http_response_code($response['status']);
foreach ($response['headers'] as $name => $value) {
    header($name . ': ' . $value);
}

echo $response['body'];
