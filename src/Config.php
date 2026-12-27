<?php

declare(strict_types=1);

namespace WebhookBox;

final readonly class Config
{
    public function __construct(
        public string $databasePath = 'storage/webhookbox.sqlite',
        public string $webhookSecret = '',
        public string $signatureProvider = 'auto',
        public int $stripeToleranceSeconds = 300,
        public string $adminToken = '',
        public int $maxBodyBytes = 1048576,
        public int $replayTimeoutSeconds = 10,
        public bool $allowInsecureReplay = false,
        public string $sessionCookieName = 'webhookbox_session',
    ) {
    }

    /**
     * @param array<string, string|int|float|bool|null> $env
     */
    public static function fromEnvironment(array $env = []): self
    {
        $lookup = static function (string $key, string $default) use ($env): string {
            if (array_key_exists($key, $env) && $env[$key] !== null) {
                return (string) $env[$key];
            }

            if (isset($_ENV[$key]) && is_scalar($_ENV[$key])) {
                return (string) $_ENV[$key];
            }

            $value = getenv($key);
            if ($value !== false) {
                return $value;
            }

            return $default;
        };

        $provider = strtolower(trim($lookup('WEBHOOKBOX_PROVIDER', 'auto')));
        if (!in_array($provider, ['auto', 'github', 'stripe', 'generic'], true)) {
            $provider = 'auto';
        }

        $tolerance = max(1, (int) $lookup('WEBHOOKBOX_STRIPE_TOLERANCE', '300'));
        $maxBodyBytes = max(1024, (int) $lookup('WEBHOOKBOX_MAX_BODY_BYTES', '1048576'));
        $replayTimeout = max(1, min(60, (int) $lookup('WEBHOOKBOX_REPLAY_TIMEOUT', '10')));
        $allowInsecureRaw = strtolower(trim($lookup('WEBHOOKBOX_ALLOW_INSECURE_REPLAY', '0')));
        $allowInsecure = in_array($allowInsecureRaw, ['1', 'true', 'yes', 'on'], true);

        return new self(
            databasePath: $lookup('WEBHOOKBOX_DB_PATH', 'storage/webhookbox.sqlite'),
            webhookSecret: $lookup('WEBHOOKBOX_SECRET', ''),
            signatureProvider: $provider,
            stripeToleranceSeconds: $tolerance,
            adminToken: $lookup('WEBHOOKBOX_ADMIN_TOKEN', ''),
            maxBodyBytes: $maxBodyBytes,
            replayTimeoutSeconds: $replayTimeout,
            allowInsecureReplay: $allowInsecure,
        );
    }

    /**
     * Parses a simple KEY=VALUE .env file without executing any code.
     *
     * @return array<string, string>
     */
    public static function loadDotEnv(string $path): array
    {
        if (!is_file($path) || !is_readable($path)) {
            return [];
        }

        $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return [];
        }

        $values = [];
        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }

            $equalsPos = strpos($trimmed, '=');
            if ($equalsPos === false) {
                continue;
            }

            $key = trim(substr($trimmed, 0, $equalsPos));
            if ($key === '' || preg_match('/^[A-Z0-9_]+$/', $key) !== 1) {
                continue;
            }

            $rawValue = trim(substr($trimmed, $equalsPos + 1));
            $length = strlen($rawValue);
            if ($length >= 2) {
                $first = $rawValue[0];
                $last = $rawValue[$length - 1];
                if (($first === '"' && $last === '"') || ($first === "'" && $last === "'")) {
                    $rawValue = substr($rawValue, 1, -1);
                }
            }

            $values[$key] = $rawValue;
        }

        return $values;
    }

    public function hasAdminGate(): bool
    {
        return $this->adminToken !== '';
    }
}
