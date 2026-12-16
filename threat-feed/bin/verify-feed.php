#!/usr/bin/env php
<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/vendor/autoload.php';

use Kadvora\LockSonar\ThreatFeed\Crypto\Ed25519Verifier;
use Kadvora\LockSonar\ThreatFeed\Schema\FeedValidator;

exit((static function (): int {
    $options = getopt('', ['feed:', 'sig:', 'public:']);
    if (
        !is_array($options)
        || !is_string($options['feed'] ?? null)
        || !is_string($options['sig'] ?? null)
        || !is_string($options['public'] ?? null)
    ) {
        fwrite(STDERR, "Usage: verify-feed.php --feed=<path> --sig=<sig-path> --public=<public-key-path>\n");

        return 2;
    }

    $feedPath = trim($options['feed']);
    $sigPath = trim($options['sig']);
    $publicPath = trim($options['public']);

    try {
        if (!is_file($publicPath) || !is_readable($publicPath)) {
            throw new RuntimeException(sprintf('Public key file is not readable: %s', $publicPath));
        }
        $publicKeyRaw = file_get_contents($publicPath);
        if ($publicKeyRaw === false) {
            throw new RuntimeException(sprintf('Failed to read public key file: %s', $publicPath));
        }

        // Step 1: Verify exact raw bytes BEFORE any JSON decoding.
        $verifier = new Ed25519Verifier();
        if (!$verifier->verifyFile($feedPath, $sigPath, trim($publicKeyRaw))) {
            fwrite(STDERR, "VERIFICATION FAILED: Ed25519 signature does not match feed bytes.\n");

            return 1;
        }

        // Step 2: Only after cryptographic signature passes, decode and validate schema.
        $rawFeed = file_get_contents($feedPath);
        if ($rawFeed === false) {
            throw new RuntimeException(sprintf('Failed to read feed file: %s', $feedPath));
        }

        $validator = new FeedValidator();
        $errors = $validator->validateJson($rawFeed);
        if ($errors !== []) {
            fwrite(STDERR, "VERIFICATION FAILED: Schema validation errors:\n - " . implode("\n - ", $errors) . "\n");

            return 1;
        }

        fwrite(STDOUT, sprintf("VERIFIED OK: %s (signature and schema valid)\n", $feedPath));

        return 0;
    } catch (Throwable $exception) {
        fwrite(STDERR, 'Error: ' . $exception->getMessage() . "\n");

        return 1;
    }
})());
