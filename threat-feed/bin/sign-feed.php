#!/usr/bin/env php
<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/vendor/autoload.php';

use Kadvora\LockSonar\ThreatFeed\Crypto\Ed25519Signer;
use Kadvora\LockSonar\ThreatFeed\Guard\RegressionGuard;
use Kadvora\LockSonar\ThreatFeed\Schema\FeedValidator;

exit((static function (): int {
    $options = getopt('', ['feed:', 'key:', 'out:', 'previous::']);
    if (
        !is_array($options)
        || !is_string($options['feed'] ?? null)
        || !is_string($options['key'] ?? null)
        || !is_string($options['out'] ?? null)
    ) {
        fwrite(STDERR, "Usage: sign-feed.php --feed=<path> --key=<private-key-path> --out=<sig-path> [--previous=<prev-feed-path>]\n");

        return 2;
    }

    $feedPath = trim($options['feed']);
    $keyPath = trim($options['key']);
    $outPath = trim($options['out']);
    $previousPath = is_string($options['previous'] ?? null) ? trim($options['previous']) : null;

    $privateKeyRaw = '';
    $privateKeyHex = '';
    try {
        if (!is_file($feedPath) || !is_readable($feedPath)) {
            throw new RuntimeException(sprintf('Feed file is not readable: %s', $feedPath));
        }
        if (!is_file($keyPath) || !is_readable($keyPath)) {
            throw new RuntimeException(sprintf('Private key file is not readable: %s', $keyPath));
        }

        $rawFeed = file_get_contents($feedPath);
        if ($rawFeed === false) {
            throw new RuntimeException(sprintf('Failed to read feed file: %s', $feedPath));
        }

        $loadedKey = file_get_contents($keyPath);
        if ($loadedKey === false) {
            throw new RuntimeException(sprintf('Failed to read private key file: %s', $keyPath));
        }
        $privateKeyRaw = $loadedKey;
        $privateKeyHex = trim($privateKeyRaw);
        unset($loadedKey);

        $validator = new FeedValidator();
        $errors = $validator->validateV1WireJson($rawFeed);
        if ($errors !== []) {
            throw new RuntimeException("Feed schema validation failed:\n - " . implode("\n - ", $errors));
        }

        if ($previousPath !== null && $previousPath !== '') {
            if (!is_file($previousPath) || !is_readable($previousPath)) {
                throw new RuntimeException(sprintf('Previous feed file is not readable: %s', $previousPath));
            }
            $previousRaw = file_get_contents($previousPath);
            if ($previousRaw === false) {
                throw new RuntimeException(sprintf('Failed to read previous feed file: %s', $previousPath));
            }

            $previousDecoded = json_decode($previousRaw, true, 512, JSON_THROW_ON_ERROR);
            $candidateDecoded = json_decode($rawFeed, true, 512, JSON_THROW_ON_ERROR);
            if (!is_array($previousDecoded) || !is_array($candidateDecoded)) {
                throw new RuntimeException('Both previous and candidate feeds must decode to JSON objects.');
            }

            $guard = new RegressionGuard();
            $guard->assertNoRegression($previousDecoded, $candidateDecoded, requireStrictSequenceIncrease: true);
        }

        $signer = new Ed25519Signer();
        $signatureHex = $signer->sign($rawFeed, $privateKeyHex);

        $outDir = dirname($outPath);
        if (!is_dir($outDir) && !mkdir($outDir, 0755, true) && !is_dir($outDir)) {
            throw new RuntimeException(sprintf('Failed to create output directory: %s', $outDir));
        }

        if (file_put_contents($outPath, $signatureHex . "\n") === false) {
            throw new RuntimeException(sprintf('Failed to write signature file: %s', $outPath));
        }

        fwrite(STDOUT, sprintf("Signed %s -> %s\n", $feedPath, $outPath));

        return 0;
    } catch (Throwable $exception) {
        fwrite(STDERR, 'Error: ' . $exception->getMessage() . "\n");

        return 1;
    } finally {
        if ($privateKeyHex !== '') {
            sodium_memzero($privateKeyHex);
        }
        if ($privateKeyRaw !== '') {
            sodium_memzero($privateKeyRaw);
        }
    }
})());
