#!/usr/bin/env php
<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/vendor/autoload.php';

use Kadvora\LockSonar\ThreatFeed\Crypto\Ed25519KeyPairGenerator;

exit((static function (): int {
    $options = getopt('', ['public:', 'private:']);
    if (!is_array($options) || !is_string($options['public'] ?? null) || !is_string($options['private'] ?? null)) {
        fwrite(STDERR, "Usage: generate-keys.php --public=<path> --private=<path>\n");

        return 2;
    }

    $publicPath = trim($options['public']);
    $privatePath = trim($options['private']);

    if ($publicPath === '' || $privatePath === '') {
        fwrite(STDERR, "Error: --public and --private paths must be non-empty.\n");

        return 2;
    }

    $privateKeyHex = '';
    try {
        $generator = new Ed25519KeyPairGenerator();
        $keys = $generator->generate();
        $publicKeyHex = $keys['public_key_hex'];
        $privateKeyHex = $keys['private_key_hex'];
        unset($keys);

        foreach ([$publicPath, $privatePath] as $targetPath) {
            $dir = dirname($targetPath);
            if (!is_dir($dir) && !mkdir($dir, 0750, true) && !is_dir($dir)) {
                throw new RuntimeException(sprintf('Failed to create directory: %s', $dir));
            }
        }

        if (file_put_contents($publicPath, $publicKeyHex . "\n") === false) {
            throw new RuntimeException(sprintf('Failed to write public key: %s', $publicPath));
        }
        chmod($publicPath, 0644);

        $previousUmask = umask(0077);
        try {
            if (file_put_contents($privatePath, $privateKeyHex . "\n") === false) {
                throw new RuntimeException(sprintf('Failed to write private key: %s', $privatePath));
            }
            chmod($privatePath, 0600);
        } finally {
            umask($previousUmask);
        }

        fwrite(STDOUT, sprintf("Ed25519 keypair generated.\nPublic key:  %s\nPrivate key: %s\n", $publicPath, $privatePath));

        return 0;
    } catch (Throwable $exception) {
        fwrite(STDERR, 'Error: ' . $exception->getMessage() . "\n");

        return 1;
    } finally {
        if ($privateKeyHex !== '') {
            sodium_memzero($privateKeyHex);
        }
    }
})());
