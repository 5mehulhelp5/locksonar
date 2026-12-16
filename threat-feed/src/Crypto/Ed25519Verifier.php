<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Crypto;

use InvalidArgumentException;
use RuntimeException;
use SodiumException;

final class Ed25519Verifier
{
    /**
     * Verifies a detached Ed25519 hex signature against exact raw payload bytes BEFORE any JSON decoding.
     * Returns false for any tampered payload, tampered signature, or malformed signature encoding.
     */
    public function verify(string $rawPayload, string $signatureHex, string $publicKeyHex): bool
    {
        if (
            strlen($publicKeyHex) !== Ed25519KeyPairGenerator::PUBLIC_KEY_HEX_LENGTH
            || preg_match('/^[0-9a-f]+$/', $publicKeyHex) !== 1
        ) {
            throw new InvalidArgumentException(
                sprintf(
                    'Invalid Ed25519 public key format: expected %d lowercase hex characters.',
                    Ed25519KeyPairGenerator::PUBLIC_KEY_HEX_LENGTH
                )
            );
        }

        if (
            strlen($signatureHex) !== Ed25519KeyPairGenerator::SIGNATURE_HEX_LENGTH
            || preg_match('/^[0-9a-f]+$/', $signatureHex) !== 1
        ) {
            return false;
        }

        try {
            $publicKey = sodium_hex2bin($publicKeyHex);
            $signature = sodium_hex2bin($signatureHex);
        } catch (SodiumException) {
            return false;
        }

        if (
            strlen($publicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
            || strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES
        ) {
            return false;
        }

        try {
            return sodium_crypto_sign_verify_detached($signature, $rawPayload, $publicKey);
        } catch (SodiumException) {
            return false;
        }
    }

    /**
     * Verifies a detached signature file against the exact raw bytes of a feed file.
     */
    public function verifyFile(string $feedPath, string $signaturePath, string $publicKeyHex): bool
    {
        if (!is_file($feedPath) || !is_readable($feedPath)) {
            throw new RuntimeException(sprintf('Feed file is not readable: %s', $feedPath));
        }

        if (!is_file($signaturePath) || !is_readable($signaturePath)) {
            throw new RuntimeException(sprintf('Signature file is not readable: %s', $signaturePath));
        }

        $rawBytes = file_get_contents($feedPath);
        if ($rawBytes === false) {
            throw new RuntimeException(sprintf('Failed to read feed file: %s', $feedPath));
        }

        $signatureRaw = file_get_contents($signaturePath);
        if ($signatureRaw === false) {
            throw new RuntimeException(sprintf('Failed to read signature file: %s', $signaturePath));
        }

        return $this->verify($rawBytes, trim($signatureRaw), $publicKeyHex);
    }
}
