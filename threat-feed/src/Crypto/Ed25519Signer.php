<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Crypto;

use InvalidArgumentException;
use RuntimeException;
use SodiumException;

final class Ed25519Signer
{
    /**
     * Signs exact raw payload bytes with an Ed25519 private key (lowercase hex).
     * Returns the detached signature encoded as 128 lowercase hexadecimal characters.
     */
    public function sign(string $rawPayload, string $privateKeyHex): string
    {
        if (
            strlen($privateKeyHex) !== Ed25519KeyPairGenerator::PRIVATE_KEY_HEX_LENGTH
            || preg_match('/^[0-9a-f]+$/', $privateKeyHex) !== 1
        ) {
            throw new InvalidArgumentException(
                sprintf(
                    'Invalid Ed25519 private key format: expected %d lowercase hex characters.',
                    Ed25519KeyPairGenerator::PRIVATE_KEY_HEX_LENGTH
                )
            );
        }

        $secretKey = '';

        try {
            $secretKey = sodium_hex2bin($privateKeyHex);
            if (strlen($secretKey) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
                throw new InvalidArgumentException('Decoded Ed25519 private key has unexpected byte length.');
            }

            $signature = sodium_crypto_sign_detached($rawPayload, $secretKey);

            return sodium_bin2hex($signature);
        } catch (SodiumException $exception) {
            throw new RuntimeException('Failed to sign payload with Ed25519: ' . $exception->getMessage(), 0, $exception);
        } finally {
            if ($secretKey !== '') {
                sodium_memzero($secretKey);
            }
        }
    }

    /**
     * Reads exact raw bytes from disk without decoding JSON and returns the detached hex signature.
     */
    public function signFile(string $filePath, string $privateKeyHex): string
    {
        if (!is_file($filePath) || !is_readable($filePath)) {
            throw new RuntimeException(sprintf('Feed file is not readable: %s', $filePath));
        }

        $rawBytes = file_get_contents($filePath);
        if ($rawBytes === false) {
            throw new RuntimeException(sprintf('Failed to read raw bytes from file: %s', $filePath));
        }

        return $this->sign($rawBytes, $privateKeyHex);
    }
}
