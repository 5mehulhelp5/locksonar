<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Crypto;

use RuntimeException;
use SodiumException;

final class Ed25519KeyPairGenerator
{
    public const PUBLIC_KEY_HEX_LENGTH = SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES * 2;
    public const PRIVATE_KEY_HEX_LENGTH = SODIUM_CRYPTO_SIGN_SECRETKEYBYTES * 2;
    public const SIGNATURE_HEX_LENGTH = SODIUM_CRYPTO_SIGN_BYTES * 2;

    /**
     * Generates a fresh Ed25519 signing keypair encoded as lowercase hexadecimal strings.
     *
     * @return array{public_key_hex: string, private_key_hex: string}
     */
    public function generate(): array
    {
        $keyPair = '';
        $secretKey = '';

        try {
            $keyPair = sodium_crypto_sign_keypair();
            $publicKey = sodium_crypto_sign_publickey($keyPair);
            $secretKey = sodium_crypto_sign_secretkey($keyPair);

            $publicKeyHex = sodium_bin2hex($publicKey);
            $privateKeyHex = sodium_bin2hex($secretKey);
        } catch (SodiumException $exception) {
            throw new RuntimeException('Failed to generate Ed25519 keypair: ' . $exception->getMessage(), 0, $exception);
        } finally {
            if ($keyPair !== '') {
                sodium_memzero($keyPair);
            }
            if ($secretKey !== '') {
                sodium_memzero($secretKey);
            }
        }

        return [
            'public_key_hex' => $publicKeyHex,
            'private_key_hex' => $privateKeyHex,
        ];
    }
}
