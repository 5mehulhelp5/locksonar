<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Tests;

use InvalidArgumentException;
use Kadvora\LockSonar\ThreatFeed\Crypto\Ed25519KeyPairGenerator;
use Kadvora\LockSonar\ThreatFeed\Crypto\Ed25519Signer;
use Kadvora\LockSonar\ThreatFeed\Crypto\Ed25519Verifier;
use PHPUnit\Framework\TestCase;

final class Ed25519CryptoTest extends TestCase
{
    public function testGenerateSignAndVerifyValidPayload(): void
    {
        $generator = new Ed25519KeyPairGenerator();
        $keys = $generator->generate();

        self::assertSame(Ed25519KeyPairGenerator::PUBLIC_KEY_HEX_LENGTH, strlen($keys['public_key_hex']));
        self::assertSame(Ed25519KeyPairGenerator::PRIVATE_KEY_HEX_LENGTH, strlen($keys['private_key_hex']));
        self::assertMatchesRegularExpression('/^[0-9a-f]+$/', $keys['public_key_hex']);
        self::assertMatchesRegularExpression('/^[0-9a-f]+$/', $keys['private_key_hex']);

        $payload = "{\"schema_version\":\"1.0.0\",\"sequence_number\":2026121602}\n";

        $signer = new Ed25519Signer();
        $signatureHex = $signer->sign($payload, $keys['private_key_hex']);

        self::assertSame(Ed25519KeyPairGenerator::SIGNATURE_HEX_LENGTH, strlen($signatureHex));
        self::assertMatchesRegularExpression('/^[0-9a-f]+$/', $signatureHex);

        $verifier = new Ed25519Verifier();
        self::assertTrue($verifier->verify($payload, $signatureHex, $keys['public_key_hex']));
    }

    public function testVerifyRejectsSingleBytePayloadTampering(): void
    {
        $keys = (new Ed25519KeyPairGenerator())->generate();
        $payload = "{\"schema_version\":\"1.0.0\",\"sequence_number\":2026121602}\n";
        $signatureHex = (new Ed25519Signer())->sign($payload, $keys['private_key_hex']);

        // Flip a single byte in the raw payload (2 -> 3).
        $tamperedPayload = "{\"schema_version\":\"1.0.0\",\"sequence_number\":2026121603}\n";
        self::assertSame(strlen($payload), strlen($tamperedPayload));

        $verifier = new Ed25519Verifier();
        self::assertFalse($verifier->verify($tamperedPayload, $signatureHex, $keys['public_key_hex']));

        // Even adding trailing whitespace must invalidate the raw-byte signature.
        self::assertFalse($verifier->verify($payload . ' ', $signatureHex, $keys['public_key_hex']));
    }

    public function testVerifyRejectsSingleCharacterSignatureTampering(): void
    {
        $keys = (new Ed25519KeyPairGenerator())->generate();
        $payload = '{"feed_id":"locksonar-community-v1"}';
        $signatureHex = (new Ed25519Signer())->sign($payload, $keys['private_key_hex']);

        $replacement = $signatureHex[0] === '0' ? '1' : '0';
        $tamperedSig = $replacement . substr($signatureHex, 1);

        $verifier = new Ed25519Verifier();
        self::assertFalse($verifier->verify($payload, $tamperedSig, $keys['public_key_hex']));
        self::assertFalse($verifier->verify($payload, 'not-valid-hex', $keys['public_key_hex']));
    }

    public function testVerifyRejectsWrongPublicKeyAndInvalidKeyFormat(): void
    {
        $generator = new Ed25519KeyPairGenerator();
        $keysA = $generator->generate();
        $keysB = $generator->generate();

        $payload = '{"sequence_number":1}';
        $signatureHex = (new Ed25519Signer())->sign($payload, $keysA['private_key_hex']);

        $verifier = new Ed25519Verifier();
        self::assertFalse($verifier->verify($payload, $signatureHex, $keysB['public_key_hex']));

        $this->expectException(InvalidArgumentException::class);
        $verifier->verify($payload, $signatureHex, 'deadbeef');
    }

    public function testSignFileAndVerifyFileOnRawBytes(): void
    {
        $keys = (new Ed25519KeyPairGenerator())->generate();
        $tmpDir = sys_get_temp_dir() . '/locksonar-crypto-test-' . bin2hex(random_bytes(6));
        mkdir($tmpDir, 0750, true);

        $feedPath = $tmpDir . '/feed.json';
        $sigPath = $tmpDir . '/feed.json.sig';

        try {
            file_put_contents($feedPath, "{\"raw\": true, \"spaces\":   123}\n");

            $signer = new Ed25519Signer();
            $sig = $signer->signFile($feedPath, $keys['private_key_hex']);
            file_put_contents($sigPath, $sig . "\n");

            $verifier = new Ed25519Verifier();
            self::assertTrue($verifier->verifyFile($feedPath, $sigPath, $keys['public_key_hex']));

            // Mutate single byte on disk.
            file_put_contents($feedPath, "{\"raw\": true, \"spaces\":  123}\n");
            self::assertFalse($verifier->verifyFile($feedPath, $sigPath, $keys['public_key_hex']));
        } finally {
            @unlink($feedPath);
            @unlink($sigPath);
            @rmdir($tmpDir);
        }
    }
}
