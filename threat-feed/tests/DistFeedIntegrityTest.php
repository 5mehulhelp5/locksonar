<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Tests;

use Kadvora\LockSonar\ThreatFeed\Collector\CuratedLoader;
use Kadvora\LockSonar\ThreatFeed\Collector\FeedMerger;
use Kadvora\LockSonar\ThreatFeed\Crypto\Ed25519Verifier;
use Kadvora\LockSonar\ThreatFeed\Schema\FeedValidator;
use PHPUnit\Framework\TestCase;

final class DistFeedIntegrityTest extends TestCase
{
    public function testDistFeedPassesStrictValidationEd25519AndHasZeroDemoFixtures(): void
    {
        $rootDir = dirname(__DIR__);
        $distPath = $rootDir . '/dist/feed-v1.json';
        $sigPath = $rootDir . '/dist/feed-v1.json.sig';
        $pubPath = $rootDir . '/dist/feed-v1.pub';

        self::assertFileExists($distPath);
        self::assertFileExists($sigPath);
        self::assertFileExists($pubPath);

        $rawJson = file_get_contents($distPath);
        $sigRaw = file_get_contents($sigPath);
        $pubRaw = file_get_contents($pubPath);
        self::assertIsString($rawJson);
        self::assertIsString($sigRaw);
        self::assertIsString($pubRaw);

        $verifier = new Ed25519Verifier();
        self::assertTrue(
            $verifier->verify($rawJson, trim($sigRaw), trim($pubRaw)),
            'dist/feed-v1.json must have a valid detached Ed25519 signature.'
        );

        $validator = new FeedValidator();
        self::assertSame([], $validator->validateJson($rawJson));
        self::assertNull(
            $validator->findProhibitedCommand($rawJson),
            'dist/feed-v1.json must never contain prohibited deployment or patching commands.'
        );

        // Ensure zero synthetic demo fixtures remain in production feed
        self::assertStringNotContainsString('vendor-example/', $rawJson);
        self::assertStringNotContainsString('LSN-ZERO-2026-01', $rawJson);
        self::assertStringNotContainsString('locksonar.kadvora.dev', $rawJson);

        $decoded = json_decode($rawJson, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertIsInt($decoded['sequence_number']);
        self::assertGreaterThanOrEqual(2026121605, $decoded['sequence_number']);

        /** @var list<array<string, mixed>> $advisories */
        $advisories = $decoded['advisories'];
        $advisoryIds = array_column($advisories, 'id');
        self::assertContains('LSN-APSB24-40', $advisoryIds);
        self::assertContains('LSN-APSB25-88', $advisoryIds);
        self::assertContains('LSN-APSB26-73', $advisoryIds);
        self::assertContains('LSN-APSB26-92', $advisoryIds);
        self::assertContains('LSN-APSB26-146', $advisoryIds);
        self::assertContains('LSN-APSB26-138', $advisoryIds);
        self::assertContains('LSN-APSB26-153', $advisoryIds);

        /** @var list<array<string, mixed>> $thirdParty */
        $thirdParty = $decoded['third_party_advisories'];
        $thirdPartyIds = array_column($thirdParty, 'id');
        self::assertContains('LSN-APSB26-237-SERVICES-ID', $thirdPartyIds);
        self::assertGreaterThan(5, count($thirdPartyIds), 'Online Ring 2 sources should populate real third-party advisories.');
    }

    public function testCuratedFilesAreValidSupersetBaseAndHaveZeroProhibitedCommands(): void
    {
        $rootDir = dirname(__DIR__);
        $curatedDir = $rootDir . '/curated';
        $distPath = $rootDir . '/dist/feed-v1.json';

        $validator = new FeedValidator();
        foreach (['branches.json', 'advisories.json', 'third-party.json', 'watchlist.json'] as $file) {
            $content = file_get_contents($curatedDir . '/' . $file);
            self::assertIsString($content);
            self::assertNull(
                $validator->findProhibitedCommand($content),
                sprintf('curated/%s must never contain prohibited deployment or patching commands.', $file)
            );
        }

        $loader = new CuratedLoader();
        $curated = $loader->load($curatedDir);
        self::assertNotEmpty($curated['watchlist_packages']);

        $distRaw = file_get_contents($distPath);
        self::assertIsString($distRaw);
        $distDecoded = json_decode($distRaw, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($distDecoded);
        self::assertIsInt($distDecoded['sequence_number']);

        // Curated offline merge must validate cleanly against schema
        $curatedOnly = (new FeedMerger())->merge($curated, [], [], [], $distDecoded['sequence_number']);
        self::assertSame([], $validator->validate($curatedOnly));

        // Every curated advisory ID must be present in the published dist feed
        $distCoreIds = array_column($distDecoded['advisories'], 'id');
        foreach ($curated['advisories'] as $curatedCore) {
            self::assertContains($curatedCore['id'], $distCoreIds);
        }

        $distThirdPartyIds = array_column($distDecoded['third_party_advisories'], 'id');
        foreach ($curated['third_party_advisories'] as $curatedTp) {
            self::assertContains($curatedTp['id'], $distThirdPartyIds);
        }
    }
}
