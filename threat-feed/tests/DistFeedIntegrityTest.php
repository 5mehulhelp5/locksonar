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
        self::assertSame([], $validator->validateV1WireJson($rawJson));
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
        self::assertContains('LSN-PKSA-f9j7-4qg7-xnh7', $thirdPartyIds);
        self::assertGreaterThan(5, count($thirdPartyIds), 'Online Ring 2 sources should populate real third-party advisories.');

        $predisEntry = null;
        $packagistWithPublishedAt = 0;
        foreach ($thirdParty as $tp) {
            if (($tp['id'] ?? null) === 'LSN-PKSA-f9j7-4qg7-xnh7') {
                $predisEntry = $tp;
            }
            if (is_string($tp['id'] ?? null) && str_starts_with($tp['id'], 'LSN-PKSA-')
                && is_string($tp['published_at'] ?? null) && $tp['published_at'] !== ''
            ) {
                $packagistWithPublishedAt++;
            }
        }

        self::assertIsArray($predisEntry);
        self::assertSame('>=3.0.0-RC1,<=3.6.0', $predisEntry['vulnerable_version_range']);
        self::assertSame('3.6.1', $predisEntry['fixed_version']);
        self::assertSame(9.8, $predisEntry['cvss_score']);
        self::assertSame('CWE-93', $predisEntry['cwe']);
        self::assertGreaterThan(0, $packagistWithPublishedAt, 'Packagist advisories should carry real published_at timestamps.');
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
        $wire = (new FeedMerger())->toV1WirePayload($curatedOnly);
        self::assertSame([], $validator->validateV1Wire($wire));
        self::assertStringNotContainsString('"cvss_source"', json_encode($wire, JSON_THROW_ON_ERROR));
        self::assertArrayHasKey('cvss_source', $curatedOnly['advisories'][0]);

        // The signed base precedes new rules. The first collection and every
        // subsequent publication must include the complete curated set.
        $generatedIds = array_column($curatedOnly['third_party_advisories'], 'id');
        $distCoreIds = array_column($distDecoded['advisories'], 'id');
        foreach ($curated['advisories'] as $curatedCore) {
            self::assertContains($curatedCore['id'], $distCoreIds);
        }

        $published = array_column($distDecoded['advisories'], null, 'id');
        $hotfix = 'LSN-APSB25-88';
        $rule = array_column($published[$hotfix]['branch_rules'], null, 'branch')['2.4.8'];
        $extra = 'LSN-APSB25-88-CUSTOM-ATTRIBUTES';
        $packages = array_column($distDecoded['third_party_advisories'], null, 'id');
        // Only a historical base with neither part can predate the change.
        $historical = getenv('LOCKSONAR_VERIFY_PUBLICATION') !== '1'
            && $rule['file_fingerprints'] === [] && !isset($packages[$extra]);

        foreach ($curated['third_party_advisories'] as $curatedTp) {
            self::assertContains($curatedTp['id'], $generatedIds);
            if ($curatedTp['id'] !== $extra || !$historical) {
                self::assertArrayHasKey($curatedTp['id'], $packages);
            }
        }

        $expectedCore = array_column($curated['advisories'], null, 'id')[$hotfix];
        $expectedRule = array_column($expectedCore['branch_rules'], null, 'branch')['2.4.8'];
        $expectedPackage = array_column($curated['third_party_advisories'], null, 'id')[$extra];
        foreach ($historical ? [$wire] : [$wire, $distDecoded] as $edition) {
            $core = array_column($edition['advisories'], null, 'id')[$hotfix];
            $actual = array_column($core['branch_rules'], null, 'branch')['2.4.8'];
            foreach (['file_fingerprints', 'requires_base_version'] as $key) {
                self::assertSame($expectedRule[$key], $actual[$key], $key);
            }
            $package = array_column($edition['third_party_advisories'], null, 'id')[$extra];
            foreach (['composer_package', 'vulnerable_version_range', 'fixed_version'] as $key) {
                self::assertSame($expectedPackage[$key], $package[$key], $key);
            }
        }
    }
}
