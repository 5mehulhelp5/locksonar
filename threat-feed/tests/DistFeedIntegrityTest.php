<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Tests;

use DateTimeImmutable;
use DateTimeZone;
use Kadvora\LockSonar\ThreatFeed\Collector\CuratedLoader;
use Kadvora\LockSonar\ThreatFeed\Collector\FeedMerger;
use Kadvora\LockSonar\ThreatFeed\Schema\FeedValidator;
use PHPUnit\Framework\TestCase;

final class DistFeedIntegrityTest extends TestCase
{
    public function testDistFeedPassesStrictValidationAndContainsNoProhibitedCommands(): void
    {
        $rootDir = dirname(__DIR__);
        $distPath = $rootDir . '/dist/feed-v1.json';

        self::assertFileExists($distPath);
        $rawJson = file_get_contents($distPath);
        self::assertIsString($rawJson);

        $validator = new FeedValidator();
        self::assertSame([], $validator->validateJson($rawJson));
        self::assertNull(
            $validator->findProhibitedCommand($rawJson),
            'dist/feed-v1.json must never contain prohibited deployment or patching commands.'
        );

        $decoded = json_decode($rawJson, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertIsInt($decoded['sequence_number']);
        self::assertGreaterThanOrEqual(2026121602, $decoded['sequence_number']);

        /** @var list<array<string, mixed>> $advisories */
        $advisories = $decoded['advisories'];
        $advisoryIds = array_column($advisories, 'id');
        self::assertContains('LSN-2026-0120', $advisoryIds);
        self::assertContains('LSN-2026-0146', $advisoryIds);
        self::assertContains('LSN-2026-0153', $advisoryIds);
        self::assertContains('LSN-2026-0199', $advisoryIds);

        /** @var list<array<string, mixed>> $thirdParty */
        $thirdParty = $decoded['third_party_advisories'];
        $thirdPartyIds = array_column($thirdParty, 'id');
        self::assertContains('LSN-3P-2026-0042', $thirdPartyIds);
        self::assertContains('LSN-3P-2026-0058', $thirdPartyIds);
    }

    public function testCuratedFilesMatchDistFeedAndHaveZeroProhibitedCommands(): void
    {
        $rootDir = dirname(__DIR__);
        $curatedDir = $rootDir . '/curated';
        $distPath = $rootDir . '/dist/feed-v1.json';

        $validator = new FeedValidator();
        foreach (['branches.json', 'advisories.json', 'third-party.json'] as $file) {
            $content = file_get_contents($curatedDir . '/' . $file);
            self::assertIsString($content);
            self::assertNull(
                $validator->findProhibitedCommand($content),
                sprintf('curated/%s must never contain prohibited deployment or patching commands.', $file)
            );
        }

        $loader = new CuratedLoader();
        $curated = $loader->load($curatedDir);

        $distRaw = file_get_contents($distPath);
        self::assertIsString($distRaw);
        $distDecoded = json_decode($distRaw, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($distDecoded);

        self::assertIsString($distDecoded['generated_at']);
        self::assertIsInt($distDecoded['sequence_number']);

        $generatedAt = new DateTimeImmutable($distDecoded['generated_at'], new DateTimeZone('UTC'));
        $rebuilt = (new FeedMerger())->merge(
            $curated,
            [],
            [],
            [],
            $distDecoded['sequence_number'],
            $generatedAt
        );

        self::assertSame($distDecoded, $rebuilt);
    }
}
