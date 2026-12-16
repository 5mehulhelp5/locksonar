#!/usr/bin/env php
<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/vendor/autoload.php';

use Kadvora\LockSonar\ThreatFeed\Collector\CisaKevConnector;
use Kadvora\LockSonar\ThreatFeed\Collector\CuratedLoader;
use Kadvora\LockSonar\ThreatFeed\Collector\CurlHttpClient;
use Kadvora\LockSonar\ThreatFeed\Collector\FeedMerger;
use Kadvora\LockSonar\ThreatFeed\Collector\OsvConnector;
use Kadvora\LockSonar\ThreatFeed\Collector\PackagistAdvisoryConnector;
use Kadvora\LockSonar\ThreatFeed\Guard\RegressionGuard;
use Kadvora\LockSonar\ThreatFeed\Schema\FeedValidator;

exit((static function (): int {
    $options = getopt('', ['curated:', 'out:', 'previous::', 'offline', 'sequence::']);
    if (
        !is_array($options)
        || !is_string($options['curated'] ?? null)
        || !is_string($options['out'] ?? null)
    ) {
        fwrite(
            STDERR,
            "Usage: collect-feed.php --curated=<dir> --out=<feed-path> [--previous=<prev-feed>] [--offline] [--sequence=<int>]\n"
        );

        return 2;
    }

    $curatedDir = trim($options['curated']);
    $outPath = trim($options['out']);
    $previousPath = is_string($options['previous'] ?? null) ? trim($options['previous']) : null;
    $isOffline = array_key_exists('offline', $options);

    try {
        $loader = new CuratedLoader();
        $curated = $loader->load($curatedDir);

        /** @var array<mixed>|null $previousFeed */
        $previousFeed = null;
        if ($previousPath !== null && $previousPath !== '') {
            if (!is_file($previousPath) || !is_readable($previousPath)) {
                throw new RuntimeException(sprintf('Previous feed file is not readable: %s', $previousPath));
            }
            $prevRaw = file_get_contents($previousPath);
            if ($prevRaw === false) {
                throw new RuntimeException(sprintf('Failed to read previous feed file: %s', $previousPath));
            }
            $prevDecoded = json_decode($prevRaw, true, 512, JSON_THROW_ON_ERROR);
            if (!is_array($prevDecoded)) {
                throw new RuntimeException('Previous feed JSON must decode to an object.');
            }
            $previousFeed = $prevDecoded;
        }

        if (is_string($options['sequence'] ?? null) && trim($options['sequence']) !== '') {
            $seqRaw = trim($options['sequence']);
            if (preg_match('/^\d+$/', $seqRaw) !== 1) {
                throw new InvalidArgumentException('--sequence must be a positive integer.');
            }
            $sequenceNumber = (int) $seqRaw;
        } elseif ($previousFeed !== null && is_int($previousFeed['sequence_number'] ?? null)) {
            $sequenceNumber = $previousFeed['sequence_number'] + 1;
        } else {
            $sequenceNumber = (int) (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Ymd') * 100 + 1;
        }

        /** @var list<array<string, mixed>> $osvAdvisories */
        $osvAdvisories = [];
        /** @var list<array<string, mixed>> $packagistAdvisories */
        $packagistAdvisories = [];
        /** @var array<string, array{cve_id: string, date_added: string, vendor_project: string, product: string, known_ransomware_campaign_use: string}> $cisaKevCatalog */
        $cisaKevCatalog = [];

        if (!$isOffline) {
            $packages = [];
            foreach ($curated['watchlist_packages'] as $watchPkg) {
                if ($watchPkg !== '') {
                    $packages[$watchPkg] = $watchPkg;
                }
            }
            foreach ($curated['third_party_advisories'] as $entry) {
                if (is_string($entry['composer_package'] ?? null) && $entry['composer_package'] !== '') {
                    $normalized = strtolower(trim($entry['composer_package']));
                    if ($normalized !== '') {
                        $packages[$normalized] = $normalized;
                    }
                }
            }
            ksort($packages, SORT_STRING);
            $packageList = array_values($packages);

            $httpClient = new CurlHttpClient(10, 5);

            try {
                $cisaKevCatalog = (new CisaKevConnector($httpClient))->fetchCatalog();
            } catch (Throwable $e) {
                fwrite(STDERR, 'Warning: CISA KEV fetch skipped: ' . $e->getMessage() . "\n");
            }

            if ($packageList !== []) {
                try {
                    $packagistAdvisories = (new PackagistAdvisoryConnector($httpClient))->fetchForPackages($packageList);
                } catch (Throwable $e) {
                    fwrite(STDERR, 'Warning: Packagist fetch skipped: ' . $e->getMessage() . "\n");
                }

                try {
                    $osvAdvisories = (new OsvConnector($httpClient))->fetchForPackages($packageList);
                } catch (Throwable $e) {
                    fwrite(STDERR, 'Warning: OSV fetch skipped: ' . $e->getMessage() . "\n");
                }
            }
        }

        $merger = new FeedMerger();
        $feed = $merger->merge(
            $curated,
            $osvAdvisories,
            $packagistAdvisories,
            $cisaKevCatalog,
            $sequenceNumber
        );

        $validator = new FeedValidator();
        $errors = $validator->validate($feed);
        if ($errors !== []) {
            throw new RuntimeException("Generated feed failed schema validation:\n - " . implode("\n - ", $errors));
        }

        if ($previousFeed !== null) {
            $guard = new RegressionGuard();
            $guard->assertNoRegression($previousFeed, $feed);
        }

        $outDir = dirname($outPath);
        if (!is_dir($outDir) && !mkdir($outDir, 0755, true) && !is_dir($outDir)) {
            throw new RuntimeException(sprintf('Failed to create output directory: %s', $outDir));
        }

        $json = json_encode(
            $feed,
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR
        ) . "\n";

        $pid = getmypid();
        $tmpPath = $outPath . '.tmp.' . ($pid !== false ? (string) $pid : '0');
        if (file_put_contents($tmpPath, $json) === false) {
            throw new RuntimeException(sprintf('Failed to write temporary feed file: %s', $tmpPath));
        }
        if (!rename($tmpPath, $outPath)) {
            @unlink($tmpPath);
            throw new RuntimeException(sprintf('Failed to move temporary feed into place: %s', $outPath));
        }

        fwrite(
            STDOUT,
            sprintf(
                "Generated feed %s (sequence=%d, core=%d, third_party=%d, mode=%s)\n",
                $outPath,
                $sequenceNumber,
                is_array($feed['advisories'] ?? null) ? count($feed['advisories']) : 0,
                is_array($feed['third_party_advisories'] ?? null) ? count($feed['third_party_advisories']) : 0,
                $isOffline ? 'offline' : 'online'
            )
        );

        return 0;
    } catch (Throwable $exception) {
        fwrite(STDERR, 'Error: ' . $exception->getMessage() . "\n");

        return 1;
    }
})());
