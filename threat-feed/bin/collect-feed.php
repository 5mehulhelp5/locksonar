#!/usr/bin/env php
<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/vendor/autoload.php';

use Kadvora\LockSonar\ThreatFeed\Collector\CuratedLoader;
use Kadvora\LockSonar\ThreatFeed\Collector\CurlHttpClient;
use Kadvora\LockSonar\ThreatFeed\Collector\FeedMerger;
use Kadvora\LockSonar\ThreatFeed\Collector\SourceCollector;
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
            $validatedSequence = filter_var(ltrim($seqRaw, '0'), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
            if (preg_match('/^\d+$/', $seqRaw) !== 1 || $validatedSequence === false) {
                throw new InvalidArgumentException('--sequence must be a positive integer.');
            }
            $sequenceNumber = $validatedSequence;
        } elseif ($previousFeed !== null && is_int($previousFeed['sequence_number'] ?? null)) {
            if ($previousFeed['sequence_number'] === PHP_INT_MAX) {
                throw new RuntimeException('Previous sequence_number cannot be incremented.');
            }
            $sequenceNumber = $previousFeed['sequence_number'] + 1;
        } else {
            $sequenceNumber = (int) (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Ymd') * 100 + 1;
        }

        $sources = ['osv' => [], 'packagist' => [], 'cisa_kev' => []];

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

            $sources = (new SourceCollector(new CurlHttpClient(10, 5)))->collect(
                $packageList,
                static function (array $status): void {
                    fwrite(STDERR, 'Source status ' . json_encode($status, JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR) . "\n");
                }
            );
        }

        $merger = new FeedMerger();
        $inMemoryFeed = $merger->merge(
            $curated,
            $sources['osv'],
            $sources['packagist'],
            $sources['cisa_kev'],
            $sequenceNumber
        );

        $validator = new FeedValidator();
        $inMemoryErrors = $validator->validate($inMemoryFeed);
        if ($inMemoryErrors !== []) {
            throw new RuntimeException("Generated feed failed schema validation:\n - " . implode("\n - ", $inMemoryErrors));
        }

        $feed = $merger->toV1WirePayload($inMemoryFeed);
        $errors = $validator->validateV1Wire($feed);
        if ($errors !== []) {
            throw new RuntimeException("Generated feed failed v1.0.0 wire validation:\n - " . implode("\n - ", $errors));
        }

        if ($previousFeed !== null) {
            $guard = new RegressionGuard();
            $guard->assertNoRegression($previousFeed, $feed, requireStrictSequenceIncrease: !$isOffline);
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
