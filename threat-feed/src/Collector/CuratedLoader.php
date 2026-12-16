<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Collector;

use JsonException;
use RuntimeException;

final class CuratedLoader
{
    /**
     * Loads Ring 1 curated feed datasets from disk (branches.json, advisories.json, third-party.json,
     * plus optional watchlist.json of Composer packages queried against Packagist and OSV).
     *
     * @return array{
     *     branches: array<string, array<string, mixed>>,
     *     advisories: list<array<string, mixed>>,
     *     third_party_advisories: list<array<string, mixed>>,
     *     watchlist_packages: list<string>
     * }
     */
    public function load(string $curatedDir): array
    {
        $dir = rtrim($curatedDir, '/');

        $branchesRaw = $this->readJsonFile($dir . '/branches.json');
        $advisoriesRaw = $this->readJsonFile($dir . '/advisories.json');
        $thirdPartyRaw = $this->readJsonFile($dir . '/third-party.json');

        $watchlistPackages = [];
        $watchlistPath = $dir . '/watchlist.json';
        if (is_file($watchlistPath)) {
            $watchlistRaw = $this->readJsonFile($watchlistPath);
            if (!array_is_list($watchlistRaw)) {
                throw new RuntimeException('curated/watchlist.json must contain a JSON array of package names.');
            }
            $seenWatchlist = [];
            foreach ($watchlistRaw as $pkg) {
                if (!is_string($pkg)) {
                    throw new RuntimeException('Every entry in curated/watchlist.json must be a package name string.');
                }
                $normalized = strtolower(trim($pkg));
                if ($normalized !== '' && !isset($seenWatchlist[$normalized])) {
                    $seenWatchlist[$normalized] = true;
                    $watchlistPackages[] = $normalized;
                }
            }
            sort($watchlistPackages, SORT_STRING);
        }

        $branches = [];
        foreach ($branchesRaw as $branchKey => $branchValue) {
            if (!is_string($branchKey) || !is_array($branchValue)) {
                throw new RuntimeException('curated/branches.json must map branch version strings to objects.');
            }
            $branches[$branchKey] = $this->normalizeStringKeyedMap($branchValue);
        }

        if (!array_is_list($advisoriesRaw)) {
            throw new RuntimeException('curated/advisories.json must contain a JSON array.');
        }

        $advisories = [];
        foreach ($advisoriesRaw as $entry) {
            if (!is_array($entry)) {
                throw new RuntimeException('Every entry in curated/advisories.json must be a JSON object.');
            }
            $advisories[] = $this->normalizeStringKeyedMap($entry);
        }

        if (!array_is_list($thirdPartyRaw)) {
            throw new RuntimeException('curated/third-party.json must contain a JSON array.');
        }

        $thirdPartyAdvisories = [];
        foreach ($thirdPartyRaw as $entry) {
            if (!is_array($entry)) {
                throw new RuntimeException('Every entry in curated/third-party.json must be a JSON object.');
            }
            $thirdPartyAdvisories[] = $this->normalizeStringKeyedMap($entry);
        }

        return [
            'branches' => $branches,
            'advisories' => $advisories,
            'third_party_advisories' => $thirdPartyAdvisories,
            'watchlist_packages' => $watchlistPackages,
        ];
    }

    /**
     * @param array<mixed> $data
     * @return array<string, mixed>
     */
    private function normalizeStringKeyedMap(array $data): array
    {
        $map = [];
        foreach ($data as $key => $value) {
            if (is_string($key)) {
                $map[$key] = $value;
            }
        }

        return $map;
    }

    /**
     * @return array<mixed>
     */
    private function readJsonFile(string $path): array
    {
        if (!is_file($path) || !is_readable($path)) {
            throw new RuntimeException(sprintf('Curated file is not readable: %s', $path));
        }

        $raw = file_get_contents($path);
        if ($raw === false) {
            throw new RuntimeException(sprintf('Failed to read curated file: %s', $path));
        }

        try {
            $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new RuntimeException(sprintf('Invalid JSON in %s: %s', $path, $exception->getMessage()), 0, $exception);
        }

        if (!is_array($decoded)) {
            throw new RuntimeException(sprintf('Expected JSON object or array in %s.', $path));
        }

        return $decoded;
    }
}
