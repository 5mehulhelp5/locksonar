<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Collector;

use DateTimeImmutable;
use DateTimeZone;
use Kadvora\LockSonar\ThreatFeed\Schema\FeedValidator;

final class FeedMerger
{
    /**
     * Deterministically merges Ring 1 (curated) and Ring 2 (OSV, Packagist, CISA KEV) datasets.
     * Curated entries always take precedence over automated Ring 2 sources.
     *
     * @param array{
     *     branches: array<string, array<string, mixed>>,
     *     advisories: list<array<string, mixed>>,
     *     third_party_advisories: list<array<string, mixed>>
     * } $curated
     * @param list<array<string, mixed>> $osvAdvisories
     * @param list<array<string, mixed>> $packagistAdvisories
     * @param array<string, array{
     *     cve_id: string,
     *     date_added: string,
     *     vendor_project: string,
     *     product: string,
     *     known_ransomware_campaign_use: string
     * }> $cisaKevCatalog
     * @return array<string, mixed>
     */
    public function merge(
        array $curated,
        array $osvAdvisories,
        array $packagistAdvisories,
        array $cisaKevCatalog,
        int $sequenceNumber,
        ?DateTimeImmutable $generatedAt = null
    ): array {
        $timestamp = ($generatedAt ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'))
            ->format('Y-m-d\TH:i:s\Z');

        $branches = $curated['branches'];
        uksort($branches, static fn (string $a, string $b): int => version_compare($b, $a));

        $coreAdvisories = [];
        foreach ($curated['advisories'] as $advisory) {
            $advisory += ['cvss_source' => 'curated'];
            $coreAdvisories[] = $this->enrichCoreAdvisoryWithKev($advisory, $cisaKevCatalog);
        }
        usort(
            $coreAdvisories,
            static function (array $a, array $b): int {
                $idA = is_string($a['id'] ?? null) ? $a['id'] : '';
                $idB = is_string($b['id'] ?? null) ? $b['id'] : '';

                return strcmp($idA, $idB);
            }
        );

        $thirdPartyMerged = $this->mergeThirdPartyAdvisories(
            $curated['third_party_advisories'],
            $packagistAdvisories,
            $osvAdvisories,
            $cisaKevCatalog
        );

        return [
            'schema_version' => FeedValidator::SCHEMA_VERSION,
            'feed_id' => FeedValidator::FEED_ID,
            'generated_at' => $timestamp,
            'sequence_number' => $sequenceNumber,
            'branches' => $branches,
            'advisories' => $coreAdvisories,
            'third_party_advisories' => $thirdPartyMerged,
        ];
    }

    /**
     * Keep provenance through validation, then omit it from the strict v1 format.
     * @param array<string,mixed> $feed
     * @return array<string,mixed>
     */
    public function toV1WirePayload(array $feed): array
    {
        foreach (['advisories', 'third_party_advisories'] as $group) {
            if (!is_array($feed[$group] ?? null)) {
                continue;
            }
            foreach ($feed[$group] as $index => $entry) {
                if (is_array($entry)) {
                    unset($feed[$group][$index]['cvss_source']);
                }
            }
        }
        return $feed;
    }

    /**
     * @param array<string, mixed> $advisory
     * @param array<string, array{
     *     cve_id: string,
     *     date_added: string,
     *     vendor_project: string,
     *     product: string,
     *     known_ransomware_campaign_use: string
     * }> $cisaKevCatalog
     * @return array<string, mixed>
     */
    private function enrichCoreAdvisoryWithKev(array $advisory, array $cisaKevCatalog): array
    {
        $cves = $this->extractCveList($advisory['cves'] ?? []);
        $matchedDateAdded = null;
        $isKev = false;

        foreach ($cves as $cve) {
            if (isset($cisaKevCatalog[$cve])) {
                $isKev = true;
                $dateAdded = $cisaKevCatalog[$cve]['date_added'];
                if ($dateAdded !== '' && ($matchedDateAdded === null || strcmp($dateAdded, $matchedDateAdded) < 0)) {
                    $matchedDateAdded = $dateAdded;
                }
            }
        }

        if ($isKev && is_array($advisory['threat_intel'] ?? null)) {
            $threatIntel = $advisory['threat_intel'];
            $threatIntel['cisa_kev'] = true;
            $threatIntel['actively_exploited'] = true;
            if (($threatIntel['actively_exploited_since'] ?? null) === null && $matchedDateAdded !== null) {
                $threatIntel['actively_exploited_since'] = $matchedDateAdded;
            }
            $advisory['threat_intel'] = $threatIntel;
        }

        return $advisory;
    }

    /**
     * @param list<array<string, mixed>> $curatedThirdParty
     * @param list<array<string, mixed>> $packagistAdvisories
     * @param list<array<string, mixed>> $osvAdvisories
     * @param array<string, array{
     *     cve_id: string,
     *     date_added: string,
     *     vendor_project: string,
     *     product: string,
     *     known_ransomware_campaign_use: string
     * }> $cisaKevCatalog
     * @return list<array<string, mixed>>
     */
    private function mergeThirdPartyAdvisories(
        array $curatedThirdParty,
        array $packagistAdvisories,
        array $osvAdvisories,
        array $cisaKevCatalog
    ): array {
        $merged = [];
        /** @var array<int, bool> $isCurated */
        $isCurated = [];
        /** @var array<string, int> $indexById */
        $indexById = [];
        /** @var array<string, int> $indexByPackageIdentifier */
        $indexByPackageIdentifier = [];

        // Ring 1: Curated entries take absolute precedence over automated Ring 2 sources.
        foreach ($curatedThirdParty as $entry) {
            $entry += ['cvss_source' => 'curated'];
            $id = is_string($entry['id'] ?? null) ? trim($entry['id']) : '';
            if ($id === '' || isset($indexById[$id])) {
                continue;
            }

            $enriched = $this->enrichThirdPartyWithKev($entry, $cisaKevCatalog);
            $idx = count($merged);
            $merged[] = $enriched;
            $isCurated[$idx] = true;
            $indexById[$id] = $idx;

            $package = is_string($enriched['composer_package'] ?? null)
                ? strtolower(trim($enriched['composer_package']))
                : '';
            if ($package !== '') {
                foreach ($this->extractAdvisoryIdentifiers($enriched) as $identifier) {
                    $indexByPackageIdentifier[$package . '|' . $identifier] = $idx;
                }
            }
        }

        // Ring 2a: Packagist advisories. Curated entries always keep authoritative fields,
        // while still absorbing any newly discovered CVEs and CISA KEV flags.
        foreach ($packagistAdvisories as $entry) {
            $entry += ['cvss_source' => 'unknown'];
            $id = is_string($entry['id'] ?? null) ? trim($entry['id']) : '';
            if ($id === '') {
                continue;
            }

            $package = is_string($entry['composer_package'] ?? null)
                ? strtolower(trim($entry['composer_package']))
                : '';
            $identifiers = $this->extractAdvisoryIdentifiers($entry);
            $existingIdx = $this->findMatchingThirdPartyIndex(
                $id,
                $package,
                $identifiers,
                $indexById,
                $indexByPackageIdentifier
            );

            if ($existingIdx !== null) {
                if ($isCurated[$existingIdx] ?? false) {
                    $merged[$existingIdx] = $this->mergeAdditionalCvesAndKev(
                        $merged[$existingIdx],
                        $entry,
                        $cisaKevCatalog
                    );
                    $this->registerPackageIdentifiers($merged[$existingIdx], $existingIdx, $indexByPackageIdentifier);
                }
                continue;
            }

            $enriched = $this->enrichThirdPartyWithKev($entry, $cisaKevCatalog);
            $idx = count($merged);
            $merged[] = $enriched;
            $isCurated[$idx] = false;
            $indexById[$id] = $idx;

            if ($package !== '') {
                foreach ($identifiers as $identifier) {
                    $indexByPackageIdentifier[$package . '|' . $identifier] = $idx;
                }
            }
        }

        // Ring 2b: OSV advisories. Enrich matching Packagist records with better CVSS provenance,
        // additional CVEs, fixed_version, and published_at; never overwrite Ring 1 curated fields.
        foreach ($osvAdvisories as $entry) {
            $entry += ['cvss_source' => 'unknown'];
            $id = is_string($entry['id'] ?? null) ? trim($entry['id']) : '';
            if ($id === '') {
                continue;
            }

            $package = is_string($entry['composer_package'] ?? null)
                ? strtolower(trim($entry['composer_package']))
                : '';
            if (isset($indexById[$id])) {
                $existingPackage = $merged[$indexById[$id]]['composer_package'] ?? null;
                if (is_string($existingPackage) && strtolower(trim($existingPackage)) !== $package) {
                    // An OSV ID can cover multiple packages. Keep the ID of the entry already in the feed.
                    $id .= ':' . $package;
                    $entry['id'] = $id;
                }
            }
            $identifiers = $this->extractAdvisoryIdentifiers($entry);
            $existingIdx = $this->findMatchingThirdPartyIndex(
                $id,
                $package,
                $identifiers,
                $indexById,
                $indexByPackageIdentifier
            );

            if ($existingIdx !== null) {
                if ($isCurated[$existingIdx] ?? false) {
                    $merged[$existingIdx] = $this->mergeAdditionalCvesAndKev(
                        $merged[$existingIdx],
                        $entry,
                        $cisaKevCatalog
                    );
                } else {
                    $merged[$existingIdx] = $this->enrichRing2FromOsv(
                        $merged[$existingIdx],
                        $entry,
                        $cisaKevCatalog
                    );
                }
                $this->registerPackageIdentifiers($merged[$existingIdx], $existingIdx, $indexByPackageIdentifier);
                continue;
            }

            $enriched = $this->enrichThirdPartyWithKev($entry, $cisaKevCatalog);
            $idx = count($merged);
            $merged[] = $enriched;
            $isCurated[$idx] = false;
            $indexById[$id] = $idx;

            if ($package !== '') {
                foreach ($identifiers as $identifier) {
                    $indexByPackageIdentifier[$package . '|' . $identifier] = $idx;
                }
            }
        }

        usort(
            $merged,
            static function (array $a, array $b): int {
                $idA = is_string($a['id'] ?? null) ? $a['id'] : '';
                $idB = is_string($b['id'] ?? null) ? $b['id'] : '';

                return strcmp($idA, $idB);
            }
        );

        return $merged;
    }

    /**
     * @param list<string> $identifiers
     * @param array<string, int> $indexById
     * @param array<string, int> $indexByPackageIdentifier
     */
    private function findMatchingThirdPartyIndex(
        string $id,
        string $package,
        array $identifiers,
        array $indexById,
        array $indexByPackageIdentifier
    ): ?int {
        if (isset($indexById[$id])) {
            return $indexById[$id];
        }

        if ($package !== '') {
            foreach ($identifiers as $identifier) {
                $key = $package . '|' . $identifier;
                if (isset($indexByPackageIdentifier[$key])) {
                    return $indexByPackageIdentifier[$key];
                }
            }
        }

        return null;
    }

    /**
     * @param array<string, mixed> $entry
     * @param array<string, int> $indexByPackageIdentifier
     */
    private function registerPackageIdentifiers(array $entry, int $idx, array &$indexByPackageIdentifier): void
    {
        $package = is_string($entry['composer_package'] ?? null)
            ? strtolower(trim($entry['composer_package']))
            : '';
        if ($package === '') {
            return;
        }

        foreach ($this->extractAdvisoryIdentifiers($entry) as $identifier) {
            $key = $package . '|' . $identifier;
            if (!isset($indexByPackageIdentifier[$key])) {
                $indexByPackageIdentifier[$key] = $idx;
            }
        }
    }

    /**
     * Merges newly discovered CVEs and CISA KEV flags into an authoritative Ring 1 curated entry
     * without touching curated range, fixed_version, cvss_score, or mitigations.
     *
     * @param array<string, mixed> $target
     * @param array<string, mixed> $source
     * @param array<string, array{
     *     cve_id: string,
     *     date_added: string,
     *     vendor_project: string,
     *     product: string,
     *     known_ransomware_campaign_use: string
     * }> $cisaKevCatalog
     * @return array<string, mixed>
     */
    private function mergeAdditionalCvesAndKev(array $target, array $source, array $cisaKevCatalog): array
    {
        $mergedCves = [];
        foreach ($this->extractCveList($target['cves'] ?? []) as $cve) {
            $mergedCves[$cve] = $cve;
        }
        foreach ($this->extractCveList($source['cves'] ?? []) as $cve) {
            $mergedCves[$cve] = $cve;
        }
        ksort($mergedCves, SORT_STRING);
        $target['cves'] = array_values($mergedCves);

        if (($source['actively_exploited'] ?? false) === true) {
            $target['actively_exploited'] = true;
        }

        return $this->enrichThirdPartyWithKev($target, $cisaKevCatalog);
    }

    /**
     * Enriches an existing Ring 2 (Packagist) advisory with richer OSV metadata (real CVSS score,
     * additional CVEs, fixed_version, and published_at) when sharing a GHSA or CVE identifier.
     *
     * @param array<string, mixed> $target
     * @param array<string, mixed> $osvEntry
     * @param array<string, array{
     *     cve_id: string,
     *     date_added: string,
     *     vendor_project: string,
     *     product: string,
     *     known_ransomware_campaign_use: string
     * }> $cisaKevCatalog
     * @return array<string, mixed>
     */
    private function enrichRing2FromOsv(array $target, array $osvEntry, array $cisaKevCatalog): array
    {
        $target = $this->mergeAdditionalCvesAndKev($target, $osvEntry, $cisaKevCatalog);

        $osvCvss = $osvEntry['cvss_score'] ?? null;
        $targetCvss = $target['cvss_score'] ?? null;
        $osvSource = $osvEntry['cvss_source'] ?? 'unknown';
        $targetSource = $target['cvss_source'] ?? 'unknown';
        if (
            (is_float($osvCvss) || is_int($osvCvss))
            && $osvCvss >= 0.0 && $osvCvss <= 10.0
            && (
                $this->cvssSourcePriority($osvSource) > $this->cvssSourcePriority($targetSource)
                || ($osvSource === 'estimated' && $targetSource === 'estimated' && is_numeric($targetCvss) && $osvCvss > $targetCvss)
            )
        ) {
            $target['cvss_score'] = $osvCvss;
            $target['cvss_source'] = $osvSource;
        }

        $targetFixed = is_string($target['fixed_version'] ?? null) ? trim($target['fixed_version']) : '';
        $osvFixed = is_string($osvEntry['fixed_version'] ?? null) ? trim($osvEntry['fixed_version']) : '';
        if ($targetFixed === '' && $osvFixed !== '') {
            $target['fixed_version'] = $osvFixed;
        }

        $targetPublished = is_string($target['published_at'] ?? null) ? trim($target['published_at']) : '';
        $osvPublished = is_string($osvEntry['published_at'] ?? null) ? trim($osvEntry['published_at']) : '';
        if ($targetPublished === '' && $osvPublished !== '') {
            $target['published_at'] = $osvPublished;
        }

        return $target;
    }

    private function cvssSourcePriority(mixed $source): int
    {
        return match ($source) {
            'curated' => 3,
            'reported' => 2,
            'estimated' => 1,
            default => 0,
        };
    }

    /**
     * @param array<string, mixed> $entry
     * @param array<string, array{
     *     cve_id: string,
     *     date_added: string,
     *     vendor_project: string,
     *     product: string,
     *     known_ransomware_campaign_use: string
     * }> $cisaKevCatalog
     * @return array<string, mixed>
     */
    private function enrichThirdPartyWithKev(array $entry, array $cisaKevCatalog): array
    {
        foreach ($this->extractCveList($entry['cves'] ?? []) as $cve) {
            if (isset($cisaKevCatalog[$cve])) {
                $entry['actively_exploited'] = true;
                break;
            }
        }

        return $entry;
    }

    /**
     * Extracts canonical CVE, GHSA, PKSA, and advisory_id identifiers from an advisory entry
     * for cross-source deduplication.
     *
     * @param array<string, mixed> $entry
     * @return list<string>
     */
    private function extractAdvisoryIdentifiers(array $entry): array
    {
        $ids = [];
        foreach ($this->extractCveList($entry['cves'] ?? []) as $cve) {
            $ids[$cve] = $cve;
        }

        $haystacks = [];
        if (is_string($entry['id'] ?? null) && trim($entry['id']) !== '') {
            $haystacks[] = trim($entry['id']);
        }
        if (is_string($entry['advisory_id'] ?? null) && trim($entry['advisory_id']) !== '') {
            $advisoryId = strtoupper(trim($entry['advisory_id']));
            $ids[$advisoryId] = $advisoryId;
            $haystacks[] = $advisoryId;
        }
        if (is_array($entry['reference_urls'] ?? null)) {
            foreach ($entry['reference_urls'] as $url) {
                if (is_string($url)) {
                    $haystacks[] = $url;
                }
            }
        }

        foreach ($haystacks as $text) {
            if (preg_match_all('/\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b/i', $text, $matches) > 0) {
                foreach ($matches[0] as $ghsa) {
                    $canonical = strtoupper($ghsa);
                    $ids[$canonical] = $canonical;
                }
            }
            if (preg_match_all('/\bCVE-\d{4}-\d{4,}\b/i', $text, $matches) > 0) {
                foreach ($matches[0] as $cve) {
                    $canonical = strtoupper($cve);
                    $ids[$canonical] = $canonical;
                }
            }
            if (preg_match_all('/\bPKSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b/i', $text, $matches) > 0) {
                foreach ($matches[0] as $pksa) {
                    $canonical = strtoupper($pksa);
                    $ids[$canonical] = $canonical;
                }
            }
        }

        return array_values($ids);
    }

    /**
     * @return list<string>
     */
    private function extractCveList(mixed $rawCves): array
    {
        if (!is_array($rawCves)) {
            return [];
        }

        $cves = [];
        foreach ($rawCves as $cve) {
            if (is_string($cve) && $cve !== '') {
                $cves[] = strtoupper($cve);
            }
        }

        return $cves;
    }
}
