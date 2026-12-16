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
        $seenIds = [];
        $seenPackageIdentifiers = [];

        // Ring 1: Curated entries take absolute precedence.
        foreach ($curatedThirdParty as $entry) {
            $id = is_string($entry['id'] ?? null) ? $entry['id'] : '';
            if ($id === '' || isset($seenIds[$id])) {
                continue;
            }

            $enriched = $this->enrichThirdPartyWithKev($entry, $cisaKevCatalog);
            $merged[] = $enriched;
            $seenIds[$id] = true;

            $package = is_string($enriched['composer_package'] ?? null)
                ? strtolower($enriched['composer_package'])
                : '';
            if ($package !== '') {
                foreach ($this->extractAdvisoryIdentifiers($enriched) as $identifier) {
                    $seenPackageIdentifiers[$package . '|' . $identifier] = true;
                }
            }
        }

        // Ring 2: Packagist then OSV, skipping any entry already covered by Ring 1 or earlier Ring 2 source.
        $ring2Candidates = array_merge($packagistAdvisories, $osvAdvisories);
        foreach ($ring2Candidates as $entry) {
            $id = is_string($entry['id'] ?? null) ? $entry['id'] : '';
            if ($id === '' || isset($seenIds[$id])) {
                continue;
            }

            $package = is_string($entry['composer_package'] ?? null)
                ? strtolower($entry['composer_package'])
                : '';
            $identifiers = $this->extractAdvisoryIdentifiers($entry);

            $duplicateByIdentifier = false;
            if ($package !== '') {
                foreach ($identifiers as $identifier) {
                    if (isset($seenPackageIdentifiers[$package . '|' . $identifier])) {
                        $duplicateByIdentifier = true;
                        break;
                    }
                }
            }

            if ($duplicateByIdentifier) {
                continue;
            }

            $enriched = $this->enrichThirdPartyWithKev($entry, $cisaKevCatalog);
            $merged[] = $enriched;
            $seenIds[$id] = true;

            if ($package !== '') {
                foreach ($identifiers as $identifier) {
                    $seenPackageIdentifiers[$package . '|' . $identifier] = true;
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
     * Extracts canonical CVE and GHSA identifiers from an advisory entry for cross-source deduplication.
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
        if (is_string($entry['id'] ?? null)) {
            $haystacks[] = $entry['id'];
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
