<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Collector;

use DateTimeImmutable;
use DateTimeZone;
use JsonException;
use RuntimeException;
use Throwable;

final class PackagistAdvisoryConnector
{
    public const DEFAULT_ENDPOINT = 'https://packagist.org/api/security-advisories/';

    private HttpClientInterface $httpClient;
    private string $endpoint;

    public function __construct(HttpClientInterface $httpClient, string $endpoint = self::DEFAULT_ENDPOINT)
    {
        $this->httpClient = $httpClient;
        $this->endpoint = $endpoint;
    }

    /**
     * Queries Packagist Security Advisories API for the given packages and normalizes results.
     *
     * @param list<string> $packages
     * @return list<array<string, mixed>>
     */
    public function fetchForPackages(array $packages): array
    {
        $cleanPackages = [];
        foreach ($packages as $package) {
            $normalized = strtolower(trim($package));
            if ($normalized !== '') {
                $cleanPackages[$normalized] = $normalized;
            }
        }

        if ($cleanPackages === []) {
            return [];
        }

        ksort($cleanPackages, SORT_STRING);
        $results = [];

        foreach (array_chunk(array_values($cleanPackages), 20) as $chunk) {
            $queryParts = [];
            foreach ($chunk as $pkg) {
                $queryParts[] = 'packages[]=' . rawurlencode($pkg);
            }

            $url = $this->endpoint . '?' . implode('&', $queryParts);
            $raw = $this->httpClient->get($url, ['Accept' => 'application/json']);

            try {
                $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
            } catch (JsonException $exception) {
                throw new RuntimeException('Failed to decode Packagist advisories JSON: ' . $exception->getMessage(), 0, $exception);
            }

            if (!is_array($decoded) || !isset($decoded['advisories']) || !is_array($decoded['advisories'])) {
                continue;
            }

            foreach ($decoded['advisories'] as $packageName => $entries) {
                if (!is_string($packageName) || !is_array($entries)) {
                    continue;
                }
                $normalizedPackage = strtolower(trim($packageName));
                foreach ($entries as $entry) {
                    if (!is_array($entry)) {
                        continue;
                    }
                    $normalized = $this->normalizeEntry($normalizedPackage, $entry);
                    if ($normalized !== null) {
                        $results[] = $normalized;
                    }
                }
            }
        }

        usort(
            $results,
            static function (array $a, array $b): int {
                $idA = is_string($a['id'] ?? null) ? $a['id'] : '';
                $idB = is_string($b['id'] ?? null) ? $b['id'] : '';

                return strcmp($idA, $idB);
            }
        );

        return $results;
    }

    /**
     * @param array<mixed> $entry
     * @return array<string, mixed>|null
     */
    private function normalizeEntry(string $packageName, array $entry): ?array
    {
        $advisoryId = is_string($entry['advisoryId'] ?? null) ? trim($entry['advisoryId']) : '';
        if ($advisoryId === '') {
            return null;
        }

        $cves = [];
        if (is_string($entry['cve'] ?? null)) {
            $cveUpper = strtoupper(trim($entry['cve']));
            if (preg_match('/^CVE-\d{4}-\d{4,}$/', $cveUpper) === 1) {
                $cves[] = $cveUpper;
            }
        }

        $rawTitle = is_string($entry['title'] ?? null) && trim($entry['title']) !== ''
            ? trim($entry['title'])
            : sprintf('Packagist security advisory %s for %s', $advisoryId, $packageName);

        $affectedVersions = is_string($entry['affectedVersions'] ?? null) && trim($entry['affectedVersions']) !== ''
            ? trim($entry['affectedVersions'])
            : '*';

        $fixedVersion = $this->extractUpperBoundVersion($affectedVersions);
        $hasUpperBound = $fixedVersion !== null || preg_match('/<=[0-9]/', $affectedVersions) === 1;
        $severity = $this->normalizeSeverity(is_string($entry['severity'] ?? null) ? $entry['severity'] : 'medium');
        $cvssScore = $this->defaultCvssForSeverity($severity);

        $referenceUrls = [];
        if (is_string($entry['link'] ?? null) && preg_match('/^https:\/\/\S+$/', trim($entry['link'])) === 1) {
            $referenceUrls[trim($entry['link'])] = trim($entry['link']);
        }
        if ($referenceUrls === []) {
            $referenceUrls['https://packagist.org/packages/' . $packageName] = 'https://packagist.org/packages/' . $packageName;
        }
        ksort($referenceUrls, SORT_STRING);

        $safeId = preg_replace('/[^A-Za-z0-9_-]/', '-', $advisoryId) ?? '';
        if ($safeId === '') {
            $normalizedId = 'LSN-PKSA-UNKNOWN';
        } elseif (str_starts_with(strtoupper($safeId), 'PKSA-')) {
            $normalizedId = 'LSN-' . $safeId;
        } else {
            $normalizedId = 'LSN-PKSA-' . $safeId;
        }

        $publishedAt = $this->normalizeReportedAt($entry['reportedAt'] ?? null);

        return [
            'id' => $normalizedId,
            'composer_package' => $packageName,
            'magento_module_name' => '',
            'cves' => $cves,
            'title' => $this->sanitizeDeploymentAgnosticText($rawTitle),
            'severity' => $severity,
            'cvss_score' => $cvssScore,
            'actively_exploited' => false,
            'vulnerable_version_range' => $affectedVersions,
            'fixed_version' => $fixedVersion,
            'remediation_status' => $hasUpperBound ? 'UPGRADE_REQUIRED' : 'MITIGATION_ONLY',
            'mitigations' => [
                [
                    'layer' => 'waf',
                    'description' => sprintf(
                        'Apply WAF inspection and restrict exposure of features relying on %s until a fixed release is rolled out via your change-management process.',
                        $packageName
                    ),
                ],
            ],
            'post_patch_hygiene' => [
                'required_if_exposed' => $severity === 'CRITICAL',
                'steps' => [
                    'Inspect server access and exception logs for exploitation attempts targeting the affected component.',
                ],
            ],
            'reference_urls' => array_values($referenceUrls),
            'published_at' => $publishedAt,
        ];
    }

    private function normalizeReportedAt(mixed $reportedAt): ?string
    {
        if (!is_string($reportedAt)) {
            return null;
        }

        $trimmed = trim($reportedAt);
        if ($trimmed === '') {
            return null;
        }

        $utc = new DateTimeZone('UTC');

        $parsed = DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $trimmed, $utc);
        if ($parsed !== false && $parsed->format('Y-m-d H:i:s') === $trimmed) {
            return $parsed->format('Y-m-d\TH:i:s\Z');
        }

        try {
            $parsed = new DateTimeImmutable($trimmed, $utc);
        } catch (Throwable) {
            return null;
        }

        $year = (int) $parsed->format('Y');
        if ($year < 1990 || $year > 2100) {
            return null;
        }

        return $parsed->setTimezone($utc)->format('Y-m-d\TH:i:s\Z');
    }

    private function extractUpperBoundVersion(string $affectedVersions): ?string
    {
        if (preg_match_all('/<([0-9]+(?:\.[0-9]+)+(?:-[A-Za-z0-9.-]+)?)/', $affectedVersions, $matches) > 0) {
            $versions = $matches[1];
            if ($versions !== []) {
                usort($versions, static fn (string $a, string $b): int => version_compare($a, $b));

                return $versions[count($versions) - 1];
            }
        }

        return null;
    }

    private function normalizeSeverity(string $severity): string
    {
        return match (strtolower(trim($severity))) {
            'critical' => 'CRITICAL',
            'high' => 'HIGH',
            'important' => 'IMPORTANT',
            'moderate' => 'MODERATE',
            'medium' => 'MEDIUM',
            'low' => 'LOW',
            default => 'MEDIUM',
        };
    }

    private function defaultCvssForSeverity(string $severity): float
    {
        return match ($severity) {
            'CRITICAL' => 9.1,
            'HIGH' => 7.5,
            'IMPORTANT' => 7.0,
            'MODERATE', 'MEDIUM' => 5.3,
            'LOW' => 3.1,
            default => 5.0,
        };
    }

    private function sanitizeDeploymentAgnosticText(string $text): string
    {
        $sanitized = preg_replace(
            '/\b(?:composer\s+update|composer\s+require|patch\s+-p1|git\s+apply|setup:upgrade)\b/i',
            '[redacted-command]',
            $text
        );

        return is_string($sanitized) && trim($sanitized) !== '' ? trim($sanitized) : 'Security advisory';
    }
}
