<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Collector;

use DateTimeImmutable;
use DateTimeZone;
use JsonException;
use RuntimeException;
use Throwable;

final class OsvConnector
{
    public const DEFAULT_ENDPOINT = 'https://api.osv.dev/v1/query';

    private HttpClientInterface $httpClient;
    private string $endpoint;

    public function __construct(HttpClientInterface $httpClient, string $endpoint = self::DEFAULT_ENDPOINT)
    {
        $this->httpClient = $httpClient;
        $this->endpoint = $endpoint;
    }

    /**
     * Queries OSV for the provided Packagist package names and returns normalized third-party advisories.
     *
     * @param list<string> $packages
     * @return list<array<string, mixed>>
     */
    public function fetchForPackages(array $packages): array
    {
        $advisories = [];

        foreach ($packages as $package) {
            $normalizedPackage = strtolower(trim($package));
            if ($normalizedPackage === '') {
                continue;
            }

            $raw = $this->httpClient->postJson($this->endpoint, [
                'package' => [
                    'name' => $normalizedPackage,
                    'ecosystem' => 'Packagist',
                ],
            ]);

            try {
                $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
            } catch (JsonException $exception) {
                throw new RuntimeException(
                    sprintf('Failed to decode OSV response for %s: %s', $normalizedPackage, $exception->getMessage()),
                    0,
                    $exception
                );
            }

            if (!is_array($decoded) || !isset($decoded['vulns']) || !is_array($decoded['vulns'])) {
                continue;
            }

            foreach ($decoded['vulns'] as $vuln) {
                if (!is_array($vuln)) {
                    continue;
                }
                $normalized = $this->normalizeVulnerability($normalizedPackage, $vuln);
                if ($normalized !== null) {
                    $advisories[] = $normalized;
                }
            }
        }

        usort(
            $advisories,
            static function (array $a, array $b): int {
                $idA = is_string($a['id'] ?? null) ? $a['id'] : '';
                $idB = is_string($b['id'] ?? null) ? $b['id'] : '';

                return strcmp($idA, $idB);
            }
        );

        return $advisories;
    }

    /**
     * @param array<mixed> $vuln
     * @return array<string, mixed>|null
     */
    private function normalizeVulnerability(string $packageName, array $vuln): ?array
    {
        $rawId = is_string($vuln['id'] ?? null) ? trim($vuln['id']) : '';
        if ($rawId === '') {
            return null;
        }

        $cves = $this->extractCves($rawId, $vuln['aliases'] ?? []);
        [$range, $fixedVersion, $hasUpperBound] = $this->extractVersionBounds($packageName, $vuln['affected'] ?? []);
        if ($range === null) {
            return null;
        }
        [$severity, $cvssScore] = $this->extractSeverityAndCvss($vuln);
        $referenceUrls = $this->extractHttpsReferences($vuln['references'] ?? []);
        if ($referenceUrls === []) {
            $referenceUrls = ['https://osv.dev/vulnerability/' . rawurlencode($rawId)];
        }

        $summary = is_string($vuln['summary'] ?? null) && trim($vuln['summary']) !== ''
            ? trim($vuln['summary'])
            : sprintf('Security advisory %s affecting %s', $rawId, $packageName);

        $safeTitle = $this->sanitizeDeploymentAgnosticText($summary);
        $remediationStatus = $hasUpperBound ? 'UPGRADE_REQUIRED' : 'MITIGATION_ONLY';

        $safeId = preg_replace('/[^A-Za-z0-9_-]/', '-', $rawId) ?? '';
        $normalizedId = 'LSN-OSV-' . ($safeId !== '' ? $safeId : 'UNKNOWN');

        $publishedAt = $this->normalizePublishedAt($vuln['published'] ?? null);

        return [
            'id' => $normalizedId,
            'composer_package' => $packageName,
            'magento_module_name' => '',
            'cves' => $cves,
            'title' => $safeTitle,
            'severity' => $severity,
            'cvss_score' => $cvssScore,
            'actively_exploited' => false,
            'vulnerable_version_range' => $range,
            'fixed_version' => $fixedVersion,
            'remediation_status' => $remediationStatus,
            'mitigations' => [
                [
                    'layer' => 'waf',
                    'description' => sprintf(
                        'Monitor and restrict untrusted input reaching endpoints handled by %s until a remediated release is validated through your standard deployment workflow.',
                        $packageName
                    ),
                ],
            ],
            'post_patch_hygiene' => [
                'required_if_exposed' => $severity === 'CRITICAL',
                'steps' => [
                    'Review application and web server access logs for anomalous requests targeting affected functionality.',
                ],
            ],
            'reference_urls' => $referenceUrls,
            'published_at' => $publishedAt,
        ];
    }

    /**
     * @return list<string>
     */
    private function extractCves(string $rawId, mixed $aliases): array
    {
        $candidates = [$rawId];
        if (is_array($aliases)) {
            foreach ($aliases as $alias) {
                if (is_string($alias)) {
                    $candidates[] = $alias;
                }
            }
        }

        $cves = [];
        foreach ($candidates as $candidate) {
            $upper = strtoupper(trim($candidate));
            if (preg_match('/^CVE-\d{4}-\d{4,}$/', $upper) === 1) {
                $cves[$upper] = $upper;
            }
        }

        ksort($cves, SORT_STRING);

        return array_values($cves);
    }

    /**
     * @return array{0: ?string, 1: ?string, 2: bool}
     */
    private function extractVersionBounds(string $packageName, mixed $affectedList): array
    {
        $ranges = [];
        $fixedVersion = null;
        $hasUpperBound = false;

        if (is_array($affectedList)) {
            foreach ($affectedList as $affected) {
                if (!is_array($affected)) {
                    continue;
                }
                $pkg = is_array($affected['package'] ?? null) ? $affected['package'] : [];
                $name = is_string($pkg['name'] ?? null) ? strtolower(trim($pkg['name'])) : '';
                if ($name !== '' && $name !== $packageName) {
                    continue;
                }

                $affectedRanges = is_array($affected['ranges'] ?? null) ? $affected['ranges'] : [];
                foreach ($affectedRanges as $rangeItem) {
                    if (!is_array($rangeItem) || !is_array($rangeItem['events'] ?? null)) {
                        continue;
                    }
                    $rangeType = is_string($rangeItem['type'] ?? null) ? strtoupper(trim($rangeItem['type'])) : '';
                    if ($rangeType === 'GIT') {
                        continue;
                    }

                    $introduced = null;
                    $fixed = null;
                    $lastAffected = null;
                    foreach ($rangeItem['events'] as $event) {
                        if (!is_array($event)) {
                            continue;
                        }
                        if (is_string($event['introduced'] ?? null) && $event['introduced'] !== '') {
                            $introduced = $event['introduced'];
                        }
                        if (is_string($event['fixed'] ?? null) && $event['fixed'] !== '') {
                            $fixed = $event['fixed'];
                            $fixedVersion = $fixed;
                            $hasUpperBound = true;
                        }
                        if (is_string($event['last_affected'] ?? null) && $event['last_affected'] !== '') {
                            $lastAffected = $event['last_affected'];
                            $hasUpperBound = true;
                        }
                    }

                    if ($introduced !== null && $introduced !== '0' && $fixed !== null) {
                        $ranges[] = sprintf('>=%s,<%s', $introduced, $fixed);
                    } elseif ($fixed !== null) {
                        $ranges[] = sprintf('<%s', $fixed);
                    } elseif ($introduced !== null && $introduced !== '0' && $lastAffected !== null) {
                        $ranges[] = sprintf('>=%s,<=%s', $introduced, $lastAffected);
                    } elseif ($lastAffected !== null) {
                        $ranges[] = sprintf('<=%s', $lastAffected);
                    } elseif ($introduced !== null && $introduced !== '0') {
                        $ranges[] = sprintf('>=%s', $introduced);
                    }
                }
            }
        }

        if ($ranges === []) {
            return [null, null, false];
        }

        return [implode('||', array_unique($ranges)), $fixedVersion, $hasUpperBound];
    }

    /**
     * @param array<mixed> $vuln
     * @return array{0: string, 1: float}
     */
    private function extractSeverityAndCvss(array $vuln): array
    {
        $severity = null;
        $cvss = null;

        if (is_array($vuln['database_specific'] ?? null)) {
            $dbSpecific = $vuln['database_specific'];
            if (is_string($dbSpecific['severity'] ?? null)) {
                $severity = $this->normalizeSeverityLabel($dbSpecific['severity']);
            }
            if (is_int($dbSpecific['cvss_score'] ?? null) || is_float($dbSpecific['cvss_score'] ?? null)) {
                $score = (float) $dbSpecific['cvss_score'];
                if ($score >= 0.0 && $score <= 10.0) {
                    $cvss = $score;
                }
            }
        }

        if ($cvss === null && is_array($vuln['severity'] ?? null)) {
            foreach ($vuln['severity'] as $sevEntry) {
                if (!is_array($sevEntry) || !is_string($sevEntry['score'] ?? null)) {
                    continue;
                }
                $rawScore = trim($sevEntry['score']);
                if (is_numeric($rawScore)) {
                    $score = (float) $rawScore;
                    if ($score >= 0.0 && $score <= 10.0) {
                        $cvss = $score;
                        break;
                    }
                } else {
                    $vectorScore = $this->calculateCvssV3BaseScore($rawScore);
                    if ($vectorScore !== null) {
                        $cvss = $vectorScore;
                        break;
                    }
                }
            }
        }

        if ($severity === null) {
            if ($cvss !== null) {
                $severity = $this->severityFromCvss($cvss);
            } else {
                $severity = 'MEDIUM';
            }
        }

        if ($cvss === null) {
            $cvss = $this->defaultCvssForSeverity($severity);
        }

        return [$severity, $cvss];
    }

    /**
     * @return list<string>
     */
    private function extractHttpsReferences(mixed $references): array
    {
        if (!is_array($references)) {
            return [];
        }

        $urls = [];
        foreach ($references as $ref) {
            if (!is_array($ref) || !is_string($ref['url'] ?? null)) {
                continue;
            }
            $url = trim($ref['url']);
            if (preg_match('/^https:\/\/\S+$/', $url) === 1) {
                $urls[$url] = $url;
            }
        }

        ksort($urls, SORT_STRING);

        return array_values($urls);
    }

    private function normalizeSeverityLabel(string $label): string
    {
        return match (strtoupper(trim($label))) {
            'CRITICAL' => 'CRITICAL',
            'HIGH' => 'HIGH',
            'IMPORTANT' => 'IMPORTANT',
            'MODERATE' => 'MODERATE',
            'MEDIUM' => 'MEDIUM',
            'LOW' => 'LOW',
            default => 'MEDIUM',
        };
    }

    private function severityFromCvss(float $score): string
    {
        if ($score >= 9.0) {
            return 'CRITICAL';
        }
        if ($score >= 7.0) {
            return 'HIGH';
        }
        if ($score >= 4.0) {
            return 'MEDIUM';
        }

        return 'LOW';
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

    private function normalizePublishedAt(mixed $published): ?string
    {
        if (!is_string($published)) {
            return null;
        }

        $trimmed = trim($published);
        if ($trimmed === '') {
            return null;
        }

        $utc = new DateTimeZone('UTC');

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

    /**
     * Computes the official FIRST.org CVSS v3.0 / v3.1 Base Score from a vector string.
     */
    private function calculateCvssV3BaseScore(string $vector): ?float
    {
        if (preg_match('/^CVSS:3\.[01]\/(.+)$/', $vector, $matches) !== 1) {
            return null;
        }

        $metrics = [];
        foreach (explode('/', $matches[1]) as $segment) {
            $parts = explode(':', $segment, 2);
            if (count($parts) === 2) {
                $metrics[$parts[0]] = $parts[1];
            }
        }

        $avMap = ['N' => 0.85, 'A' => 0.62, 'L' => 0.55, 'P' => 0.20];
        $acMap = ['L' => 0.77, 'H' => 0.44];
        $uiMap = ['N' => 0.85, 'R' => 0.62];
        $ciaMap = ['H' => 0.56, 'L' => 0.22, 'N' => 0.0];
        $scope = $metrics['S'] ?? null;

        if (
            !isset($metrics['AV'], $avMap[$metrics['AV']])
            || !isset($metrics['AC'], $acMap[$metrics['AC']])
            || !isset($metrics['PR'])
            || !isset($metrics['UI'], $uiMap[$metrics['UI']])
            || ($scope !== 'U' && $scope !== 'C')
            || !isset($metrics['C'], $ciaMap[$metrics['C']])
            || !isset($metrics['I'], $ciaMap[$metrics['I']])
            || !isset($metrics['A'], $ciaMap[$metrics['A']])
        ) {
            return null;
        }

        $prMap = $scope === 'C'
            ? ['N' => 0.85, 'L' => 0.68, 'H' => 0.50]
            : ['N' => 0.85, 'L' => 0.62, 'H' => 0.27];

        if (!isset($prMap[$metrics['PR']])) {
            return null;
        }

        $iss = 1.0 - ((1.0 - $ciaMap[$metrics['C']]) * (1.0 - $ciaMap[$metrics['I']]) * (1.0 - $ciaMap[$metrics['A']]));
        if ($iss <= 0.0) {
            return 0.0;
        }

        $impact = $scope === 'U'
            ? 6.42 * $iss
            : (7.52 * ($iss - 0.029)) - (3.25 * (($iss - 0.02) ** 15));

        $exploitability = 8.22 * $avMap[$metrics['AV']] * $acMap[$metrics['AC']] * $prMap[$metrics['PR']] * $uiMap[$metrics['UI']];
        $rawScore = $scope === 'U'
            ? min($impact + $exploitability, 10.0)
            : min(1.08 * ($impact + $exploitability), 10.0);

        $intInput = (int) round($rawScore * 100000.0);
        if (($intInput % 10000) === 0) {
            return $intInput / 100000.0;
        }

        return (floor($intInput / 10000.0) + 1.0) / 10.0;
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
