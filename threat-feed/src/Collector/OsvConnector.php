<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Collector;

use DateTimeImmutable;
use DateTimeZone;
use JsonException;
use RuntimeException;
use stdClass;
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

            $query = [
                'package' => [
                    'name' => $normalizedPackage,
                    'ecosystem' => 'Packagist',
                ],
            ];
            $seenTokens = [];
            do {
                $response = $this->fetchPage($normalizedPackage, $query);
                foreach ($response['vulns'] as $vuln) {
                    if (!$vuln instanceof stdClass) {
                        throw new RuntimeException(sprintf('Invalid OSV advisory for %s.', $normalizedPackage));
                    }
                    $normalized = $this->normalizeVulnerability($normalizedPackage, $vuln);
                    if ($normalized !== null) {
                        $advisories[] = $normalized;
                    }
                }

                $nextToken = $response['next_page_token'];
                if ($nextToken !== '') {
                    if (isset($seenTokens[$nextToken])) {
                        throw new RuntimeException(sprintf('Repeated OSV page token for %s.', $normalizedPackage));
                    }
                    $seenTokens[$nextToken] = true;
                    $query['page_token'] = $nextToken;
                }
            } while ($nextToken !== '');
        }

        usort(
            $advisories,
            static function (array $a, array $b): int {
                $idA = is_string($a['id'] ?? null) ? $a['id'] : '';
                $idB = is_string($b['id'] ?? null) ? $b['id'] : '';

                $packageA = is_string($a['composer_package'] ?? null) ? $a['composer_package'] : '';
                $packageB = is_string($b['composer_package'] ?? null) ? $b['composer_package'] : '';
                return strcmp($idA, $idB) ?: strcmp($packageA, $packageB);
            }
        );

        return $advisories;
    }

    /**
     * @param array<string, mixed> $query
     * @return array{vulns: list<mixed>, next_page_token: string}
     */
    private function fetchPage(string $package, array $query): array
    {
        $raw = $this->httpClient->postJson($this->endpoint, $query);
        try {
            $decoded = json_decode($raw, false, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new RuntimeException(sprintf('Failed to decode OSV response for %s.', $package), 0, $exception);
        }

        // OSV uses an empty JSON object for a query with no matches.
        if ($decoded instanceof stdClass && (array) $decoded === [] && !isset($query['page_token'])) {
            return ['vulns' => [], 'next_page_token' => ''];
        }
        if (!$decoded instanceof stdClass || !is_array($decoded->vulns ?? null) || !array_is_list($decoded->vulns)) {
            throw new RuntimeException(sprintf('Missing OSV vulnerability list for %s.', $package));
        }
        $nextToken = property_exists($decoded, 'next_page_token') ? $decoded->next_page_token : '';
        if (
            !is_string($nextToken)
            || ($decoded->vulns === [] && ($nextToken !== '' || isset($query['page_token'])))
        ) {
            throw new RuntimeException(sprintf('Incomplete OSV pagination for %s.', $package));
        }

        return ['vulns' => $decoded->vulns, 'next_page_token' => $nextToken];
    }

    /**
     * @return array<string, mixed>|null
     */
    private function normalizeVulnerability(string $packageName, stdClass $vuln): ?array
    {
        $rawId = is_string($vuln->id ?? null) ? trim($vuln->id) : '';
        if ($rawId === '' || !is_array($vuln->affected ?? null) || $vuln->affected === []) {
            throw new RuntimeException(sprintf('Incomplete OSV advisory for %s.', $packageName));
        }

        $cves = $this->extractCves($rawId, $vuln->aliases ?? []);
        [$range, $fixedVersion, $requiresUpgrade] = $this->extractVersionBounds($packageName, $vuln->affected);
        if ($range === null) {
            return null;
        }
        [$severity, $cvssScore, $cvssSource] = $this->extractSeverityAndCvss($vuln);
        $referenceUrls = $this->extractHttpsReferences($vuln->references ?? []);
        if ($referenceUrls === []) {
            $referenceUrls = ['https://osv.dev/vulnerability/' . rawurlencode($rawId)];
        }

        $summary = is_string($vuln->summary ?? null) && trim($vuln->summary) !== ''
            ? trim($vuln->summary)
            : sprintf('Security advisory %s affecting %s', $rawId, $packageName);

        $safeTitle = $this->sanitizeDeploymentAgnosticText($summary);
        $remediationStatus = $requiresUpgrade ? 'UPGRADE_REQUIRED' : 'MITIGATION_ONLY';

        $safeId = preg_replace('/[^A-Za-z0-9_-]/', '-', $rawId) ?? '';
        $normalizedId = 'LSN-OSV-' . ($safeId !== '' ? $safeId : 'UNKNOWN');

        $publishedAt = $this->normalizePublishedAt($vuln->published ?? null);

        return [
            'id' => $normalizedId,
            'composer_package' => $packageName,
            'magento_module_name' => '',
            'cves' => $cves,
            'title' => $safeTitle,
            'severity' => $severity,
            'cvss_score' => $cvssScore,
            'cvss_source' => $cvssSource,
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
     * @param array<mixed> $affectedList
     * @return array{0: ?string, 1: ?string, 2: bool}
     */
    private function extractVersionBounds(string $packageName, array $affectedList): array
    {
        $ranges = [];
        $fixedVersion = null;
        $requiresUpgrade = false;
        $hasUnconfirmedFix = false;
        $hasMatchingPackage = false;

        foreach ($affectedList as $affected) {
            if (!$affected instanceof stdClass) {
                throw new RuntimeException(sprintf('Invalid OSV affected entry for %s.', $packageName));
            }
            $pkg = $affected->package ?? null;
            $name = $pkg instanceof stdClass && is_string($pkg->name ?? null) ? strtolower(trim($pkg->name)) : '';
            if (property_exists($affected, 'package') && $name === '') {
                throw new RuntimeException(sprintf('Invalid OSV affected package for %s.', $packageName));
            }
            if ($name !== '' && $name !== $packageName) {
                continue;
            }
            $hasMatchingPackage = true;

            $affectedRanges = property_exists($affected, 'ranges') ? $affected->ranges : [];
            $versions = $affected->versions ?? [];
            if (!is_array($affectedRanges) || ($affectedRanges === [] && (!is_array($versions) || $versions === []))) {
                throw new RuntimeException(sprintf('Missing OSV affected versions or ranges for %s.', $packageName));
            }
            foreach ($affectedRanges as $rangeItem) {
                if (
                    !$rangeItem instanceof stdClass
                    || !is_string($rangeItem->type ?? null)
                    || trim($rangeItem->type) === ''
                    || !is_array($rangeItem->events ?? null)
                    || $rangeItem->events === []
                ) {
                    throw new RuntimeException(sprintf('Incomplete OSV affected range for %s.', $packageName));
                }
                if (strtoupper(trim($rangeItem->type)) === 'GIT') {
                    continue;
                }

                $introduced = null;
                foreach ($rangeItem->events as $event) {
                    if (!$event instanceof stdClass) {
                        throw new RuntimeException(sprintf('Invalid OSV range event for %s.', $packageName));
                    }
                    if (is_string($event->introduced ?? null) && $event->introduced !== '') {
                        $introduced = $event->introduced;
                        continue;
                    }

                    if (is_string($event->fixed ?? null) && $event->fixed !== '') {
                        $fixedVersion = $event->fixed;
                        $upperBound = '<' . $fixedVersion;
                        $requiresUpgrade = true;
                    } elseif (is_string($event->last_affected ?? null) && $event->last_affected !== '') {
                        $hasUnconfirmedFix = true;
                        $upperBound = '<=' . $event->last_affected;
                        $requiresUpgrade = true;
                    } elseif (is_string($event->limit ?? null) && $event->limit !== '') {
                        $hasUnconfirmedFix = true;
                        $upperBound = '<' . $event->limit;
                    } else {
                        throw new RuntimeException(sprintf('Incomplete OSV range event for %s.', $packageName));
                    }

                    $lowerBound = $introduced !== null && $introduced !== '0' ? '>=' . $introduced . ',' : '';
                    $ranges[] = $lowerBound . $upperBound;
                    $introduced = null;
                }

                if ($introduced !== null) {
                    $hasUnconfirmedFix = true;
                    $ranges[] = $introduced === '0' ? '*' : '>=' . $introduced;
                }
            }
        }

        if (!$hasMatchingPackage) {
            throw new RuntimeException(sprintf('OSV advisory has no affected entry for %s.', $packageName));
        }
        if ($ranges === []) {
            return [null, null, false];
        }

        // A fix for a closed interval cannot be used as a fallback for an open or inclusive one.
        return [implode('||', array_unique($ranges)), $hasUnconfirmedFix ? null : $fixedVersion, $requiresUpgrade];
    }

    /**
     * @return array{string, float, 'reported'|'estimated'|'unknown'}
     */
    private function extractSeverityAndCvss(stdClass $vuln): array
    {
        $severity = null;
        $hasSeverityLabel = false;
        $cvss = null;

        if (($vuln->database_specific ?? null) instanceof stdClass) {
            $dbSpecific = $vuln->database_specific;
            if (is_string($dbSpecific->severity ?? null)) {
                $severity = $this->normalizeSeverityLabel($dbSpecific->severity);
                $hasSeverityLabel = $severity !== null;
                $severity ??= 'MEDIUM';
            }
            if (is_int($dbSpecific->cvss_score ?? null) || is_float($dbSpecific->cvss_score ?? null)) {
                $score = (float) $dbSpecific->cvss_score;
                if ($score >= 0.0 && $score <= 10.0) {
                    $cvss = $score;
                }
            }
        }

        if ($cvss === null && is_array($vuln->severity ?? null)) {
            foreach ($vuln->severity as $sevEntry) {
                if (!$sevEntry instanceof stdClass || !is_string($sevEntry->score ?? null)) {
                    continue;
                }
                $rawScore = trim($sevEntry->score);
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

        if ($cvss !== null) {
            return [$severity ?? $this->severityFromCvss($cvss), $cvss, 'reported'];
        }

        $fallbackSeverity = $severity ?? 'MEDIUM';
        return [$fallbackSeverity, $this->defaultCvssForSeverity($fallbackSeverity), $hasSeverityLabel ? 'estimated' : 'unknown'];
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
            if (!$ref instanceof stdClass || !is_string($ref->url ?? null)) {
                continue;
            }
            $url = trim($ref->url);
            if (preg_match('/^https:\/\/\S+$/', $url) === 1) {
                $urls[$url] = $url;
            }
        }

        ksort($urls, SORT_STRING);

        return array_values($urls);
    }

    private function normalizeSeverityLabel(string $label): ?string
    {
        return match (strtoupper(trim($label))) {
            'CRITICAL' => 'CRITICAL',
            'HIGH' => 'HIGH',
            'IMPORTANT' => 'IMPORTANT',
            'MODERATE' => 'MODERATE',
            'MEDIUM' => 'MEDIUM',
            'LOW' => 'LOW',
            default => null,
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
