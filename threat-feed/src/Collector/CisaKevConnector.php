<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Collector;

use JsonException;
use RuntimeException;
use stdClass;

final class CisaKevConnector
{
    public const DEFAULT_ENDPOINT = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

    private HttpClientInterface $httpClient;
    private string $endpoint;

    public function __construct(HttpClientInterface $httpClient, string $endpoint = self::DEFAULT_ENDPOINT)
    {
        $this->httpClient = $httpClient;
        $this->endpoint = $endpoint;
    }

    /**
     * Fetches the CISA Known Exploited Vulnerabilities (KEV) catalog indexed by uppercase CVE ID.
     *
     * @return array<string, array{
     *     cve_id: string,
     *     date_added: string,
     *     vendor_project: string,
     *     product: string,
     *     known_ransomware_campaign_use: string
     * }>
     */
    public function fetchCatalog(): array
    {
        $raw = $this->httpClient->get($this->endpoint, ['Accept' => 'application/json']);

        try {
            $decoded = json_decode($raw, false, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new RuntimeException('Failed to decode CISA KEV JSON: ' . $exception->getMessage(), 0, $exception);
        }

        if (
            !$decoded instanceof stdClass
            || !is_array($decoded->vulnerabilities ?? null)
            || $decoded->vulnerabilities === []
            || ($decoded->count ?? null) !== count($decoded->vulnerabilities)
        ) {
            throw new RuntimeException('Incomplete CISA KEV catalog: expected a nonempty vulnerabilities list matching count.');
        }

        $catalog = [];
        foreach ($decoded->vulnerabilities as $entry) {
            $cveId = $entry instanceof stdClass && is_string($entry->cveID ?? null) ? strtoupper(trim($entry->cveID)) : '';
            if (!$entry instanceof stdClass || preg_match('/^CVE-\d{4}-\d{4,}$/', $cveId) !== 1 || isset($catalog[$cveId])) {
                throw new RuntimeException('Invalid or duplicate CVE in CISA KEV catalog.');
            }

            $dateAdded = is_string($entry->dateAdded ?? null) ? trim($entry->dateAdded) : '';
            if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateAdded) !== 1) {
                throw new RuntimeException(sprintf('Invalid dateAdded in CISA KEV catalog for %s.', $cveId));
            }
            $catalog[$cveId] = [
                'cve_id' => $cveId,
                'date_added' => $dateAdded,
                'vendor_project' => is_string($entry->vendorProject ?? null) ? trim($entry->vendorProject) : '',
                'product' => is_string($entry->product ?? null) ? trim($entry->product) : '',
                'known_ransomware_campaign_use' => is_string($entry->knownRansomwareCampaignUse ?? null)
                    ? trim($entry->knownRansomwareCampaignUse)
                    : 'Unknown',
            ];
        }

        ksort($catalog, SORT_STRING);

        return $catalog;
    }
}
