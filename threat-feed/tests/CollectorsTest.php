<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Tests;

use InvalidArgumentException;
use Kadvora\LockSonar\ThreatFeed\Collector\CisaKevConnector;
use Kadvora\LockSonar\ThreatFeed\Collector\CurlHttpClient;
use Kadvora\LockSonar\ThreatFeed\Collector\HttpClientInterface;
use Kadvora\LockSonar\ThreatFeed\Collector\OsvConnector;
use Kadvora\LockSonar\ThreatFeed\Collector\PackagistAdvisoryConnector;
use PHPUnit\Framework\TestCase;

final class CollectorsTest extends TestCase
{
    public function testOsvConnectorParsesVulnerabilitiesAndRedactsProhibitedCommands(): void
    {
        $mockClient = new class implements HttpClientInterface {
            public function get(string $url, array $headers = []): string
            {
                return '{}';
            }

            public function postJson(string $url, array $payload, array $headers = []): string
            {
                return json_encode([
                    'vulns' => [
                        [
                            'id' => 'GHSA-xxxx-yyyy-zzzz',
                            'aliases' => ['CVE-2026-77701'],
                            'summary' => 'Remote issue in library; avoid running composer update blindly.',
                            'database_specific' => [
                                'severity' => 'HIGH',
                                'cvss_score' => 8.2,
                            ],
                            'affected' => [
                                [
                                    'package' => [
                                        'name' => 'monolog/monolog',
                                        'ecosystem' => 'Packagist',
                                    ],
                                    'ranges' => [
                                        [
                                            'type' => 'ECOSYSTEM',
                                            'events' => [
                                                ['introduced' => '3.0.0'],
                                                ['fixed' => '3.8.1'],
                                            ],
                                        ],
                                    ],
                                ],
                            ],
                            'references' => [
                                ['url' => 'https://github.com/advisories/GHSA-xxxx-yyyy-zzzz'],
                                ['url' => 'http://insecure.example.com/ignored'],
                            ],
                        ],
                    ],
                ], JSON_THROW_ON_ERROR);
            }
        };

        $connector = new OsvConnector($mockClient);
        $results = $connector->fetchForPackages(['monolog/monolog']);

        self::assertCount(1, $results);
        self::assertSame('LSN-OSV-GHSA-xxxx-yyyy-zzzz', $results[0]['id']);
        self::assertSame('monolog/monolog', $results[0]['composer_package']);
        self::assertSame(['CVE-2026-77701'], $results[0]['cves']);
        self::assertSame('HIGH', $results[0]['severity']);
        self::assertSame(8.2, $results[0]['cvss_score']);
        self::assertSame('>=3.0.0,<3.8.1', $results[0]['vulnerable_version_range']);
        self::assertSame('3.8.1', $results[0]['fixed_version']);
        self::assertSame('UPGRADE_REQUIRED', $results[0]['remediation_status']);
        self::assertIsString($results[0]['title']);
        self::assertStringNotContainsString('composer update', $results[0]['title']);
        self::assertSame(['https://github.com/advisories/GHSA-xxxx-yyyy-zzzz'], $results[0]['reference_urls']);
    }

    public function testPackagistAdvisoryConnectorParsesAdvisories(): void
    {
        $mockClient = new class implements HttpClientInterface {
            public function get(string $url, array $headers = []): string
            {
                return json_encode([
                    'advisories' => [
                        'guzzlehttp/guzzle' => [
                            [
                                'advisoryId' => 'PKSA-1234-5678',
                                'packageName' => 'guzzlehttp/guzzle',
                                'cve' => 'CVE-2026-77802',
                                'title' => 'Header Injection in Guzzle Redirect Middleware',
                                'link' => 'https://github.com/guzzle/guzzle/security/advisories/GHSA-1234',
                                'affectedVersions' => '>=7.0.0,<7.9.3',
                                'severity' => 'critical',
                                'reportedAt' => '2026-09-17 20:44:11',
                            ],
                        ],
                    ],
                ], JSON_THROW_ON_ERROR);
            }

            public function postJson(string $url, array $payload, array $headers = []): string
            {
                return '{}';
            }
        };

        $connector = new PackagistAdvisoryConnector($mockClient);
        $results = $connector->fetchForPackages(['guzzlehttp/guzzle']);

        self::assertCount(1, $results);
        self::assertSame('LSN-PKSA-1234-5678', $results[0]['id']);
        self::assertSame('guzzlehttp/guzzle', $results[0]['composer_package']);
        self::assertSame(['CVE-2026-77802'], $results[0]['cves']);
        self::assertSame('CRITICAL', $results[0]['severity']);
        self::assertSame('>=7.0.0,<7.9.3', $results[0]['vulnerable_version_range']);
        self::assertSame('7.9.3', $results[0]['fixed_version']);
        self::assertSame(['https://github.com/guzzle/guzzle/security/advisories/GHSA-1234'], $results[0]['reference_urls']);
        self::assertSame('2026-09-17T20:44:11Z', $results[0]['published_at']);
    }

    public function testPackagistAdvisoryConnectorHandlesInvalidAndTimezoneReportedAt(): void
    {
        $mockClient = new class implements HttpClientInterface {
            public function get(string $url, array $headers = []): string
            {
                return json_encode([
                    'advisories' => [
                        'predis/predis' => [
                            [
                                'advisoryId' => 'PKSA-aaaa-bbbb-cccc',
                                'title' => 'Timezone offset reportedAt',
                                'affectedVersions' => '<3.6.1',
                                'severity' => 'high',
                                'reportedAt' => '2026-10-01T14:30:00+02:00',
                            ],
                            [
                                'advisoryId' => 'PKSA-dddd-eeee-ffff',
                                'title' => 'Invalid reportedAt',
                                'affectedVersions' => '<3.6.1',
                                'severity' => 'medium',
                                'reportedAt' => 'not-a-timestamp',
                            ],
                        ],
                    ],
                ], JSON_THROW_ON_ERROR);
            }

            public function postJson(string $url, array $payload, array $headers = []): string
            {
                return '{}';
            }
        };

        $connector = new PackagistAdvisoryConnector($mockClient);
        $results = $connector->fetchForPackages(['predis/predis']);

        self::assertCount(2, $results);
        self::assertSame('2026-10-01T12:30:00Z', $results[0]['published_at']);
        self::assertNull($results[1]['published_at']);
    }

    public function testOsvConnectorComputesCvssV3VectorScoreAndPublishedAt(): void
    {
        $mockClient = new class implements HttpClientInterface {
            public function get(string $url, array $headers = []): string
            {
                return '{}';
            }

            public function postJson(string $url, array $payload, array $headers = []): string
            {
                return json_encode([
                    'vulns' => [
                        [
                            'id' => 'GHSA-v32q-pmmw-cf38',
                            'aliases' => ['CVE-2026-91234'],
                            'summary' => 'Command injection in Predis 3.x',
                            'published' => '2026-09-17T20:44:11Z',
                            'severity' => [
                                [
                                    'type' => 'CVSS_V3',
                                    'score' => 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                                ],
                            ],
                            'affected' => [
                                [
                                    'package' => [
                                        'name' => 'predis/predis',
                                        'ecosystem' => 'Packagist',
                                    ],
                                    'ranges' => [
                                        [
                                            'type' => 'ECOSYSTEM',
                                            'events' => [
                                                ['introduced' => '3.0.0-RC1'],
                                                ['fixed' => '3.6.1'],
                                            ],
                                        ],
                                    ],
                                ],
                            ],
                            'references' => [
                                ['url' => 'https://github.com/predis/predis/security/advisories/GHSA-v32q-pmmw-cf38'],
                            ],
                        ],
                    ],
                ], JSON_THROW_ON_ERROR);
            }
        };

        $connector = new OsvConnector($mockClient);
        $results = $connector->fetchForPackages(['predis/predis']);

        self::assertCount(1, $results);
        self::assertSame(9.8, $results[0]['cvss_score']);
        self::assertSame('CRITICAL', $results[0]['severity']);
        self::assertSame('2026-09-17T20:44:11Z', $results[0]['published_at']);
    }

    public function testCisaKevConnectorIndexesByUppercaseCve(): void
    {
        $mockClient = new class implements HttpClientInterface {
            public function get(string $url, array $headers = []): string
            {
                return json_encode([
                    'vulnerabilities' => [
                        [
                            'cveID' => 'cve-2026-75650',
                            'vendorProject' => 'Adobe',
                            'product' => 'Commerce and Magento Open Source',
                            'dateAdded' => '2026-08-14',
                            'knownRansomwareCampaignUse' => 'Known',
                        ],
                    ],
                ], JSON_THROW_ON_ERROR);
            }

            public function postJson(string $url, array $payload, array $headers = []): string
            {
                return '{}';
            }
        };

        $connector = new CisaKevConnector($mockClient);
        $catalog = $connector->fetchCatalog();

        self::assertArrayHasKey('CVE-2026-75650', $catalog);
        self::assertSame('2026-08-14', $catalog['CVE-2026-75650']['date_added']);
        self::assertSame('Adobe', $catalog['CVE-2026-75650']['vendor_project']);
    }

    public function testCurlHttpClientRejectsNonHttpsUrlsAndExcessiveTimeout(): void
    {
        $client = new CurlHttpClient(5, 3);

        try {
            $client->get('http://example.com/feed.json');
            self::fail('Expected CurlHttpClient to reject plaintext http:// URL.');
        } catch (InvalidArgumentException $exception) {
            self::assertStringContainsString('Refusing non-HTTPS URL', $exception->getMessage());
        }

        $this->expectException(InvalidArgumentException::class);
        new CurlHttpClient(30, 5);
    }
}
