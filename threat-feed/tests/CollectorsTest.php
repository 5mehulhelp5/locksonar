<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Tests;

use InvalidArgumentException;
use Kadvora\LockSonar\ThreatFeed\Collector\CisaKevConnector;
use Kadvora\LockSonar\ThreatFeed\Collector\CurlHttpClient;
use Kadvora\LockSonar\ThreatFeed\Collector\FeedMerger;
use Kadvora\LockSonar\ThreatFeed\Collector\HttpClientInterface;
use Kadvora\LockSonar\ThreatFeed\Collector\OsvConnector;
use Kadvora\LockSonar\ThreatFeed\Collector\PackagistAdvisoryConnector;
use PHPUnit\Framework\Attributes\DataProvider;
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
        self::assertSame('reported', $results[0]['cvss_source']);
        self::assertSame('>=3.0.0,<3.8.1', $results[0]['vulnerable_version_range']);
        self::assertSame('3.8.1', $results[0]['fixed_version']);
        self::assertSame('UPGRADE_REQUIRED', $results[0]['remediation_status']);
        self::assertIsString($results[0]['title']);
        self::assertStringNotContainsString('composer update', $results[0]['title']);
        self::assertSame(['https://github.com/advisories/GHSA-xxxx-yyyy-zzzz'], $results[0]['reference_urls']);
    }

    /**
     * @param list<array<string, string>> $events
     */
    #[DataProvider('osvVersionIntervals')]
    public function testOsvConnectorPreservesVersionIntervals(
        array $events,
        string $expectedRange,
        ?string $expectedFixedVersion
    ): void {
        $connector = self::osvConnectorWithEvents(['example/first' => $events]);
        $results = $connector->fetchForPackages(['example/first']);

        self::assertCount(1, $results);
        self::assertSame($expectedRange, $results[0]['vulnerable_version_range']);
        self::assertSame($expectedFixedVersion, $results[0]['fixed_version']);
    }

    /**
     * @return iterable<string, array{list<array<string, string>>, string, ?string}>
     */
    public static function osvVersionIntervals(): iterable
    {
        yield 'two disjoint intervals' => [
            [
                ['introduced' => '0'],
                ['fixed' => '1.2.0'],
                ['introduced' => '2.0.0'],
                ['fixed' => '2.3.0'],
            ],
            '<1.2.0||>=2.0.0,<2.3.0',
            '2.3.0',
        ];
        yield 'open final interval' => [
            [
                ['introduced' => '1.0.0'],
                ['fixed' => '1.2.0'],
                ['introduced' => '2.0.0'],
            ],
            '>=1.0.0,<1.2.0||>=2.0.0',
            null,
        ];
        yield 'inclusive tail does not inherit the first fix' => [
            [
                ['introduced' => '0'],
                ['fixed' => '1.2.0'],
                ['introduced' => '2.0.0'],
                ['last_affected' => '2.3.0'],
            ],
            '<1.2.0||>=2.0.0,<=2.3.0',
            null,
        ];
        yield 'inclusive endpoints' => [
            [
                ['introduced' => '1.0.0'],
                ['last_affected' => '1.2.0'],
                ['introduced' => '2.0.0'],
                ['last_affected' => '2.0.0'],
            ],
            '>=1.0.0,<=1.2.0||>=2.0.0,<=2.0.0',
            null,
        ];
        yield 'all versions' => [
            [['introduced' => '0']],
            '*',
            null,
        ];
        yield 'exclusive limit without a fix' => [
            [
                ['introduced' => '1.0.0'],
                ['limit' => '1.2.0'],
            ],
            '>=1.0.0,<1.2.0',
            null,
        ];
    }

    public function testOsvConnectorKeepsRangesAndFixesSeparateForEachPackage(): void
    {
        $connector = self::osvConnectorWithEvents([
            'example/first' => [
                ['introduced' => '1.0.0'],
                ['fixed' => '1.2.0'],
                ['introduced' => '2.0.0'],
                ['fixed' => '2.3.0'],
            ],
            'example/second' => [
                ['introduced' => '4.0.0'],
                ['last_affected' => '4.5.0'],
            ],
        ]);
        $results = $connector->fetchForPackages(['example/second', 'example/first']);
        $feed = (new FeedMerger())->merge(
            ['branches' => [], 'advisories' => [], 'third_party_advisories' => []],
            $results,
            [],
            [],
            1
        );

        $entries = $feed['third_party_advisories'];
        self::assertCount(2, $entries);
        self::assertSame('LSN-OSV-OSV-TEST-1', $entries[0]['id']);
        self::assertCount(2, array_unique(array_column($entries, 'id')));
        self::assertSame(['example/first', 'example/second'], array_column($entries, 'composer_package'));
        self::assertSame(
            ['>=1.0.0,<1.2.0||>=2.0.0,<2.3.0', '>=4.0.0,<=4.5.0'],
            array_column($entries, 'vulnerable_version_range')
        );
        self::assertSame(['2.3.0', null], array_column($entries, 'fixed_version'));
    }

    public function testOsvFollowsPageTokensAndKeepsReportedScoreAtAnEstimatedValue(): void
    {
        $record = [
            'id' => 'OSV-TEST-1',
            'affected' => [[
                'package' => ['name' => 'example/package'],
                'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0']]]],
            ]],
            'database_specific' => ['severity' => 'HIGH'],
        ];
        $reported = $record;
        $reported['id'] = 'OSV-TEST-2';
        $reported['database_specific']['cvss_score'] = 7.5;

        $client = $this->createMock(HttpClientInterface::class);
        $client->expects(self::exactly(2))->method('postJson')->willReturnCallback(
            static function (string $url, array $query) use ($record, $reported): string {
                if (!isset($query['page_token'])) {
                    return json_encode(['vulns' => [$record], 'next_page_token' => 'page-two'], JSON_THROW_ON_ERROR);
                }
                self::assertSame('page-two', $query['page_token']);
                return json_encode(['vulns' => [$reported]], JSON_THROW_ON_ERROR);
            }
        );
        $results = (new OsvConnector($client))->fetchForPackages(['example/package']);

        self::assertSame([7.5, 7.5], array_column($results, 'cvss_score'));
        self::assertSame(['estimated', 'reported'], array_column($results, 'cvss_source'));
    }

    public function testOsvRejectsMissingContinuationPage(): void
    {
        $client = $this->createMock(HttpClientInterface::class);
        $client->expects(self::exactly(2))->method('postJson')->willReturnOnConsecutiveCalls(
            '{"vulns":[{"id":"OSV-TEST","affected":[{"package":{"name":"example/package"},"versions":["1.0.0"]}]}],"next_page_token":"next"}',
            '{}'
        );

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Missing OSV vulnerability list');
        (new OsvConnector($client))->fetchForPackages(['example/package']);
    }

    /**
     * @param array<string, list<array<string, string>>> $eventsByPackage
     */
    private static function osvConnectorWithEvents(array $eventsByPackage): OsvConnector
    {
        $affected = [];
        foreach ($eventsByPackage as $name => $events) {
            $affected[] = [
                'package' => ['name' => $name, 'ecosystem' => 'Packagist'],
                'ranges' => [['type' => 'ECOSYSTEM', 'events' => $events]],
            ];
        }

        $client = self::createStub(HttpClientInterface::class);
        $client->method('postJson')->willReturn(json_encode([
            'vulns' => [['id' => 'OSV-TEST-1', 'affected' => $affected]],
        ], JSON_THROW_ON_ERROR));

        return new OsvConnector($client);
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
        self::assertSame(9.1, $results[0]['cvss_score']);
        self::assertSame('estimated', $results[0]['cvss_source']);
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
        self::assertSame('reported', $results[0]['cvss_source']);
        self::assertSame('CRITICAL', $results[0]['severity']);
        self::assertSame('2026-09-17T20:44:11Z', $results[0]['published_at']);
    }

    public function testCisaKevConnectorIndexesByUppercaseCve(): void
    {
        $mockClient = new class implements HttpClientInterface {
            public function get(string $url, array $headers = []): string
            {
                return json_encode([
                    'count' => 1,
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
