<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Tests;

use Kadvora\LockSonar\ThreatFeed\Collector\CisaKevConnector;
use Kadvora\LockSonar\ThreatFeed\Collector\HttpClientInterface;
use Kadvora\LockSonar\ThreatFeed\Collector\SourceCollector;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;

/** @phpstan-import-type SourceStatus from SourceCollector */
final class SourceCollectorTest extends TestCase
{
    private const KEV = '{"count":1,"vulnerabilities":[{"cveID":"CVE-2099-90001","dateAdded":"2099-01-01"}]}';
    private const PACKAGIST_EMPTY = '{"advisories":{"example/first":[],"example/second":[]}}';

    public function testCompleteEmptyPackageResultsAreSuccessful(): void
    {
        $collector = $this->collector(self::KEV, self::PACKAGIST_EMPTY, '{}', '{"vulns":[]}');
        $statuses = [];
        $sources = $collector->collect(
            ['example/first', 'example/second'],
            static function (array $status) use (&$statuses): void {
                $statuses[] = $status;
            }
        );

        self::assertSame([], $sources['packagist']);
        self::assertSame([], $sources['osv']);
        self::assertCount(1, $sources['cisa_kev']);
        self::assertSame(['cisa_kev', 'packagist', 'osv'], array_column($statuses, 'source'));
        self::assertSame(['success', 'success', 'success'], array_column($statuses, 'status'));
        self::assertSame([1, 0, 0], array_column($statuses, 'records'));
        self::assertSame([null, 2, 2], array_column($statuses, 'packages_requested'));
        foreach ($statuses as $status) {
            self::assertIsString($status['last_success_at']);
            self::assertMatchesRegularExpression('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/', $status['last_success_at']);
            self::assertNull($status['error']);
        }
    }

    public function testOmittedNonCatalogPackageIsReportedSeparatelyFromAnEmptyList(): void
    {
        $statuses = [];
        $collector = $this->collector(self::KEV, '{"advisories":{"example/first":[]}}', '{}', '{}');
        $collector->collect(['example/first', 'amasty/base'], static function (array $status) use (&$statuses): void {
            $statuses[$status['source']] = $status;
        });
        self::assertSame(['amasty/base'], $statuses['packagist']['packages_without_data'] ?? null);
        self::assertSame(0, $statuses['packagist']['records']);
        self::assertSame(2, $statuses['osv']['packages_requested']);
    }

    public function testCustomAttributesOmissionDoesNotHideFutureAdvisories(): void
    {
        $package = 'magento/out-of-process-custom-attributes';
        foreach ([false, true] as $listed) {
            $map = ['example/first' => []];
            if ($listed) {
                $map[$package] = [['advisoryId' => 'PKSA-TEST', 'affectedVersions' => '<0.4.0']];
            }
            $payload = json_encode(['advisories' => $map], JSON_THROW_ON_ERROR);
            $collector = $this->collector(self::KEV, $payload, '{}', '{}');
            $statuses = [];
            $sources = $collector->collect(
                ['example/first', $package],
                static function (array $status) use (&$statuses): void {
                    $statuses[$status['source']] = $status;
                }
            );
            self::assertSame($listed ? [] : [$package], $statuses['packagist']['packages_without_data'] ?? null);
            self::assertSame($listed ? [$package] : [], array_column($sources['packagist'], 'composer_package'));
            self::assertSame(2, $statuses['osv']['packages_requested']);
        }
    }

    #[DataProvider('failedSourceResponses')]
    public function testFailureBlocksCollection(
        string $failedSource,
        string $kev,
        string $packagist,
        string|RuntimeException $secondOsv
    ): void {
        $collector = $this->collector($kev, $packagist, '{}', $secondOsv);
        /** @var array<string, SourceStatus> $statuses */
        $statuses = [];
        try {
            $collector->collect(
                ['example/first', 'example/second'],
                static function (array $status) use (&$statuses): void {
                    $statuses[$status['source']] = $status;
                }
            );
            self::fail('An incomplete source must block collection.');
        } catch (RuntimeException $exception) {
            self::assertStringContainsString('Required source collection failed', $exception->getMessage());
        }
        self::assertCount(3, $statuses);
        self::assertArrayHasKey($failedSource, $statuses);
        self::assertSame('failed', $statuses[$failedSource]['status']);
        self::assertNull($statuses[$failedSource]['records']);
        self::assertNull($statuses[$failedSource]['last_success_at']);
        self::assertNotEmpty($statuses[$failedSource]['error']);
        self::assertSame(2, count(array_filter($statuses, static fn (array $status): bool => $status['status'] === 'success')));
    }

    /** @return iterable<string, array{string, string, string, string|RuntimeException}> */
    public static function failedSourceResponses(): iterable
    {
        yield 'timeout after first OSV package' => ['osv', self::KEV, self::PACKAGIST_EMPTY, new RuntimeException('Request timed out')];
        yield 'empty OSV transport body' => ['osv', self::KEV, self::PACKAGIST_EMPTY, ''];
        yield 'unexpected OSV empty array' => ['osv', self::KEV, self::PACKAGIST_EMPTY, '[]'];
        yield 'OSV object instead of list' => ['osv', self::KEV, self::PACKAGIST_EMPTY, '{"vulns":{}}'];
        yield 'incomplete OSV record' => ['osv', self::KEV, self::PACKAGIST_EMPTY, '{"vulns":[{"id":"OSV-TEST"}]}'];
        yield 'Packagist empty envelope' => ['packagist', self::KEV, '{}', '{}'];
        yield 'missing Packagist package' => ['packagist', self::KEV, '{"advisories":{"example/first":[]}}', '{}'];
        yield 'incomplete Packagist record' => [
            'packagist', self::KEV, '{"advisories":{"example/first":[],"example/second":[{"advisoryId":"PKSA-TEST"}]}}', '{}',
        ];
        yield 'empty KEV catalog' => ['cisa_kev', '{"count":0,"vulnerabilities":[]}', self::PACKAGIST_EMPTY, '{}'];
        yield 'partial KEV catalog' => [
            'cisa_kev', str_replace('"count":1', '"count":2', self::KEV), self::PACKAGIST_EMPTY, '{}',
        ];
    }

    private function collector(string $kev, string $packagist, string $firstOsv, string|RuntimeException $secondOsv): SourceCollector
    {
        $client = self::createStub(HttpClientInterface::class);
        $client->method('get')->willReturnCallback(
            static fn (string $url): string => $url === CisaKevConnector::DEFAULT_ENDPOINT ? $kev : $packagist
        );
        $client->method('postJson')->willReturnCallback(
            static function (string $url, array $payload) use ($firstOsv, $secondOsv): string {
                $package = $payload['package'] ?? [];
                if (is_array($package) && ($package['name'] ?? null) === 'example/first') {
                    return $firstOsv;
                }
                if ($secondOsv instanceof RuntimeException) {
                    throw $secondOsv;
                }
                return $secondOsv;
            }
        );

        return new SourceCollector($client);
    }
}
