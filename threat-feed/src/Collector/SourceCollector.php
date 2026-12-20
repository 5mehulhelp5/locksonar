<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Collector;

use DateTimeImmutable;
use DateTimeZone;
use RuntimeException;
use Throwable;

/**
 * @phpstan-type SourceStatus array{
 *     source: string,
 *     status: 'success'|'failed',
 *     last_success_at: ?string,
 *     packages_without_data?: list<string>,
 *     packages_requested: ?int,
 *     records: ?int,
 *     error: ?string
 * }
 */
final class SourceCollector
{
    public function __construct(private HttpClientInterface $httpClient)
    {
    }

    /**
     * @param list<string> $packages
     * @param callable(SourceStatus): void $report
     * @return array{
     *     osv: list<array<string, mixed>>,
     *     packagist: list<array<string, mixed>>,
     *     cisa_kev: array<string, array{
     *         cve_id: string,
     *         date_added: string,
     *         vendor_project: string,
     *         product: string,
     *         known_ransomware_campaign_use: string
     *     }>
     * }
     */
    public function collect(array $packages, callable $report): array
    {
        $kev = $this->fetch('cisa_kev', null, (new CisaKevConnector($this->httpClient))->fetchCatalog(...), $report);
        $registry = new PackagistAdvisoryConnector($this->httpClient);
        $packagist = $this->fetch(
            'packagist',
            count($packages),
            fn (): array => $registry->fetchForPackages($packages),
            static function (array $status) use ($report, $registry): void {
                $status['packages_without_data'] = $registry->omittedPackages();
                $report($status);
            }
        );
        $osv = $this->fetch(
            'osv',
            count($packages),
            fn (): array => (new OsvConnector($this->httpClient))->fetchForPackages($packages),
            $report
        );

        if ($kev === null || $packagist === null || $osv === null) {
            throw new RuntimeException('Required source collection failed. See source status records.');
        }

        return ['cisa_kev' => $kev, 'packagist' => $packagist, 'osv' => $osv];
    }

    /**
     * @template T of array<array-key, mixed>
     * @param callable(): T $fetch
     * @param callable(SourceStatus): void $report
     * @return T|null
     */
    private function fetch(string $source, ?int $packageCount, callable $fetch, callable $report): ?array
    {
        $lastSuccess = null;
        $error = null;
        try {
            if ($packageCount === 0) {
                throw new RuntimeException('No packages configured for online collection.');
            }
            $records = $fetch();
            $lastSuccess = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s\Z');
        } catch (Throwable $exception) {
            $records = null;
            $error = $exception->getMessage();
        }

        $report([
            'source' => $source,
            'status' => $records !== null ? 'success' : 'failed',
            'last_success_at' => $lastSuccess,
            'packages_requested' => $packageCount,
            'records' => $records !== null ? count($records) : null,
            'error' => $error,
        ]);

        return $records;
    }
}
