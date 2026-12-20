<?php
declare(strict_types=1);

// Run this file separately. The two namespace functions instrument only the detector in this process.
namespace Kadvora\LockSonar\Model\Detector;

use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\FeedClientInterface;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Feed\FeedFetchResult;
use Kadvora\LockSonar\Model\Posture\PostureAuditorPool;
use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\Component\ComponentRegistrarInterface;
use Magento\Framework\Lock\LockManagerInterface;
use Magento\Framework\Module\FullModuleList;
use Magento\Framework\Module\ModuleListInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

function file_get_contents(string $path, ...$args): string|false
{
    if (str_ends_with($path, '/composer.lock')) {
        InventoryBenchmarkTest::$reads++;
    } elseif (str_ends_with($path, '/composer.json')) {
        InventoryBenchmarkTest::$metadata++;
    }
    return \file_get_contents($path, ...$args);
}

function json_decode(string $json, ...$args): mixed
{
    if (str_starts_with($json, '{"packages":')) {
        InventoryBenchmarkTest::$decodes++;
    }
    return \json_decode($json, ...$args);
}

final class InventoryBenchmarkTest extends TestCase
{
    public static int $reads = 0;
    public static int $decodes = 0;
    public static int $metadata = 0;

    public function testSyntheticInventory(): void
    {
        $baseline = getenv('LOCKSONAR_BENCHMARK_BASELINE') === '1';
        $expectedReads = $baseline ? 3 : 1;
        $root = sys_get_temp_dir() . '/ls_perf_' . bin2hex(random_bytes(6));
        mkdir($root, 0700);
        $modules = [];
        try {
            for ($i = 0; $i < 80; ++$i) {
                $modules["Fixture_$i"] = "$root/m$i";
                mkdir("$root/m$i");
                file_put_contents("$root/m$i/composer.json", '{"name":"fixture/m' . $i . '","version":"1.0.0"}');
            }
            foreach ([[100, 10], [500, 10], [2000, 10], [500, 100], [500, 1000]] as [$size, $rows]) {
                $this->writeLock($root, $size);
                foreach (['lock', 'named', 'lookup'] as $mode) {
                    $runner = $this->runner($root, $modules, $rows, $mode);
                    $expectedMetadata = $baseline ? 80 : ['lock' => 0, 'named' => 1, 'lookup' => 80][$mode];
                    $times = [];
                    $digest = null;
                    $peak = 0;
                    for ($iteration = 0; $iteration <= 30; ++$iteration) {
                        self::$reads = self::$decodes = self::$metadata = 0;
                        if (function_exists('memory_reset_peak_usage')) {
                            memory_reset_peak_usage();
                        }
                        $base = memory_get_usage();
                        $start = hrtime(true);
                        $snapshot = $runner->run();
                        $times[] = (hrtime(true) - $start) / 1e6;
                        $peak = max($peak, memory_get_peak_usage() - $base);
                        $data = $snapshot->toArray();
                        // Each isolated iteration starts a new local observation at scan time.
                        foreach ($data['findings'] as $index => $item) {
                            foreach (['first_observed_at', 'first_exposed_at'] as $field) {
                                if ($item[$field] === $data['scanned_at']) {
                                    $data['findings'][$index][$field] = '@scan';
                                }
                            }
                        }
                        unset($data['scanned_at']);
                        $json = json_encode($data, JSON_THROW_ON_ERROR);
                        $hash = hash('sha256', $json);
                        $digest ??= $hash;
                        self::assertSame($digest, $hash);
                        self::assertCount($rows, $snapshot->getFindings());
                        self::assertSame($expectedReads, self::$reads);
                        self::assertSame($expectedReads, self::$decodes);
                        self::assertSame($expectedMetadata, self::$metadata);
                        unset($snapshot, $data);
                    }
                    $first = array_shift($times);
                    sort($times);
                    printf(
                        "%d %d %s %.3f %.3f %.3f %d %d %d %d %d %s\n",
                        $size, $rows, $mode, $first, ($times[14] + $times[15]) / 2, $times[28],
                        $peak, self::$reads, self::$decodes, self::$metadata, strlen($json), $digest
                    );
                }
            }
        } finally {
            foreach ($modules as $path) {
                unlink("$path/composer.json");
                rmdir($path);
            }
            if (is_file("$root/composer.lock")) {
                unlink("$root/composer.lock");
            }
            rmdir($root);
        }
    }

    private function writeLock(string $root, int $size): void
    {
        $packages = [['name' => 'magento/product-community-edition', 'version' => '2.4.9']];
        for ($i = 1; $i < $size; ++$i) {
            $packages[] = ['name' => "fixture/p$i", 'version' => '1.0.0', 'description' => str_repeat('x', 512)];
        }
        file_put_contents("$root/composer.lock", json_encode(['packages' => $packages], JSON_THROW_ON_ERROR));
    }

    private function runner(string $root, array $modules, int $rows, string $mode): ScanOrchestrator
    {
        $dirs = $this->createStub(DirectoryList::class);
        $dirs->method('getRoot')->willReturn($root);
        $registrar = $this->createStub(ComponentRegistrarInterface::class);
        $registrar->method('getPaths')->willReturn($modules);
        $feed = $this->createStub(FeedClientInterface::class);
        $records = [];
        for ($i = 0; $i < $rows; ++$i) {
            $records[] = [
                'id' => "fixture-$i",
                'composer_package' => $mode === 'lock' ? 'fixture/p1' : 'fixture/m79',
                'magento_module_name' => $mode === 'named' ? 'Fixture_79' : '',
                'vulnerable_version_range' => '<2.0.0',
            ];
        }
        $feed->method('fetch')->willReturn(FeedFetchResult::success(
            ['third_party_advisories' => $records],
            new FeedMetadata('1', 'fixture', '2026-01-01', 1, true, false, '2026-01-02')
        ));
        $lock = $this->createStub(LockManagerInterface::class);
        $lock->method('lock')->willReturn(true);
        $lock->method('unlock')->willReturn(true);
        $enabled = $this->createStub(ModuleListInterface::class);
        $enabled->method('has')->willReturn(true);
        $reach = new ReachabilityEvaluator($enabled, $this->createStub(FullModuleList::class));
        $state = $this->createStub(StateStorageInterface::class);
        $logger = new NullLogger();
        $matcher = new SemverMatcher();
        return new ScanOrchestrator(
            $dirs, new EnvironmentFingerprinter($dirs), $feed, new PatchStatusRunner($dirs, $logger),
            new FallbackParser($dirs), $this->createStub(CodeFingerprintVerifier::class), $matcher,
            new ThirdPartyScanner($dirs, $registrar, $matcher, $reach), $reach, new ExposureWindowTracker(),
            new PostureAuditorPool(), $state, $logger, $lock
        );
    }
}
