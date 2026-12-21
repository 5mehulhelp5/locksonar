<?php
declare(strict_types=1);

use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\FeedClientInterface;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Detector\ScanOrchestrator;
use Kadvora\LockSonar\Model\Feed\FeedFetchResult;
use Kadvora\LockSonar\Model\Notifier\NotificationPool;
use Kadvora\LockSonar\Model\Posture\PostureAuditorPool;
use Magento\Framework\App\Bootstrap;

if (__DIR__ !== '/smoke' || getenv('PACKAGE_TEST') !== 'stability' || getenv('COMPOSER_DISABLE_NETWORK') !== '1') {
    throw new RuntimeException('Run only in the isolated stability lab.');
}
require '/var/www/html/app/bootstrap.php';
$om = Bootstrap::create(BP, $_SERVER)->getObjectManager();
$storage = $om->get(StateStorageInterface::class);
$feed = new class($argv[1]) implements FeedClientInterface {
    public int $calls = 0;
    public function __construct(private string $mode) {}
    public function fetch(bool $allowFeedReset = false): FeedFetchResult
    {
        if ($this->mode === 'interrupt') {
            touch('/tmp/holding');
            for ($i = 0; $i < 300; ++$i) {
                if (is_file('/tmp/finish')) {
                    exit(73); // Stop the worker during I/O before the next snapshot is written.
                }
                usleep(100000);
            }
            exit(75);
        }
        if (++$this->calls % 10 === 0) {
            throw new RuntimeException('Synthetic outage');
        }
        return FeedFetchResult::success(['third_party_advisories' => [[
            'id' => 'LOCAL-1', 'title' => 'Local fixture', 'composer_package' => 'kadvora/module-locksonar',
            'vulnerable_version_range' => '>=1', 'severity' => 'IMPORTANT',
        ]]], new FeedMetadata('1', 'local-fixture', gmdate('c'), 42, true, false, gmdate('c')));
    }
};
$runner = $om->create(ScanOrchestrator::class, [
    'feedClient' => $feed,
    'postureAuditorPool' => new PostureAuditorPool(),
    'notificationDispatcher' => $om->create(NotificationPool::class, ['channels' => []]),
]);
$start = hrtime(true);
$lastGood = null;
$baseline = null;
$times = [];
$failures = 0;
do {
    $tick = hrtime(true);
    $snapshot = $runner->run();
    $times[] = (hrtime(true) - $tick) / 1e6;
    $saved = $storage->getLastSnapshot();
    $failed = $feed->calls % 10 === 0;
    if ($saved?->toStorageArray() !== $snapshot->toStorageArray() || !$snapshot->hasAssessment()
        || ($snapshot->getFailedAttemptAt() !== null) !== $failed
        || count($snapshot->getFindings()) !== 1 || $snapshot->getFindings()[0]->getId() !== 'LOCAL-1'
        || ($failed && ($snapshot->getScannedAt() !== $lastGood || $snapshot->getComparison() !== null))) {
        throw new RuntimeException('Unstable assessment at cycle ' . $feed->calls);
    }
    if ($failed) {
        ++$failures;
    } else {
        $lastGood = $snapshot->getScannedAt();
    }
    if ($feed->calls === 100) {
        $baseline = memory_get_usage(true);
    }
    if ($feed->calls % 1000 === 0) {
        printf("Soak cycle=%d outages=%d allocated=%d\n", $feed->calls, $failures, memory_get_usage(true));
    }
    usleep(100000);
} while (hrtime(true) - $start < 1200e9 || $failed);
$endMemory = memory_get_usage(true);
sort($times);
if ($baseline === null || $failures < 10) {
    throw new RuntimeException('Insufficient samples');
}
printf("Soak seconds=%.2f cycles=%d outages=%d p50_ms=%.2f p95_ms=%.2f max_ms=%.2f warm=%d end=%d peak=%d\n",
    (hrtime(true) - $start) / 1e9, count($times), $failures, $times[(int) (count($times) * .5)],
    $times[(int) (count($times) * .95)], max($times), $baseline, $endMemory, memory_get_peak_usage(true));
