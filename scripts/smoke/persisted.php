<?php
declare(strict_types=1);

use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\FeedClientInterface;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Detector\ScanOrchestrator;
use Kadvora\LockSonar\Model\Feed\FeedFetchResult;
use Kadvora\LockSonar\Model\Notifier\NotificationPool;
use Kadvora\LockSonar\Model\Posture\PostureAuditorPool;
use Magento\Framework\App\Area;
use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\State;
use Magento\Framework\FlagManager;
use Magento\Framework\ObjectManager\ConfigLoaderInterface;

require '/var/www/html/app/bootstrap.php';
$om = Bootstrap::create(BP, $_SERVER)->getObjectManager();
$om->get(State::class)->setAreaCode(Area::AREA_ADMINHTML);
$om->configure($om->get(ConfigLoaderInterface::class)->load(Area::AREA_ADMINHTML));
$storage = $om->get(StateStorageInterface::class);
$stage = $argv[1];

function checkFixture(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

if ($stage === 'oversize-expired' && getenv('PACKAGE_TEST') === 'browser') {
    $flags = $om->get(FlagManager::class);
    $flag = StateStorageInterface::FLAG_LAST_SNAPSHOT;
    $raw = json_decode($flags->getFlagData($flag), true, flags: JSON_THROW_ON_ERROR);
    checkFixture(isset($raw['_context']['oversized_previous_at']), 'Missing size marker');
    $raw['_context']['oversized_previous_at'] = gmdate('c', time() - 30 * 86400);
    $flags->saveFlag($flag, json_encode($raw, JSON_THROW_ON_ERROR));
    $saved = $storage->getLastSnapshot();
    checkFixture(count($saved->getFindings()) === 1000 && !$saved->hasOversizedComparison(), 'Stale notice');
    exit;
}
if ($stage === 'cleared') {
    $saved = $storage->getLastSnapshot();
    checkFixture($saved?->getComparison() === null && count($saved->getFindings()) === 1, 'Manual purge lost current state');
    echo "Manual clear preserved the current assessment\n";
    exit;
}
if (in_array($stage, ['queued', 'expire'], true)) {
    $flags = $om->get(FlagManager::class);
    $flag = StateStorageInterface::FLAG_LAST_SNAPSHOT;
    $raw = json_decode($flags->getFlagData($flag), true, flags: JSON_THROW_ON_ERROR);
    $job = 'locksonar_history_cleanup';
    $jobs = $om->get(\Magento\Cron\Model\ConfigInterface::class)->getJobs();
    checkFixture(($jobs['default'][$job]['schedule'] ?? null) === '17 * * * *', 'Cleanup missing from default cron');
    $schedule = $om->create(\Magento\Cron\Model\Schedule::class);
    if ($stage === 'queued') {
        checkFixture(isset($raw['_comparison'], $raw['_unobserved']['third_party:LOCAL-1']), 'Expected saved gap');
        $raw['_comparison']['previous_at'] = $raw['_unobserved']['third_party:LOCAL-1']['last'] = gmdate('c', time() - 30 * 86400);
        $flags->saveFlag($flag, json_encode($raw, JSON_THROW_ON_ERROR));
        checkFixture($storage->getLastSnapshot()->getComparison() === null, 'Expired comparison visible');
        // Magento regenerates schedules starting with the current minute and removes
        // mismatches. Queue the previous minute, still within the default job lifetime.
        $due = gmdate('Y-m-d H:i:00', time() - 60);
        $schedule->setJobCode($job)->setStatus('pending')->setCreatedAt($due)->setScheduledAt($due)->save();
        file_put_contents('/tmp/ls-schedule.json', json_encode([$schedule->getId(), $raw], JSON_THROW_ON_ERROR));
        exit;
    }
    [$id, $raw] = json_decode(file_get_contents('/tmp/ls-schedule.json'), true, flags: JSON_THROW_ON_ERROR);
    $schedule->load($id);
    checkFixture($schedule->getStatus() === 'success', 'Cron did not run the pending cleanup');
    $pruned = json_decode($flags->getFlagData($flag), true, flags: JSON_THROW_ON_ERROR);
    unset($raw['_comparison']);
    $raw['_unobserved'] = [];
    checkFixture($raw === $pruned, 'Scheduled purge changed current state or kept expired history');
    echo "Expired comparison and pending entry removed from flag\n";
    exit;
}

// No remote feed, posture probes or deliveries. Only a fixture for this package itself.
$feed = new class($stage) implements FeedClientInterface {
    public function __construct(private string $stage) {}
    public function fetch(bool $allowFeedReset = false): FeedFetchResult
    {
        $range = in_array($this->stage, ['first', 'restored', 'oversize'], true) ? '>=1' : '<1';
        $ids = $this->stage === 'oversize' ? range(1, 1000) : [1];
        return FeedFetchResult::success(['third_party_advisories' => array_map(static fn (int $id): array => [
            'id' => 'LOCAL-' . $id, 'title' => 'Local fixture', 'composer_package' => 'kadvora/module-locksonar',
            'vulnerable_version_range' => $range, 'severity' => 'IMPORTANT',
        ], $ids)], new FeedMetadata('1', 'local-fixture', gmdate('c'), 42, true, false, gmdate('c')));
    }
};
$runner = $om->create(ScanOrchestrator::class, [
    'feedClient' => $feed,
    'postureAuditorPool' => new PostureAuditorPool(),
    'notificationDispatcher' => $om->create(NotificationPool::class, ['channels' => []]),
]);
$assessment = $runner->run();
$saved = $storage->getLastSnapshot();
checkFixture($saved?->toStorageArray() === $assessment->toStorageArray(), 'Assessment round trip failed');
if ($stage === 'oversize') {
    checkFixture(count($saved->getFindings()) === 1000 && $saved->hasOversizedComparison(), 'Expected size notice');
} elseif ($stage === 'first') {
    checkFixture(count($saved->getFindings()) === 1, 'Expected one local observation');
} elseif (getenv('PACKAGE_TEST') === 'browser' && is_dir('vendor/mage-os/framework')) {
    checkFixture($saved->getEnvironment()->getDistribution() === 'mage-os'
        && $saved->getEnvironment()->getBranch() === ''
        && $saved->getCoverage()['status'] === 'partial' && $saved->getComparison() === null
        && ($stage === 'restored' ? $saved->getFindings()[0]->hasObservationGap()
            : isset($saved->getUnobserved()['third_party:LOCAL-1'])), 'Unexpected Mage-OS evidence');
} elseif ($stage === 'repeated') {
    checkFixture(count($saved->getUnobserved()) === 1 && $saved->getComparison() === null, 'Gap disappeared');
} else {
    checkFixture(($saved->getComparison()['rows'][0]['change'] ?? null) === 'not_checked', 'Unconfirmed change');
    if ($stage === 'restored') {
        checkFixture($saved->getFindings()[0]->hasObservationGap(), 'Observation gap was lost');
    } else {
        require '/smoke/admin.php';
    }
}
echo "Persisted assessment verified: $stage\n";
