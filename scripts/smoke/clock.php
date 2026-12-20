<?php
declare(strict_types=1);

use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Config\ConfigProvider;
use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\FlagManager;

if (__DIR__ !== '/smoke' || getenv('PACKAGE_TEST') !== 'clock' || getenv('COMPOSER_DISABLE_NETWORK') !== '1') {
    throw new RuntimeException('Expected disposable clock lab.');
}
require '/var/www/html/app/bootstrap.php';
$om = Bootstrap::create(BP, $_SERVER)->getObjectManager();
$storage = $om->get(StateStorageInterface::class);
$stage = $argv[1];
if ($stage === 'initial') {
    if (!$om->get(ConfigProvider::class)->isEnabled() || $storage->getLastSnapshot() !== null) {
        throw new RuntimeException('Expected an enabled empty lab.');
    }
    exit;
}
$flags = $om->get(FlagManager::class);
$flag = StateStorageInterface::FLAG_LAST_SNAPSHOT;
$raw = json_decode($flags->getFlagData($flag), true, flags: JSON_THROW_ON_ERROR);
if ($stage === 'expire') {
    if (!isset($raw['_comparison'], $raw['_unobserved']['third_party:LOCAL-1'])) {
        throw new RuntimeException('Expected a pending local observation.');
    }
    $raw['_comparison']['previous_at'] = $raw['_unobserved']['third_party:LOCAL-1']['last'] = gmdate('c', time() - 30 * 86400);
    $flags->saveFlag($flag, json_encode($raw, JSON_THROW_ON_ERROR));
    unset($raw['_comparison']);
    $raw['_unobserved'] = [];
    file_put_contents('/tmp/expected.json', json_encode($raw, JSON_THROW_ON_ERROR));
    exit;
}

$job = match ($stage) {
    'scan' => 'locksonar_security_scan',
    'cleanup' => 'locksonar_history_cleanup',
};
$db = $om->get(ResourceConnection::class);
$connection = $db->getConnection();
$due = gmdate('Y-m-d H:i:s', (int) $argv[2]);
$rows = $connection->fetchAll($connection->select()->from($db->getTableName('cron_schedule'))
    ->where('job_code = ?', $job)->where('scheduled_at = ?', $due));
$row = $rows[0] ?? [];
if (count($rows) !== 1 || $row['status'] !== 'success' || $row['created_at'] >= $due
    || $row['executed_at'] < $due || !$row['finished_at']) {
    throw new RuntimeException('Expected one previously scheduled and successful ' . $job);
}
if ($stage === 'scan') {
    $snapshot = $storage->getLastSnapshot();
    $attempt = strtotime($snapshot?->getFailedAttemptAt() ?? '');
    if (!$attempt || $attempt < (int) $argv[2] || $snapshot->hasAssessment()) {
        throw new RuntimeException('Expected the scheduled scan to record an offline attempt.');
    }
} elseif ($raw !== json_decode(file_get_contents('/tmp/expected.json'), true, flags: JSON_THROW_ON_ERROR)) {
    throw new RuntimeException('Cleanup failed or changed the assessment.');
}
printf("Clock %s created=%s due=%s ran=%s finished=%s state verified\n",
    $job, $row['created_at'], $due, $row['executed_at'], $row['finished_at']);
