<?php
declare(strict_types=1);

use Kadvora\LockSonar\Api\StateStorageInterface;
use Magento\Framework\App\Bootstrap;
use Magento\Framework\FlagManager;

$stage = $argv[1] ?? '';
if (__DIR__ !== '/smoke' || getcwd() !== '/var/www/html' || getenv('PACKAGE_TEST') !== 'rollback'
    || getenv('COMPOSER_DISABLE_NETWORK') !== '1' || !is_dir('var/rollback')
    || !in_array($stage, ['capture', 'candidate', 'restore', 'verify'], true)
) {
    throw new RuntimeException('Run the rollback fixture through the disposable package smoke runner.');
}

require '/var/www/html/app/bootstrap.php';
$om = Bootstrap::create(BP, $_SERVER)->getObjectManager();
$storage = $om->get(StateStorageInterface::class);
$flags = $om->get(FlagManager::class);
$codes = [
    StateStorageInterface::FLAG_LAST_SNAPSHOT,
    StateStorageInterface::FLAG_EXPOSURE_WINDOWS,
    StateStorageInterface::FLAG_PRIVILEGED_BASELINE,
    StateStorageInterface::FLAG_ALERT_STATE,
];
$readFlags = static function () use ($flags, $codes): array {
    $values = [];
    foreach ($codes as $code) {
        $value = $flags->getFlagData($code);
        if (!is_string($value) || $value === '') {
            throw new RuntimeException('Missing synthetic flag: ' . $code);
        }
        $values[$code] = $value;
    }

    return $values;
};
$backup = 'var/rollback/flags.json';
$legacyFeed = 'legacy-fixture';
$legacySequence = 41;
$candidateSequence = 42;

if ($stage === 'capture') {
    $feed = $storage->getLastSnapshot()?->getFeed();
    if ($feed?->getFeedId() !== $legacyFeed || $feed->getSequenceNumber() !== $legacySequence
        || $storage->getLastSequence() !== $legacySequence
    ) {
        throw new RuntimeException('Expected the v1.0.1 fixture before capture.');
    }
    $observedAt = '2026-01-01T00:00:00+00:00';
    $storage->saveExposureWindows(['LOCAL-ROLLBACK' => $observedAt]);
    $storage->savePrivilegedBaseline([
        'admin_count' => 2,
        'wildcard_integration_count' => 1,
        'updated_at' => $observedAt,
    ]);
    $storage->saveAlertState(['last_alert_at' => $observedAt]);
    $contents = json_encode($readFlags(), JSON_THROW_ON_ERROR);
    if (file_put_contents($backup, $contents, LOCK_EX) !== strlen($contents)) {
        throw new RuntimeException('Could not capture the synthetic flags.');
    }
    echo "Captured four v1.0.1 fixture flags\n";
    exit;
}

$contents = file_get_contents($backup);
if ($contents === false) {
    throw new RuntimeException('Fixture backup is missing.');
}
$previous = json_decode($contents, true, flags: JSON_THROW_ON_ERROR);
if (!is_array($previous) || array_keys($previous) !== $codes
    || count(array_filter($previous, 'is_string')) !== count($codes)
) {
    throw new RuntimeException('Invalid fixture backup.');
}

if ($stage === 'candidate') {
    $feed = $storage->getLastSnapshot()?->getFeed();
    if ($feed?->getFeedId() !== 'local-fixture' || $feed->getSequenceNumber() !== $candidateSequence) {
        throw new RuntimeException('The candidate did not persist its assessment.');
    }
    // The local feed stub bypasses the real feed client's sequence write.
    $storage->saveLastSequence($candidateSequence);
    if ($storage->getLastSequence() !== $candidateSequence) {
        throw new RuntimeException('The candidate did not advance the fixture sequence.');
    }
    $alertState = ['last_alert_at' => '2026-01-02T00:00:00+00:00'];
    $storage->saveAlertState($alertState);
    if ($storage->getAlertState() !== $alertState) {
        throw new RuntimeException('The candidate did not persist its synthetic alert state.');
    }
    echo "Verified candidate assessment, sequence 42 and changed alert state\n";
    exit;
}

$current = $readFlags();
if ($storage->getLastSequence() !== $candidateSequence) {
    throw new RuntimeException('The catalog sequence must remain at 42.');
}
if ($stage === 'restore') {
    if ($current[StateStorageInterface::FLAG_LAST_SNAPSHOT] === $previous[StateStorageInterface::FLAG_LAST_SNAPSHOT]
        || $current[StateStorageInterface::FLAG_ALERT_STATE] === $previous[StateStorageInterface::FLAG_ALERT_STATE]
    ) {
        throw new RuntimeException('Expected candidate state to differ before restoration.');
    }
    // Restore only the allowlisted fixture state. The live catalog sequence stays at 42.
    foreach ($codes as $code) {
        if ($current[$code] !== $previous[$code] && !$flags->saveFlag($code, $previous[$code])) {
            throw new RuntimeException('Could not restore synthetic flag: ' . $code);
        }
    }
    exit;
}

$feed = $storage->getLastSnapshot()?->getFeed();
if ($current !== $previous || $feed?->getFeedId() !== $legacyFeed
    || $feed->getSequenceNumber() !== $legacySequence
) {
    throw new RuntimeException('The restored flags or the v1.0.1 assessment differ from the captured state.');
}
echo "Reloaded four v1.0.1 flags and assessment 41 with catalog sequence 42\n";
