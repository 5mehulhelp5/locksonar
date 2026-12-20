<?php
declare(strict_types=1);

use Kadvora\LockSonar\Api\Data\EnvironmentProfile;
use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Magento\Framework\App\Bootstrap;

require '/var/www/html/app/bootstrap.php';
$om = Bootstrap::create(BP, $_SERVER)->getObjectManager();
$storage = $om->get(StateStorageInterface::class);
if ($argv[1] === 'write') {
    $storage->saveLastSnapshot(new ScanSnapshot(
        gmdate('c'), ScanSnapshot::STATUS_MAINTENANCE_NEEDED, EnvironmentProfile::fromArray([]),
        new FeedMetadata('1', 'legacy-fixture', gmdate('c'), 41, true, false, gmdate('c')), [], []
    ));
    $storage->saveLastSequence(41);
    echo "Saved legacy assessment\n";
} else {
    $snapshot = $storage->getLastSnapshot();
    if ($snapshot?->getFeed()->getFeedId() !== 'legacy-fixture' || $storage->getLastSequence() !== 41
        || $snapshot->getComparison() !== null || $snapshot->getCoverage()['status'] !== 'partial'
    ) {
        throw new RuntimeException('Legacy snapshot was lost or treated as complete.');
    }
    echo "Retained legacy assessment and sequence with partial coverage\n";
}
