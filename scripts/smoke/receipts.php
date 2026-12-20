<?php
declare(strict_types=1);

use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\NotificationChannelInterface;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Notifier\DeliveryResult;
use Kadvora\LockSonar\Model\Notifier\NotificationPool;
use Magento\Framework\App\Bootstrap;

if (__DIR__ !== '/smoke' || getenv('PACKAGE_TEST') !== 'stability' || getenv('COMPOSER_DISABLE_NETWORK') !== '1') {
    throw new RuntimeException('Run only in the isolated stability lab.');
}
require '/var/www/html/app/bootstrap.php';
$om = Bootstrap::create(BP, $_SERVER)->getObjectManager();
$storage = $om->get(StateStorageInterface::class);
$channel = new class($argv[1]) implements NotificationChannelInterface {
    public function __construct(private string $mode) {}
    public function getCode(): string { return 'local'; }
    public function isEnabled(): bool { return true; }
    public function getRecipientProfile(): string { return self::PROFILE_EXECUTIVE; }
    public function sendTest(): DeliveryResult { throw new LogicException('Unexpected test'); }
    public function send(ScanSnapshot $snapshot, string $eventType, string $recipientProfile): DeliveryResult
    {
        file_put_contents('/tmp/sink', $eventType . "\n", FILE_APPEND);
        if ($this->mode === 'interrupt') {
            exit(74); // Local sink accepted a message before the worker could acknowledge it.
        }
        return new DeliveryResult('local', true, 'captured', 200, $eventType);
    }
};
$pool = $om->create(NotificationPool::class, ['channels' => [$channel]]);
$snapshot = $storage->getLastSnapshot();
$time = new DateTimeImmutable($snapshot->getScannedAt());
$event = DeliveryResult::EVENT_SECURITY_ALERT;
$receipt = static fn () => $storage->getAlertState()['delivery_events'][$event]['channels']['local'] ?? [];
if ($argv[1] === 'interrupt') {
    $pool->dispatchSnapshot($snapshot, $time);
    throw new RuntimeException('Expected an interrupted notification.');
}
if (($receipt()['attempts'] ?? null) !== 1 || isset($receipt()['acknowledged_at'])
    || $pool->dispatchSnapshot($snapshot, $time->modify('+3599 seconds')) !== []
    || !($pool->dispatchSnapshot($snapshot, $time->modify('+3600 seconds'))['local'] ?? null)?->isSuccess()
    || $pool->dispatchSnapshot($snapshot, $time->modify('+7200 seconds')) !== []
    || ($receipt()['attempts'] ?? null) !== 2 || empty($receipt()['acknowledged_at'])
    || file('/tmp/sink', FILE_IGNORE_NEW_LINES) !== [$event, $event]) {
    throw new RuntimeException('Retry or local receipt mismatch.');
}
echo "Receipt after interruption: one delayed retry, two local copies, no further delivery\n";
