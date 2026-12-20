<?php
declare(strict_types=1);

use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Notifier\Channel\EmailChannel;
use Kadvora\LockSonar\Model\Notifier\DeliveryResult;
use Kadvora\LockSonar\Model\Notifier\NotificationPool;
use Kadvora\LockSonar\Model\Notifier\NotifierConfigProvider;
use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\Config\ScopeConfigInterface;

if (getenv('PACKAGE_TEST') !== 'fresh' || __DIR__ !== '/smoke'
    || ini_get('sendmail_path') !== '/bin/bash /smoke/capture.sh -t') {
    throw new RuntimeException('Expected an isolated mail capture.');
}
require '/var/www/html/app/bootstrap.php';
$om = Bootstrap::create(BP, $_SERVER)->getObjectManager();
$om->get(Magento\Framework\App\State::class)->setAreaCode('crontab');
if ($om->get(ScopeConfigInterface::class)->getValue('system/smtp/transport') === 'smtp') {
    throw new RuntimeException('Only the local sendmail capture is allowed.');
}
$config = new class extends NotifierConfigProvider {
    public function __construct() {}
    public function isEmailEnabled(): bool { return true; }
    public function getEmailRecipients(): array { return ['tester@example.invalid']; }
    public function getEmailFromAddress(): string { return 'local@example.invalid'; }
    public function getEmailFromName(): string { return 'Fixture'; }
    public function getEmailRecipientProfile(): string { return 'technical'; }
    public function getEmailTransportMode(): string { return 'magento_native'; }
    public function getStoreLabel(bool $allowHostFallback = true): string { return 'Synthetic'; }
    public function getStoreBaseUrl(): string { return 'http://smoke.invalid/'; }
};
$channel = $om->create(EmailChannel::class, ['configProvider' => $config]);
$pool = $om->create(NotificationPool::class, ['channels' => [$channel]]);
$storage = $om->get(StateStorageInterface::class);
$result = $pool->dispatchSnapshot($storage->getLastSnapshot());
$receipt = $storage->getAlertState()['delivery_events'][DeliveryResult::EVENT_SECURITY_ALERT]['channels']['email'] ?? [];
if (($argv[1] === 'send' ? !($result['email'] ?? null)?->isSuccess() : $result !== [])
    || ($receipt['attempts'] ?? null) !== 1 || empty($receipt['acknowledged_at'])) {
    throw new RuntimeException('Unexpected local email or receipt at ' . $argv[1]);
}
$body = quoted_printable_decode(file_get_contents('/tmp/locksonar.eml'));
if (!str_contains($body, 'tester@example.invalid') || !str_contains($body, 'LOCAL-1')
    || str_contains($body, '_context') || !str_contains($body, 'LockSonar Technical Alert')) {
    throw new RuntimeException('Unexpected fixture email content.');
}
echo "Native email capture and receipt verified: ", $argv[1], PHP_EOL;
