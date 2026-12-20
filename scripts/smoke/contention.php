<?php
declare(strict_types=1);

use Magento\Framework\App\Bootstrap;
use Magento\Framework\Lock\LockManagerInterface;

require '/var/www/html/app/bootstrap.php';
$om = Bootstrap::create(BP, $_SERVER)->getObjectManager();
$mutex = $om->get(LockManagerInterface::class);
if (!$mutex->lock('locksonar_scan', 0)) {
    throw new RuntimeException('Cannot acquire scan lock.');
}
try {
    exec('php bin/magento locksonar:scan --format=json', $lines, $code);
    $response = json_decode(implode("\n", $lines), true, 512, JSON_THROW_ON_ERROR);
    if ($code !== 1 || ($response['status'] ?? '') !== 'SCAN_IN_PROGRESS') {
        throw new RuntimeException('Concurrent CLI scan did not report a conflict.');
    }
    exec('php bin/magento locksonar:history:clear', $output, $result);
    if ($result !== 1 || !str_contains(implode(' ', $output), 'busy')) {
        throw new RuntimeException('Comparison cleanup did not respect the scan lock.');
    }
    echo "Concurrent CLI scan and history cleanup declined\n";
} finally {
    $mutex->unlock('locksonar_scan');
}
