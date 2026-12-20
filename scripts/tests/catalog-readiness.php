<?php
declare(strict_types=1);

use Kadvora\LockSonar\ThreatFeed\Crypto\Ed25519Verifier;
use Kadvora\LockSonar\ThreatFeed\Schema\FeedValidator;

// Local files in publication order. Only the newest must still be fresh.
$root = dirname(__DIR__, 2);
require $root . '/threat-feed/vendor/autoload.php';
$config = simplexml_load_file($root . '/magento-module/etc/config.xml')->default->locksonar->feed;
$hours = (int) $config->stale_threshold_hours;
$files = array_slice($argv, 1) ?: [$root . '/threat-feed/dist/feed-v1.json'];
$last = null;
foreach ($files as $index => $file) {
    if (!stream_is_local($file) || !is_file($file) || !is_file($file . '.sig')) {
        fwrite(STDERR, "Expected a local catalog and detached signature.\n");
        exit(1);
    }
    $bytes = file_get_contents($file);
    $signature = file_get_contents($file . '.sig');
    if ($bytes === false || $signature === false
        || !(new Ed25519Verifier())->verify($bytes, trim($signature), (string) $config->public_key_hex)
        || (new FeedValidator())->validateJson($bytes) !== []) {
        fwrite(STDERR, "Invalid catalog for this module at index $index.\n");
        exit(1);
    }
    $data = json_decode($bytes, true, flags: JSON_THROW_ON_ERROR);
    if ($last !== null && $data['sequence_number'] <= $last) {
        fwrite(STDERR, "Non-increasing edition at index $index.\n");
        exit(1);
    }
    $last = $data['sequence_number'];
    printf("Verified %d %s %s\n", $last, $data['generated_at'], hash('sha256', $bytes));
}
$now = time();
$age = $now - (new DateTimeImmutable($data['generated_at']))->getTimestamp();
$current = $hours > 0 && $age >= 0 && $age <= $hours * 3600;
printf(
    "%s UTC, signed edition %d from %s, age %.2f h, default limit %d h, %s\n",
    gmdate('Y-m-d H:i:s', $now), $data['sequence_number'], $data['generated_at'], $age / 3600, $hours,
    $current ? 'CURRENT' : 'OUTSIDE WINDOW'
);
exit($current ? 0 : 2);
