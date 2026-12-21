<?php
declare(strict_types=1);

use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Model\Notifier\MessageFormatter;
use Kadvora\LockSonar\Model\Report\ExecutiveReportGenerator;
use Kadvora\LockSonar\Model\Report\TechnicalBriefGenerator;

if (PHP_SAPI !== 'cli') {
    exit(1);
}
require dirname(__DIR__) . '/magento-module/Test/bootstrap.php';

$file = dirname(__DIR__) . '/demo/data/demo-snapshots.json';
$demo = json_decode(file_get_contents($file), true, 512, JSON_THROW_ON_ERROR);
$generator = new ExecutiveReportGenerator();
$brief = new TechnicalBriefGenerator();
$formatter = new MessageFormatter();
$changed = [];
foreach ($demo['scenarios'] as $name => $scenario) {
    $snapshot = ScanSnapshot::fromArray($scenario['snapshot']);
    $label = $scenario['store_label'] . ' (synthetic scenario)';
    $exports = [
        'brief_markdown' => $brief->generateMarkdown($snapshot, $label),
        'brief_json' => $brief->generateJson($snapshot, $label),
        'executive_html' => $generator->generateHtml($snapshot, $label),
    ];
    $webhook = $scenario['alerts']['webhook'];
    $webhook['payload'] = $formatter->buildWebhookPayload(
        $snapshot,
        $scenario['alerts']['event_type'],
        MessageFormatter::PROFILE_TECHNICAL,
        $label,
        $webhook['payload']['store_context']['base_url_host']
    );
    $webhook['headers'] = [
        'Content-Type' => 'application/json; charset=utf-8',
        'X-LockSonar-Event' => $webhook['payload']['event_type'],
        'X-LockSonar-Schema-Version' => $webhook['payload']['schema_version'],
        'X-LockSonar-Signature' => 'sha256=<example only>',
    ];
    if ($exports !== $scenario['exports'] || $webhook !== $scenario['alerts']['webhook']) {
        $changed[] = $name;
        $demo['scenarios'][$name]['alerts']['webhook'] = $webhook;
        $demo['scenarios'][$name]['exports'] = $exports;
    }
}

if ($changed === []) {
    echo "Demo reports match the Magento renderer.\n";
    exit(0);
}
if (($argv[1] ?? '') !== '--write') {
    fwrite(STDERR, 'Outdated demo reports for ' . implode(', ', $changed) . ". Run with --write to refresh.\n");
    exit(1);
}
$json = json_encode($demo, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
if (file_put_contents($file, $json) !== strlen($json)) {
    throw new RuntimeException('Could not write the demo reports.');
}
