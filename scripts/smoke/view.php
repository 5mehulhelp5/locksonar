<?php
declare(strict_types=1);

use Kadvora\LockSonar\ViewModel\DashboardViewModel;
use Magento\Framework\App\Area;
use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\State;
use Magento\Framework\ObjectManager\ConfigLoaderInterface;
use Magento\Framework\View\LayoutInterface;
use Magento\Backend\Block\Template;

require '/var/www/html/app/bootstrap.php';
$om = Bootstrap::create(BP, $_SERVER)->getObjectManager();
$om->get(State::class)->setAreaCode(Area::AREA_ADMINHTML);
$om->configure($om->get(ConfigLoaderInterface::class)->load(Area::AREA_ADMINHTML));
$om->get(\Kadvora\LockSonar\Api\ScanRunnerInterface::class);
$block = $om->get(LayoutInterface::class)->createBlock(Template::class);
$block->setData('view_model', $om->get(DashboardViewModel::class));
$block->setTemplate('Kadvora_LockSonar::dashboard/content.phtml');
$dashboard = $om->get(LayoutInterface::class)->createBlock(Template::class);
$dashboard->setData('view_model', $om->get(DashboardViewModel::class));
$dashboard->setTemplate('Kadvora_LockSonar::dashboard.phtml');
$dashboard->setChild('dashboard_content', $block);
$empty = $dashboard->toHtml();
if (!str_contains($empty, 'ls-empty-onboarding')
    || !str_contains($empty, 'Scheduled scans off')
    || str_contains($empty, 'wait for the scheduled cron job')
) {
    throw new RuntimeException('Admin dashboard did not render the initial state.');
}
echo 'Admin block rendered, PHP ', PHP_VERSION, PHP_EOL;

$assessment = new \Kadvora\LockSonar\Api\Data\ScanSnapshot(
    '2026-12-19T00:00:00Z',
    \Kadvora\LockSonar\Api\Data\ScanSnapshot::STATUS_MAINTENANCE_NEEDED,
    \Kadvora\LockSonar\Api\Data\EnvironmentProfile::fromArray([
        'distribution' => 'magento-open-source',
        'distribution_version' => '2.4.9',
        'inventory_complete' => true,
        'patch_status' => 'no_adapter',
    ]),
    \Kadvora\LockSonar\Api\Data\FeedMetadata::fromArray(['feed_id' => 'fixture', 'signature_valid' => true]),
    [],
    [],
    coverageIssues: ['Fixture without measurements.'],
    evidence: ['matched_core_rules' => 4, 'conclusive_file_rules' => 0, 'third_party_records' => 191]
);
$block->setData('snapshot', $assessment);
$html = $block->toHtml();
foreach (['Production package inventory available', '191 third-party records', '4 matching core rules', '0 had conclusive file checks'] as $label) {
    if (!str_contains($html, $label)) {
        throw new RuntimeException('Missing coverage label in Admin block.');
    }
}
echo "Admin coverage rendered with synthetic counts\n";

$compared = new \Kadvora\LockSonar\Api\Data\ScanSnapshot(
    gmdate('c'), $assessment->getOverallStatus(), $assessment->getEnvironment(), $assessment->getFeed(),
    [], [], coverageIssues: ['Fixture gap.'],
    comparison: ['previous_at' => gmdate('c', time() - 86400), 'rows' => [[
        'id' => 'EXAMPLE-001', 'domain' => 'third_party', 'change' => 'not_checked',
        'previous_status' => 'ACTIVE_EXPOSURE', 'previous_source' => 'third-party-composer-lock',
        'status' => null, 'source' => null,
    ]]]
);
$block->setData('snapshot', $compared);
$changesHtml = $block->toHtml();
foreach (['Changes since', 'EXAMPLE-001', 'Not checked', 'third-party-composer-lock'] as $label) {
    if (!str_contains($changesHtml, $label)) {
        throw new RuntimeException('Missing comparison detail in Admin.');
    }
}
echo "Admin distinguishes unchecked items from verified absences\n";

foreach ([null, $assessment] as $previous) {
    $failed = \Kadvora\LockSonar\Api\Data\ScanSnapshot::failedAttempt(
        '2026-12-19T13:00:00Z',
        'Synthetic feed unavailable.',
        $assessment->getEnvironment(),
        \Kadvora\LockSonar\Api\Data\FeedMetadata::fromArray([]),
        $previous
    );
    $block->setData('snapshot', $failed);
    $failureHtml = $block->toHtml();
    if (!str_contains($failureHtml, 'Synthetic feed unavailable.')
        || str_contains($failureHtml, 'ls-kpi-grid') !== ($previous !== null)
        || str_contains($failureHtml, 'No assessment available') !== ($previous === null)
    ) {
        throw new RuntimeException('Unexpected Admin assessment state after refresh failure.');
    }
}
echo "Admin distinguishes unavailable and retained assessments\n";

// Render a malformed state with a local flag double. Leave the Magento database untouched.
$unreadable = new class extends \Magento\Framework\FlagManager {
    public function __construct()
    {
    }

    public function getFlagData($code)
    {
        return '{"private-fixture":';
    }
};
$storage = $om->create(\Kadvora\LockSonar\Model\Feed\StateStorage::class, ['flagManager' => $unreadable]);
$errorModel = $om->create(DashboardViewModel::class, ['stateStorage' => $storage]);
$errorBlock = $om->get(LayoutInterface::class)->createBlock(Template::class);
$errorBlock->setData('view_model', $errorModel);
$errorBlock->setTemplate('Kadvora_LockSonar::dashboard/content.phtml');
$errorDashboard = $om->get(LayoutInterface::class)->createBlock(Template::class);
$errorDashboard->setData('view_model', $errorModel);
$errorDashboard->setTemplate('Kadvora_LockSonar::dashboard.phtml');
$errorDashboard->setChild('dashboard_content', $errorBlock);
$errorHtml = $errorDashboard->toHtml();
if (!str_contains($errorHtml, 'Unable to read the saved assessment')
    || str_contains($errorHtml, 'private-fixture') || str_contains($errorHtml, 'ls-empty-onboarding')
    || str_contains($errorHtml, 'No scans recorded yet')
) {
    throw new RuntimeException('Unexpected Admin state after a storage failure.');
}
echo "Admin distinguishes unreadable state from first use\n";
