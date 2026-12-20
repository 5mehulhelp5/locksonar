<?php
declare(strict_types=1);

use Kadvora\LockSonar\Controller\Adminhtml\Dashboard\Index;
use Kadvora\LockSonar\Controller\Adminhtml\Report\Brief;
use Kadvora\LockSonar\Controller\Adminhtml\Report\Executive;
use Kadvora\LockSonar\Controller\Adminhtml\Scan\Run;
use Kadvora\LockSonar\Model\Notifier\MessageFormatter;
use Kadvora\LockSonar\ViewModel\DashboardViewModel;
use Magento\Backend\Block\Template;
use Magento\Framework\Acl;
use Magento\Framework\Acl\Builder;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\App\Response\Http;
use Magento\Framework\AuthorizationInterface;
use Magento\Framework\View\LayoutInterface;

// Exercise real resource definitions and rendered controls with in-memory roles.
// No admin users, passwords or authenticated sessions are needed for this fixture.
$acl = $om->get(Builder::class)->getAcl();
foreach (['viewer', 'operator', 'reporter'] as $role) {
    $acl->addRole($role);
    $acl->allow($role, 'Kadvora_LockSonar::dashboard');
    if ($role !== 'viewer') {
        $acl->allow($role, $role === 'operator' ? 'Kadvora_LockSonar::scan' : 'Kadvora_LockSonar::reports');
    }
    $auth = new class($acl, $role) implements AuthorizationInterface {
        public function __construct(private Acl $acl, private string $role) {}
        public function isAllowed($resource, $privilege = null): bool
        {
            return $this->acl->isAllowed($this->role, $resource, $privilege);
        }
    };
    checkFixture($auth->isAllowed(Index::ADMIN_RESOURCE)
        && $auth->isAllowed(Run::ADMIN_RESOURCE) === ($role === 'operator')
        && $auth->isAllowed(Brief::ADMIN_RESOURCE) === ($role === 'reporter')
        && $auth->isAllowed(Executive::ADMIN_RESOURCE) === ($role === 'reporter'), 'Unexpected ACL');
    $model = $om->create(DashboardViewModel::class, ['authorization' => $auth]);
    $block = $om->get(LayoutInterface::class)->createBlock(Template::class);
    $block->setData('view_model', $model)->setTemplate('Kadvora_LockSonar::dashboard/content.phtml');
    $html = $block->toHtml();
    checkFixture(str_contains($html, 'LOCAL-1') && str_contains($html, 'Not checked')
        && str_contains($html, 'the change could not be verified')
        && str_contains($html, 'ls-run-scan') === ($role === 'operator')
        && str_contains($html, 'ls-export-actions') === ($role === 'reporter'), "Unexpected dashboard for $role");
}

foreach (['md' => 'Not checked', 'json' => 'not_checked', 'html' => '1 not checked'] as $format => $expected) {
    $om->get(RequestInterface::class)->setParam('format', $format);
    $response = $om->create(Http::class);
    $om->create($format === 'html' ? Executive::class : Brief::class)->execute()->renderResult($response);
    $content = $response->getBody();
    checkFixture(str_contains($content, $expected) && !str_contains($content, '_unobserved')
        && !str_contains($content, '_context'), "Unexpected $format attachment");
}
$payload = $om->get(MessageFormatter::class)->buildWebhookPayload(
    $saved, 'cron_heartbeat', 'executive', 'Fixture', 'smoke.invalid'
);
checkFixture($payload['schema_version'] === '2.0'
    && !array_intersect(['comparison', 'active_findings', 'posture_alerts'], array_keys($payload))
    && !str_contains(json_encode($payload, JSON_THROW_ON_ERROR), 'smoke.invalid'), 'Unexpected executive payload');
echo "Admin ACL and controls for three roles, MD, JSON, HTML and executive envelope verified\n";
