<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Tests;

use Kadvora\LockSonar\ThreatFeed\Collector\CuratedLoader;
use PHPUnit\Framework\TestCase;

final class IsolatedPatchTest extends TestCase
{
    public function testAdobeHotfixAndAdditionalPackageHaveSeparateEvidence(): void
    {
        $data = (new CuratedLoader())->load(dirname(__DIR__) . '/curated');
        $core = array_column($data['advisories'], null, 'advisory_id')['APSB25-88'];
        $rules = array_column($core['branch_rules'], null, 'branch');
        self::assertSame('<2.4.8-p3', $rules['2.4.8']['requires_base_version']);
        self::assertSame([[
            'relative_path' => 'vendor/magento/framework/Webapi/ServiceInputProcessor.php',
            'match_type' => 'sha256',
            'expected_value' => '3cdc6a996dba803086027998f196e39663c018ab0909f3d8e4b0564f32b89316',
        ]], $rules['2.4.8']['file_fingerprints']);
        $additional = array_column($data['third_party_advisories'], null, 'composer_package');
        $package = $additional['magento/out-of-process-custom-attributes'];
        self::assertSame('>=0.1.0 <0.4.0', $package['vulnerable_version_range']);
        self::assertSame(['CVE-2025-54236'], $package['cves']);
    }
}
