<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Tests;

use DateTimeImmutable;
use DateTimeZone;
use Kadvora\LockSonar\ThreatFeed\Collector\FeedMerger;
use Kadvora\LockSonar\ThreatFeed\Schema\FeedValidator;
use PHPUnit\Framework\TestCase;

final class FeedMergerTest extends TestCase
{
    public function testDeterministicMergeCuratedPrecedenceAndCisaKevEnrichment(): void
    {
        $curated = [
            'branches' => [
                '2.4.8' => [
                    'latest_base_release' => '2.4.8-p3',
                    'support_status' => 'active',
                    'eol_date' => '2028-04-30',
                    'isolated_patch_chain' => ['2.4.8_2026-07_isolated'],
                ],
                '2.4.9' => [
                    'latest_base_release' => '2.4.9',
                    'support_status' => 'active',
                    'eol_date' => '2029-04-30',
                    'isolated_patch_chain' => ['2.4.9_2026-07_isolated'],
                ],
            ],
            'advisories' => [
                [
                    'id' => 'LSN-2026-0199',
                    'advisory_id' => 'LSN-ZERO-2026-01',
                    'cves' => ['CVE-2026-90411'],
                    'title' => 'Checkout Session Forgery',
                    'target_type' => 'core',
                    'editions' => ['open_source'],
                    'components' => ['magento/module-checkout'],
                    'affected_modules' => ['Magento_Checkout'],
                    'severity' => 'CRITICAL',
                    'cvss_score' => 9.8,
                    'vendor_priority' => 'P1',
                    'threat_intel' => [
                        'actively_exploited' => false,
                        'actively_exploited_since' => null,
                        'public_exploit' => true,
                        'cisa_kev' => false,
                    ],
                    'remediation_status' => 'MITIGATION_ONLY',
                    'branch_rules' => [
                        [
                            'branch' => '2.4.9',
                            'requires_base_version' => '2.4.9',
                            'patch_chain_id' => '',
                            'patch_identifiers' => [],
                            'sequence_order' => 0,
                            'prerequisites' => [],
                            'file_fingerprints' => [],
                        ],
                    ],
                    'mitigations' => [
                        ['layer' => 'waf', 'description' => 'Restrict guest-cart payment payload shape.'],
                    ],
                    'ineffective_workarounds' => ['Enabling Full Page Cache does not mitigate REST calls.'],
                    'post_patch_hygiene' => [
                        'required_if_exposed' => true,
                        'steps' => ['Audit recent guest orders.'],
                    ],
                    'official_urls' => ['https://locksonar.kadvora.dev/advisories/LSN-2026-0199'],
                    'published_at' => '2026-12-11T09:00:00Z',
                ],
                [
                    'id' => 'LSN-2026-0120',
                    'advisory_id' => 'APSB26-120',
                    'cves' => ['CVE-2026-61102'],
                    'title' => 'CMS Directive Bypass',
                    'target_type' => 'core',
                    'editions' => ['open_source'],
                    'components' => ['magento/module-cms'],
                    'affected_modules' => ['Magento_Cms'],
                    'severity' => 'IMPORTANT',
                    'cvss_score' => 7.5,
                    'vendor_priority' => 'P2',
                    'threat_intel' => [
                        'actively_exploited' => false,
                        'actively_exploited_since' => null,
                        'public_exploit' => false,
                        'cisa_kev' => false,
                    ],
                    'remediation_status' => 'PATCH_AVAILABLE',
                    'branch_rules' => [
                        [
                            'branch' => '2.4.9',
                            'requires_base_version' => '2.4.9',
                            'patch_chain_id' => '2.4.9_2026-07_isolated',
                            'patch_identifiers' => ['MDVA-61102'],
                            'sequence_order' => 1,
                            'prerequisites' => [],
                            'file_fingerprints' => [],
                        ],
                    ],
                    'mitigations' => [],
                    'ineffective_workarounds' => [],
                    'post_patch_hygiene' => ['required_if_exposed' => false, 'steps' => []],
                    'official_urls' => ['https://helpx.adobe.com/security/products/magento/apsb26-120.html'],
                    'published_at' => '2026-07-14T16:00:00Z',
                ],
            ],
            'third_party_advisories' => [
                [
                    'id' => 'LSN-3P-2026-0042',
                    'composer_package' => 'vendor-example/module-cache-warmer',
                    'magento_module_name' => 'VendorExample_CacheWarmer',
                    'cves' => ['CVE-2026-44120'],
                    'title' => 'Curated CacheWarmer Advisory (Authoritative)',
                    'severity' => 'CRITICAL',
                    'cvss_score' => 9.8,
                    'actively_exploited' => false,
                    'vulnerable_version_range' => '<1.11.12',
                    'fixed_version' => '1.11.12',
                    'remediation_status' => 'UPGRADE_REQUIRED',
                    'mitigations' => [
                        ['layer' => 'webserver', 'description' => 'Block external crawler endpoints.'],
                    ],
                    'post_patch_hygiene' => ['required_if_exposed' => true, 'steps' => ['Audit logs.']],
                    'reference_urls' => ['https://locksonar.kadvora.dev/advisories/LSN-3P-2026-0042'],
                ],
            ],
        ];

        // Ring 2 duplicates curated CVE-2026-44120 AND introduces a new package advisory CVE-2026-88001.
        $packagistAdvisories = [
            [
                'id' => 'LSN-PKSA-DUP-0042',
                'composer_package' => 'vendor-example/module-cache-warmer',
                'magento_module_name' => '',
                'cves' => ['CVE-2026-44120'],
                'title' => 'Packagist Duplicate Should Lose To Curated',
                'severity' => 'HIGH',
                'cvss_score' => 7.5,
                'actively_exploited' => false,
                'vulnerable_version_range' => '<1.11.12',
                'fixed_version' => '1.11.12',
                'remediation_status' => 'UPGRADE_REQUIRED',
                'mitigations' => [],
                'post_patch_hygiene' => ['required_if_exposed' => false, 'steps' => []],
                'reference_urls' => ['https://packagist.org/packages/vendor-example/module-cache-warmer'],
            ],
            [
                'id' => 'LSN-PKSA-NEW-88001',
                'composer_package' => 'monolog/monolog',
                'magento_module_name' => '',
                'cves' => ['CVE-2026-88001'],
                'title' => 'New Ring 2 Packagist Advisory',
                'severity' => 'HIGH',
                'cvss_score' => 7.5,
                'actively_exploited' => false,
                'vulnerable_version_range' => '<3.9.0',
                'fixed_version' => '3.9.0',
                'remediation_status' => 'UPGRADE_REQUIRED',
                'mitigations' => [],
                'post_patch_hygiene' => ['required_if_exposed' => false, 'steps' => []],
                'reference_urls' => ['https://packagist.org/packages/monolog/monolog'],
            ],
        ];

        // OSV duplicates CVE-2026-88001 already supplied by Packagist.
        $osvAdvisories = [
            [
                'id' => 'LSN-OSV-DUP-88001',
                'composer_package' => 'monolog/monolog',
                'magento_module_name' => '',
                'cves' => ['CVE-2026-88001'],
                'title' => 'OSV Duplicate Of Packagist Entry',
                'severity' => 'MEDIUM',
                'cvss_score' => 5.3,
                'actively_exploited' => false,
                'vulnerable_version_range' => '<3.9.0',
                'fixed_version' => '3.9.0',
                'remediation_status' => 'UPGRADE_REQUIRED',
                'mitigations' => [],
                'post_patch_hygiene' => ['required_if_exposed' => false, 'steps' => []],
                'reference_urls' => ['https://osv.dev/vulnerability/GHSA-dup'],
            ],
        ];

        $cisaKevCatalog = [
            'CVE-2026-90411' => [
                'cve_id' => 'CVE-2026-90411',
                'date_added' => '2026-12-12',
                'vendor_project' => 'Adobe',
                'product' => 'Magento Open Source',
                'known_ransomware_campaign_use' => 'Unknown',
            ],
            'CVE-2026-44120' => [
                'cve_id' => 'CVE-2026-44120',
                'date_added' => '2026-12-01',
                'vendor_project' => 'VendorExample',
                'product' => 'CacheWarmer',
                'known_ransomware_campaign_use' => 'Known',
            ],
        ];

        $fixedTime = new DateTimeImmutable('2026-12-16T02:00:00Z', new DateTimeZone('UTC'));
        $merger = new FeedMerger();

        $mergedA = $merger->merge($curated, $osvAdvisories, $packagistAdvisories, $cisaKevCatalog, 2026121602, $fixedTime);
        $mergedB = $merger->merge($curated, $osvAdvisories, $packagistAdvisories, $cisaKevCatalog, 2026121602, $fixedTime);

        // Deterministic output check
        self::assertSame(json_encode($mergedA), json_encode($mergedB));

        // Schema validity check
        $validator = new FeedValidator();
        self::assertSame([], $validator->validate($mergedA));

        // Branch deterministic order descending: 2.4.9 before 2.4.8
        /** @var array<string, mixed> $branches */
        $branches = $mergedA['branches'];
        self::assertSame(['2.4.9', '2.4.8'], array_keys($branches));

        // Core advisories sorted ascending by ID and enriched with CISA KEV
        /** @var list<array<string, mixed>> $advisories */
        $advisories = $mergedA['advisories'];
        self::assertSame(['LSN-2026-0120', 'LSN-2026-0199'], array_column($advisories, 'id'));
        /** @var array<string, mixed> $zeroDayIntel */
        $zeroDayIntel = $advisories[1]['threat_intel'];
        self::assertTrue($zeroDayIntel['cisa_kev']);
        self::assertTrue($zeroDayIntel['actively_exploited']);
        self::assertSame('2026-12-12', $zeroDayIntel['actively_exploited_since']);

        // Third-party precedence: curated LSN-3P-2026-0042 wins over Packagist duplicate, and Packagist wins over OSV duplicate
        /** @var list<array<string, mixed>> $thirdParty */
        $thirdParty = $mergedA['third_party_advisories'];
        self::assertSame(['LSN-3P-2026-0042', 'LSN-PKSA-NEW-88001'], array_column($thirdParty, 'id'));
        self::assertSame('Curated CacheWarmer Advisory (Authoritative)', $thirdParty[0]['title']);
        self::assertTrue($thirdParty[0]['actively_exploited']);
    }
}
