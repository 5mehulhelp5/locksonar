<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Tests;

use Kadvora\LockSonar\ThreatFeed\Schema\FeedValidator;
use PHPUnit\Framework\TestCase;

final class FeedValidatorTest extends TestCase
{
    public function testCvssSourceIsOptionalAndRestrictedForBothAdvisoryTypes(): void
    {
        $feed = $this->buildValidFeed();
        $validator = new FeedValidator();
        self::assertSame([], $validator->validate($feed));

        /** @var list<array<string, mixed>> $core */
        $core = $feed['advisories'];
        /** @var list<array<string, mixed>> $thirdParty */
        $thirdParty = $feed['third_party_advisories'];
        $core[0]['cvss_source'] = 'curated';
        $thirdParty[0]['cvss_source'] = 'estimated';
        $feed['advisories'] = $core;
        $feed['third_party_advisories'] = $thirdParty;
        self::assertSame([], $validator->validate($feed));

        $core[0]['cvss_source'] = 'measured';
        $thirdParty[0]['cvss_source'] = null;
        $feed['advisories'] = $core;
        $feed['third_party_advisories'] = $thirdParty;
        $errors = implode("\n", $validator->validate($feed));

        self::assertStringContainsString('$.advisories[0].cvss_source', $errors);
        self::assertStringContainsString('$.third_party_advisories[0].cvss_source', $errors);
    }

    public function testStrictV1WireValidationRejectsCvssSourceWhileAcceptingWireCleanV1Feed(): void
    {
        $feed = $this->buildValidFeed();
        /** @var list<array<string, mixed>> $thirdParty */
        $thirdParty = $feed['third_party_advisories'];
        $thirdParty[0]['cwe'] = 'CWE-918';
        $thirdParty[0]['published_at'] = '2026-08-12T17:00:00Z';
        $feed['third_party_advisories'] = $thirdParty;

        $validator = new FeedValidator();
        self::assertSame([], $validator->validateV1Wire($feed));
        self::assertSame([], $validator->validateV1WireJson(json_encode($feed, JSON_THROW_ON_ERROR)));

        /** @var list<array<string, mixed>> $core */
        $core = $feed['advisories'];
        $core[0]['cvss_source'] = 'curated';
        $thirdParty[0]['cvss_source'] = 'reported';
        $feed['advisories'] = $core;
        $feed['third_party_advisories'] = $thirdParty;

        // Reading mode accepts optional cvss_source
        self::assertSame([], $validator->validate($feed));

        // Strict v1.0.0 wire mode rejects cvss_source on both advisory types
        $wireErrors = implode("\n", $validator->validateV1Wire($feed));
        self::assertStringContainsString('$.advisories[0] contains unexpected property "cvss_source".', $wireErrors);
        self::assertStringContainsString(
            '$.third_party_advisories[0] contains unexpected property "cvss_source".',
            $wireErrors
        );
    }

    public function testValidFeedPassesWithoutErrors(): void
    {
        $validator = new FeedValidator();
        $errors = $validator->validate($this->buildValidFeed());

        self::assertSame([], $errors);
    }

    public function testInvalidTopLevelAndAdvisoryFieldsAreRejected(): void
    {
        $feed = $this->buildValidFeed();
        $feed['schema_version'] = '2.0.0';
        $feed['sequence_number'] = 0;
        $feed['generated_at'] = '2026-12-16 00:00:00';
        $feed['unexpected_key'] = true;

        /** @var list<array<string, mixed>> $advisories */
        $advisories = $feed['advisories'];
        $advisories[0]['cvss_score'] = 11.5;
        $advisories[0]['cves'] = ['INVALID-CVE'];
        $feed['advisories'] = $advisories;

        $validator = new FeedValidator();
        $errors = $validator->validate($feed);

        self::assertNotEmpty($errors);
        $joined = implode("\n", $errors);
        self::assertStringContainsString('$.schema_version', $joined);
        self::assertStringContainsString('$.sequence_number', $joined);
        self::assertStringContainsString('$.generated_at', $joined);
        self::assertStringContainsString('unexpected property "unexpected_key"', $joined);
        self::assertStringContainsString('cvss_score', $joined);
        self::assertStringContainsString('cves[0]', $joined);
    }

    public function testRejectsPathTraversalAndUnsafeFileFingerprints(): void
    {
        $unsafePaths = [
            '../etc/passwd',
            'vendor/magento/../../app/etc/env.php',
            '/etc/passwd',
            'vendor\\magento\\framework\\Filter\\Template.php',
            "vendor/magento/framework/Filter/Template.php\0.txt",
            'file:///etc/passwd',
        ];

        $validator = new FeedValidator();

        foreach ($unsafePaths as $unsafePath) {
            $feed = $this->buildValidFeed();
            /** @var list<array<string, mixed>> $advisories */
            $advisories = $feed['advisories'];
            /** @var list<array<string, mixed>> $branchRules */
            $branchRules = $advisories[0]['branch_rules'];
            $branchRules[0]['file_fingerprints'] = [
                [
                    'relative_path' => $unsafePath,
                    'match_type' => 'contains_string',
                    'expected_value' => 'sanitizeStyleSheet',
                ],
            ];
            $advisories[0]['branch_rules'] = $branchRules;
            $feed['advisories'] = $advisories;

            $errors = $validator->validate($feed);
            self::assertNotEmpty($errors, sprintf('Expected unsafe path "%s" to be rejected.', $unsafePath));
            self::assertStringContainsString('relative_path is unsafe', implode("\n", $errors));
        }

        // Verify 'regex' match_type is strictly rejected (ReDoS prevention & 1:1 alignment with CodeFingerprintVerifier)
        $regexFeed = $this->buildValidFeed();
        /** @var list<array<string, mixed>> $advisories */
        $advisories = $regexFeed['advisories'];
        /** @var list<array<string, mixed>> $branchRules */
        $branchRules = $advisories[0]['branch_rules'];
        $branchRules[0]['file_fingerprints'] = [
            [
                'relative_path' => 'vendor/magento/framework/Filter/Template.php',
                'match_type' => 'regex',
                'expected_value' => '/(a+)+$/',
            ],
        ];
        $advisories[0]['branch_rules'] = $branchRules;
        $regexFeed['advisories'] = $advisories;

        $regexErrors = $validator->validate($regexFeed);
        self::assertNotEmpty($regexErrors);
        self::assertStringContainsString('match_type must be one of: contains_string, not_contains_string, sha256', implode("\n", $regexErrors));
    }

    public function testRejectsProhibitedCommandsInMitigationsAndPostPatchHygiene(): void
    {
        $prohibitedPayloads = [
            'Run composer update magento/product-community-edition immediately.',
            'Execute composer require vendor/module:^2.0 on production.',
            'Apply the fix using patch -p1 < fix.patch in webroot.',
            'Use git apply security.diff to remediate.',
            'Then run bin/magento setup:upgrade to complete.',
        ];

        $validator = new FeedValidator();

        foreach ($prohibitedPayloads as $payload) {
            // Test in core advisory mitigation
            $feedA = $this->buildValidFeed();
            /** @var list<array<string, mixed>> $advisories */
            $advisories = $feedA['advisories'];
            $advisories[0]['mitigations'] = [
                [
                    'layer' => 'waf',
                    'description' => $payload,
                ],
            ];
            $feedA['advisories'] = $advisories;

            $errorsA = $validator->validate($feedA);
            self::assertNotEmpty($errorsA, sprintf('Expected mitigation payload "%s" to be rejected.', $payload));
            self::assertStringContainsString('prohibited deployment/patching command', implode("\n", $errorsA));

            // Test in third-party post_patch_hygiene steps
            $feedB = $this->buildValidFeed();
            /** @var list<array<string, mixed>> $thirdParty */
            $thirdParty = $feedB['third_party_advisories'];
            $thirdParty[0]['post_patch_hygiene'] = [
                'required_if_exposed' => true,
                'steps' => [$payload],
            ];
            $feedB['third_party_advisories'] = $thirdParty;

            $errorsB = $validator->validate($feedB);
            self::assertNotEmpty($errorsB, sprintf('Expected hygiene payload "%s" to be rejected.', $payload));
            self::assertStringContainsString('prohibited deployment/patching command', implode("\n", $errorsB));
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function buildValidFeed(): array
    {
        return [
            'schema_version' => '1.0.0',
            'feed_id' => 'locksonar-community-v1',
            'generated_at' => '2026-12-16T02:00:00Z',
            'sequence_number' => 2026121602,
            'branches' => [
                '2.4.9' => [
                    'latest_base_release' => '2.4.9',
                    'support_status' => 'active',
                    'eol_date' => '2029-04-30',
                    'isolated_patch_chain' => ['2.4.9_2026-07_isolated'],
                ],
            ],
            'advisories' => [
                [
                    'id' => 'LSN-2026-0146',
                    'advisory_id' => 'APSB26-146',
                    'cves' => ['CVE-2026-75650'],
                    'title' => 'Template Injection in Magento_Email',
                    'target_type' => 'core',
                    'editions' => ['open_source', 'mage_os'],
                    'components' => ['magento/framework'],
                    'affected_modules' => ['Magento_Email'],
                    'severity' => 'CRITICAL',
                    'cvss_score' => 10.0,
                    'vendor_priority' => 'P1',
                    'threat_intel' => [
                        'actively_exploited' => true,
                        'actively_exploited_since' => '2026-08-14',
                        'public_exploit' => true,
                        'cisa_kev' => true,
                    ],
                    'remediation_status' => 'PATCH_AVAILABLE',
                    'branch_rules' => [
                        [
                            'branch' => '2.4.9',
                            'requires_base_version' => '2.4.9',
                            'patch_chain_id' => '2.4.9_2026-07_isolated',
                            'patch_identifiers' => ['MDVA-75650'],
                            'sequence_order' => 1,
                            'prerequisites' => [],
                            'file_fingerprints' => [
                                [
                                    'relative_path' => 'vendor/magento/framework/Filter/Template.php',
                                    'match_type' => 'contains_string',
                                    'expected_value' => 'sanitizeStyleSheet',
                                ],
                            ],
                        ],
                    ],
                    'mitigations' => [
                        [
                            'layer' => 'waf',
                            'description' => 'Block suspicious double-brace template expressions at the WAF layer.',
                        ],
                    ],
                    'ineffective_workarounds' => [
                        'Renaming the Admin URL does not mitigate storefront exploitation.',
                    ],
                    'post_patch_hygiene' => [
                        'required_if_exposed' => true,
                        'steps' => [
                            'Review admin_user accounts and rotate integration credentials if exposed.',
                        ],
                    ],
                    'official_urls' => ['https://helpx.adobe.com/security/products/magento/apsb26-146.html'],
                    'published_at' => '2026-08-12T17:00:00Z',
                ],
            ],
            'third_party_advisories' => [
                [
                    'id' => 'LSN-3P-2026-0042',
                    'composer_package' => 'vendor-example/module-cache-warmer',
                    'magento_module_name' => 'VendorExample_CacheWarmer',
                    'cves' => ['CVE-2026-44120'],
                    'title' => 'SSRF in CacheWarmer',
                    'severity' => 'CRITICAL',
                    'cvss_score' => 9.8,
                    'actively_exploited' => true,
                    'vulnerable_version_range' => '<1.11.12',
                    'fixed_version' => '1.11.12',
                    'remediation_status' => 'UPGRADE_REQUIRED',
                    'mitigations' => [
                        [
                            'layer' => 'webserver',
                            'description' => 'Deny external access to internal cache warmer endpoints.',
                        ],
                    ],
                    'post_patch_hygiene' => [
                        'required_if_exposed' => true,
                        'steps' => [
                            'Audit access logs for requests targeting internal metadata endpoints.',
                        ],
                    ],
                    'reference_urls' => ['https://locksonar.kadvora.dev/advisories/LSN-3P-2026-0042'],
                ],
            ],
        ];
    }
}
