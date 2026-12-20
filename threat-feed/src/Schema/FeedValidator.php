<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Schema;

use DateTimeImmutable;
use DateTimeZone;
use JsonException;

final class FeedValidator
{
    public const SCHEMA_VERSION = '1.0.0';
    public const FEED_ID = 'locksonar-community-v1';

    private const CVSS_SOURCES = ['reported', 'estimated', 'curated', 'unknown'];

    /** @var list<string> */
    private const ROOT_KEYS = [
        'schema_version',
        'feed_id',
        'generated_at',
        'sequence_number',
        'branches',
        'advisories',
        'third_party_advisories',
    ];

    /** @var list<string> */
    private const BRANCH_KEYS = [
        'latest_base_release',
        'support_status',
        'eol_date',
        'isolated_patch_chain',
    ];

    /** @var list<string> */
    private const ADVISORY_KEYS = [
        'id',
        'advisory_id',
        'cves',
        'title',
        'target_type',
        'editions',
        'components',
        'affected_modules',
        'severity',
        'cvss_score',
        'vendor_priority',
        'threat_intel',
        'remediation_status',
        'branch_rules',
        'mitigations',
        'ineffective_workarounds',
        'post_patch_hygiene',
        'official_urls',
        'published_at',
    ];

    /** @var list<string> */
    private const THIRD_PARTY_KEYS = [
        'id',
        'composer_package',
        'magento_module_name',
        'cves',
        'title',
        'severity',
        'cvss_score',
        'actively_exploited',
        'vulnerable_version_range',
        'fixed_version',
        'remediation_status',
        'mitigations',
        'post_patch_hygiene',
        'reference_urls',
    ];

    /** @var list<string> */
    private const THIRD_PARTY_WIRE_V1_OPTIONAL_KEYS = [
        'cwe',
        'published_at',
    ];

    /** @var list<string> */
    private const THIRD_PARTY_OPTIONAL_KEYS = [
        'cwe',
        'published_at',
        'cvss_source',
    ];

    /** @var list<string> */
    private const BRANCH_RULE_KEYS = [
        'branch',
        'requires_base_version',
        'patch_chain_id',
        'patch_identifiers',
        'sequence_order',
        'prerequisites',
        'file_fingerprints',
    ];

    /** @var list<string> */
    private const FILE_FINGERPRINT_KEYS = [
        'relative_path',
        'match_type',
        'expected_value',
    ];

    /** @var list<string> */
    private const THREAT_INTEL_KEYS = [
        'actively_exploited',
        'actively_exploited_since',
        'public_exploit',
        'cisa_kev',
    ];

    /** @var list<string> */
    private const MITIGATION_KEYS = [
        'layer',
        'description',
    ];

    /** @var list<string> */
    private const POST_PATCH_HYGIENE_KEYS = [
        'required_if_exposed',
        'steps',
    ];

    /** @var list<string> */
    private const SUPPORT_STATUSES = ['active', 'security_only', 'eol'];

    /** @var list<string> */
    private const SEVERITIES = ['CRITICAL', 'HIGH', 'IMPORTANT', 'MODERATE', 'MEDIUM', 'LOW'];

    /** @var list<string> */
    private const REMEDIATION_STATUSES = [
        'PATCH_AVAILABLE',
        'MITIGATION_ONLY',
        'UPGRADE_REQUIRED',
        'UNDER_INVESTIGATION',
    ];

    /** @var list<string> */
    private const TARGET_TYPES = ['core', 'core_module', 'framework', 'metapackage'];

    /** @var list<string> */
    private const EDITIONS = [
        'magento-open-source',
        'mage-os',
        'adobe-commerce',
        'adobe-commerce-cloud',
        'open_source',
        'mage_os',
        'adobe_commerce',
        'adobe_commerce_cloud',
    ];

    /** @var list<string> */
    private const VENDOR_PRIORITIES = ['P1', 'P2', 'P3', 'P4', 'NONE'];

    /** @var list<string> */
    private const MITIGATION_LAYERS = [
        'waf',
        'webserver',
        'admin_config',
        'network',
        'application_config',
        'monitoring',
    ];

    /** @var list<string> */
    private const FINGERPRINT_MATCH_TYPES = [
        'contains_string',
        'not_contains_string',
        'sha256',
    ];

    /** @var array<string, string> */
    private const PROHIBITED_COMMAND_PATTERNS = [
        'composer update' => '/\bcomposer\s+update\b/i',
        'composer require' => '/\bcomposer\s+require\b/i',
        'patch -p1' => '/\bpatch\s+-p1\b/i',
        'git apply' => '/\bgit\s+apply\b/i',
        'setup:upgrade' => '/\bsetup:upgrade\b/i',
    ];

    /**
     * Decodes raw JSON and validates it against the LockSonar feed v1 specification.
     * When $strictV1Wire is true, optional reader-only fields (such as cvss_source) are rejected
     * so signed 1.0.0 wire output remains compatible with strict legacy 1.0.0 validators.
     *
     * @return list<string>
     */
    public function validateJson(string $rawJson, bool $strictV1Wire = false): array
    {
        try {
            $decoded = json_decode($rawJson, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            return ['Invalid JSON payload: ' . $exception->getMessage()];
        }

        if (!is_array($decoded)) {
            return ['Root JSON value must be an object.'];
        }

        return $this->validate($decoded, $strictV1Wire);
    }

    /**
     * Decodes raw JSON and enforces the strict v1.0.0 wire contract (rejecting cvss_source).
     *
     * @return list<string>
     */
    public function validateV1WireJson(string $rawJson): array
    {
        return $this->validateJson($rawJson, true);
    }

    /**
     * Validates a decoded feed against the strict v1.0.0 wire contract (rejecting cvss_source).
     *
     * @param array<mixed> $feed
     * @return list<string>
     */
    public function validateV1Wire(array $feed): array
    {
        return $this->validate($feed, true);
    }

    /**
     * Validates a decoded feed structure against schema/feed-schema.json and LockSonar security invariants.
     *
     * @param array<mixed> $feed
     * @return list<string>
     */
    public function validate(array $feed, bool $strictV1Wire = false): array
    {
        $errors = [];

        $this->validateExactKeys($feed, self::ROOT_KEYS, '$', $errors);

        if (!isset($feed['schema_version']) || $feed['schema_version'] !== self::SCHEMA_VERSION) {
            $errors[] = sprintf('$.schema_version must equal "%s".', self::SCHEMA_VERSION);
        }

        if (!isset($feed['feed_id']) || $feed['feed_id'] !== self::FEED_ID) {
            $errors[] = sprintf('$.feed_id must equal "%s".', self::FEED_ID);
        }

        if (!isset($feed['generated_at']) || !$this->isValidIso8601Utc($feed['generated_at'])) {
            $errors[] = '$.generated_at must be a valid ISO-8601 UTC timestamp (e.g. 2026-12-16T00:00:00Z).';
        }

        if (!isset($feed['sequence_number']) || !is_int($feed['sequence_number']) || $feed['sequence_number'] < 1) {
            $errors[] = '$.sequence_number must be an integer >= 1.';
        }

        $knownBranches = [];
        if (!isset($feed['branches']) || !is_array($feed['branches']) || count($feed['branches']) === 0) {
            $errors[] = '$.branches must be a non-empty object mapping branch names to metadata.';
        } else {
            foreach ($feed['branches'] as $branchKey => $branchData) {
                if (!is_string($branchKey) || preg_match('/^\d+\.\d+\.\d+$/', $branchKey) !== 1) {
                    $errors[] = sprintf('$.branches key "%s" must match ^\\d+\\.\\d+\\.\\d+$.', (string) $branchKey);
                    continue;
                }
                $knownBranches[$branchKey] = true;
                $path = sprintf('$.branches.%s', $branchKey);
                if (!is_array($branchData)) {
                    $errors[] = sprintf('%s must be an object.', $path);
                    continue;
                }
                $this->validateBranch($branchData, $path, $errors);
            }
        }

        if (!isset($feed['advisories']) || !is_array($feed['advisories']) || !array_is_list($feed['advisories'])) {
            $errors[] = '$.advisories must be a list.';
        } else {
            $seenAdvisoryIds = [];
            foreach ($feed['advisories'] as $index => $advisory) {
                $path = sprintf('$.advisories[%d]', $index);
                if (!is_array($advisory)) {
                    $errors[] = sprintf('%s must be an object.', $path);
                    continue;
                }
                $this->validateAdvisory($advisory, $path, $knownBranches, $seenAdvisoryIds, $errors, $strictV1Wire);
            }
        }

        if (
            !isset($feed['third_party_advisories'])
            || !is_array($feed['third_party_advisories'])
            || !array_is_list($feed['third_party_advisories'])
        ) {
            $errors[] = '$.third_party_advisories must be a list.';
        } else {
            $seenThirdPartyIds = [];
            foreach ($feed['third_party_advisories'] as $index => $thirdParty) {
                $path = sprintf('$.third_party_advisories[%d]', $index);
                if (!is_array($thirdParty)) {
                    $errors[] = sprintf('%s must be an object.', $path);
                    continue;
                }
                $this->validateThirdPartyAdvisory($thirdParty, $path, $seenThirdPartyIds, $errors, $strictV1Wire);
            }
        }

        return $errors;
    }

    /**
     * Checks whether a string contains any LockSonar-prohibited deployment/patching command.
     */
    public function findProhibitedCommand(string $text): ?string
    {
        foreach (self::PROHIBITED_COMMAND_PATTERNS as $label => $pattern) {
            if (preg_match($pattern, $text) === 1) {
                return $label;
            }
        }

        return null;
    }

    /**
     * Validates a file fingerprint relative path strictly against path traversal and unsafe characters.
     */
    public function isSafeRelativePath(string $relativePath): bool
    {
        if ($relativePath === '') {
            return false;
        }

        if (str_contains($relativePath, "\0")) {
            return false;
        }

        if (str_starts_with($relativePath, '/') || str_contains($relativePath, '\\')) {
            return false;
        }

        if (str_contains($relativePath, '://') || preg_match('/^[A-Za-z]:/', $relativePath) === 1) {
            return false;
        }

        if (preg_match('/^[A-Za-z0-9._\/@+-]+$/', $relativePath) !== 1) {
            return false;
        }

        $segments = explode('/', $relativePath);
        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<mixed> $branch
     * @param list<string> $errors
     */
    private function validateBranch(array $branch, string $path, array &$errors): void
    {
        $this->validateExactKeys($branch, self::BRANCH_KEYS, $path, $errors);

        if (!$this->isNonEmptyString($branch['latest_base_release'] ?? null)) {
            $errors[] = sprintf('%s.latest_base_release must be a non-empty string.', $path);
        }

        if (!is_string($branch['support_status'] ?? null) || !in_array($branch['support_status'], self::SUPPORT_STATUSES, true)) {
            $errors[] = sprintf('%s.support_status must be one of: %s.', $path, implode(', ', self::SUPPORT_STATUSES));
        }

        if (!$this->isValidDateYmd($branch['eol_date'] ?? null)) {
            $errors[] = sprintf('%s.eol_date must be a valid YYYY-MM-DD date.', $path);
        }

        $this->validateStringList($branch['isolated_patch_chain'] ?? null, $path . '.isolated_patch_chain', false, $errors);
    }

    /**
     * @param array<mixed> $advisory
     * @param array<string, bool> $knownBranches
     * @param array<string, bool> $seenIds
     * @param list<string> $errors
     */
    private function validateAdvisory(
        array $advisory,
        string $path,
        array $knownBranches,
        array &$seenIds,
        array &$errors,
        bool $strictV1Wire = false
    ): void {
        $this->validateExactKeys(
            $advisory,
            self::ADVISORY_KEYS,
            $path,
            $errors,
            $strictV1Wire ? [] : ['cvss_source']
        );

        $id = $advisory['id'] ?? null;
        if (!is_string($id) || trim($id) === '') {
            $errors[] = sprintf('%s.id must be a non-empty string.', $path);
        } else {
            if (isset($seenIds[$id])) {
                $errors[] = sprintf('%s.id "%s" is duplicated.', $path, $id);
            }
            $seenIds[$id] = true;
        }

        if (!$this->isNonEmptyString($advisory['advisory_id'] ?? null)) {
            $errors[] = sprintf('%s.advisory_id must be a non-empty string.', $path);
        }

        $this->validateCveList($advisory['cves'] ?? null, $path . '.cves', $errors);

        $title = $advisory['title'] ?? null;
        if (!is_string($title) || trim($title) === '') {
            $errors[] = sprintf('%s.title must be a non-empty string.', $path);
        } else {
            $this->assertNoProhibitedCommands($title, $path . '.title', $errors);
        }

        if (!is_string($advisory['target_type'] ?? null) || !in_array($advisory['target_type'], self::TARGET_TYPES, true)) {
            $errors[] = sprintf('%s.target_type must be one of: %s.', $path, implode(', ', self::TARGET_TYPES));
        }

        $this->validateEnumList($advisory['editions'] ?? null, self::EDITIONS, $path . '.editions', true, $errors);
        $this->validateStringList($advisory['components'] ?? null, $path . '.components', false, $errors);
        $this->validateStringList($advisory['affected_modules'] ?? null, $path . '.affected_modules', false, $errors);

        if (!is_string($advisory['severity'] ?? null) || !in_array($advisory['severity'], self::SEVERITIES, true)) {
            $errors[] = sprintf('%s.severity must be one of: %s.', $path, implode(', ', self::SEVERITIES));
        }

        $this->validateCvss($advisory, $path, $errors, $strictV1Wire);

        if (
            !is_string($advisory['vendor_priority'] ?? null)
            || !in_array($advisory['vendor_priority'], self::VENDOR_PRIORITIES, true)
        ) {
            $errors[] = sprintf('%s.vendor_priority must be one of: %s.', $path, implode(', ', self::VENDOR_PRIORITIES));
        }

        if (!isset($advisory['threat_intel']) || !is_array($advisory['threat_intel'])) {
            $errors[] = sprintf('%s.threat_intel must be an object.', $path);
        } else {
            $this->validateThreatIntel($advisory['threat_intel'], $path . '.threat_intel', $errors);
        }

        if (
            !is_string($advisory['remediation_status'] ?? null)
            || !in_array($advisory['remediation_status'], self::REMEDIATION_STATUSES, true)
        ) {
            $errors[] = sprintf(
                '%s.remediation_status must be one of: %s.',
                $path,
                implode(', ', self::REMEDIATION_STATUSES)
            );
        }

        if (!isset($advisory['branch_rules']) || !is_array($advisory['branch_rules']) || !array_is_list($advisory['branch_rules'])) {
            $errors[] = sprintf('%s.branch_rules must be a list.', $path);
        } else {
            foreach ($advisory['branch_rules'] as $idx => $rule) {
                $rulePath = sprintf('%s.branch_rules[%d]', $path, $idx);
                if (!is_array($rule)) {
                    $errors[] = sprintf('%s must be an object.', $rulePath);
                    continue;
                }
                $this->validateBranchRule($rule, $rulePath, $knownBranches, $errors);
            }
        }

        $this->validateMitigations($advisory['mitigations'] ?? null, $path . '.mitigations', $errors);
        $this->validateProhibitedFreeStringList(
            $advisory['ineffective_workarounds'] ?? null,
            $path . '.ineffective_workarounds',
            $errors
        );
        $this->validatePostPatchHygiene($advisory['post_patch_hygiene'] ?? null, $path . '.post_patch_hygiene', $errors);
        $this->validateHttpsUrlList($advisory['official_urls'] ?? null, $path . '.official_urls', $errors);

        if (!$this->isValidIso8601Utc($advisory['published_at'] ?? null)) {
            $errors[] = sprintf('%s.published_at must be a valid ISO-8601 UTC timestamp.', $path);
        }
    }

    /**
     * @param array<mixed> $thirdParty
     * @param array<string, bool> $seenIds
     * @param list<string> $errors
     */
    private function validateThirdPartyAdvisory(
        array $thirdParty,
        string $path,
        array &$seenIds,
        array &$errors,
        bool $strictV1Wire = false
    ): void {
        $this->validateExactKeys(
            $thirdParty,
            self::THIRD_PARTY_KEYS,
            $path,
            $errors,
            $strictV1Wire ? self::THIRD_PARTY_WIRE_V1_OPTIONAL_KEYS : self::THIRD_PARTY_OPTIONAL_KEYS
        );

        $id = $thirdParty['id'] ?? null;
        if (!is_string($id) || trim($id) === '') {
            $errors[] = sprintf('%s.id must be a non-empty string.', $path);
        } else {
            if (isset($seenIds[$id])) {
                $errors[] = sprintf('%s.id "%s" is duplicated.', $path, $id);
            }
            $seenIds[$id] = true;
        }

        if (
            !is_string($thirdParty['composer_package'] ?? null)
            || preg_match('/^[a-z0-9](?:[_.-]?[a-z0-9]+)*\/[a-z0-9](?:(?:[_.]|-{1,2})?[a-z0-9]+)*$/', $thirdParty['composer_package']) !== 1
        ) {
            $errors[] = sprintf('%s.composer_package must be a valid Composer vendor/package name.', $path);
        }

        if (
            !is_string($thirdParty['magento_module_name'] ?? null)
            || preg_match('/^(?:|[A-Z][A-Za-z0-9]+_[A-Z][A-Za-z0-9]+)$/', $thirdParty['magento_module_name']) !== 1
        ) {
            $errors[] = sprintf('%s.magento_module_name must be empty or match Vendor_Module.', $path);
        }

        $this->validateCveList($thirdParty['cves'] ?? null, $path . '.cves', $errors);

        $title = $thirdParty['title'] ?? null;
        if (!is_string($title) || trim($title) === '') {
            $errors[] = sprintf('%s.title must be a non-empty string.', $path);
        } else {
            $this->assertNoProhibitedCommands($title, $path . '.title', $errors);
        }

        if (!is_string($thirdParty['severity'] ?? null) || !in_array($thirdParty['severity'], self::SEVERITIES, true)) {
            $errors[] = sprintf('%s.severity must be one of: %s.', $path, implode(', ', self::SEVERITIES));
        }

        $this->validateCvss($thirdParty, $path, $errors, $strictV1Wire);

        if (!is_bool($thirdParty['actively_exploited'] ?? null)) {
            $errors[] = sprintf('%s.actively_exploited must be a boolean.', $path);
        }

        if (!$this->isNonEmptyString($thirdParty['vulnerable_version_range'] ?? null)) {
            $errors[] = sprintf('%s.vulnerable_version_range must be a non-empty string.', $path);
        }

        $fixedVersion = $thirdParty['fixed_version'] ?? null;
        if ($fixedVersion !== null && !is_string($fixedVersion)) {
            $errors[] = sprintf('%s.fixed_version must be a string or null.', $path);
        }

        if (
            !is_string($thirdParty['remediation_status'] ?? null)
            || !in_array($thirdParty['remediation_status'], self::REMEDIATION_STATUSES, true)
        ) {
            $errors[] = sprintf(
                '%s.remediation_status must be one of: %s.',
                $path,
                implode(', ', self::REMEDIATION_STATUSES)
            );
        }

        $this->validateMitigations($thirdParty['mitigations'] ?? null, $path . '.mitigations', $errors);
        $this->validatePostPatchHygiene($thirdParty['post_patch_hygiene'] ?? null, $path . '.post_patch_hygiene', $errors);
        $this->validateHttpsUrlList($thirdParty['reference_urls'] ?? null, $path . '.reference_urls', $errors);

        if (array_key_exists('cwe', $thirdParty) && $thirdParty['cwe'] !== null) {
            if (!is_string($thirdParty['cwe']) || preg_match('/^CWE-\d+$/', $thirdParty['cwe']) !== 1) {
                $errors[] = sprintf('%s.cwe must be null or match ^CWE-\\d+$.', $path);
            }
        }

        if (array_key_exists('published_at', $thirdParty) && $thirdParty['published_at'] !== null) {
            if (!$this->isValidIso8601Utc($thirdParty['published_at'])) {
                $errors[] = sprintf('%s.published_at must be null or a valid ISO-8601 UTC timestamp.', $path);
            }
        }
    }

    /**
     * @param array<mixed> $threatIntel
     * @param list<string> $errors
     */
    private function validateThreatIntel(array $threatIntel, string $path, array &$errors): void
    {
        $this->validateExactKeys($threatIntel, self::THREAT_INTEL_KEYS, $path, $errors);

        if (!is_bool($threatIntel['actively_exploited'] ?? null)) {
            $errors[] = sprintf('%s.actively_exploited must be a boolean.', $path);
        }

        $since = $threatIntel['actively_exploited_since'] ?? null;
        if ($since !== null && !$this->isValidDateYmd($since)) {
            $errors[] = sprintf('%s.actively_exploited_since must be null or a valid YYYY-MM-DD date.', $path);
        }

        if (!is_bool($threatIntel['public_exploit'] ?? null)) {
            $errors[] = sprintf('%s.public_exploit must be a boolean.', $path);
        }

        if (!is_bool($threatIntel['cisa_kev'] ?? null)) {
            $errors[] = sprintf('%s.cisa_kev must be a boolean.', $path);
        }
    }

    /**
     * @param array<mixed> $rule
     * @param array<string, bool> $knownBranches
     * @param list<string> $errors
     */
    private function validateBranchRule(array $rule, string $path, array $knownBranches, array &$errors): void
    {
        $this->validateExactKeys($rule, self::BRANCH_RULE_KEYS, $path, $errors);

        if (!is_string($rule['branch'] ?? null) || preg_match('/^\d+\.\d+\.\d+$/', $rule['branch']) !== 1) {
            $errors[] = sprintf('%s.branch must match ^\\d+\\.\\d+\\.\\d+$.', $path);
        } elseif (!isset($knownBranches[$rule['branch']])) {
            $errors[] = sprintf('%s.branch "%s" is not declared in $.branches.', $path, $rule['branch']);
        }

        if (!$this->isNonEmptyString($rule['requires_base_version'] ?? null)) {
            $errors[] = sprintf('%s.requires_base_version must be a non-empty string.', $path);
        }

        $patchChainId = $rule['patch_chain_id'] ?? null;
        if ($patchChainId !== null && !is_string($patchChainId)) {
            $errors[] = sprintf('%s.patch_chain_id must be a string or null.', $path);
        }

        $this->validateStringList($rule['patch_identifiers'] ?? null, $path . '.patch_identifiers', false, $errors);

        $sequenceOrder = $rule['sequence_order'] ?? null;
        if ($sequenceOrder !== null && (!is_int($sequenceOrder) || $sequenceOrder < 0)) {
            $errors[] = sprintf('%s.sequence_order must be an integer >= 0 or null.', $path);
        }

        $this->validateStringList($rule['prerequisites'] ?? null, $path . '.prerequisites', false, $errors);

        if (
            !isset($rule['file_fingerprints'])
            || !is_array($rule['file_fingerprints'])
            || !array_is_list($rule['file_fingerprints'])
        ) {
            $errors[] = sprintf('%s.file_fingerprints must be a list.', $path);
        } else {
            foreach ($rule['file_fingerprints'] as $idx => $fp) {
                $fpPath = sprintf('%s.file_fingerprints[%d]', $path, $idx);
                if (!is_array($fp)) {
                    $errors[] = sprintf('%s must be an object.', $fpPath);
                    continue;
                }
                $this->validateFileFingerprint($fp, $fpPath, $errors);
            }
        }
    }

    /**
     * @param array<mixed> $fingerprint
     * @param list<string> $errors
     */
    private function validateFileFingerprint(array $fingerprint, string $path, array &$errors): void
    {
        $this->validateExactKeys($fingerprint, self::FILE_FINGERPRINT_KEYS, $path, $errors);

        $relativePath = $fingerprint['relative_path'] ?? null;
        if (!is_string($relativePath) || !$this->isSafeRelativePath($relativePath)) {
            $errors[] = sprintf(
                '%s.relative_path is unsafe or invalid (path traversal, absolute path, backslash, and null bytes are forbidden).',
                $path
            );
        }

        $matchType = $fingerprint['match_type'] ?? null;
        if (!is_string($matchType) || !in_array($matchType, self::FINGERPRINT_MATCH_TYPES, true)) {
            $errors[] = sprintf(
                '%s.match_type must be one of: %s.',
                $path,
                implode(', ', self::FINGERPRINT_MATCH_TYPES)
            );
        }

        $expectedValue = $fingerprint['expected_value'] ?? null;
        if (!is_string($expectedValue) || trim($expectedValue) === '') {
            $errors[] = sprintf('%s.expected_value must be a non-empty string.', $path);
        } elseif ($matchType === 'sha256') {
            if (preg_match('/^[0-9a-f]{64}$/', $expectedValue) !== 1) {
                $errors[] = sprintf('%s.expected_value must be a 64-character lowercase SHA-256 hex digest.', $path);
            }
        }
    }

    /**
     * @param list<string> $errors
     */
    private function validateMitigations(mixed $mitigations, string $path, array &$errors): void
    {
        if (!is_array($mitigations) || !array_is_list($mitigations)) {
            $errors[] = sprintf('%s must be a list.', $path);
            return;
        }

        foreach ($mitigations as $index => $item) {
            $itemPath = sprintf('%s[%d]', $path, $index);
            if (!is_array($item)) {
                $errors[] = sprintf('%s must be an object.', $itemPath);
                continue;
            }
            $this->validateExactKeys($item, self::MITIGATION_KEYS, $itemPath, $errors);

            if (!is_string($item['layer'] ?? null) || !in_array($item['layer'], self::MITIGATION_LAYERS, true)) {
                $errors[] = sprintf('%s.layer must be one of: %s.', $itemPath, implode(', ', self::MITIGATION_LAYERS));
            }

            $description = $item['description'] ?? null;
            if (!is_string($description) || trim($description) === '') {
                $errors[] = sprintf('%s.description must be a non-empty string.', $itemPath);
            } else {
                $this->assertNoProhibitedCommands($description, $itemPath . '.description', $errors);
            }
        }
    }

    /**
     * @param list<string> $errors
     */
    private function validatePostPatchHygiene(mixed $hygiene, string $path, array &$errors): void
    {
        if (!is_array($hygiene)) {
            $errors[] = sprintf('%s must be an object.', $path);
            return;
        }

        $this->validateExactKeys($hygiene, self::POST_PATCH_HYGIENE_KEYS, $path, $errors);

        if (!is_bool($hygiene['required_if_exposed'] ?? null)) {
            $errors[] = sprintf('%s.required_if_exposed must be a boolean.', $path);
        }

        $this->validateProhibitedFreeStringList($hygiene['steps'] ?? null, $path . '.steps', $errors);
    }

    /**
     * @param list<string> $errors
     */
    private function validateProhibitedFreeStringList(mixed $value, string $path, array &$errors): void
    {
        if (!is_array($value) || !array_is_list($value)) {
            $errors[] = sprintf('%s must be a list of non-empty strings.', $path);
            return;
        }

        foreach ($value as $index => $item) {
            $itemPath = sprintf('%s[%d]', $path, $index);
            if (!is_string($item) || trim($item) === '') {
                $errors[] = sprintf('%s must be a non-empty string.', $itemPath);
                continue;
            }
            $this->assertNoProhibitedCommands($item, $itemPath, $errors);
        }
    }

    /**
     * @param list<string> $errors
     */
    private function validateCveList(mixed $cves, string $path, array &$errors): void
    {
        if (!is_array($cves) || !array_is_list($cves)) {
            $errors[] = sprintf('%s must be a list of CVE identifiers.', $path);
            return;
        }

        foreach ($cves as $index => $cve) {
            if (!is_string($cve) || preg_match('/^CVE-\d{4}-\d{4,}$/', $cve) !== 1) {
                $errors[] = sprintf('%s[%d] must match ^CVE-\\d{4}-\\d{4,}$.', $path, $index);
            }
        }
    }

    /**
     * @param list<string> $errors
     */
    private function validateHttpsUrlList(mixed $urls, string $path, array &$errors): void
    {
        if (!is_array($urls) || !array_is_list($urls)) {
            $errors[] = sprintf('%s must be a list of HTTPS URLs.', $path);
            return;
        }

        foreach ($urls as $index => $url) {
            if (!is_string($url) || preg_match('/^https:\/\/\S+$/', $url) !== 1) {
                $errors[] = sprintf('%s[%d] must be a valid https:// URL.', $path, $index);
            }
        }
    }

    /**
     * @param list<string> $errors
     */
    private function validateStringList(mixed $value, string $path, bool $requireNonEmpty, array &$errors): void
    {
        if (!is_array($value) || !array_is_list($value)) {
            $errors[] = sprintf('%s must be a list of strings.', $path);
            return;
        }

        if ($requireNonEmpty && count($value) === 0) {
            $errors[] = sprintf('%s must contain at least one item.', $path);
        }

        foreach ($value as $index => $item) {
            if (!$this->isNonEmptyString($item)) {
                $errors[] = sprintf('%s[%d] must be a non-empty string.', $path, $index);
            }
        }
    }

    /**
     * @param list<string> $allowedValues
     * @param list<string> $errors
     */
    private function validateEnumList(
        mixed $value,
        array $allowedValues,
        string $path,
        bool $requireNonEmpty,
        array &$errors
    ): void {
        if (!is_array($value) || !array_is_list($value)) {
            $errors[] = sprintf('%s must be a list.', $path);
            return;
        }

        if ($requireNonEmpty && count($value) === 0) {
            $errors[] = sprintf('%s must contain at least one item.', $path);
        }

        foreach ($value as $index => $item) {
            if (!is_string($item) || !in_array($item, $allowedValues, true)) {
                $errors[] = sprintf('%s[%d] must be one of: %s.', $path, $index, implode(', ', $allowedValues));
            }
        }
    }

    /**
     * @param array<mixed> $advisory
     * @param list<string> $errors
     */
    private function validateCvss(array $advisory, string $path, array &$errors, bool $strictV1Wire = false): void
    {
        if (
            !$strictV1Wire
            && array_key_exists('cvss_source', $advisory)
            && !in_array($advisory['cvss_source'], self::CVSS_SOURCES, true)
        ) {
            $errors[] = sprintf('%s.cvss_source must be one of: %s.', $path, implode(', ', self::CVSS_SOURCES));
        }

        $score = $advisory['cvss_score'] ?? null;
        if (!is_int($score) && !is_float($score)) {
            $errors[] = sprintf('%s.cvss_score must be a number between 0.0 and 10.0.', $path);
            return;
        }

        if ($score < 0.0 || $score > 10.0) {
            $errors[] = sprintf('%s.cvss_score must be between 0.0 and 10.0.', $path);
        }
    }

    /**
     * @param array<mixed> $data
     * @param list<string> $expectedKeys
     * @param list<string> $errors
     * @param list<string> $optionalKeys
     */
    private function validateExactKeys(
        array $data,
        array $expectedKeys,
        string $path,
        array &$errors,
        array $optionalKeys = []
    ): void {
        foreach ($expectedKeys as $requiredKey) {
            if (!array_key_exists($requiredKey, $data)) {
                $errors[] = sprintf('%s is missing required property "%s".', $path, $requiredKey);
            }
        }

        $allowedKeys = array_merge($expectedKeys, $optionalKeys);
        foreach (array_keys($data) as $actualKey) {
            if (!is_string($actualKey) || !in_array($actualKey, $allowedKeys, true)) {
                $errors[] = sprintf('%s contains unexpected property "%s".', $path, (string) $actualKey);
            }
        }
    }

    /**
     * @param list<string> $errors
     */
    private function assertNoProhibitedCommands(string $text, string $path, array &$errors): void
    {
        $prohibited = $this->findProhibitedCommand($text);
        if ($prohibited !== null) {
            $errors[] = sprintf(
                '%s contains prohibited deployment/patching command "%s". LockSonar feeds must remain deployment-agnostic.',
                $path,
                $prohibited
            );
        }
    }

    private function isNonEmptyString(mixed $value): bool
    {
        return is_string($value) && trim($value) !== '';
    }

    private function isValidIso8601Utc(mixed $value): bool
    {
        if (!is_string($value)) {
            return false;
        }

        if (preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/', $value) !== 1) {
            return false;
        }

        $normalized = preg_replace('/\.\d+Z$/', 'Z', $value);
        if (!is_string($normalized)) {
            return false;
        }

        $dt = DateTimeImmutable::createFromFormat('!Y-m-d\TH:i:s\Z', $normalized, new DateTimeZone('UTC'));

        return $dt !== false && $dt->format('Y-m-d\TH:i:s\Z') === $normalized;
    }

    private function isValidDateYmd(mixed $value): bool
    {
        if (!is_string($value) || preg_match('/^\d{4}-\d{2}-\d{2}$/', $value) !== 1) {
            return false;
        }

        $dt = DateTimeImmutable::createFromFormat('!Y-m-d', $value, new DateTimeZone('UTC'));

        return $dt !== false && $dt->format('Y-m-d') === $value;
    }
}
