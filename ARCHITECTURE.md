# LockSonar — System Architecture

This document describes the architectural design, cryptographic trust model, detection layers, defensive posture checks, and Strict-CSP Adminhtml design of **LockSonar** (`Kadvora_LockSonar`).

---

## 1. High-Level Topology

LockSonar is organized into two decoupled subsystems inside one monorepo:

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                     Subsystem A: threat-feed (CI)                       │
│                                                                         │
│  Ring 1: curated/*.json  ──┐                                            │
│  Ring 2: OSV + Packagist ──┼──► FeedMerger ──► JSON Schema 2020-12      │
│  Ring 2: CISA KEV        ──┘       │                 │                  │
│                                    ▼                 ▼                  │
│                            RegressionGuard ──► Ed25519Signer (CI Secret)│
│                                                      │                  │
│                                                      ▼                  │
│                            dist/feed-v1.json + dist/feed-v1.json.sig    │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │ HTTPS (or Pro Bearer Token)
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│             Subsystem B: magento-module (Kadvora_LockSonar)             │
│                                                                         │
│  Cron / CLI / Admin POST ──► ScanOrchestrator (Strict Read-Only)        │
│    ├── FeedClient ──► Ed25519 SignatureVerifier (BEFORE json_decode)    │
│    │               ──► Monotonic sequence_number Anti-Rollback          │
│    ├── EnvironmentFingerprinter (Magento OS / Mage-OS / Adobe Commerce) │
│    ├── 3-Layer Patch Detector:                                          │
│    │     1) CodeFingerprintVerifier (exact path O(1), anti-traversal)   │
│    │     2) PatchStatusRunner (vendor/bin/patch-status)                 │
│    │     3) FallbackParser (composer.lock, applied.patches, hotfixes)   │
│    ├── ThirdPartyScanner + SemverMatcher                                │
│    ├── ReachabilityEvaluator + ExposureWindowTracker                    │
│    ├── PostureAuditorPool (6 PCI-DSS 4.0 Checks)                        │
│    └── StateStorage (Magento FlagManager) ──► Reports & Multi-Alerts    │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Cryptographic Feed Trust & Anti-Rollback Flow

Threat intelligence feeds are treated as **untrusted network input** until every cryptographic invariant passes:

1. **Detached Signature Acquisition:** `FeedClient` fetches the raw bytes of `feed-v1.json` and the detached signature `feed-v1.json.sig`.
2. **Pre-Parse Verification:** `SignatureVerifier` invokes `sodium_crypto_sign_verify_detached()` against the **exact unmodified raw response bytes** using the pinned 64-hex Ed25519 public key (`locksonar/feed/public_key_hex`). If verification fails, the payload is discarded immediately **before** calling `json_decode()`.
3. **Anti-Rollback Guard:** After decoding, `FeedClient` compares `sequence_number` against the highest previously accepted sequence number stored in Magento `FlagManager` (`locksonar_last_sequence`). Any feed with a lower `sequence_number` is rejected as a replay/rollback attack (explicit CLI override `--allow-feed-reset` is required only when intentionally switching feed providers).
4. **Freshness Monitoring (`STALE_FEED`):** `generated_at` is evaluated against `locksonar/feed/stale_threshold_hours` (default `72h`). Stale feeds elevate the dashboard indicator and overall status to `MAINTENANCE_NEEDED` so silent feed outages cannot mask emerging threats.
5. **Upstream Anti-Regression Guard (`threat-feed`):** Before signing any newly generated feed in CI, `RegressionGuard` verifies that `sequence_number` strictly increased, core advisories did not unexpectedly drop, and required curated bulletins remain intact.

---

## 3. Three-Layer Passive Detection Engine

LockSonar avoids brittle single-source version checks by layering three independent read-only detectors in `ScanOrchestrator`:

### Layer 1 — Exact-Path Code Fingerprinting (`CodeFingerprintVerifier`)
- Highest fidelity, **O(1)** complexity — zero recursive directory scans.
- Evaluates only explicit relative file paths declared in `file_fingerprints` (`contains_string`, `not_contains_string`, `sha256`).
- Enforces strict path containment: rejects absolute paths, backslashes, `..` traversal segments, and symlinks resolving outside Magento's project root.
- When a code fingerprint contradicts metadata claims, the finding records `detection_source = code-fingerprint`, exposing unapplied or reverted patches.

### Layer 2 — Vendor Patch Tooling (`PatchStatusRunner`)
- The only executable adapter is `vendor/bin/patch-status` with JSON output. QPT presence alone does not establish a successful query. A failed adapter or QPT without the adapter makes coverage partial. See the [tooling matrix](magento-module/COMPATIBILITY.md#patch-tooling).

### Layer 3 — Metadata Fallback (`FallbackParser`)
- An entry in `composer.json` or a filename under `m2-hotfixes/` only records intent (`patch-declared`). An applied record in `composer.lock` or the last entry in `app/etc/applied.patches.list` can confirm application when no contradictory record exists.
- Without a conclusive fingerprint, an explicit missing or reverted record keeps the finding visible. The source is `patch-conflict` when a declaration or positive record also exists, otherwise `patch-missing`.

### Assessment coverage and refresh failures

The CLI snapshot, Admin scan response and technical JSON brief expose the same three fields.

| Field | Meaning |
|---|---|
| `coverage` | `status` is `complete` or `partial` on a new scan. `issues` lists the reasons for partial coverage. |
| `coverage.evidence` | Matched core rules, rules with conclusive file checks and third-party catalog records. Null for older results. |
| `failed_attempt_at` | UTC time of the latest unsuccessful feed request. Null after a successful refresh. |
| `retained_status` | Original status of the retained assessment. Null when there is no retained assessment. |

A complete scan requires a readable production package inventory, a known distribution, at least one core rule matching the branch and base version, a verified current feed and all six baseline posture measurements. Completeness applies to the rules available in that feed. It gives no assurance that every upstream source was available. A measured `WARN` requires review. A failed measurement also sets `metadata.measured` to false. Both prevent `PROTECTED`. Critical findings retain priority even with partial coverage. Stored snapshots predating coverage tracking are read as partial until a new scan.

On a failed refresh, the existing snapshot flag stores one assessment and the latest failure together. With a previous assessment, `scanned_at`, feed metadata, posture and findings describe that assessment. Its previous `PROTECTED` status becomes `MAINTENANCE_NEEDED` for display. Without a previous assessment, `scanned_at` records the failed attempt and both result lists are empty. Consumers should check `failed_attempt_at` before using the feed freshness or signature fields. The scheduler uses the attempt time for cadence. Exposure windows and notification state stay untouched until recovery.

### Product and version evidence

Magento product branches use numeric release metadata and Magento patch suffixes. Mage-OS product metadata is retained separately and cannot supply an upstream branch without a verified mapping. Extension constraints use Composer Semver. Invalid constraints and unorderable versions on installed packages make the result partial. The [producer contract](threat-feed/README.md) defines mandatory sources and score provenance. Unattributed or estimated numeric scores are suppressed at the output boundary.

### OSV version intervals

The importer joins disjoint version intervals with `||`. An introduction at zero has no lower bound, a fix is exclusive, and `last_affected` is inclusive. Open or inclusive intervals prevent a fix from a different interval serving as a global fallback. When a single OSV identifier affects multiple packages, the merger disambiguates colliding IDs by package name.

### Reachability & Exposure Window Enrichment
- **`ReachabilityEvaluator`:** Checks `app/etc/config.php` module status so vulnerabilities confined to disabled modules are accurately downgraded to `MITIGATED_BY_DISABLED_MODULE` rather than noisy false alarms.
- `ExposureWindowTracker` projects the findings and unresolved observations from the last committed snapshot. `locksonar_last_snapshot` stores both in a single write. Current findings carry the first local observation. The private `_unobserved` map holds an ID, domain, first local timestamp if known and last observation time for findings that could not be reassessed. Public exports omit this map.
- `AssessmentComparison` collects rule identity and conclusive outcomes in memory during the existing evaluation. The private `_context` stores digests of the scope and rules for current findings, plus uncertain domains. A successful assessment replaces the previous comparison in the same flag. `_comparison` stores only the earlier timestamp and paired IDs, domains, statuses, sources and change labels. A failed attempt keeps that state without publishing a fresh comparison.
- `ComparisonWindow` validates the summary and enforces a 128 KiB limit and 30-day expiry. `HistoryPurger` shares the scan lock with the manual clear command and handles hourly cleanup. See [retention and export behavior](magento-module/COMPATIBILITY.md#comparing-two-assessments).
- Inventory loss or stale feed data makes absence inconclusive in both domains. Core rule coverage, patch adapter errors and indeterminate package versions affect their respective domains. An unrelated posture measurement cannot keep a resolved package open. A returning finding with a known first observation and an intervening gap has `exposure_days: null`. See the [data guide](magento-module/COMPATIBILITY.md#saved-state-and-scan-consistency) for upgrade behavior.

---

## 4. Defensive Posture Auditor (`PostureAuditorPool` — PCI-DSS 4.0)

Six isolated, read-only posture checks evaluate environment hardening against PCI-DSS 4.0 controls:

| Check ID | Control | PCI-DSS 4.0 Mapping | Inspection Method |
| --- | --- | --- | --- |
| `deploy_mode` | Application Deployment Mode | Req 2.2.7 | Reads Magento application state (`production` vs `developer`/`default`). |
| `admin_access_hardening` | Admin Access & 2FA Hardening | Req 8.4.2 | Checks custom Admin URI and Two-Factor Authentication status. |
| `checkout_strict_csp` | Checkout Strict CSP Enforcement | Req 6.4.3 / 11.6.1 | Checks checkout CSP enforcement vs report-only mode. |
| `env_file_hygiene` | `app/etc/env.php` File Permissions | Req 3.5.1 / 7.2 | Inspects POSIX file permissions via `stat`/`fileperms` only — **never reads file contents**. |
| `anonymous_rest_api` | Anonymous REST Catalog Access | Req 7.2.1 | Inspects Magento WebAPI anonymous access configuration flags. |
| `privileged_accounts_metadata` | Admin & Wildcard Integration Drift | Req 7.2.4 / 8.2 | Tracks aggregate counts of active admin users and wildcard-permission integrations against a stored baseline (no PII or tokens stored). |

---

## 5. Strict-CSP Adminhtml UI & Reporting Architecture

### Instant Passive Admin Rendering
- `Controller\Adminhtml\Dashboard\Index` and `ViewModel\DashboardViewModel` **never** trigger outbound HTTP calls or filesystem scans on `GET`. They read only the last persisted `ScanSnapshot` from `StateStorageInterface`.
- Manual scanning is isolated behind `POST locksonar/scan/run` protected by ACL (`Kadvora_LockSonar::scan`) and `FormKeyValidator`.

### Zero Inline Scripts & Zero Storefront Footprint
- All Adminhtml assets reside exclusively under `view/adminhtml/` and `etc/adminhtml/`.
- Zero files exist under `view/frontend/`, `etc/frontend/`, `etc/webapi_rest/`, `etc/webapi_soap/`, or `etc/graphql/`.
- Interactive controls (`Run Scan Now`, `Copy Technical Brief`, and System Configuration `Send Test Alert` buttons) use pure RequireJS AMD modules (`Kadvora_LockSonar/js/dashboard`, `Kadvora_LockSonar/js/test-alert`) wired via HTML-escaped `data-mage-init` attributes.
- Row-level mitigation details use native HTML `<details>` / `<summary>` elements without inline JS handlers.

### Dual Report Architecture
- **`TechnicalBriefGenerator`:** Produces deployment-agnostic Markdown and JSON briefs ordered chronologically by patch chain sequence (`sequence_order`), including layered mitigations, ineffective workarounds to avoid, prerequisites, exposure windows, and official vendor URLs.
- **`ExecutiveReportGenerator`:** Produces a clean, printable (`@media print`) HTML5 report served with strict headers (`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:;`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`), redacting internal server paths and containing zero `<script>` tags.

---

## 6. Alerting & Anti-Spam Design

- All outbound alert credentials (Pro Bearer token, standalone email API keys, SMTP DSN, Telegram Bot token, Webhook HMAC secret, Cloud Relay API key) are stored via `Magento\Config\Model\Config\Backend\Encrypted`.
- The orchestrator holds one nonblocking Magento lock from before the first state read through notification dispatch. A competing scan returns a conflict. The lock is released in a finally block.
- No Admin Inbox records are created. The `locksonar_alert_state` flag stores a bounded event map with attempts and acknowledgments by channel. The [data guide](magento-module/COMPATIBILITY.md#data-and-delivery) describes timing, event replacement and executive webhook schema 2.0.
- Every channel in `Stores > Configuration > Security > LockSonar Security Monitor` exposes a progressive-disclosure UI (`<depends>`) and an inline AJAX **Test Alert** verifier (`POST locksonar/alert/test`).
