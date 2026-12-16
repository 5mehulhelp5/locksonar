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
- Evaluates only explicit relative file paths declared in `file_fingerprints` (`contains_string`, `not_contains_string`, `sha256`, `regex`).
- Enforces strict path containment: rejects absolute paths, backslashes, `..` traversal segments, and symlinks resolving outside Magento's project root.
- When a code fingerprint contradicts metadata claims, the finding records `detection_source = code-fingerprint`, exposing unapplied or reverted patches.

### Layer 2 — Vendor Patch Tooling (`PatchStatusRunner`)
- Passively executes read-only patch status inspection when `vendor/bin/patch-status` (`magento/quality-patches` / `magento/ece-tools`) is present.

### Layer 3 — Metadata Fallback (`FallbackParser`)
- Parses `composer.lock`, `app/etc/applied.patches.list`, `m2-hotfixes/`, and `composer.json` patch declarations to recognize isolated patches applied via `cweagans/composer-patches` or Cloud hotfix workflows.

### Reachability & Exposure Window Enrichment
- **`ReachabilityEvaluator`:** Checks `app/etc/config.php` module status so vulnerabilities confined to disabled modules are accurately downgraded to `MITIGATED_BY_DISABLED_MODULE` rather than noisy false alarms.
- **`ExposureWindowTracker`:** Persists the UTC first-seen timestamp of each active exposure in `FlagManager` (`locksonar_exposure_windows`), computes `exposure_days`, and activates `post_patch_hygiene` compromise-verification checklists when high-risk or actively exploited advisories have been exposed.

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
- `AdminInboxNotifier` creates a single consolidated Magento Admin Notification Inbox entry **only** when newly discovered `CRITICAL` + `ACTIVE_EXPOSURE` findings appear compared to the prior snapshot, avoiding alert fatigue on repeated cron runs.
- Every channel in `Stores > Configuration > Security > LockSonar Security Monitor` exposes a progressive-disclosure UI (`<depends>`) and an inline AJAX **Test Alert** verifier (`POST locksonar/alert/test`).
