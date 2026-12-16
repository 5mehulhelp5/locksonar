# LockSonar (`Kadvora_LockSonar`)

**LockSonar** (`kadvora/module-locksonar`) is a passive, strictly **Read-Only** security vigilance, isolated patch verification, third-party extension advisory, and **PCI-DSS 4.0** defensive posture monitoring platform for **Magento Open Source**, **Mage-OS**, and **Adobe Commerce** (`2.4.6–2.4.9+`, `PHP 8.1–8.5`).

Built for engineering teams, Magento agencies, and security-conscious merchants, LockSonar eliminates silent patch drift, detects actively exploited vulnerabilities (`CISA KEV` / `0-day`), evaluates real module reachability, and generates deployment-agnostic engineering briefs and printable executive compliance reports — with **zero storefront impact**.

---

## Core Capabilities

| Capability | Description |
| --- | --- |
| **Cryptographically Signed Threat Intelligence** | Consumes Ed25519-signed threat feeds (`ext-sodium`). Signature is verified over exact raw bytes **before** JSON decoding, paired with monotonic `sequence_number` anti-rollback enforcement and `STALE_FEED` freshness alerting. |
| **3-Layer Patch & Exposure Detection** | Combines O(1) exact-path `CodeFingerprintVerifier` (with anti-path-traversal validation), `vendor/bin/patch-status` inspection, and metadata fallback parsing (`composer.lock`, `applied.patches.list`, `m2-hotfixes/`). |
| **Third-Party Extension Vigilance** | Evaluates installed Composer packages against aggregated OSV, Packagist Security Advisory, CISA KEV, and curated Magento ecosystem intelligence. |
| **Reachability & Exposure Tracking** | Distinguishes `ACTIVE_EXPOSURE` from `MITIGATED_BY_DISABLED_MODULE`, tracks observed `exposure_days`, and surfaces post-patch hygiene / compromise verification checklists when an exploited vulnerability remained exposed. |
| **6 PCI-DSS 4.0 Defensive Posture Checks** | Audits deployment mode, admin access hardening, Checkout Strict CSP enforcement, `app/etc/env.php` file hygiene (permissions only — never values), anonymous REST API exposure, and privileged account / wildcard integration drift. |
| **Strict-CSP Adminhtml Dashboard** | Instant, passive Admin UI (`System > Security > LockSonar`) powered by AMD modules (`data-mage-init`) and native `<details>` disclosure — zero inline `<script>`, zero `onclick`, zero external runtime calls on page load. |
| **1-Click Engineering & Executive Exports** | Exports deployment-agnostic **Technical Briefs** (Markdown & JSON for Jira/GitLab/GitHub) and a self-contained, script-free **Printable Executive & PCI-DSS 4.0 HTML Report** (`Ctrl+P` / Save as PDF). |
| **Isolated Multi-Channel Alerting** | Progressive-disclosure configuration for Email (Magento transport, standalone HTTPS API, or encrypted SMTP DSN), Telegram Bot, HMAC-signed Webhooks, Cloud Relay, and non-spamming Admin Inbox critical notices. |

---

## Non-Negotiable Principles (Scope OUT)

LockSonar is intentionally designed as a **passive security observer**, not a deployment or patching engine:

1. **Strictly Read-Only:** Never modifies application source files, configuration files, or database schemas outside Magento `FlagManager` state and `var/log/locksonar.log`.
2. **Deployment-Agnostic Output:** LockSonar dashboards, alerts, Technical Briefs, and Executive Reports **never** prescribe or emit shell/deployment commands. Remediation is always executed by your engineering team through your standard VCS, CI/CD, and change-management workflow.
3. **Zero Frontend Impact:** Zero code, layout XML, routes, plugins, or observers in `frontend`, `graphql`, `webapi_rest`, or `webapi_soap`.
4. **Zero Secret Exposure:** Never reads, stores, logs, or exports values from `app/etc/env.php`. All LockSonar credentials in System Configuration use `Magento\Config\Model\Config\Backend\Encrypted`.

---

## Repository Layout

```text
LockSonar/
├── magento-module/          # Kadvora_LockSonar Magento 2 module (kadvora/module-locksonar)
│   ├── Api/                 # Service contracts and immutable ScanSnapshot/Finding/Posture DTOs
│   ├── Block/               # Adminhtml System Config UI controls (Strict-CSP Test Alert button)
│   ├── Console/             # CLI commands: locksonar:scan, locksonar:status
│   ├── Controller/          # Adminhtml controllers (Dashboard, Scan AJAX, Test Alert, Brief, Executive)
│   ├── Cron/                # Scheduled passive scan job
│   ├── Model/               # Feed verifier, 3-layer detectors, 6 posture checks, reports, alerts
│   ├── ViewModel/           # Passive Adminhtml Dashboard ViewModel
│   ├── etc/                 # ACL, CSP whitelist, DI, Crontab, Adminhtml menu/routes/system config
│   ├── view/adminhtml/      # Strict-CSP templates, CSS, and AMD JavaScript modules
│   └── Test/Unit/           # PHPUnit unit test suite
├── threat-feed/             # Multi-source threat intelligence collector, validator & Ed25519 signer
│   ├── bin/                 # collect-feed.php, sign-feed.php, verify-feed.php, generate-keys.php
│   ├── curated/             # Ring 1 curated Magento advisories, branches, and third-party records
│   ├── dist/                # Signed feed artifacts (feed-v1.json, feed-v1.json.sig, feed-v1.pub)
│   ├── schema/              # JSON Schema Draft 2020-12 (feed-schema.json)
│   └── src/                 # Collectors (OSV, Packagist, CISA KEV), Merger, RegressionGuard, Ed25519
├── docker/                  # PHP 8.4-FPM + Nginx local development containers
├── scripts/                 # Local Docker orchestration & Magento 2.4.9 bootstrap helpers
└── .github/workflows/       # CI test matrix (PHP 8.1 / 8.4) & scheduled signed feed pipeline
```

---

## Local Development Quickstart (Docker + Magento 2.4.9)

### 1. Start the Local Stack
```bash
cp .env.example .env
./scripts/start.sh
```

Local services exposed on `127.0.0.1`:
- **Magento Storefront & Admin:** `http://127.0.0.1:8088`
- **Local Signed Feed Server:** `http://127.0.0.1:8089/feed-v1.json` (and `.sig`)
- **Mailpit Email Catcher:** `http://127.0.0.1:8025`

### 2. Provision Clean Magento Open Source 2.4.9 with LockSonar
```bash
./scripts/install-magento.sh
./scripts/verify-magento.sh
```

### 3. Run Passive CLI Scans & Inspect Status
```bash
# Execute a passive read-only scan and persist the snapshot
docker compose exec -T php php /var/www/html/bin/magento locksonar:scan

# Inspect the last persisted snapshot without triggering a new scan (table or JSON)
docker compose exec -T php php /var/www/html/bin/magento locksonar:status
docker compose exec -T php php /var/www/html/bin/magento locksonar:status --format=json
```

### 4. Access the Adminhtml Dashboard & Settings
- **Dashboard:** `System > Security > LockSonar`
- **Settings:** `Stores > Configuration > Security > LockSonar Security Monitor`

---

## Automated Tests & Static Analysis

```bash
# Threat-Feed collector, JSON Schema, anti-regression guard & Ed25519 tests
docker compose exec -T php composer --working-dir=/var/www/locksonar/threat-feed test
docker compose exec -T php composer --working-dir=/var/www/locksonar/threat-feed phpstan

# Magento module unit tests & PHPStan level 6 analysis
docker compose exec -T php composer --working-dir=/var/www/locksonar/magento-module test
docker compose exec -T php composer --working-dir=/var/www/locksonar/magento-module phpstan

# Cryptographically verify distributed feed artifact
docker compose exec -T php php /var/www/locksonar/threat-feed/bin/verify-feed.php \
  --feed=/var/www/locksonar/threat-feed/dist/feed-v1.json \
  --sig=/var/www/locksonar/threat-feed/dist/feed-v1.json.sig \
  --public=/var/www/locksonar/threat-feed/dist/feed-v1.pub
```

---

## Community vs. Pro Feed Model

- **Community (`mode = community`):** Uses the publicly hosted, Ed25519-signed `locksonar-community-v1` threat feed covering core Adobe Security Bulletins (`APSB`), isolated patch chains, CISA KEV enrichment, and Packagist/OSV third-party advisories.
- **Pro (`mode = pro`):** Authenticates against a private rapid-response threat intelligence endpoint using an encrypted Bearer token (`locksonar/feed/bearer_token`) for accelerated 0-day signatures, extended commercial extension coverage, and agency fleet feeds.

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Cryptographic pipeline, 3-layer detection engine, PCI-DSS 4.0 posture auditors, and Strict-CSP UI architecture.
- [SECURITY.md](SECURITY.md) — Responsible disclosure policy, cryptographic verification guarantees, privacy invariants, and Scope OUT boundaries.

---

## License

MIT License. See package metadata in `magento-module/composer.json` and `threat-feed/composer.json`.
