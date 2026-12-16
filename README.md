<div align="center">

# LockSonar

**Passive, read-only vulnerability vigilance, isolated patch verification, and PCI-DSS 4.0 posture monitoring for Magento 2, Mage-OS, and Adobe Commerce.**

[![CI](https://github.com/kadvora/locksonar/actions/workflows/ci-tests.yml/badge.svg)](https://github.com/kadvora/locksonar/actions/workflows/ci-tests.yml)
[![PHP 8.1–8.5](https://img.shields.io/badge/PHP-8.1%E2%80%938.5-777BB4?logo=php&logoColor=white)](magento-module/composer.json)
[![Magento 2.4.6–2.4.9+](https://img.shields.io/badge/Magento%20%2F%20Mage--OS-2.4.6%E2%80%932.4.9%2B-EE672F)](magento-module/composer.json)
[![Strictly Read-Only](https://img.shields.io/badge/Mode-Strictly%20Read--Only-0F766E)](#design-guarantees)
[![License: MIT](https://img.shields.io/badge/License-MIT-1E293B)](LICENSE)

</div>

![LockSonar Adminhtml Security Dashboard](docs/assets/dashboard.png)

---

## What It Does

| Capability | How It Works |
| --- | --- |
| **Signed Threat Feed** | Verifies Ed25519 signatures (`ext-sodium`) over raw feed bytes before JSON decoding, with monotonic anti-rollback sequence checks and staleness alerts. |
| **3-Layer Detection** | Combines O(1) exact-path code fingerprinting (anti-path-traversal), `vendor/bin/patch-status`, and lockfile/patch metadata inspection. |
| **Third-Party Vigilance** | Correlates installed Composer packages against OSV, Packagist Security Advisories, CISA KEV, and curated Magento intelligence with reachability filtering. |
| **PCI-DSS 4.0 Posture** | Audits deployment mode, admin hardening, Checkout Strict CSP, `app/etc/env.php` permissions (never values), anonymous REST exposure, and privileged accounts. |
| **Multi-Channel Alerts** | Delivers deduplicated alerts via Email (Magento, HTTPS API, or encrypted SMTP), Telegram, HMAC-signed Webhooks, Cloud Relay, and Admin Inbox notices. |

## Design Guarantees

- **Strictly Read-Only:** Never modifies application files, config, or schemas—persists state only in Magento `FlagManager` and `var/log/locksonar.log`.
- **Deployment-Agnostic:** Dashboards, briefs, and reports never emit shell or patching commands; remediation always stays in your VCS and CI/CD workflow.
- **Zero Storefront Impact:** Zero code, layout XML, routes, plugins, or observers in `frontend`, `graphql`, `webapi_rest`, or `webapi_soap`.
- **Zero Secret Exposure:** Never reads or logs `app/etc/env.php` values; all LockSonar credentials use Magento's encrypted backend model.

## Executive Reporting & Alerts

Export deployment-agnostic **Technical Briefs** (Markdown / JSON for Jira, GitHub, or GitLab) or open a script-free, print-ready **Executive & PCI-DSS 4.0 Report** directly from `System > Security > LockSonar`.

<details>
<summary>Preview Printable Executive & PCI-DSS 4.0 Report</summary>
<br />

![LockSonar Printable Executive & PCI-DSS 4.0 Report](docs/assets/executive-report.png)

</details>

## Quick Start (Local Dev)

Run a local Magento Open Source 2.4.9 sandbox with the signed threat feed server (`127.0.0.1:8088`, feed `:8089`, Mailpit `:8025`):

```bash
cp .env.example .env && ./scripts/start.sh
./scripts/install-magento.sh
docker compose exec -T php php /var/www/html/bin/magento locksonar:scan
docker compose exec -T php php /var/www/html/bin/magento locksonar:status --format=json
```

## Architecture & Verification

- `magento-module/` — `Kadvora_LockSonar` module (`Api`, `Model`, `Console`, `Controller`, `ViewModel`, Strict-CSP `view/adminhtml/`, PHPUnit).
- `threat-feed/` — Multi-source collector (OSV, Packagist, CISA KEV, `curated/`), JSON Schema Draft 2020-12 validator, regression guard, and Ed25519 signer.
- `docker/` — Local PHP 8.4-FPM, Nginx, MariaDB, OpenSearch, Valkey, and Mailpit development stack.
- `.github/workflows/` — PHP 8.1 / 8.4 CI test matrix and scheduled signed threat feed publication.

```bash
docker compose exec -T php composer --working-dir=/var/www/locksonar/magento-module test
docker compose exec -T php composer --working-dir=/var/www/locksonar/magento-module phpstan
docker compose exec -T php composer --working-dir=/var/www/locksonar/threat-feed test
docker compose exec -T php composer --working-dir=/var/www/locksonar/threat-feed phpstan
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for deep technical details.

---

<div align="center">
  <a href="SECURITY.md">Security Policy</a> · <a href="ARCHITECTURE.md">Architecture</a> · <a href="LICENSE">MIT License</a>
</div>
