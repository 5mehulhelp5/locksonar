<div align="center">

<img src="docs/assets/locksonar-icon.svg" alt="LockSonar Icon" width="76" height="76" />

# LockSonar

**Review Magento patch evidence, catalog matches and configuration checks.**

Passive monitoring for Magento Open Source. Adobe Commerce and Mage-OS integration remains unverified.

[![Live Interactive Demo](https://img.shields.io/badge/Live%20Demo-Interactive%20Sandbox-0284C7?logo=githubpages&logoColor=white)](https://kadvora.github.io/locksonar/)
[![Packagist Version](https://img.shields.io/packagist/v/kadvora/module-locksonar?label=Packagist&color=0F766E)](https://packagist.org/packages/kadvora/module-locksonar)
[![CI](https://github.com/kadvora/locksonar/actions/workflows/ci-tests.yml/badge.svg)](https://github.com/kadvora/locksonar/actions/workflows/ci-tests.yml)
[![Strictly Read-Only](https://img.shields.io/badge/Mode-Strictly%20Read--Only-0F766E)](#safety-guarantees)
[![License: MIT](https://img.shields.io/badge/License-MIT-1E293B)](LICENSE)

[**Launch Live Interactive Demo →**](https://kadvora.github.io/locksonar/)

</div>

![LockSonar Adminhtml Security Dashboard](docs/assets/dashboard.png)

---

## Why LockSonar?

LockSonar compares local package metadata and patch evidence with a signed catalog. The dashboard identifies gaps in coverage and keeps the previous assessment visible when a refresh fails.

**Verified reference environment** — Magento Open Source 2.4.9 with PHP 8.4.28. Read the [compatibility matrix, coverage limits and data guide](magento-module/COMPATIBILITY.md) before enabling alerts.

[Operator guide](magento-module/OPERATIONS.md) · [Release notes](magento-module/CHANGELOG.md)

## What It Does

| Area | What you get |
| --- | --- |
| **Signed catalog** | Verifies the downloaded edition before use. The producer combines curated entries with CISA KEV, OSV and Packagist data. |
| **Patch evidence** | Distinguishes declared patches, applied records and file evidence. Detecting a tool alone cannot confirm patch status. |
| **Third-party extensions** | Compares installed versions with entries in a finite watchlist and curated catalog. Private or unlisted packages can lack coverage. |
| **PCI-DSS 4.0 Health Checks** | Audits 6 critical store settings: production mode, Admin 2FA, Checkout CSP, `env.php` file permissions, anonymous API access, and admin account changes. |
| **Optional alerts and reports** | Email, Telegram, webhook and Cloud Relay support per-channel receipts. Technical briefs and printable executive reports are available in Admin. |

**Catalog snapshot** — Signed edition `2026121608` (16 December 2026) contains 191 third-party records for 23 package names. The watchlist has 30 names. None of the 25 core rules in that edition includes a direct file fingerprint. The dashboard reports production inventory availability, matching rules and conclusive file checks separately for the loaded edition.

## Safety Guarantees

- **Read-only assessment** — Scan state is stored in Magento flags and operational events in the LockSonar log. The module leaves code, store configuration, schema and Admin Inbox unchanged.
- **Zero Storefront Impact:** Runs exclusively in Magento Admin and CLI—never loads on customer pages, checkout, or public APIs.
- **Safe by Default:** All scheduled scans and alert channels start disabled until you explicitly opt in.
- **Zero Secret Exposure:** Never reads or logs `app/etc/env.php` values; all credentials are stored encrypted by Magento.

## Executive Reports & Multi-Channel Alerts

Export ready-to-paste **Technical Briefs** (Markdown / JSON) for your dev team, or open a print-ready **Executive & PCI-DSS 4.0 Report** for clients and auditors directly from `System > Security > LockSonar`.

<details>
<summary>Preview Printable Executive & PCI-DSS 4.0 Report</summary>
<br />

![LockSonar Printable Executive & PCI-DSS 4.0 Report](docs/assets/executive-report.png)

</details>

## Quick Start (Local Sandbox)

Spin up a local Magento Open Source 2.4.9 test environment with the signed threat feed and Mailpit inbox (`127.0.0.1:8088`, feed `:8089`, Mailpit `:8025`):

```bash
cp .env.example .env && ./scripts/start.sh
./scripts/install-magento.sh
docker compose exec -T php php /var/www/html/bin/magento locksonar:scan
docker compose exec -T php php /var/www/html/bin/magento locksonar:status --format=json
```

### Isolated integration check

After preparing the sandbox sources and the local PHP image, run `./scripts/smoke-magento.sh`. The script starts temporary MariaDB and OpenSearch containers on an internal network. It links the package twice, installs Magento on a fresh database, compiles DI and checks a concurrent CLI conflict, the initial status and the Admin block. It uses no existing database or Admin session. The manual CI job prepares the source tree separately.

## Project Structure & Tests

- `magento-module/` — `Kadvora_LockSonar` Magento 2 module ([`kadvora/module-locksonar`](https://github.com/kadvora/module-locksonar) read-only Composer mirror).
- `threat-feed/` — Multi-source advisory collector, schema validator, and Ed25519 signer.
- `demo/` — Zero-backend interactive browser demo deployed to [GitHub Pages](https://kadvora.github.io/locksonar/).
- `docker/` & `scripts/` — Local PHP 8.4, Nginx, MariaDB, OpenSearch, Valkey, and Mailpit stack.
- `.github/workflows/` — Automated PHP 8.1 / 8.4 CI matrix, scheduled signed feed pipeline, GitHub Pages demo deployment, and Composer mirror subtree split.

```bash
docker compose exec -T php composer --working-dir=/var/www/locksonar/magento-module test
docker compose exec -T php composer --working-dir=/var/www/locksonar/threat-feed test
```

For deep cryptographic and architectural details, see [ARCHITECTURE.md](ARCHITECTURE.md).

---

<div align="center">
  Built by <strong>Kadvora</strong> · <a href="SECURITY.md">Security Policy</a> · <a href="ARCHITECTURE.md">Architecture</a> · <a href="docs/BRAND.md">Brand Assets</a> · <a href="LICENSE">MIT License</a>
</div>
