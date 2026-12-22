<div align="center">

<img src="docs/assets/locksonar-icon.svg" alt="LockSonar Icon" width="76" height="76" />

# LockSonar

**Review Magento patch evidence, catalog matches and configuration checks.**

Passive monitoring for Magento Open Source. Explore the demo with synthetic data or run your first scan in staging.

[![Live Interactive Demo](https://img.shields.io/badge/Live%20Demo-Interactive%20Sandbox-0284C7?logo=githubpages&logoColor=white)](https://kadvora.github.io/locksonar/)
[![Packagist Version](https://img.shields.io/packagist/v/kadvora/module-locksonar?label=Packagist&color=0F766E)](https://packagist.org/packages/kadvora/module-locksonar)
[![CI](https://github.com/kadvora/locksonar/actions/workflows/ci-tests.yml/badge.svg)](https://github.com/kadvora/locksonar/actions/workflows/ci-tests.yml)
[![Strictly Read-Only](https://img.shields.io/badge/Mode-Strictly%20Read--Only-0F766E)](#safety-guarantees)
[![License: MIT](https://img.shields.io/badge/License-MIT-1E293B)](LICENSE)

[**Launch Live Interactive Demo →**](https://kadvora.github.io/locksonar/)

</div>

## Get LockSonar v2.0.0

Install [`kadvora/module-locksonar:2.0.0`](https://packagist.org/packages/kadvora/module-locksonar) with Composer. Start on a staging copy with alerts disabled. The reference environments are Magento Open Source 2.4.8 and 2.4.9 with PHP 8.4. Check your exact patch level, extensions and configuration before a production rollout.

[Install and run your first scan](magento-module/OPERATIONS.md#first-scan) · [Changes since v1.0.1](magento-module/CHANGELOG.md) · [Tested environments](magento-module/COMPATIBILITY.md)

Upgrading from 1.x? Executive webhooks and executive Cloud Relay messages now use a smaller schema 2.0 payload. Check your receiver before enabling delivery.

![LockSonar Adminhtml Security Dashboard](docs/assets/dashboard.png)

---

## Why LockSonar?

LockSonar compares local package metadata and patch evidence with a signed catalog. The dashboard identifies gaps in coverage and keeps the previous assessment visible when a refresh fails.

## What It Does

| Area | What you get |
| --- | --- |
| **Signed catalog** | Verifies the downloaded edition before use. The producer combines curated entries with CISA KEV, OSV and Packagist data. |
| **Patch evidence** | Distinguishes declared patches, applied records and file evidence. Detecting a tool alone cannot confirm patch status. |
| **Third-party extensions** | Compares installed versions with entries in a finite watchlist and curated catalog. Private or unlisted packages can lack coverage. |
| **Configuration checks** | Reviews six signals related to PCI DSS 4.0 including production mode, Admin 2FA, Checkout CSP, `env.php` file permissions, anonymous API access, and admin account changes. This cannot establish compliance. |
| **Optional alerts and reports** | Email, Telegram, webhook and Cloud Relay support per-channel receipts. Technical briefs and printable executive reports are available in Admin. |

**How to read a result.** Check the last successful assessment and coverage first. File checks apply only where the signed catalog supplies a matching rule and the local evidence is conclusive. Even a `PROTECTED` result is limited to the checks performed.

## Safety Guarantees

- **Read-only assessment** — Scan state is stored in Magento flags and operational events in the LockSonar log. The module leaves code, store configuration, schema and Admin Inbox unchanged.
- **Storefront** — Assessments run through Admin, CLI or cron. The module adds no storefront routes or checkout scripts.
- **Defaults** — Scheduled scans and alert channels start disabled.
- **Secrets** — The permissions check reads file metadata. It leaves the contents of `app/etc/env.php` private.

## Executive Reports & Multi-Channel Alerts

Export ready-to-paste **Technical Briefs** (Markdown / JSON) for your dev team, or open a print-ready **Executive & PCI-DSS 4.0 Report** for clients and auditors directly from `System > Security > LockSonar`.

<details>
<summary>Preview Printable Executive & PCI-DSS 4.0 Report</summary>
<br />

![LockSonar Printable Executive & PCI-DSS 4.0 Report](docs/assets/executive-report.png)

</details>

## Contributor sandbox

For a package installation, follow the [installation guide](magento-module/OPERATIONS.md#first-scan). The Docker sandbox runs the **checked-out source**. Use a fresh clone, Docker Compose and an empty `magento-env/src`. Keep the stack private. The installer uses development credentials, attempts to disable Admin 2FA, enables account sharing and uses HTTP for a local copy of the signed catalog. It changes existing sandbox settings on rerun.

```bash
./scripts/install-magento.sh
docker compose exec -T php php /var/www/html/bin/magento locksonar:scan
docker compose exec -T php php /var/www/html/bin/magento locksonar:status --format=json
```

The default local ports are 8088 for Magento, 8089 for the catalog and 8025 for Mailpit. A checkout can contain a stale edition. Review the feed status before interpreting results.

### Isolated integration check

After preparing the sandbox sources and the local PHP image, run `./scripts/smoke-magento.sh`. The script starts temporary MariaDB and OpenSearch containers on an internal network. It links the package twice, installs Magento on a fresh database, compiles DI and checks a concurrent CLI conflict, the initial status and the Admin block. It uses no existing database or Admin session. The CI integration job prepares the source tree separately.

## Project Structure & Tests

- `magento-module/` — `Kadvora_LockSonar` Magento 2 module ([`kadvora/module-locksonar`](https://github.com/kadvora/module-locksonar) read-only Composer mirror).
- `threat-feed/` — Multi-source advisory collector, schema validator, and Ed25519 signer.
- `demo/` — Zero-backend interactive browser demo deployed to [GitHub Pages](https://kadvora.github.io/locksonar/).
- `docker/` & `scripts/` — Local PHP 8.4, Nginx, MariaDB, OpenSearch, Valkey, and Mailpit stack.
- `.github/workflows/` — Automated PHP 8.1–8.5 CI matrix, scheduled signed feed pipeline, GitHub Pages demo deployment, and Composer mirror subtree split.

```bash
docker compose exec -T php composer --working-dir=/var/www/locksonar/magento-module test
docker compose exec -T php composer --working-dir=/var/www/locksonar/threat-feed test
```

For deep cryptographic and architectural details, see [ARCHITECTURE.md](ARCHITECTURE.md).

---

<div align="center">
  Built by <strong>Kadvora</strong> · <a href="SECURITY.md">Security Policy</a> · <a href="ARCHITECTURE.md">Architecture</a> · <a href="docs/BRAND.md">Brand Assets</a> · <a href="LICENSE">MIT License</a>
</div>
