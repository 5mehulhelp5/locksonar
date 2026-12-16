# LockSonar — AGENTS.md

## Purpose & Stack
**LockSonar** (`Kadvora_LockSonar` / `kadvora/module-locksonar`) is a passive, strictly **Read-Only** vulnerability, isolated patch, third-party extension, and defensive posture (**PCI-DSS 4.0**) monitoring platform for Magento Open Source, Mage-OS, and Adobe Commerce (`2.4.6–2.4.9+`, `PHP 8.1–8.5`).

- `magento-module/`: Magento module (`Kadvora_LockSonar`, package `kadvora/module-locksonar`), mounted via a Composer `path` repository inside the local sandbox instance.
- `threat-feed/`: Multi-source threat intelligence collector (OSV, Packagist, CISA KEV + `curated/`), JSON Schema Draft 2020-12 validator, anti-regression guard, and Ed25519 signer (`ext-sodium`).
- `magento-env/src/`: Local Magento Open Source 2.4.9 sandbox instance (gitignored), managed via `docker-compose.yml` and `scripts/`.

## Core Commands
- Start local stack: `./scripts/start.sh`
- Provision clean Magento 2.4.9 sandbox: `./scripts/install-magento.sh`
- Verify Magento environment: `./scripts/verify-magento.sh`
- `threat-feed` tests: `docker compose exec -T php composer --working-dir=/var/www/locksonar/threat-feed test`
- `threat-feed` PHPStan: `docker compose exec -T php composer --working-dir=/var/www/locksonar/threat-feed phpstan`
- `magento-module` tests: `docker compose exec -T php composer --working-dir=/var/www/locksonar/magento-module test`
- `magento-module` PHPStan: `docker compose exec -T php composer --working-dir=/var/www/locksonar/magento-module phpstan`
- Run passive CLI scan: `docker compose exec -T php php /var/www/html/bin/magento locksonar:scan`
- Inspect persisted CLI status: `docker compose exec -T php php /var/www/html/bin/magento locksonar:status --format=json`

## Non-Negotiable Principles & Scope OUT
1. **Strictly Read-Only:** Never modify project files outside Magento `FlagManager` state and `var/log/locksonar.log`.
2. **Deployment-Agnostic Output:** NEVER suggest or emit patching/deployment commands (`composer update`, `composer require`, `patch -p1`, `git apply`, `setup:upgrade`) in UI, alerts, or reports.
3. **Zero Frontend Impact:** Never add code, layout XML, routes, plugins, or observers in `frontend`, `graphql`, `webapi_rest`, or `webapi_soap`.
4. **Zero Secret Exposure:** Never read, store, or log values from `app/etc/env.php` (`crypt/key`, database passwords, DSNs); all LockSonar secrets in `system.xml` must use `Magento\Config\Model\Config\Backend\Encrypted`.
5. **Zero Recursive Disk Scanning:** `CodeFingerprintVerifier` reads only exact paths declared in `file_fingerprints` with strict anti-path-traversal validation (`..` segments and symlink escapes outside root are rejected).
6. **Cryptographic Security:** Verify Ed25519 signatures over raw bytes before business `json_decode` and enforce strictly monotonic `sequence_number` anti-rollback checks.
7. **Strict CSP & Strong Typing:** Require `declare(strict_types=1);` in every `.php` file, zero PHP 8.4/8.5 deprecations (`?Type $p = null`), zero inline `<script>` tags without `SecureHtmlRenderer` or AMD `data-mage-init`, and minimal Composer dependencies in `magento-module`.
