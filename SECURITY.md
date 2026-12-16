# Security Policy — LockSonar (`Kadvora_LockSonar`)

LockSonar is a security monitoring tool designed to operate inside high-value e-commerce environments subject to **PCI-DSS 4.0**. Security, privacy, and non-intrusiveness are foundational invariants of every line of code in this repository.

---

## 1. Supported Versions

| Component | Supported Versions | PHP Compatibility |
| --- | --- | --- |
| `kadvora/module-locksonar` | `1.x` (Magento Open Source, Mage-OS, Adobe Commerce `2.4.6–2.4.9+`) | `8.1 – 8.5` |
| `kadvora/locksonar-threat-feed` | Schema `1.0.0` (`locksonar-community-v1`) | `8.1 – 8.5` |

---

## 2. Responsible Vulnerability Disclosure

If you discover a security vulnerability in LockSonar (for example: signature verification bypass, path traversal, XSS/CSP violation, secret leakage, or SSRF bypass), **do not open a public GitHub issue**.

Please report it privately via GitHub Security Advisories (Private Vulnerability Reporting) or direct security contact with the repository maintainers, including:
- Affected component (`magento-module` or `threat-feed`) and version/commit
- Clear reproduction steps or proof-of-concept
- Potential security impact

### Response Targets
- **Initial acknowledgment:** within 48 hours
- **Triage & severity assessment:** within 5 business days
- **Coordinated fix & advisory:** prioritized according to severity (critical cryptographic or RCE/XSS bugs receive immediate patch releases)

---

## 3. Security Invariants & Design Guarantees

### Cryptographic Integrity (Ed25519 + Anti-Rollback)
- Every threat intelligence feed (`feed-v1.json`) is signed offline/in CI using **Ed25519** (`ext-sodium`).
- `SignatureVerifier` validates the detached signature (`feed-v1.json.sig`) over the **exact raw bytes** of the downloaded feed **before** `json_decode()` is executed.
- The signing public key is pinned in configuration (`locksonar/feed/public_key_hex`). Private keys are never committed to source control or distributed with the module.
- `sequence_number` must be monotonically non-decreasing; rollback attempts to older signed feeds are rejected unless explicitly overridden via CLI (`--allow-feed-reset`).

### Strict Read-Only Execution
- LockSonar never edits, patches, deletes, or generates PHP, Composer, or configuration files on disk.
- Runtime persistence is strictly limited to Magento's `FlagManager` table (`locksonar_*` flags) and operational logs in `var/log/locksonar.log`.

### Zero `app/etc/env.php` Secret Exposure
- LockSonar **never reads, parses, stores, logs, or transmits values** from `app/etc/env.php` (including `crypt/key`, database credentials, Redis/Valkey passwords, or session DSNs).
- `EnvFileHygieneCheck` inspects only filesystem permission metadata (`fileperms()`), never file contents.
- All secrets configured within LockSonar itself (`bearer_token`, `api_key`, `smtp_dsn`, `bot_token`, `hmac_secret`) use `Magento\Config\Model\Config\Backend\Encrypted`.

### Zero Recursive Filesystem Scanning & Anti-Path-Traversal
- `CodeFingerprintVerifier` inspects only exact relative file paths specified by cryptographically signed `file_fingerprints`.
- Paths containing leading slashes, Windows backslashes, `..` traversal segments, or symlinks resolving outside Magento's project root are rejected before file reads occur.

### Zero Frontend Impact & Strict CSP
- LockSonar ships zero storefront (`frontend`), GraphQL, REST, or SOAP code.
- Adminhtml views contain zero inline `<script>` blocks and zero inline DOM event attributes (`onclick`, etc.), operating cleanly under Magento Strict CSP.
- The Printable Executive Report (`locksonar/report/executive`) is rendered with zero `<script>` tags, redacts internal server filesystem paths, and sets explicit defense-in-depth HTTP headers:
  - `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:;`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: no-referrer`
  - `Cache-Control: no-store, no-cache, must-revalidate`

### Access Control & CSRF Protection
- All Adminhtml routes enforce fine-grained Magento ACL resources (`Kadvora_LockSonar::dashboard`, `Kadvora_LockSonar::scan`, `Kadvora_LockSonar::reports`, `Kadvora_LockSonar::config`).
- State-triggering and outbound AJAX endpoints (`POST locksonar/scan/run` and `POST locksonar/alert/test`) enforce HTTP `POST` and Magento `FormKeyValidator` validation.

---

## 4. Scope OUT

To preserve operational safety and eliminate unintended production side effects, the following are explicitly **out of scope** for LockSonar:
- Automatic installation of patches, Composer packages, or database upgrades.
- Generating or recommending copy-paste deployment/patching commands in dashboards, alerts, or exported reports.
- Modifying storefront checkout scripts, headers, or customer sessions.
- Collecting or transmitting customer PII, order records, or payment card data.
