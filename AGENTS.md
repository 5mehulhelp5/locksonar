# LockSonar — AGENTS.md

## Objetivo y Stack
**LockSonar** (`Kadvora_LockSonar` / `kadvora/module-locksonar`) es una plataforma pasiva (`Read-Only`) de vigilancia de vulnerabilidades, parches aislados, extensiones de terceros y postura defensiva (PCI-DSS 4.0) para Magento Open Source, Mage-OS y Adobe Commerce (2.4.6–2.4.9+, PHP 8.1–8.5).

- `magento-module/`: Módulo Magento (`Kadvora_LockSonar`, paquete `kadvora/module-locksonar`), montado vía Composer `path` repository sobre la instancia local de prueba.
- `threat-feed/`: Recolector multi-fuente (OSV, Packagist, CISA KEV + `curated/`), validación JSON Schema Draft 2020-12, guardarraíl anti-regresión y firma Ed25519 (`ext-sodium`).
- `magento-env/src/`: Instancia local de Magento Open Source 2.4.9 (ignorada en Git) gestionada por `docker-compose.yml` y `scripts/`.

## Comandos Reales
- Levantar entorno: `./scripts/start.sh`
- Instalar Magento 2.4.9 limpio: `./scripts/install-magento.sh`
- Verificar Magento: `./scripts/verify-magento.sh`
- Tests `threat-feed`: `docker compose exec -T php composer --working-dir=/var/www/locksonar/threat-feed test`
- PHPStan `threat-feed`: `docker compose exec -T php composer --working-dir=/var/www/locksonar/threat-feed phpstan`
- Tests `magento-module`: `docker compose exec -T php composer --working-dir=/var/www/locksonar/magento-module test`
- PHPStan `magento-module`: `docker compose exec -T php composer --working-dir=/var/www/locksonar/magento-module phpstan`
- Escaneo CLI Magento: `docker compose exec -T php php /var/www/html/bin/magento locksonar:scan`
- Estado CLI Magento: `docker compose exec -T php php /var/www/html/bin/magento locksonar:status --format=json`

## Principios Innegociables y Scope OUT
1. **Estrictamente Solo Lectura:** prohibido modificar archivos del proyecto fuera de `FlagManager` y `var/log/locksonar.log`.
2. **Agnosticismo de Despliegue:** PROHIBIDO sugerir o mostrar comandos de parcheo/despliegue (`composer update`, `composer require`, `patch -p1`, `git apply`, `setup:upgrade`) en UI, alertas o informes.
3. **Zero Frontend Impact:** prohibido añadir código, XML, rutas, plugins u observadores en `frontend`, `graphql`, `webapi_rest` o `webapi_soap`.
4. **Cero secretos expuestos:** nunca leer/almacenar/loguear valores de `app/etc/env.php` (`crypt/key`, contraseñas, DSN); todos los secretos propios en `system.xml` usan `Magento\Config\Model\Config\Backend\Encrypted`.
5. **Cero escaneo recursivo de disco:** `CodeFingerprintVerifier` solo lee rutas exactas de `file_fingerprints` con validación anti-path-traversal (`..` y symlinks fuera de raíz prohibidos).
6. **Seguridad criptográfica:** verificar firma Ed25519 antes de `json_decode` de negocio y exigir `sequence_number` monótono creciente (anti-rollback).
7. **Strict CSP y tipado:** `declare(strict_types=1);` en todos los `.php`, sin deprecaciones PHP 8.4/8.5 (`?Type $p = null`), cero `<script>` inline sin `SecureHtmlRenderer` o AMD `x-magento-init`, sin dependencias Composer pesadas en `magento-module`.
