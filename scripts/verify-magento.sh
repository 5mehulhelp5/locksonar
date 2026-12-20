#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

MAGENTO_PORT="${MAGENTO_PORT:-8088}"
BACKEND_FRONTNAME="${MAGENTO_BACKEND_FRONTNAME:-admin_locksonar}"

echo "==> 1. Magento CLI Version"
docker compose exec -T php php /var/www/html/bin/magento --version

echo "==> 2. PHP Version & Required Extensions (sodium, curl, json, pdo_mysql, intl)"
docker compose exec -T php php -r 'echo PHP_VERSION . PHP_EOL; foreach (["sodium","curl","json","pdo_mysql","intl","soap","gd","zip","bcmath","xsl"] as $ext) { if (!extension_loaded($ext)) { fwrite(STDERR, "Missing: $ext\n"); exit(1); } } echo "ALL_EXTENSIONS_OK\n";'

echo "==> 3. OpenSearch & Valkey Health"
docker compose exec -T opensearch curl -sf http://localhost:9200/_cluster/health | head -c 200; echo ""
docker compose exec -T valkey valkey-cli ping

echo "==> 4. Storefront HTTP Check"
STOREFRONT_CODE="$(curl -sL -o /dev/null -w "%{http_code}" "http://localhost:${MAGENTO_PORT}/")"
echo "Storefront HTTP status: ${STOREFRONT_CODE}"
test "${STOREFRONT_CODE}" = "200"

echo "==> 5. Admin Login Page HTTP Check"
ADMIN_CODE="$(curl -sL -o /dev/null -w "%{http_code}" "http://localhost:${MAGENTO_PORT}/${BACKEND_FRONTNAME}")"
echo "Admin HTTP status: ${ADMIN_CODE}"
test "${ADMIN_CODE}" = "200"

echo "==> 6. LockSonar registration and read-only status"
docker compose exec -T php php /var/www/html/bin/magento module:status --enabled | grep -Fx Kadvora_LockSonar
docker compose exec -T php php /var/www/html/bin/magento locksonar:status --format=json | \
  docker compose exec -T php php -r '
    $s = json_decode(stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);
    if (($s["status"] ?? null) !== "NO_SNAPSHOT" && !isset($s["overall_status"])) { exit(1); }
    echo "LOCKSONAR_STATUS_OK", PHP_EOL;
  '

echo "==> ALL MAGENTO VERIFICATION CHECKS PASSED."
