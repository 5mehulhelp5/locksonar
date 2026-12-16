#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ ! -f .env ]]; then
  cp .env.example .env
fi

set -a
# shellcheck disable=SC1091
source .env
set +a

MAGENTO_VERSION="${MAGENTO_VERSION:-2.4.9}"
MAGENTO_BASE_URL="${MAGENTO_BASE_URL:-http://localhost:8088/}"
MAGENTO_BACKEND_FRONTNAME="${MAGENTO_BACKEND_FRONTNAME:-admin_locksonar}"

mkdir -p magento-env/src magento-module threat-feed/dist

echo "==> Starting Docker services..."
docker compose up -d --build

if [[ ! -f magento-env/src/bin/magento ]]; then
  echo "==> Downloading Magento Open Source ${MAGENTO_VERSION} from https://mirror.mage-os.org/ ..."
  docker compose exec -T -u root php chown -R www-data:www-data /var/www/.composer /var/www/html
  docker compose exec -T php bash -s -- "${MAGENTO_VERSION}" <<'EOF'
    set -euo pipefail
    MAGENTO_VER="$1"
    rm -rf /tmp/m2-src
    composer create-project \
      --repository-url=https://mirror.mage-os.org/ \
      "magento/project-community-edition=${MAGENTO_VER}" \
      /tmp/m2-src \
      --no-interaction \
      --no-install \
      --prefer-dist
    cd /tmp/m2-src
    php -r '
      $data = json_decode(file_get_contents("composer.json"), true, 512, JSON_THROW_ON_ERROR);
      $data["repositories"] = [
        "mage-os-mirror" => ["type" => "composer", "url" => "https://mirror.mage-os.org/"]
      ];
      $data["config"]["audit"]["block-insecure"] = false;
      $data["config"]["policy"]["advisories"]["block"] = false;
      file_put_contents("composer.json", json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL);
    '
    composer install --no-interaction --prefer-dist
    shopt -s dotglob
    mv /tmp/m2-src/* /var/www/html/
    rmdir /tmp/m2-src
EOF
else
  echo "==> Magento codebase already exists in magento-env/src; skipping download."
fi

if [[ ! -f magento-env/src/app/etc/env.php ]]; then
  echo "==> Running Magento setup:install..."
  docker compose exec -T php php /var/www/html/bin/magento setup:install \
    --base-url="${MAGENTO_BASE_URL}" \
    --db-host=db \
    --db-name="${MYSQL_DATABASE:-magento}" \
    --db-user="${MYSQL_USER:-magento}" \
    --db-password="${MYSQL_PASSWORD:-locksonar_db_dev}" \
    --admin-firstname="${MAGENTO_ADMIN_FIRSTNAME:-LockSonar}" \
    --admin-lastname="${MAGENTO_ADMIN_LASTNAME:-Director}" \
    --admin-email="${MAGENTO_ADMIN_EMAIL:-admin@locksonar.local}" \
    --admin-user="${MAGENTO_ADMIN_USER:-locksonar_admin}" \
    --admin-password="${MAGENTO_ADMIN_PASSWORD:-LockSonar2026!Dev}" \
    --backend-frontname="${MAGENTO_BACKEND_FRONTNAME}" \
    --language=en_US \
    --currency=EUR \
    --timezone=Europe/Madrid \
    --use-rewrites=1 \
    --search-engine=opensearch \
    --opensearch-host=opensearch \
    --opensearch-port=9200 \
    --opensearch-index-prefix=magento2 \
    --opensearch-enable-auth=0 \
    --opensearch-timeout=15 \
    --cache-backend=redis \
    --cache-backend-redis-server=valkey \
    --cache-backend-redis-port=6379 \
    --cache-backend-redis-db=0 \
    --page-cache=redis \
    --page-cache-redis-server=valkey \
    --page-cache-redis-port=6379 \
    --page-cache-redis-db=1 \
    --session-save=redis \
    --session-save-redis-host=valkey \
    --session-save-redis-port=6379 \
    --session-save-redis-db=2 \
    --session-save-redis-disable-locking=1
else
  echo "==> Magento already installed (app/etc/env.php present); skipping setup:install."
fi

echo "==> Applying local dev convenience configuration (developer mode, local 2FA bypass for dev QA, caches)..."
docker compose exec -T php bash -lc "
  set -euo pipefail
  php /var/www/html/bin/magento module:disable Magento_TwoFactorAuth Magento_AdminAdobeImsTwoFactorAuth || true
  php /var/www/html/bin/magento config:set web/secure/use_in_frontend 0
  php /var/www/html/bin/magento config:set web/secure/use_in_adminhtml 0
  php /var/www/html/bin/magento config:set admin/security/session_lifetime 86400
  php /var/www/html/bin/magento config:set admin/security/admin_account_sharing 1
  php /var/www/html/bin/magento config:set locksonar/general/enabled 1
  php /var/www/html/bin/magento config:set locksonar/feed/feed_url http://feed/feed-v1.json
  php /var/www/html/bin/magento config:set locksonar/feed/signature_url http://feed/feed-v1.json.sig
  php /var/www/html/bin/magento config:set locksonar/feed/allow_private_network 1
  php /var/www/html/bin/magento deploy:mode:set developer
  php /var/www/html/bin/magento indexer:reindex
  php /var/www/html/bin/magento cache:flush
"

echo "==> Magento ${MAGENTO_VERSION} installation and configuration completed."
echo "    Storefront: ${MAGENTO_BASE_URL}"
echo "    Admin URL:  ${MAGENTO_BASE_URL}${MAGENTO_BACKEND_FRONTNAME}"
echo "    Mailpit UI: http://localhost:${MAILPIT_UI_PORT:-8025}"
