#!/usr/bin/env bash
# PHP snippets use literal dollar signs.
# shellcheck disable=SC2016
set -euo pipefail
cd /var/www/html
test -f /source/vendor/autoload.php
test ! -e composer.json
test ! -e app/etc/env.php
if [[ "${PACKAGE_TEST:-}" == rollback ]]; then
    test "${COMPOSER_DISABLE_NETWORK:-}" = 1
    awk '$5 == "/var/www/html" && / - tmpfs / { found = 1 } END { exit !found }' /proc/self/mountinfo
fi
# Fresh writable root in tmpfs. No sandbox credentials or persisted state are mounted.
cp -R /source/. .
mkdir -p packages pub/{media,static} var generated app/design
if [[ -z "${PACKAGE_TEST:-}" ]]; then
    cp -R /module packages/kadvora-locksonar
fi
# Only this temporary copy is modified, including when a linked sandbox is the input.
php -r '
    $project = json_decode(file_get_contents("composer.json"), true, 512, JSON_THROW_ON_ERROR);
    $project["repositories"] = [["packagist.org" => false]];
    file_put_contents("composer.json", json_encode($project, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
'
if composer --no-plugins show --locked kadvora/module-locksonar >/dev/null 2>&1; then
    composer remove --no-plugins --no-scripts --no-audit --no-interaction --no-progress kadvora/module-locksonar
fi
install_archive() {
    php /smoke/package.php "$1" prepare
    composer update kadvora/module-locksonar --prefer-dist --no-plugins --no-scripts --no-audit --no-interaction --no-progress
    php /smoke/package.php "$1" verify
}
case "${PACKAGE_TEST:-}" in
    fresh|browser|clock|stability) install_archive candidate ;;
    upgrade|rollback) install_archive previous ;;
    '') bash /smoke/link-module.sh; bash /smoke/link-module.sh ;;
    *) exit 2 ;;
esac
php bin/magento --version
options=(--base-url=http://smoke.invalid/)
if [[ "${PACKAGE_TEST:-}" == browser ]]; then
    # This profile exists only at creation of the isolated, synthetic test installation.
    test -f /test-index.php
    test "$COMPOSER_DISABLE_NETWORK" = 1
    awk '$5 == "/var/www/html" && / - tmpfs / { found = 1 } END { exit !found }' /proc/self/mountinfo
    options=(--base-url=http://127.0.0.1:18645/ --enable-modules=Magento_TwoFactorAuth)
    if [[ -d vendor/magento/module-admin-adobe-ims-two-factor-auth ]]; then
        options+=(--disable-modules=Magento_AdminAdobeImsTwoFactorAuth)
    fi
fi
php bin/magento setup:install "${options[@]}" \
    --db-host=db --db-user=root --db-name=smoke --search-engine=opensearch \
    --opensearch-host=search --opensearch-port=9200 --opensearch-enable-auth=0 \
    --backend-frontname=admin_smoke --no-interaction | tail -6
if [[ "${PACKAGE_TEST:-}" == browser ]]; then
    cp /test-index.php pub/index.php
    php bin/magento config:set twofactorauth/general/force_providers google >/dev/null
    php /smoke/persisted.php first
    php /smoke/persisted.php changed
    php bin/magento setup:static-content:deploy -f --area adminhtml -j 2 en_US | tail -2
    exec php -d display_errors=0 -d zend.exception_ignore_args=1 -d memory_limit=1G \
        -S 0.0.0.0:18645 -t pub /smoke/browser/router.php >/dev/null 2>&1
fi
if [[ "${PACKAGE_TEST:-}" == upgrade || "${PACKAGE_TEST:-}" == rollback ]]; then
    php /smoke/legacy.php write
    if [[ "$PACKAGE_TEST" == rollback ]]; then
        mkdir -m 700 var/rollback
        php /smoke/rollback.php capture
        php bin/magento locksonar:status --format=json > var/rollback/status.json
        test -s var/rollback/status.json
    fi
    install_archive candidate
    php bin/magento cache:clean | tail -2
    php /smoke/legacy.php read
fi
if [[ "${PACKAGE_TEST:-}" == rollback ]]; then
    php /smoke/persisted.php first
    php /smoke/rollback.php candidate
    # Clear the candidate's config before its CLI command classes disappear.
    php bin/magento cache:clean | tail -2
    install_archive previous
    php /smoke/rollback.php restore
fi
php -d memory_limit=2G bin/magento setup:di:compile --no-interaction 2>&1 | tr '\r' '\n' | tail -12
if [[ "${PACKAGE_TEST:-}" == rollback ]]; then
    php bin/magento module:status --enabled | grep -Fx Kadvora_LockSonar
    php /smoke/rollback.php verify
    php bin/magento locksonar:status --format=json > var/rollback/restored-status.json
    cmp var/rollback/{status,restored-status}.json
    echo "Rollback verified: v1.0.1 package and assessment restored, catalog sequence 42 preserved"
    exit 0
fi
php /smoke/contention.php
if [[ "${PACKAGE_TEST:-}" == clock || "${PACKAGE_TEST:-}" == stability ]]; then
    exec bash "/smoke/$PACKAGE_TEST.sh"
fi
if [[ -n "${PACKAGE_TEST:-}" ]]; then
    php bin/magento module:status --enabled | grep -Fx Kadvora_LockSonar
    bash /smoke/persisted.sh
    exit 0
fi
php bin/magento locksonar:history:clear
for pass in 1 2; do
    echo "Status and view pass $pass"
    php bin/magento module:status --enabled | grep -Fx Kadvora_LockSonar
    php bin/magento locksonar:status --format=json | php -r '
        $result = json_decode(stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);
        if (($result["status"] ?? null) !== "NO_SNAPSHOT") { exit(1); }
        echo "NO_SNAPSHOT", PHP_EOL;
    '
    php /smoke/view.php
done
