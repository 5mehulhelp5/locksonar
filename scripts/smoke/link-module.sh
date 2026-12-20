#!/usr/bin/env bash
# Run only in the local Magento project with the development package mounted.
# PHP snippets use literal dollar signs.
# shellcheck disable=SC2016
set -euo pipefail
cd /var/www/html
test -f packages/kadvora-locksonar/registration.php
registered() {
    php -r '
        require "vendor/autoload.php";
        $registrar = new Magento\Framework\Component\ComponentRegistrar();
        $path = $registrar->getPath("module", "Kadvora_LockSonar");
        exit($path && realpath($path) === realpath("packages/kadvora-locksonar") ? 0 : 1);
    '
}
if ! registered; then
    composer config --no-plugins repositories.locksonar-local \
        '{"type":"path","url":"packages/kadvora-locksonar","options":{"symlink":true,"versions":{"kadvora/module-locksonar":"dev-main"}}}'
    composer require --no-plugins --no-scripts --no-interaction --no-progress --no-audit \
        'kadvora/module-locksonar:@dev'
    registered
fi
echo 'Local package registered'
