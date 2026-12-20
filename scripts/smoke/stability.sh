#!/usr/bin/env bash
set -euo pipefail
test "$PACKAGE_TEST" = stability
test "$COMPOSER_DISABLE_NETWORK" = 1
php /smoke/persisted.php first
php bin/magento locksonar:status --format=json >/tmp/before.json
php /smoke/stability.php interrupt &
worker=$!
for ((i=0; i<300; ++i)); do
    if [[ -f /tmp/holding ]]; then break; fi
    sleep 0.1
done
test -f /tmp/holding
status=0
php bin/magento locksonar:scan --format=json >/tmp/busy.json || status=$?
test "$status" = 1
grep -q SCAN_IN_PROGRESS /tmp/busy.json
php bin/magento locksonar:status --format=json | cmp /tmp/before.json -
touch /tmp/finish
status=0
wait "$worker" || status=$?
test "$status" = 73
php bin/magento locksonar:status --format=json | cmp /tmp/before.json -
php /smoke/contention.php
echo "Interruption preserved the previous snapshot and released the scan lock"
status=0
php /smoke/receipts.php interrupt || status=$?
test "$status" = 74
php /smoke/receipts.php recover
php /smoke/stability.php soak
