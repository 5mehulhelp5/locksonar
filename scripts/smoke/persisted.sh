#!/usr/bin/env bash
set -euo pipefail
php /smoke/persisted.php first
if [[ "$PACKAGE_TEST" == fresh ]]; then
    for attempt in send repeat; do
        php -d 'sendmail_path=/bin/bash /smoke/capture.sh -t' /smoke/mail.php "$attempt"
    done
fi
php /smoke/persisted.php changed
php bin/magento locksonar:status --format=json | php /smoke/status.php compared
php bin/magento locksonar:status | grep -F 'not_checked'
php /smoke/persisted.php repeated
php /smoke/persisted.php restored
php bin/magento locksonar:history:clear
php /smoke/persisted.php cleared
php /smoke/persisted.php changed
php /smoke/persisted.php queued
php bin/magento cron:run --group=default
php /smoke/persisted.php expire
php bin/magento locksonar:status --format=json | php /smoke/status.php expired
