#!/usr/bin/env bash
# Real wall clock, real Magento schedule generation. Run only on a fresh isolated database.
set -euo pipefail
test "$PACKAGE_TEST" = clock
test "$COMPOSER_DISABLE_NETWORK" = 1
php bin/magento config:set locksonar/general/enabled 1 >/dev/null
php bin/magento cache:clean config >/dev/null
php /smoke/clock.php initial
# Wait for the next hour with at least two minutes of lead time, then minute 17.
# Expect 19–79 minutes plus setup. Never insert or retime a cron row.
target=$(( ( ($(date +%s) + 120) / 3600 + 1 ) * 3600 ))
echo "Clock targeting $(date -u -d "@$target" +%FT%TZ) and the cleanup 17 minutes later"
tick_until() {
    local due=$1 now
    while true; do
        php bin/magento cron:run --group=default >/dev/null
        now=$(date +%s)
        if (( now >= due )); then
            # A pass may have started just before the boundary.
            php bin/magento cron:run --group=default >/dev/null
            break
        fi
        sleep "$(( 62 - now % 60 ))"
    done
}
tick_until "$target"
php /smoke/clock.php scan "$target"
php /smoke/persisted.php first
php /smoke/persisted.php changed
php /smoke/clock.php expire
tick_until "$(( target + 17 * 60 ))"
php /smoke/clock.php cleanup "$(( target + 17 * 60 ))"
