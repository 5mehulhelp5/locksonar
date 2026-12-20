#!/usr/bin/env bash
# Called from the project root before Compose can create missing bind sources.
export LOCKSONAR_SMOKE_SOURCE="${LOCKSONAR_SMOKE_SOURCE:-$PWD/magento-env/src}"
if [[ $LOCKSONAR_SMOKE_SOURCE != /* ]]; then
    echo 'LOCKSONAR_SMOKE_SOURCE must be an absolute path.' >&2
    exit 1
fi
for item in vendor/autoload.php bin/magento composer.json composer.lock app/{autoload,bootstrap}.php \
    app/etc/{di.xml,db_schema.xml,vendor_path.php,NonComposerComponentRegistration.php,registration_globlist.php}; do
    if [[ ! -f $LOCKSONAR_SMOKE_SOURCE/$item ]]; then
        echo "Missing smoke source file $item" >&2
        exit 1
    fi
done
for item in lib setup; do
    test -d "$LOCKSONAR_SMOKE_SOURCE/$item"
done
