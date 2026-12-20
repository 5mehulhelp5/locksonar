#!/usr/bin/env bash
# Synthetic sendmail sink. Fail on any second delivery, including from a fresh PHP process.
set -euo pipefail
test "${PACKAGE_TEST:-}" = fresh
umask 077
set -C
cat > /tmp/locksonar.eml
