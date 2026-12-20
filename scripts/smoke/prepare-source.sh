#!/usr/bin/env bash
# PHP snippets use literal dollar signs.
# shellcheck disable=SC2016
set -euo pipefail
version=${1:-}
vendor=${2:-magento}
if (( $# > 2 )) || [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-p[0-9]+)?$ ]]; then
    echo 'Usage: prepare-source.sh VERSION [magento|mage-os]' >&2
    exit 2
fi
case "$vendor" in
    magento) repository=https://mirror.mage-os.org/ ;;
    mage-os) repository=https://repo.mage-os.org/ ;;
    *) echo 'Unknown project vendor.' >&2; exit 2 ;;
esac
shopt -s dotglob nullglob
existing=(/var/www/html/*)
if [[ ! -d /var/www/html || ${#existing[@]} != 0 ]]; then
    echo 'Expected an empty, disposable Magento source directory.' >&2
    exit 1
fi
source_dir="$(mktemp -d)"
composer create-project \
  --repository-url="$repository" \
  "$vendor/project-community-edition=$version" \
  "$source_dir" \
  --no-interaction \
  --no-install \
  --prefer-dist
cd "$source_dir"
php -r '
  $data = json_decode(file_get_contents("composer.json"), true, 512, JSON_THROW_ON_ERROR);
  $data["repositories"] = [
    "mage-os" => ["type" => "composer", "url" => $argv[1]]
  ];
  $data["config"]["audit"]["block-insecure"] = false;
  $data["config"]["policy"]["advisories"]["block"] = false;
  file_put_contents("composer.json", json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL);
' "$repository"
composer install --no-interaction --prefer-dist --no-progress
mv "$source_dir"/* /var/www/html/
rmdir "$source_dir"
