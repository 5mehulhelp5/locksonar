<?php
declare(strict_types=1);

$status = json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR);
if (isset($status['_context']) || isset($status['_unobserved']) || !isset($status['scanned_at'])
    || ($argv[1] === 'compared'
        ? ($status['comparison']['rows'][0]['change'] ?? null) !== 'not_checked'
        : isset($status['comparison']))
) {
    throw new RuntimeException('Unexpected CLI snapshot or comparison.');
}
echo "CLI JSON verified: ", $argv[1], PHP_EOL;
