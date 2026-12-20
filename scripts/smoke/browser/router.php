<?php
declare(strict_types=1);

// Router for the disposable Magento Admin only.
$root = '/var/www/html/pub/';
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if (is_string($path) && str_starts_with($path, '/static/')) {
    $file = realpath($root . preg_replace('~^/static/(?:version[0-9]+/)?~', 'static/', $path));
    $mime = [
        'css' => 'text/css', 'js' => 'application/javascript', 'png' => 'image/png',
        'svg' => 'image/svg+xml', 'woff' => 'font/woff', 'woff2' => 'font/woff2',
        'ico' => 'image/x-icon', 'jpg' => 'image/jpeg', 'gif' => 'image/gif',
        'html' => 'text/html', 'ttf' => 'font/ttf', 'json' => 'application/json',
    ];
    $type = $file ? ($mime[pathinfo($file, PATHINFO_EXTENSION)] ?? null) : null;
    if ($type && str_starts_with($file, $root . 'static/') && is_file($file)) {
        header('Cache-Control: no-cache, must-revalidate');
        header('Content-Type: ' . $type);
        readfile($file);
        return;
    }
    http_response_code(404);
    return;
}

$_SERVER['SCRIPT_FILENAME'] = $root . 'index.php';
$_SERVER['SCRIPT_NAME'] = $_SERVER['PHP_SELF'] = '/index.php';
require $_SERVER['SCRIPT_FILENAME'];
