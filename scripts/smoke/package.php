<?php
declare(strict_types=1);

// Called only inside the disposable Magento root. Never use a path repository here.
$variant = $argv[1];
$prefix = '/artifacts/' . $variant;
$module = 'kadvora/module-locksonar';
$version = $variant === 'previous' ? '1.0.1' : '2.0.0-beta.2';
$ref = file_get_contents($prefix . '.ref');
if ($argv[2] === 'prepare') {
    $project = json_decode(file_get_contents('composer.json'), true, flags: JSON_THROW_ON_ERROR);
    $package = json_decode(file_get_contents($prefix . '.json'), true, flags: JSON_THROW_ON_ERROR);
    $package['version'] = $version;
    $package['dist'] = ['type' => 'zip', 'url' => 'file://' . $prefix . '.zip', 'reference' => $ref];
    $project['repositories'] = [['type' => 'package', 'package' => $package], ['packagist.org' => false]];
    $project['require'][$module] = $version;
    file_put_contents('composer.json', json_encode($project, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
    exit;
}

require 'vendor/autoload.php';
$root = 'vendor/' . $module;
$registration = (new Magento\Framework\Component\ComponentRegistrar())->getPath('module', 'Kadvora_LockSonar');
if (is_link($root) || !$registration || realpath($registration) !== realpath($root)
    || Composer\InstalledVersions::getReference($module) !== $ref
    || Composer\InstalledVersions::getPrettyVersion($module) !== $version
) {
    throw new RuntimeException('Unexpected registration, reference or version.');
}
$expected = file($prefix . '.tree', FILE_IGNORE_NEW_LINES);
if ($expected === false || $expected === []) {
    throw new RuntimeException('Missing module tree manifest.');
}
foreach ($expected as $line) {
    if (!preg_match('/^100[0-7]{3} blob ([a-f0-9]{40})\t(.+)$/D', $line, $matches)) {
        throw new RuntimeException('Expected an ordinary module file.');
    }
    $path = $root . '/' . $matches[2];
    if (is_link($path) || !is_file($path)) {
        throw new RuntimeException('Expected an installed module file: ' . $matches[2]);
    }
    $bytes = file_get_contents($path);
    if ($bytes === false || sha1('blob ' . strlen($bytes) . "\0" . $bytes) !== $matches[1]) {
        throw new RuntimeException('Module file differs from source tree: ' . $matches[2]);
    }
}
$sentinel = $root . '/Api/Data/ComparisonWindow.php';
if ($variant === 'previous' && (file_exists($sentinel) || is_link($sentinel))) {
    throw new RuntimeException('Candidate-only comparison file remains in v1.0.1.');
}
echo "Installed $version from ZIP, verified ", count($expected), " Git blobs\n";
