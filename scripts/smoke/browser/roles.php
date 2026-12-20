<?php
declare(strict_types=1);

use Base32\Base32;
use Magento\Framework\App\Bootstrap;
use Magento\TwoFactorAuth\Api\UserConfigManagerInterface;
use Magento\TwoFactorAuth\Model\Provider\Engine\Google;

$prefix = $argv[1] ?? '';
if (getenv('PACKAGE_TEST') !== 'browser' || !preg_match('/^[a-z]{5}$/D', $prefix)) {
    exit(2);
}
$credentials = json_decode(stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);

require '/var/www/html/app/bootstrap.php';
$om = Bootstrap::create(BP, $_SERVER)->getObjectManager();
$om->get(Magento\Framework\App\State::class)->setAreaCode('adminhtml');
$om->configure($om->get(Magento\Framework\ObjectManager\ConfigLoaderInterface::class)->load('adminhtml'));
$google = $om->get(Google::class);
$userConfig = $om->get(UserConfigManagerInterface::class);

foreach (['viewer' => null, 'reporter' => 'reports', 'operator' => 'scan'] as $name => $perm) {
    $password = $credentials[$name]['password'] ?? '';
    $secret = $credentials[$name]['secret'] ?? '';
    if (!is_string($password) || $password === '' || !is_string($secret) || !preg_match('/^[a-f0-9]{40}$/D', $secret)) {
        exit(2);
    }
    $id = $prefix . $name;
    $role = $om->create(Magento\Authorization\Model\Role::class);
    $role->setName($id)->setPid(0)->setRoleType('G')->setUserType(2)->save();
    $allowed = ['Magento_Backend::dashboard', 'Magento_Backend::system', 'Kadvora_LockSonar::root', 'Kadvora_LockSonar::dashboard'];
    $allowed[] = 'Magento_TwoFactorAuth::tfa';
    if ($perm) {
        $allowed[] = 'Kadvora_LockSonar::' . $perm;
    }
    $om->create(Magento\Authorization\Model\Rules::class)->setRoleId($role->getId())->setResources($allowed)->saveRel();
    $user = $om->create(Magento\User\Model\User::class);
    $user->setUsername($id)->setFirstname('Test')->setLastname($name)
        ->setEmail($id . '@example.invalid')->setIsActive(1)->setInterfaceLocale('en_US')
        ->setPassword($password)->setRoleId($role->getId())->save();
    $userId = (int) $user->getId();
    if (!$userId) {
        exit(3);
    }

    // Same enrollment operations as security:tfa:google:set-secret, with the seed supplied over stdin.
    $google->setSharedSecret($userId, Base32::encode(hex2bin($secret)));
    if (!$userConfig->activateProviderConfiguration($userId, Google::CODE)) {
        exit(3);
    }
}
