--TEST--
CBC decryption validates framing and padding in bytes under string overloading
--INI--
mbstring.func_overload=2
mbstring.internal_encoding=UTF-8
--SKIPIF--
<?php
if (strlen("\xc3\xa9") !== 1 || mb_strlen("\xc3\xa9", '8bit') !== 2) {
    die('skip requires active string overloading');
}
?>
--FILE--
<?php
require dirname(__FILE__) . '/../xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityKey;

function requireRejection($key, $input)
{
    try {
        $key->decryptData($input);
    } catch (Exception $error) {
        if (get_class($error) === 'Exception' && $error->getMessage() === 'Failure decrypting Data') {
            return;
        }
        throw $error;
    }
    throw new Exception('Malformed CBC input was accepted');
}

$key = new XMLSecurityKey(XMLSecurityKey::AES128_CBC);
$key->key = str_repeat('K', 16);
$iv = str_repeat('I', 16);
foreach (array('', str_repeat("\xc3\xa9", 7), str_repeat("\xc3\xa9", 8)) as $input) {
    requireRejection($key, $input);
}

$padded = str_repeat("\xc3\xa9", 7) . "P\x00";
$encrypted = openssl_encrypt($padded, 'aes-128-cbc', $key->key, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
requireRejection($key, $iv . $encrypted);

// The legacy trim counts UTF-8 characters after byte-based validation.
$padded = str_repeat('P', 13) . "\xc3\xa9\x03";
if (mb_strlen($padded, '8bit') !== 16 || strlen($padded) !== 15) {
    throw new Exception('String overloading is inactive');
}
$encrypted = openssl_encrypt($padded, 'aes-128-cbc', $key->key, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
if ($key->decryptData($iv . $encrypted) !== str_repeat('P', 12)) {
    throw new Exception('Legacy trim changed');
}
echo "OK\n";
?>
--EXPECT--
OK
