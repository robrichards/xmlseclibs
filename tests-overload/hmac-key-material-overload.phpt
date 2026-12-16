--TEST--
HMAC key validation uses byte offsets with mbstring overloading active
--SKIPIF--
<?php
if (PHP_VERSION_ID >= 80000 || ! extension_loaded('mbstring')) {
    die('skip requires mbstring function overloading');
}
if (strlen("\xc3\xa9") !== 1) {
    die('skip requires active string overloading');
}
?>
--INI--
mbstring.func_overload=2
mbstring.internal_encoding=UTF-8
--FILE--
<?php
require dirname(__FILE__) . '/../xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityKey;

function reject($key, $input)
{
    try {
        $key->loadKey($input);
        echo "Accepted key material\n";
    } catch (Exception $error) {
        if ($error->getMessage() !== 'Invalid HMAC key material') {
            echo $error->getMessage(), "\n";
        }
    }
}

if (strlen("\xc3\xa9") !== 1 || mb_strlen("\xc3\xa9", '8bit') !== 2) {
    echo "Overloading is inactive\n";
}

$der = file_get_contents(dirname(__FILE__) . '/../tests/fixtures/hmac-key-material/ec.spki.der');
$body = base64_encode($der);
$key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
foreach (array('', "\xff", "\xc3", str_repeat("\xff", 30)) as $prefix) {
    reject($key, $prefix . '-----BEGIN PUBLIC KEY-----example-----END PUBLIC KEY-----');
    reject($key, $prefix . "-----BEGIN FOO-----\n$body\n-----END FOO-----");
}
reject($key, str_repeat("\xdf", 30) . "-----BEGIN FOO-----\n$body\n-----END FOO-----");
reject($key, $der . "\xff\xc3");
reject($key, $body);
$unmatched = str_repeat("-----BEGIN FOO-----\n", 20000);
$start = microtime(true);
foreach (array("\xff\xc3secret\0", "\x30\x81\xffsecret", '-----BEGIN FOO-----', $unmatched) as $secret) {
    $key->loadKey($secret);
    $signature = $key->signData('data');
    if (mb_strlen($signature, '8bit') !== 20 || $key->verifySignature('data', $signature) !== true) {
        echo "Secret changed\n";
    }
}
if (microtime(true) - $start >= 10) {
    echo "Armor scan exceeded ten seconds\n";
}
echo "done\n";
?>
--EXPECT--
done
