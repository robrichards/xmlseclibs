--TEST--
Symmetric key recognition checks ASN.1 integer size before loading a key
--INI--
zend.exception_ignore_args=0
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');

use phpseclib3\Crypt\PublicKeyLoader;
use RobRichards\XMLSecLibs\XMLSecurityKey;

function rejected($operation, $message)
{
    try {
        $operation();
    } catch (Exception $e) {
        if (get_class($e) === Exception::class && $e->getMessage() === $message) {
            return;
        }
    }
    echo "Unexpected rejection result\n";
}

/* A PHPT runs in a fresh process. Stop at the first loader call, before parsing. */
if (class_exists(PublicKeyLoader::class, false)) {
    exit("Key loader already loaded\n");
}
$watch = static function ($class) {
    if ($class === PublicKeyLoader::class) {
        exit("Reached the key loader\n");
    }
};
spl_autoload_register($watch, true, true);
$handler = static function () {
    echo "Unexpected diagnostic\n";
};
set_error_handler($handler);

$hmac = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
$aes = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
$des = new XMLSecurityKey(XMLSecurityKey::TRIPLEDES_CBC);
$aes->loadKey($aes->generateSessionKey());
$des->loadKey($des->generateSessionKey());
$hmac->key = 'previous secret';
$hmacError = 'Asymmetric key material cannot be used as an HMAC key';
$symmetricError = 'Asymmetric key material cannot be used as a symmetric key';

/* RSAPublicKey with a 2049-byte modulus and exponent 65537. */
$der = "\x30\x82\x08\x0a\x02\x82\x08\x01".str_repeat("\x41", 2049)."\x02\x03\x01\x00\x01";
$base64 = base64_encode($der);
$pem = "-----BEGIN RSA PUBLIC KEY-----\n".$base64."\n-----END RSA PUBLIC KEY-----";
foreach (array($der, $base64, chunk_split($base64, 64), $pem) as $input) {
    foreach (array($hmac, $aes, $des) as $key) {
        $previous = $key->key;
        rejected(fn() => $key->loadKey($input), $key === $hmac ? $hmacError : $symmetricError);
        if ($key->key !== $previous || $key->getX509Certificate() !== null || $key->getX509Thumbprint() !== null) {
            echo "Changed state\n";
        }
    }
    $hmac->key = $input;
    rejected(fn() => $hmac->signData('data'), $hmacError);
    rejected(fn() => $hmac->verifySignature('data', 'signature'), $hmacError);
    $hmac->key = 'previous secret';
}
if (set_error_handler($handler) !== $handler) {
    echo "Handler not restored\n";
}
restore_error_handler();
restore_error_handler();
spl_autoload_unregister($watch);

/* A single integer at the limit is not a key. Neither is a truncated value. */
$limit = "\x02\x82\x08\x00".str_repeat("\x41", 2048);
$binary = str_repeat("\0\xff", 1500);
foreach (array($limit, substr($limit, 0, -1), $binary, base64_encode($binary)) as $secret) {
    $hmac->loadKey($secret);
    $signature = $hmac->signData('data');
    if ($signature !== hash_hmac('sha1', 'data', $secret, true)
        || $hmac->verifySignature('data', $signature) !== 1
        || $hmac->verifySignature('other', $signature) !== 0) {
        echo "Changed HMAC result\n";
    }
}
echo "OK\n";
?>
--EXPECT--
OK
