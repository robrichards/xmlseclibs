--TEST--
A raw symmetric key whose bytes contain "-----BEGIN" loads, while longer armored key text is still rejected
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');

use RobRichards\XMLSecLibs\XMLSecurityKey;

$plain = 'payload-bytes';
$algorithms = array(
    'AES128_CBC' => array(XMLSecurityKey::AES128_CBC, 16),
    'AES192_CBC' => array(XMLSecurityKey::AES192_CBC, 24),
    'AES256_CBC' => array(XMLSecurityKey::AES256_CBC, 32),
    'TRIPLEDES_CBC' => array(XMLSecurityKey::TRIPLEDES_CBC, 24),
    'AES128_GCM' => array(XMLSecurityKey::AES128_GCM, 16),
    'AES192_GCM' => array(XMLSecurityKey::AES192_GCM, 24),
    'AES256_GCM' => array(XMLSecurityKey::AES256_GCM, 32),
);
$pem = file_get_contents(dirname(__FILE__) . '/privkey.pem');

foreach ($algorithms as $label => $case) {
    list($algorithm, $size) = $case;

    /* A key of exactly the key size that contains the marker text. */
    $raw = str_pad('-----BEGIN', $size, 'x');
    $key = new XMLSecurityKey($algorithm);
    $key->loadKey($raw);
    $other = new XMLSecurityKey($algorithm);
    $other->loadKey($raw);
    echo "$label marker key: loaded, round trip "
        . ($other->decryptData($key->encryptData($plain)) === $plain ? 'ok' : 'FAILED') . "\n";

    /* Armored key text is longer than the key size and is still refused. */
    $armored = new XMLSecurityKey($algorithm);
    try {
        $armored->loadKey($pem);
        echo "$label armored key: not rejected\n";
    } catch (Exception $e) {
        echo "$label armored key: " . $e->getMessage() . ', key ' . ($armored->key === null ? 'unset' : 'set') . "\n";
    }

    /* A marker inside a value longer than the key size is still refused. */
    $long = new XMLSecurityKey($algorithm);
    try {
        $long->loadKey(str_pad('-----BEGIN', $size + 1, 'x'));
        echo "$label longer marker value: not rejected\n";
    } catch (Exception $e) {
        echo "$label longer marker value: " . $e->getMessage() . "\n";
    }
}
?>
--EXPECT--
AES128_CBC marker key: loaded, round trip ok
AES128_CBC armored key: Asymmetric key material cannot be used as a symmetric key, key unset
AES128_CBC longer marker value: Asymmetric key material cannot be used as a symmetric key
AES192_CBC marker key: loaded, round trip ok
AES192_CBC armored key: Asymmetric key material cannot be used as a symmetric key, key unset
AES192_CBC longer marker value: Asymmetric key material cannot be used as a symmetric key
AES256_CBC marker key: loaded, round trip ok
AES256_CBC armored key: Asymmetric key material cannot be used as a symmetric key, key unset
AES256_CBC longer marker value: Asymmetric key material cannot be used as a symmetric key
TRIPLEDES_CBC marker key: loaded, round trip ok
TRIPLEDES_CBC armored key: Asymmetric key material cannot be used as a symmetric key, key unset
TRIPLEDES_CBC longer marker value: Asymmetric key material cannot be used as a symmetric key
AES128_GCM marker key: loaded, round trip ok
AES128_GCM armored key: Asymmetric key material cannot be used as a symmetric key, key unset
AES128_GCM longer marker value: Asymmetric key material cannot be used as a symmetric key
AES192_GCM marker key: loaded, round trip ok
AES192_GCM armored key: Asymmetric key material cannot be used as a symmetric key, key unset
AES192_GCM longer marker value: Asymmetric key material cannot be used as a symmetric key
AES256_GCM marker key: loaded, round trip ok
AES256_GCM armored key: Asymmetric key material cannot be used as a symmetric key, key unset
AES256_GCM longer marker value: Asymmetric key material cannot be used as a symmetric key
