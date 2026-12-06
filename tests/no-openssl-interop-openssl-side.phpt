--TEST--
Signatures and ciphertext made without OpenSSL verify and decrypt with ext-openssl
--SKIPIF--
<?php
if (! extension_loaded('openssl')) die('skip ext-openssl is not loaded');
if (! function_exists('proc_open')) die('skip proc_open() is not available');
?>
--FILE--
<?php
/*
 * no-openssl/operations.php signs and encrypts documents in a PHP process
 * with the OpenSSL functions disabled. Here, with ext-openssl:
 *  - ECDSA signatures are verified with phpseclib's OpenSSL engine forced;
 *  - RSA key transport values are decrypted with openssl_private_decrypt()
 *    (RSA-OAEP with SHA-256 needs PHP 8.5, see the last case).
 */
require __DIR__ . '/../xmlseclibs.php';
require __DIR__ . '/no-openssl/run-child.inc';

use phpseclib3\Crypt\EC;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$dir = sys_get_temp_dir() . '/xmlseclibs-no-openssl-' . bin2hex(random_bytes(4));
mkdir($dir);
ob_start();
runWithoutOpenSsl('0', $dir);
$child = ob_get_clean();
echo (strpos($child, 'exit status') === false && strpos($child, 'OpenSSL functions: unavailable') === 0) ? "child ok\n" : $child;

EC::forceEngine('OpenSSL');
foreach (['p256' => ['sha256', 'sha384', 'sha512'], 'p384' => ['sha384'], 'p521' => ['sha512']] as $curve => $hashes) {
    foreach ($hashes as $hash) {
        $doc = new DOMDocument();
        $doc->load("$dir/ecdsa-$curve-$hash.xml");
        $key = new XMLSecurityKey(constant(XMLSecurityKey::class . '::ECDSA_' . strtoupper($hash)), ['type' => 'public']);
        $key->loadKey(__DIR__ . "/ec-$curve-cert.pem", true, true);
        $dsig = new XMLSecurityDSig();
        echo "ecdsa $curve $hash: " . (count($dsig->verifyDocument($key, $doc)) > 0 ? 'verified' : 'not verified') . "\n";
    }
}
EC::forceEngine(null);

$private = openssl_pkey_get_private(file_get_contents(__DIR__ . '/privkey.pem'));
foreach (['rsa-oaep-mgf1p', 'rsa-1_5', 'rsa-oaep'] as $name) {
    $doc = new DOMDocument();
    $doc->load("$dir/$name.xml");
    $xpath = new DOMXPath($doc);
    $xpath->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
    $wrapped = base64_decode($xpath->evaluate('string(//xenc:EncryptedKey/xenc:CipherData/xenc:CipherValue)'));
    switch ($name) {
        case 'rsa-1_5':
            $ok = openssl_private_decrypt($wrapped, $sessionKey, $private, OPENSSL_PKCS1_PADDING);
            break;
        case 'rsa-oaep-mgf1p':
            $ok = openssl_private_decrypt($wrapped, $sessionKey, $private, OPENSSL_PKCS1_OAEP_PADDING);
            break;
        default:
            if (PHP_VERSION_ID < 80500) {
                echo "$name: openssl_private_decrypt() takes an OAEP digest from PHP 8.5\n";
                continue 2;
            }
            $ok = openssl_private_decrypt($wrapped, $sessionKey, $private, OPENSSL_PKCS1_OAEP_PADDING, 'sha256');
    }
    if (! $ok) {
        echo "$name: openssl_private_decrypt() failed\n";
        continue;
    }
    $enc = new XMLSecEnc();
    $encData = $enc->locateEncryptedData($doc);
    $enc->setNode($encData);
    $enc->type = $encData->getAttribute('Type');
    $key = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
    $key->loadKey($sessionKey);
    $enc->decryptNode($key, true);
    echo "$name: decrypted with OpenSSL: " . $doc->getElementsByTagNameNS('urn:test', 'Secret')->item(0)->textContent . "\n";
}
array_map('unlink', glob("$dir/*.xml"));
rmdir($dir);
?>
--EXPECTREGEX--
child ok
ecdsa p256 sha256: verified
ecdsa p256 sha384: verified
ecdsa p256 sha512: verified
ecdsa p384 sha384: verified
ecdsa p521 sha512: verified
rsa\-oaep\-mgf1p: decrypted with OpenSSL: encrypted without OpenSSL
rsa\-1_5: decrypted with OpenSSL: encrypted without OpenSSL
rsa-oaep: (decrypted with OpenSSL: encrypted without OpenSSL|openssl_private_decrypt\(\) takes an OAEP digest from PHP 8\.5)
