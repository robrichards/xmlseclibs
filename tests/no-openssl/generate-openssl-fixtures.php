<?php
/*
 * Regenerates the fixtures in this directory with ext-openssl, using
 * phpseclib's OpenSSL engine for every RSA and EC operation (test keys only):
 *
 *   php tests/no-openssl/generate-openssl-fixtures.php
 *
 * no-openssl-engine-fallback.phpt verifies and decrypts them without
 * ext-openssl.
 */
require dirname(__DIR__, 2) . '/xmlseclibs.php';

use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\RSA;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

if (! extension_loaded('openssl')) {
    fwrite(STDERR, "ext-openssl is required to generate these fixtures\n");
    exit(1);
}
$tests = dirname(__DIR__);
EC::forceEngine('OpenSSL');
RSA::forceEngine('OpenSSL');

foreach (['p256' => XMLSecurityKey::ECDSA_SHA256, 'p384' => XMLSecurityKey::ECDSA_SHA384, 'p521' => XMLSecurityKey::ECDSA_SHA512] as $curve => $alg) {
    $doc = new DOMDocument();
    $doc->loadXML('<Root xmlns="urn:test"><Item>signed with OpenSSL</Item></Root>');
    $dsig = new XMLSecurityDSig();
    $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $dsig->addReference($doc, XMLSecurityDSig::SHA256, [XMLSecurityDSig::ENVELOPED], ['force_uri' => true]);
    $key = new XMLSecurityKey($alg, ['type' => 'private']);
    $key->loadKey("$tests/ec-$curve-key.pem", true);
    $dsig->sign($key);
    $dsig->appendSignature($doc->documentElement);
    $hash = substr($alg, -6);
    file_put_contents(__DIR__ . "/openssl-ecdsa-$curve-$hash.xml", $doc->saveXML());
}

foreach (['rsa-oaep-mgf1p' => XMLSecurityKey::RSA_OAEP_MGF1P, 'rsa-oaep' => XMLSecurityKey::RSA_OAEP, 'rsa-1_5' => XMLSecurityKey::RSA_1_5] as $name => $alg) {
    $doc = new DOMDocument();
    $doc->loadXML('<Root xmlns="urn:test"><Secret>encrypted with OpenSSL</Secret></Root>');
    $session = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
    $session->generateSessionKey();
    $rsa = new XMLSecurityKey($alg, ['type' => 'public']);
    $rsa->loadKey("$tests/mycert.pem", true, true);
    $enc = new XMLSecEnc();
    $enc->setNode($doc->documentElement->firstChild);
    $enc->type = XMLSecEnc::Element;
    if ($alg === XMLSecurityKey::RSA_1_5) {
        RSA::forceEngine(null);
    }
    $enc->encryptKey($rsa, $session);
    $enc->encryptNode($session);
    if ($alg === XMLSecurityKey::RSA_1_5) {
        /* phpseclib's OpenSSL engine refuses PKCS#1 v1.5 encryption with
         * OpenSSL 3.2+, so replace the EncryptedKey value with one written
         * by ext-openssl. */
        RSA::forceEngine('OpenSSL');
        $xpath = new DOMXPath($doc);
        $xpath->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
        $cipherValue = $xpath->query('//xenc:EncryptedKey/xenc:CipherData/xenc:CipherValue')->item(0);
        $public = openssl_pkey_get_public(file_get_contents("$tests/mycert.pem"));
        if (! $cipherValue || ! openssl_public_encrypt($session->key, $encrypted, $public, OPENSSL_PKCS1_PADDING)) {
            throw new Exception('Cannot write the RSA-1.5 EncryptedKey value');
        }
        $cipherValue->nodeValue = base64_encode($encrypted);
    }
    file_put_contents(__DIR__ . "/openssl-$name.xml", $doc->saveXML());
}
echo "PHP " . PHP_VERSION . ", " . OPENSSL_VERSION_TEXT . "\n";
