--TEST--
Existing configured algorithms retain dispatch when public type is reassigned to provisional SLH-DSA URIs
--FILE--
<?php
declare(strict_types=1);

use RobRichards\XMLSecLibs\XMLSecurityKey as Key;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecEnc;

require dirname(__DIR__, 3) . '/vendor/autoload.php';

$tests = dirname(__DIR__, 2);
foreach ([false, true] as $legacy) {
    $dsig = new XMLSecurityDSig();
    $enc = new XMLSecEnc();
    if ($legacy) {
        $dsig->enableLegacyMode();
        $enc->enableLegacyMode();
    }
    foreach (['sha2', 'shake'] as $family) {
        foreach (['128s', '128f', '192s', '192f', '256s', '256f'] as $set) {
            $uri = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-$family-$set";
            foreach ([XMLSecurityDSig::DEFAULT_SIGNATURE_ALGORITHMS, XMLSecurityDSig::LEGACY_SIGNATURE_ALGORITHMS,
                XMLSecurityDSig::SUPPORTED_SIGNATURE_ALGORITHMS, $dsig->allowedSignatureAlgorithms] as $list) {
                if (in_array($uri, $list, true)) {
                    throw new RuntimeException('Unexpected signature allowlist change');
                }
            }
            $rsaPublic = new Key(Key::RSA_OAEP, ['type' => 'public']);
            $rsaPrivate = new Key(Key::RSA_OAEP, ['type' => 'private']);
            $rsaPublic->loadKey($tests . '/mycert.pem', true, true);
            $rsaPrivate->loadKey($tests . '/privkey.pem', true);
            $rsaPublic->type = $rsaPrivate->type = $uri;
            if ($rsaPrivate->decryptData($rsaPublic->encryptData('control')) !== 'control') {
                throw new RuntimeException('Unexpected RSA dispatch');
            }
            $aes = new Key(Key::AES256_GCM);
            $aes->loadKey(str_repeat('x', 32));
            $aes->type = $uri;
            if ($aes->decryptData($aes->encryptData('control')) !== 'control') {
                throw new RuntimeException('Unexpected AES dispatch');
            }
            $signer = new Key(Key::RSA_SHA256, ['type' => 'private']);
            $signer->loadKey($tests . '/privkey.pem', true);
            $signer->type = $uri;
            try {
                $signer->signData('control');
                throw new LogicException('Expected signature eligibility failure');
            } catch (Exception $e) {
                if (get_class($e) !== Exception::class || $e->getMessage() !==
                    "Key type '$uri' cannot be used for signatures; use a signature key type such as XMLSecurityKey::RSA_SHA256 or XMLSecurityKey::HMAC_SHA1") {
                    throw $e;
                }
            }
            if ($signer->verifySignature('control', '') !== 0
                || $rsaPublic->getAlgorithm() !== Key::RSA_OAEP
                || $rsaPrivate->getAlgorithm() !== Key::RSA_OAEP
                || $aes->getAlgorithm() !== Key::AES256_GCM
                || $signer->getAlgorithm() !== Key::RSA_SHA256) {
                throw new RuntimeException('Unexpected configured algorithm or signature result');
            }
        }
    }
}
echo "Existing dispatch and eligibility preserved\n";
?>
--EXPECT--
Existing dispatch and eligibility preserved
