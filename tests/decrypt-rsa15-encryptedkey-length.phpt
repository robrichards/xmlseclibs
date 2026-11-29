--TEST--
RSA-1.5 EncryptedKey whose plaintext is not a session-key length still gets random key bytes
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/*
 * An EncryptedKey (RSA-1.5) over AES-256-GCM data, whose CipherValue is
 * replaced by a valid RSA-1.5 encryption of $keyBytes.
 */
function buildDocument($keyBytes)
{
    $dom = new DOMDocument();
    $dom->load(dirname(__FILE__) . '/basic-doc.xml');
    $symKey = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
    $symKey->generateSessionKey();
    $pub = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'public'));
    $pub->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
    $enc = new XMLSecEnc();
    $enc->setNode($dom->documentElement);
    $enc->encryptKey($pub, $symKey);
    $enc->type = XMLSecEnc::Element;
    $enc->encryptNode($symKey);
    if ($keyBytes !== null) {
        $x = new DOMXPath($dom);
        $x->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
        $x->query('//xenc:EncryptedKey/xenc:CipherData/xenc:CipherValue')->item(0)->textContent
            = base64_encode($pub->encryptData($keyBytes));
    }
    return $dom;
}

function unwrap($dom, $configure)
{
    $objenc = new XMLSecEnc();
    $configure($objenc);
    $encData = $objenc->locateEncryptedData($dom);
    $objenc->setNode($encData);
    $objenc->type = $encData->getAttribute('Type');
    $objKey = $objenc->locateKey();
    $objKeyInfo = XMLSecEnc::staticLocateKeyInfo(
        $objKey, $encData, 0, $objenc->allowRSA15KeyTransport, $objenc->allowedKeyAlgorithms
    );
    $objKeyInfo->loadKey(dirname(__FILE__) . '/privkey.pem', true);
    $key = $objKeyInfo->encryptedCtx->decryptKey($objKeyInfo);
    return array($objenc, $objKey, $key);
}

/* Without RSA-1.5 enabled the EncryptedKey is not unwrapped. */
try {
    unwrap(buildDocument(str_repeat('k', 20)), function ($enc) {});
    echo "default: unexpected success\n";
} catch (Exception $e) {
    echo 'default: ' . (str_starts_with($e->getMessage(), 'RSA-1.5 key transport is disabled')
        ? 'rejected (RSA-1.5 key transport is disabled)' : get_class($e) . ': ' . $e->getMessage()) . "\n";
}

$modes = array(
    'legacy' => function ($enc) { $enc->enableLegacyMode(); },
    'opt-in' => function ($enc) {
        $enc->allowRSA15KeyTransport = true;
        $enc->allowedKeyAlgorithms[] = XMLSecurityKey::RSA_1_5;
    },
);
foreach ($modes as $label => $configure) {
    foreach (array(20, 27, 48) as $len) {
        $dom = buildDocument(str_repeat('k', $len));
        list(, , $k1) = unwrap($dom, $configure);
        list($objenc, $objKey, $k2) = unwrap($dom, $configure);
        echo "$label unwrap $len: " . strlen($k1) . ' bytes, '
            . ($k1 !== $k2 && $k1 !== str_repeat('k', $len) ? 'random' : 'not random');
        try {
            $objKey->loadKey($k2);
            $objenc->decryptNode($objKey, true);
            echo ", decrypt: unexpected success\n";
        } catch (Exception $e) {
            echo ', decrypt: ' . ($e->getMessage() === XMLSecurityKey::DECRYPTION_FAILURE ? 'uniform' : $e->getMessage()) . "\n";
        }
    }
    /* A valid EncryptedKey still unwraps to the session key and decrypts. */
    $dom = buildDocument(null);
    list($objenc, $objKey, $key) = unwrap($dom, $configure);
    $objKey->loadKey($key);
    $objenc->decryptNode($objKey, true);
    echo "$label valid: " . strlen($key) . ' bytes, ' . $dom->documentElement->localName . "\n";
}

/* Direct decryptData() on a non-session-key-length plaintext is unchanged. */
$pub = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'public'));
$pub->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
$priv = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
$priv->loadKey(dirname(__FILE__) . '/privkey.pem', true);
$ct = $pub->encryptData(str_repeat('k', 20));
$a = $priv->decryptData($ct);
$b = $priv->decryptData($ct);
echo 'decryptData 20: ' . strlen($a) . ' bytes, ' . ($a !== $b ? 'random' : 'not random') . "\n";
?>
--EXPECT--
default: rejected (RSA-1.5 key transport is disabled)
legacy unwrap 20: 32 bytes, random, decrypt: uniform
legacy unwrap 27: 32 bytes, random, decrypt: uniform
legacy unwrap 48: 32 bytes, random, decrypt: uniform
legacy valid: 32 bytes, Root
opt-in unwrap 20: 32 bytes, random, decrypt: uniform
opt-in unwrap 27: 32 bytes, random, decrypt: uniform
opt-in unwrap 48: 32 bytes, random, decrypt: uniform
opt-in valid: 32 bytes, Root
decryptData 20: 32 bytes, random
