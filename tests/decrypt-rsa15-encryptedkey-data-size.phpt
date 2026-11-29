--TEST--
RSA-1.5 EncryptedKey unwrap returns the key size of the data algorithm, also when it fails
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$pub = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'public'));
$pub->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);

/*
 * An EncryptedKey (RSA-1.5) over $algorithm data. $keyBytes, when given,
 * replaces the CipherValue with an RSA-1.5 encryption of those bytes;
 * $rawCipher replaces it with the given bytes. With $retrieval the
 * EncryptedKey is moved out of the EncryptedData and referenced by a
 * RetrievalMethod.
 */
function buildDocument($algorithm, $keyBytes = null, $rawCipher = null, $retrieval = false)
{
    global $pub;
    $dom = new DOMDocument();
    $dom->loadXML('<Root><Item>secret</Item></Root>');
    $symKey = new XMLSecurityKey($algorithm);
    $symKey->generateSessionKey();
    $enc = new XMLSecEnc();
    $enc->enableLegacyMode();
    $enc->setNode($dom->documentElement->firstChild);
    $enc->encryptKey($pub, $symKey);
    $enc->type = XMLSecEnc::Element;
    $encData = $enc->encryptNode($symKey);
    $x = new DOMXPath($dom);
    $x->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
    $cv = $x->query('//xenc:EncryptedKey/xenc:CipherData/xenc:CipherValue')->item(0);
    if ($keyBytes !== null) {
        $cv->textContent = base64_encode($pub->encryptData($keyBytes));
    } elseif ($rawCipher !== null) {
        $cv->textContent = base64_encode($rawCipher);
    }
    if ($retrieval) {
        $ek = $x->query('//xenc:EncryptedKey')->item(0);
        $keyInfo = $ek->parentNode;
        $ek->setAttribute('Id', 'ek1');
        $dom->documentElement->appendChild($ek);
        $rm = $dom->createElementNS(XMLSecurityDSig::XMLDSIGNS, 'dsig:RetrievalMethod');
        $rm->setAttribute('URI', '#ek1');
        $rm->setAttribute('Type', 'http://www.w3.org/2001/04/xmlenc#EncryptedKey');
        $keyInfo->appendChild($rm);
    }
    return $dom;
}

/* Resolve and unwrap the session key through the instance or the static lookup. */
function unwrap($dom, $configure, $path)
{
    $objenc = new XMLSecEnc();
    $configure($objenc);
    $encData = $objenc->locateEncryptedData($dom);
    $objenc->setNode($encData);
    $objenc->type = $encData->getAttribute('Type');
    $objKey = $objenc->locateKey();
    if ($path === 'static') {
        $objKeyInfo = XMLSecEnc::staticLocateKeyInfo(
            $objKey, $encData, 0, $objenc->allowRSA15KeyTransport,
            $objenc->allowedKeyAlgorithms, $objenc->allowedDataAlgorithms
        );
    } else {
        $objKeyInfo = $objenc->locateKeyInfo($objKey);
    }
    $objKeyInfo->loadKey(dirname(__FILE__) . '/privkey.pem', true);
    $key = $objKeyInfo->encryptedCtx->decryptKey($objKeyInfo);
    return array($objenc, $objKey, $key, $objKeyInfo);
}

/* Load the unwrapped key and replace the EncryptedData; report the step that failed. */
function decryptWith($dom, $objenc, $objKey, $key)
{
    $before = $dom->saveXML();
    $stage = 'loadKey';
    try {
        $objKey->loadKey($key);
        $stage = 'decryptNode';
        $objenc->decryptNode($objKey, true);
        return 'decrypted ' . $dom->documentElement->firstChild->nodeName . '=' . $dom->documentElement->firstChild->textContent;
    } catch (Exception $e) {
        return "$stage: " . ($e->getMessage() === XMLSecurityKey::DECRYPTION_FAILURE ? 'uniform' : $e->getMessage())
            . ($before === $dom->saveXML() ? ', unchanged' : ', changed');
    }
}

$algorithms = array(
    XMLSecurityKey::AES128_GCM, XMLSecurityKey::AES192_GCM, XMLSecurityKey::AES256_GCM,
    XMLSecurityKey::AES128_CBC, XMLSecurityKey::AES192_CBC, XMLSecurityKey::AES256_CBC,
    XMLSecurityKey::TRIPLEDES_CBC,
);
$modes = array(
    'legacy' => function ($enc) { $enc->enableLegacyMode(); },
    'opt-in' => function ($enc) {
        $enc->allowRSA15KeyTransport = true;
        $enc->allowedKeyAlgorithms[] = XMLSecurityKey::RSA_1_5;
        foreach (XMLSecEnc::LEGACY_DATA_ALGORITHMS as $a) {
            $enc->allowedDataAlgorithms[] = $a;
        }
    },
);

/* Without RSA-1.5 enabled the EncryptedKey is not unwrapped. */
foreach (array('instance', 'static') as $path) {
    try {
        unwrap(buildDocument(XMLSecurityKey::AES128_GCM), function ($enc) {}, $path);
        echo "default $path: unexpected success\n";
    } catch (Exception $e) {
        echo "default $path: " . (str_starts_with($e->getMessage(), 'RSA-1.5 key transport is disabled')
            ? 'rejected (RSA-1.5 key transport is disabled)' : $e->getMessage()) . "\n";
    }
}

foreach ($modes as $mode => $configure) {
    foreach ($algorithms as $algorithm) {
        $name = substr($algorithm, strpos($algorithm, '#') + 1);
        $size = (new XMLSecurityKey($algorithm))->getSymmetricKeySize();
        $results = array();
        foreach (array('instance' => false, 'static' => false, 'retrieval' => true) as $path => $retrieval) {
            $lookup = $path === 'retrieval' ? 'instance' : $path;
            /* A valid EncryptedKey unwraps to the session key and the data decrypts. */
            $dom = buildDocument($algorithm, null, null, $retrieval);
            list($objenc, $objKey, $key, $info) = unwrap($dom, $configure, $lookup);
            $results[] = "$path valid " . strlen($key) . ' (expected ' . var_export($info->getExpectedSessionKeySize(), true) . '), '
                . decryptWith($dom, $objenc, $objKey, $key);

            /* RSA-1.5 blocks that do not hold a key of this size, and ciphertext that does not decrypt. */
            $cases = array();
            foreach (array(16, 20, 24, 32) as $len) {
                if ($len !== $size) {
                    $cases["$len-byte key"] = array(str_repeat('k', $len), null);
                }
            }
            $cases['undecryptable'] = array(null, str_repeat("\x01", 256));
            foreach ($cases as $label => $case) {
                $dom = buildDocument($algorithm, $case[0], $case[1], $retrieval);
                list(, , $k1) = unwrap($dom, $configure, $lookup);
                list($objenc, $objKey, $k2) = unwrap($dom, $configure, $lookup);
                $random = $k1 !== $k2 && ($case[0] === null || ($k1 !== $case[0] && $k2 !== $case[0]));
                $results[] = "$path $label: " . strlen($k2) . ' bytes, ' . ($random ? 'random' : 'not random')
                    . ', ' . decryptWith($dom, $objenc, $objKey, $k2);
            }
        }
        echo "$mode $name ($size):\n  " . implode("\n  ", $results) . "\n";
    }
}

/*
 * Low-level unwrap of an EncryptedKey built without the data key: the
 * expected size is not known, so lengths 16, 24 and 32 are returned and
 * other results are 32 random bytes, as before. Setting the size applies it.
 */
$priv = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
$priv->loadKey(dirname(__FILE__) . '/privkey.pem', true);
$ct16 = $pub->encryptData(str_repeat('k', 16));
$ct20 = $pub->encryptData(str_repeat('k', 20));
echo 'unknown size: expected=' . var_export($priv->getExpectedSessionKeySize(), true)
    . ', 16-byte key ' . strlen($priv->decryptData($ct16)) . ' (' . ($priv->decryptData($ct16) === str_repeat('k', 16) ? 'returned' : 'replaced') . ')'
    . ', 20-byte key ' . strlen($priv->decryptData($ct20)) . "\n";
$priv->setExpectedSessionKeySize(24);
echo 'size 24: 16-byte key ' . strlen($priv->decryptData($ct16)) . ' (' . ($priv->decryptData($ct16) === str_repeat('k', 16) ? 'returned' : 'replaced') . ')'
    . ', 20-byte key ' . strlen($priv->decryptData($ct20)) . "\n";
$priv->setExpectedSessionKeySize(null);
echo 'cleared: 16-byte key ' . strlen($priv->decryptData($ct16)) . "\n";
try {
    $priv->setExpectedSessionKeySize(0);
} catch (Exception $e) {
    echo 'size 0: ' . $e->getMessage() . "\n";
}
$dom = buildDocument(XMLSecurityKey::AES128_GCM);
$x = new DOMXPath($dom);
$x->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
$ek = XMLSecurityKey::fromEncryptedKeyElement($x->query('//xenc:EncryptedKey')->item(0), 0, true,
    array_merge(XMLSecEnc::DEFAULT_KEY_ALGORITHMS, array(XMLSecurityKey::RSA_1_5)));
echo 'fromEncryptedKeyElement: expected=' . var_export($ek->getExpectedSessionKeySize(), true) . "\n";

/* RSA-OAEP EncryptedKey unwrap does not use the size. */
$oaepPub = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, array('type' => 'public'));
$oaepPub->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
$oaepPriv = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, array('type' => 'private'));
$oaepPriv->loadKey(dirname(__FILE__) . '/privkey.pem', true);
$oaepPriv->setExpectedSessionKeySize(16);
echo 'oaep 20-byte key: ' . strlen($oaepPriv->decryptData($oaepPub->encryptData(str_repeat('k', 20)))) . "\n";

/* A key that overrides decryptData() is used as is. */
class ProviderKey extends XMLSecurityKey
{
    public function decryptData($data)
    {
        return 'provider-result';
    }
}
$provider = new ProviderKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
$provider->setExpectedSessionKeySize(16);
echo 'provider: ' . $provider->decryptEncryptedKeyData('x') . "\n";

/* EncryptedData encrypted directly with RSA-1.5 still gets the capability error. */
$dom = new DOMDocument();
$dom->loadXML('<Root><Item>secret</Item></Root>');
$enc = new XMLSecEnc();
$enc->enableLegacyMode();
$enc->setNode($dom->documentElement->firstChild);
$enc->type = XMLSecEnc::Element;
$enc->encryptNode($pub);
$dec = new XMLSecEnc();
$dec->enableLegacyMode();
$encData = $dec->locateEncryptedData($dom);
$dec->setNode($encData);
$dec->type = XMLSecEnc::Element;
$priv->setExpectedSessionKeySize(16);
try {
    $dec->decryptNode($priv, true);
    echo "direct: unexpected success\n";
} catch (Exception $e) {
    echo 'direct: ' . (str_starts_with($e->getMessage(), XMLSecurityKey::DIRECT_RSA15_DECRYPTION_UNSUPPORTED) ? 'unsupported' : $e->getMessage()) . "\n";
}
?>
--EXPECT--
default instance: rejected (RSA-1.5 key transport is disabled)
default static: rejected (RSA-1.5 key transport is disabled)
legacy aes128-gcm (16):
  instance valid 16 (expected 16), decrypted Item=secret
  instance 20-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  instance 24-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  instance 32-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  instance undecryptable: 16 bytes, random, decryptNode: uniform, unchanged
  static valid 16 (expected 16), decrypted Item=secret
  static 20-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  static 24-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  static 32-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  static undecryptable: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval valid 16 (expected 16), decrypted Item=secret
  retrieval 20-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval 24-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval 32-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval undecryptable: 16 bytes, random, decryptNode: uniform, unchanged
legacy aes192-gcm (24):
  instance valid 24 (expected 24), decrypted Item=secret
  instance 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
  static valid 24 (expected 24), decrypted Item=secret
  static 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval valid 24 (expected 24), decrypted Item=secret
  retrieval 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
legacy aes256-gcm (32):
  instance valid 32 (expected 32), decrypted Item=secret
  instance 16-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  instance 20-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  instance 24-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  instance undecryptable: 32 bytes, random, decryptNode: uniform, unchanged
  static valid 32 (expected 32), decrypted Item=secret
  static 16-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  static 20-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  static 24-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  static undecryptable: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval valid 32 (expected 32), decrypted Item=secret
  retrieval 16-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval 20-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval 24-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval undecryptable: 32 bytes, random, decryptNode: uniform, unchanged
legacy aes128-cbc (16):
  instance valid 16 (expected 16), decrypted Item=secret
  instance 20-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  instance 24-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  instance 32-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  instance undecryptable: 16 bytes, random, decryptNode: uniform, unchanged
  static valid 16 (expected 16), decrypted Item=secret
  static 20-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  static 24-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  static 32-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  static undecryptable: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval valid 16 (expected 16), decrypted Item=secret
  retrieval 20-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval 24-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval 32-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval undecryptable: 16 bytes, random, decryptNode: uniform, unchanged
legacy aes192-cbc (24):
  instance valid 24 (expected 24), decrypted Item=secret
  instance 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
  static valid 24 (expected 24), decrypted Item=secret
  static 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval valid 24 (expected 24), decrypted Item=secret
  retrieval 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
legacy aes256-cbc (32):
  instance valid 32 (expected 32), decrypted Item=secret
  instance 16-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  instance 20-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  instance 24-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  instance undecryptable: 32 bytes, random, decryptNode: uniform, unchanged
  static valid 32 (expected 32), decrypted Item=secret
  static 16-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  static 20-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  static 24-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  static undecryptable: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval valid 32 (expected 32), decrypted Item=secret
  retrieval 16-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval 20-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval 24-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval undecryptable: 32 bytes, random, decryptNode: uniform, unchanged
legacy tripledes-cbc (24):
  instance valid 24 (expected 24), decrypted Item=secret
  instance 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
  static valid 24 (expected 24), decrypted Item=secret
  static 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval valid 24 (expected 24), decrypted Item=secret
  retrieval 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
opt-in aes128-gcm (16):
  instance valid 16 (expected 16), decrypted Item=secret
  instance 20-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  instance 24-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  instance 32-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  instance undecryptable: 16 bytes, random, decryptNode: uniform, unchanged
  static valid 16 (expected 16), decrypted Item=secret
  static 20-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  static 24-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  static 32-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  static undecryptable: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval valid 16 (expected 16), decrypted Item=secret
  retrieval 20-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval 24-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval 32-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval undecryptable: 16 bytes, random, decryptNode: uniform, unchanged
opt-in aes192-gcm (24):
  instance valid 24 (expected 24), decrypted Item=secret
  instance 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
  static valid 24 (expected 24), decrypted Item=secret
  static 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval valid 24 (expected 24), decrypted Item=secret
  retrieval 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
opt-in aes256-gcm (32):
  instance valid 32 (expected 32), decrypted Item=secret
  instance 16-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  instance 20-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  instance 24-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  instance undecryptable: 32 bytes, random, decryptNode: uniform, unchanged
  static valid 32 (expected 32), decrypted Item=secret
  static 16-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  static 20-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  static 24-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  static undecryptable: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval valid 32 (expected 32), decrypted Item=secret
  retrieval 16-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval 20-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval 24-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval undecryptable: 32 bytes, random, decryptNode: uniform, unchanged
opt-in aes128-cbc (16):
  instance valid 16 (expected 16), decrypted Item=secret
  instance 20-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  instance 24-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  instance 32-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  instance undecryptable: 16 bytes, random, decryptNode: uniform, unchanged
  static valid 16 (expected 16), decrypted Item=secret
  static 20-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  static 24-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  static 32-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  static undecryptable: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval valid 16 (expected 16), decrypted Item=secret
  retrieval 20-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval 24-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval 32-byte key: 16 bytes, random, decryptNode: uniform, unchanged
  retrieval undecryptable: 16 bytes, random, decryptNode: uniform, unchanged
opt-in aes192-cbc (24):
  instance valid 24 (expected 24), decrypted Item=secret
  instance 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
  static valid 24 (expected 24), decrypted Item=secret
  static 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval valid 24 (expected 24), decrypted Item=secret
  retrieval 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
opt-in aes256-cbc (32):
  instance valid 32 (expected 32), decrypted Item=secret
  instance 16-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  instance 20-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  instance 24-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  instance undecryptable: 32 bytes, random, decryptNode: uniform, unchanged
  static valid 32 (expected 32), decrypted Item=secret
  static 16-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  static 20-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  static 24-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  static undecryptable: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval valid 32 (expected 32), decrypted Item=secret
  retrieval 16-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval 20-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval 24-byte key: 32 bytes, random, decryptNode: uniform, unchanged
  retrieval undecryptable: 32 bytes, random, decryptNode: uniform, unchanged
opt-in tripledes-cbc (24):
  instance valid 24 (expected 24), decrypted Item=secret
  instance 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  instance undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
  static valid 24 (expected 24), decrypted Item=secret
  static 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  static undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval valid 24 (expected 24), decrypted Item=secret
  retrieval 16-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval 20-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval 32-byte key: 24 bytes, random, decryptNode: uniform, unchanged
  retrieval undecryptable: 24 bytes, random, decryptNode: uniform, unchanged
unknown size: expected=NULL, 16-byte key 16 (returned), 20-byte key 32
size 24: 16-byte key 24 (replaced), 20-byte key 24
cleared: 16-byte key 16
size 0: Expected session key size must be a positive number of bytes
fromEncryptedKeyElement: expected=NULL
oaep 20-byte key: 20
provider: provider-result
direct: unsupported
