--TEST--
RSA-1.5 EncryptedKey lookup without a base key takes the key size from the EncryptedData
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$pub = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'public'));
$pub->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);

/*
 * An EncryptedKey (RSA-1.5) over $algorithm data, embedded in the
 * EncryptedData's KeyInfo or, with $retrieval, referenced by a
 * RetrievalMethod. $rawCipher replaces the EncryptedKey CipherValue.
 */
function buildDocument($algorithm, $retrieval, $rawCipher = null)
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
    $enc->encryptNode($symKey);
    $x = new DOMXPath($dom);
    $x->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
    if ($rawCipher !== null) {
        $x->query('//xenc:EncryptedKey/xenc:CipherData/xenc:CipherValue')->item(0)->textContent = base64_encode($rawCipher);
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

/* Look the EncryptedKey up without a base key, unwrap it and decrypt the data. */
function run($dom, $configure, $path)
{
    $objenc = new XMLSecEnc();
    $configure($objenc);
    $encData = $objenc->locateEncryptedData($dom);
    $objenc->setNode($encData);
    $objenc->type = $encData->getAttribute('Type');
    if ($path === 'static') {
        $info = XMLSecEnc::staticLocateKeyInfo(
            null, $encData, 0, $objenc->allowRSA15KeyTransport,
            $objenc->allowedKeyAlgorithms, $objenc->allowedDataAlgorithms
        );
    } else {
        $info = $objenc->locateKeyInfo();
    }
    $info->loadKey(dirname(__FILE__) . '/privkey.pem', true);
    $key = $info->encryptedCtx->decryptKey($info);
    $stage = 'locateKey';
    try {
        $objKey = $objenc->locateKey();
        $stage = 'loadKey';
        $objKey->loadKey($key);
        $stage = 'decryptNode';
        $objenc->decryptNode($objKey, true);
        $result = 'decrypted ' . $dom->documentElement->firstChild->textContent;
    } catch (Exception $e) {
        $result = "$stage: " . ($e->getMessage() === XMLSecurityKey::DECRYPTION_FAILURE ? 'uniform' : $e->getMessage());
    }
    return array($info->getExpectedSessionKeySize(), $key, $result);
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
$paths = array('instance', 'static');

/* Without RSA-1.5 enabled the EncryptedKey is not unwrapped. */
foreach ($paths as $path) {
    foreach (array('embedded' => false, 'retrieval' => true) as $form => $retrieval) {
        try {
            run(buildDocument(XMLSecurityKey::AES128_GCM, $retrieval), function ($enc) {}, $path);
            echo "default $path $form: unexpected success\n";
        } catch (Exception $e) {
            echo "default $path $form: " . (str_starts_with($e->getMessage(), 'RSA-1.5 key transport is disabled')
                ? 'rejected (RSA-1.5 key transport is disabled)' : $e->getMessage()) . "\n";
        }
    }
}

foreach ($modes as $mode => $configure) {
    foreach ($algorithms as $algorithm) {
        $name = substr($algorithm, strpos($algorithm, '#') + 1);
        $lines = array();
        foreach ($paths as $path) {
            foreach (array('embedded' => false, 'retrieval' => true) as $form => $retrieval) {
                list($size, $key, $result) = run(buildDocument($algorithm, $retrieval), $configure, $path);
                $lines[] = "$path $form valid: expected=" . var_export($size, true) . ', ' . strlen($key) . " bytes, $result";
                $dom = buildDocument($algorithm, $retrieval, str_repeat("\x01", 256));
                list($size, $k1) = run($dom, $configure, $path);
                list(, $k2, $result) = run($dom, $configure, $path);
                $lines[] = "$path $form undecryptable: " . strlen($k2) . ' bytes, '
                    . ($k1 !== $k2 ? 'random' : 'not random') . ", $result";
            }
        }
        echo "$mode $name:\n  " . implode("\n  ", $lines) . "\n";
    }
}

/*
 * A data algorithm the reader does not allow gives no size; the data is
 * rejected by the reader's policy as before.
 */
$dom = buildDocument(XMLSecurityKey::AES128_CBC, false);
foreach ($paths as $path) {
    $objenc = new XMLSecEnc();
    $objenc->allowRSA15KeyTransport = true;
    $objenc->allowedKeyAlgorithms[] = XMLSecurityKey::RSA_1_5;
    $encData = $objenc->locateEncryptedData($dom);
    $objenc->setNode($encData);
    $info = $path === 'static'
        ? XMLSecEnc::staticLocateKeyInfo(null, $encData, 0, true, $objenc->allowedKeyAlgorithms, $objenc->allowedDataAlgorithms)
        : $objenc->locateKeyInfo();
    try {
        $objenc->locateKey();
        $policy = 'data algorithm accepted';
    } catch (Exception $e) {
        $policy = 'data algorithm rejected';
    }
    echo "opt-in without CBC $path: expected=" . var_export($info->getExpectedSessionKeySize(), true) . ", $policy\n";
}

/* A lookup that starts at an EncryptedKey has no data algorithm and sets no size. */
$dom = buildDocument(XMLSecurityKey::AES128_GCM, false);
$x = new DOMXPath($dom);
$x->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
$ek = $x->query('//xenc:EncryptedKey')->item(0);
$keyAlgorithms = array_merge(XMLSecEnc::DEFAULT_KEY_ALGORITHMS, array(XMLSecurityKey::RSA_1_5));
$fromElement = XMLSecurityKey::fromEncryptedKeyElement($ek, 0, true, $keyAlgorithms);
echo 'EncryptedKey start: expected=' . var_export($fromElement->getExpectedSessionKeySize(), true) . "\n";

/* A base key still takes precedence over the EncryptedData. */
$objenc = new XMLSecEnc();
$objenc->enableLegacyMode();
$encData = $objenc->locateEncryptedData($dom);
$objenc->setNode($encData);
$info = $objenc->locateKeyInfo(new XMLSecurityKey(XMLSecurityKey::AES256_GCM));
echo 'base key AES-256 over AES-128 data: expected=' . var_export($info->getExpectedSessionKeySize(), true) . "\n";

/* setExpectedSessionKeySize() accepts only 16, 24, 32 or null. */
$k = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
foreach (array(16, 24, 32, null, 0, 1, 20, 48, 128, -16) as $size) {
    try {
        $k->setExpectedSessionKeySize($size);
        echo 'set ' . var_export($size, true) . ': ' . var_export($k->getExpectedSessionKeySize(), true) . "\n";
    } catch (Exception $e) {
        echo 'set ' . var_export($size, true) . ': ' . $e->getMessage() . ', kept ' . var_export($k->getExpectedSessionKeySize(), true) . "\n";
    }
}
?>
--EXPECT--
default instance embedded: rejected (RSA-1.5 key transport is disabled)
default instance retrieval: rejected (RSA-1.5 key transport is disabled)
default static embedded: rejected (RSA-1.5 key transport is disabled)
default static retrieval: rejected (RSA-1.5 key transport is disabled)
legacy aes128-gcm:
  instance embedded valid: expected=16, 16 bytes, decrypted secret
  instance embedded undecryptable: 16 bytes, random, decryptNode: uniform
  instance retrieval valid: expected=16, 16 bytes, decrypted secret
  instance retrieval undecryptable: 16 bytes, random, decryptNode: uniform
  static embedded valid: expected=16, 16 bytes, decrypted secret
  static embedded undecryptable: 16 bytes, random, decryptNode: uniform
  static retrieval valid: expected=16, 16 bytes, decrypted secret
  static retrieval undecryptable: 16 bytes, random, decryptNode: uniform
legacy aes192-gcm:
  instance embedded valid: expected=24, 24 bytes, decrypted secret
  instance embedded undecryptable: 24 bytes, random, decryptNode: uniform
  instance retrieval valid: expected=24, 24 bytes, decrypted secret
  instance retrieval undecryptable: 24 bytes, random, decryptNode: uniform
  static embedded valid: expected=24, 24 bytes, decrypted secret
  static embedded undecryptable: 24 bytes, random, decryptNode: uniform
  static retrieval valid: expected=24, 24 bytes, decrypted secret
  static retrieval undecryptable: 24 bytes, random, decryptNode: uniform
legacy aes256-gcm:
  instance embedded valid: expected=32, 32 bytes, decrypted secret
  instance embedded undecryptable: 32 bytes, random, decryptNode: uniform
  instance retrieval valid: expected=32, 32 bytes, decrypted secret
  instance retrieval undecryptable: 32 bytes, random, decryptNode: uniform
  static embedded valid: expected=32, 32 bytes, decrypted secret
  static embedded undecryptable: 32 bytes, random, decryptNode: uniform
  static retrieval valid: expected=32, 32 bytes, decrypted secret
  static retrieval undecryptable: 32 bytes, random, decryptNode: uniform
legacy aes128-cbc:
  instance embedded valid: expected=16, 16 bytes, decrypted secret
  instance embedded undecryptable: 16 bytes, random, decryptNode: uniform
  instance retrieval valid: expected=16, 16 bytes, decrypted secret
  instance retrieval undecryptable: 16 bytes, random, decryptNode: uniform
  static embedded valid: expected=16, 16 bytes, decrypted secret
  static embedded undecryptable: 16 bytes, random, decryptNode: uniform
  static retrieval valid: expected=16, 16 bytes, decrypted secret
  static retrieval undecryptable: 16 bytes, random, decryptNode: uniform
legacy aes192-cbc:
  instance embedded valid: expected=24, 24 bytes, decrypted secret
  instance embedded undecryptable: 24 bytes, random, decryptNode: uniform
  instance retrieval valid: expected=24, 24 bytes, decrypted secret
  instance retrieval undecryptable: 24 bytes, random, decryptNode: uniform
  static embedded valid: expected=24, 24 bytes, decrypted secret
  static embedded undecryptable: 24 bytes, random, decryptNode: uniform
  static retrieval valid: expected=24, 24 bytes, decrypted secret
  static retrieval undecryptable: 24 bytes, random, decryptNode: uniform
legacy aes256-cbc:
  instance embedded valid: expected=32, 32 bytes, decrypted secret
  instance embedded undecryptable: 32 bytes, random, decryptNode: uniform
  instance retrieval valid: expected=32, 32 bytes, decrypted secret
  instance retrieval undecryptable: 32 bytes, random, decryptNode: uniform
  static embedded valid: expected=32, 32 bytes, decrypted secret
  static embedded undecryptable: 32 bytes, random, decryptNode: uniform
  static retrieval valid: expected=32, 32 bytes, decrypted secret
  static retrieval undecryptable: 32 bytes, random, decryptNode: uniform
legacy tripledes-cbc:
  instance embedded valid: expected=24, 24 bytes, decrypted secret
  instance embedded undecryptable: 24 bytes, random, decryptNode: uniform
  instance retrieval valid: expected=24, 24 bytes, decrypted secret
  instance retrieval undecryptable: 24 bytes, random, decryptNode: uniform
  static embedded valid: expected=24, 24 bytes, decrypted secret
  static embedded undecryptable: 24 bytes, random, decryptNode: uniform
  static retrieval valid: expected=24, 24 bytes, decrypted secret
  static retrieval undecryptable: 24 bytes, random, decryptNode: uniform
opt-in aes128-gcm:
  instance embedded valid: expected=16, 16 bytes, decrypted secret
  instance embedded undecryptable: 16 bytes, random, decryptNode: uniform
  instance retrieval valid: expected=16, 16 bytes, decrypted secret
  instance retrieval undecryptable: 16 bytes, random, decryptNode: uniform
  static embedded valid: expected=16, 16 bytes, decrypted secret
  static embedded undecryptable: 16 bytes, random, decryptNode: uniform
  static retrieval valid: expected=16, 16 bytes, decrypted secret
  static retrieval undecryptable: 16 bytes, random, decryptNode: uniform
opt-in aes192-gcm:
  instance embedded valid: expected=24, 24 bytes, decrypted secret
  instance embedded undecryptable: 24 bytes, random, decryptNode: uniform
  instance retrieval valid: expected=24, 24 bytes, decrypted secret
  instance retrieval undecryptable: 24 bytes, random, decryptNode: uniform
  static embedded valid: expected=24, 24 bytes, decrypted secret
  static embedded undecryptable: 24 bytes, random, decryptNode: uniform
  static retrieval valid: expected=24, 24 bytes, decrypted secret
  static retrieval undecryptable: 24 bytes, random, decryptNode: uniform
opt-in aes256-gcm:
  instance embedded valid: expected=32, 32 bytes, decrypted secret
  instance embedded undecryptable: 32 bytes, random, decryptNode: uniform
  instance retrieval valid: expected=32, 32 bytes, decrypted secret
  instance retrieval undecryptable: 32 bytes, random, decryptNode: uniform
  static embedded valid: expected=32, 32 bytes, decrypted secret
  static embedded undecryptable: 32 bytes, random, decryptNode: uniform
  static retrieval valid: expected=32, 32 bytes, decrypted secret
  static retrieval undecryptable: 32 bytes, random, decryptNode: uniform
opt-in aes128-cbc:
  instance embedded valid: expected=16, 16 bytes, decrypted secret
  instance embedded undecryptable: 16 bytes, random, decryptNode: uniform
  instance retrieval valid: expected=16, 16 bytes, decrypted secret
  instance retrieval undecryptable: 16 bytes, random, decryptNode: uniform
  static embedded valid: expected=16, 16 bytes, decrypted secret
  static embedded undecryptable: 16 bytes, random, decryptNode: uniform
  static retrieval valid: expected=16, 16 bytes, decrypted secret
  static retrieval undecryptable: 16 bytes, random, decryptNode: uniform
opt-in aes192-cbc:
  instance embedded valid: expected=24, 24 bytes, decrypted secret
  instance embedded undecryptable: 24 bytes, random, decryptNode: uniform
  instance retrieval valid: expected=24, 24 bytes, decrypted secret
  instance retrieval undecryptable: 24 bytes, random, decryptNode: uniform
  static embedded valid: expected=24, 24 bytes, decrypted secret
  static embedded undecryptable: 24 bytes, random, decryptNode: uniform
  static retrieval valid: expected=24, 24 bytes, decrypted secret
  static retrieval undecryptable: 24 bytes, random, decryptNode: uniform
opt-in aes256-cbc:
  instance embedded valid: expected=32, 32 bytes, decrypted secret
  instance embedded undecryptable: 32 bytes, random, decryptNode: uniform
  instance retrieval valid: expected=32, 32 bytes, decrypted secret
  instance retrieval undecryptable: 32 bytes, random, decryptNode: uniform
  static embedded valid: expected=32, 32 bytes, decrypted secret
  static embedded undecryptable: 32 bytes, random, decryptNode: uniform
  static retrieval valid: expected=32, 32 bytes, decrypted secret
  static retrieval undecryptable: 32 bytes, random, decryptNode: uniform
opt-in tripledes-cbc:
  instance embedded valid: expected=24, 24 bytes, decrypted secret
  instance embedded undecryptable: 24 bytes, random, decryptNode: uniform
  instance retrieval valid: expected=24, 24 bytes, decrypted secret
  instance retrieval undecryptable: 24 bytes, random, decryptNode: uniform
  static embedded valid: expected=24, 24 bytes, decrypted secret
  static embedded undecryptable: 24 bytes, random, decryptNode: uniform
  static retrieval valid: expected=24, 24 bytes, decrypted secret
  static retrieval undecryptable: 24 bytes, random, decryptNode: uniform
opt-in without CBC instance: expected=NULL, data algorithm rejected
opt-in without CBC static: expected=NULL, data algorithm rejected
EncryptedKey start: expected=NULL
base key AES-256 over AES-128 data: expected=32
set 16: 16
set 24: 24
set 32: 32
set NULL: NULL
set 0: Expected session key size must be 16, 24 or 32 bytes, kept NULL
set 1: Expected session key size must be 16, 24 or 32 bytes, kept NULL
set 20: Expected session key size must be 16, 24 or 32 bytes, kept NULL
set 48: Expected session key size must be 16, 24 or 32 bytes, kept NULL
set 128: Expected session key size must be 16, 24 or 32 bytes, kept NULL
set -16: Expected session key size must be 16, 24 or 32 bytes, kept NULL
