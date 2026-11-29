--TEST--
RSA-OAEP EncryptedKey lookup sets and checks no key size, whatever size the data key reports
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/* A caller-supplied data key provider that reports a 64-byte key size. */
class DataKey64 extends XMLSecurityKey
{
    public function __construct()
    {
        parent::__construct(XMLSecurityKey::AES256_CBC);
    }

    public function getSymmetricKeySize(): ?int
    {
        return 64;
    }
}

/*
 * An EncryptedKey ($transport) over AES-256-CBC data, embedded in the
 * EncryptedData's KeyInfo or, with $retrieval, referenced by a
 * RetrievalMethod. Returns the document and the data key.
 */
function buildDocument($transport, $retrieval)
{
    $pub = new XMLSecurityKey($transport, array('type' => 'public'));
    $pub->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
    $dom = new DOMDocument();
    $dom->loadXML('<Root><Item>secret</Item></Root>');
    $symKey = new XMLSecurityKey(XMLSecurityKey::AES256_CBC);
    $symKey->generateSessionKey();
    $enc = new XMLSecEnc();
    $enc->enableLegacyMode();
    $enc->setNode($dom->documentElement->firstChild);
    $enc->encryptKey($pub, $symKey);
    $enc->type = XMLSecEnc::Element;
    $enc->encryptNode($symKey);
    if ($retrieval) {
        $x = new DOMXPath($dom);
        $x->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
        $ek = $x->query('//xenc:EncryptedKey')->item(0);
        $keyInfo = $ek->parentNode;
        $ek->setAttribute('Id', 'ek1');
        $dom->documentElement->appendChild($ek);
        $rm = $dom->createElementNS(XMLSecurityDSig::XMLDSIGNS, 'dsig:RetrievalMethod');
        $rm->setAttribute('URI', '#ek1');
        $rm->setAttribute('Type', 'http://www.w3.org/2001/04/xmlenc#EncryptedKey');
        $keyInfo->appendChild($rm);
    }
    return array($dom, $symKey->key);
}

function lookup($dom, $baseKey, $path, $legacy)
{
    $objenc = new XMLSecEnc();
    if ($legacy) {
        $objenc->enableLegacyMode();
    }
    $encData = $objenc->locateEncryptedData($dom);
    $objenc->setNode($encData);
    if ($path === 'static') {
        return XMLSecEnc::staticLocateKeyInfo(
            $baseKey, $encData, 0, $objenc->allowRSA15KeyTransport,
            $objenc->allowedKeyAlgorithms, $objenc->allowedDataAlgorithms
        );
    }
    return $objenc->locateKeyInfo($baseKey);
}

$transports = array(
    'rsa-oaep-mgf1p' => XMLSecurityKey::RSA_OAEP_MGF1P,
    'rsa-oaep' => XMLSecurityKey::RSA_OAEP,
);
$bases = array(
    '64-byte provider' => function () { return new DataKey64(); },
    'aes128 key' => function () { return new XMLSecurityKey(XMLSecurityKey::AES128_GCM); },
    'no base key' => function () { return null; },
);
foreach (array(false, true) as $legacy) {
    foreach ($transports as $name => $transport) {
        foreach (array('static', 'instance') as $path) {
            foreach (array('embedded' => false, 'retrieval' => true) as $form => $retrieval) {
                foreach ($bases as $baseName => $base) {
                    list($dom, $dataKey) = buildDocument($transport, $retrieval);
                    $label = ($legacy ? 'legacy ' : '') . "$name $path $form, $baseName";
                    try {
                        $info = lookup($dom, $base(), $path, $legacy);
                        $info->loadKey(dirname(__FILE__) . '/privkey.pem', true);
                        $key = $info->encryptedCtx->decryptKey($info);
                        echo "$label: " . $info->getAlgorithm() . ', expected='
                            . var_export($info->getExpectedSessionKeySize(), true) . ', '
                            . ($key === $dataKey ? 'data key unwrapped' : 'wrong key') . "\n";
                    } catch (Exception $e) {
                        echo "$label: " . $e->getMessage() . "\n";
                    }
                }
            }
        }
    }
}

/* RSA-1.5 (legacy mode) still takes and checks the data key size. */
foreach (array('static', 'instance') as $path) {
    list($dom) = buildDocument(XMLSecurityKey::RSA_1_5, false);
    try {
        lookup($dom, new DataKey64(), $path, true);
        echo "legacy rsa-1_5 $path, 64-byte provider: unexpected success\n";
    } catch (Exception $e) {
        echo "legacy rsa-1_5 $path, 64-byte provider: " . $e->getMessage() . "\n";
    }
    $info = lookup($dom, new XMLSecurityKey(XMLSecurityKey::AES128_GCM), $path, true);
    echo "legacy rsa-1_5 $path, aes128 key: expected=" . var_export($info->getExpectedSessionKeySize(), true) . "\n";
    $info = lookup($dom, null, $path, true);
    echo "legacy rsa-1_5 $path, no base key: expected=" . var_export($info->getExpectedSessionKeySize(), true) . "\n";
}

/*
 * The same 64-byte provider, with a CipherValue that is not an RSA
 * ciphertext and no private key loaded: the RSA-1.5 lookup is rejected from
 * the data key size alone, and the RSA-OAEP lookup still returns the key.
 * The lookups do not read the CipherValue.
 */
foreach (array('rsa-1_5' => XMLSecurityKey::RSA_1_5, 'rsa-oaep-mgf1p' => XMLSecurityKey::RSA_OAEP_MGF1P, 'rsa-oaep' => XMLSecurityKey::RSA_OAEP) as $name => $transport) {
    foreach (array('random bytes' => base64_encode(random_bytes(256)), 'not base64' => '%%% not base64 %%%', 'empty' => '') as $cipherName => $cipherValue) {
        foreach (array('static', 'instance') as $path) {
            list($dom) = buildDocument($transport, false);
            $x = new DOMXPath($dom);
            $x->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
            $x->query('//xenc:EncryptedKey/xenc:CipherData/xenc:CipherValue')->item(0)->textContent = $cipherValue;
            try {
                $info = lookup($dom, new DataKey64(), $path, true);
                echo "legacy $name $path, 64-byte provider, $cipherName CipherValue: returned " . $info->getAlgorithm()
                    . ', expected=' . var_export($info->getExpectedSessionKeySize(), true) . "\n";
            } catch (Exception $e) {
                echo "legacy $name $path, 64-byte provider, $cipherName CipherValue: " . $e->getMessage() . "\n";
            }
        }
    }
}
?>
--EXPECT--
rsa-oaep-mgf1p static embedded, 64-byte provider: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
rsa-oaep-mgf1p static embedded, aes128 key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
rsa-oaep-mgf1p static embedded, no base key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
rsa-oaep-mgf1p static retrieval, 64-byte provider: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
rsa-oaep-mgf1p static retrieval, aes128 key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
rsa-oaep-mgf1p static retrieval, no base key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
rsa-oaep-mgf1p instance embedded, 64-byte provider: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
rsa-oaep-mgf1p instance embedded, aes128 key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
rsa-oaep-mgf1p instance embedded, no base key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
rsa-oaep-mgf1p instance retrieval, 64-byte provider: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
rsa-oaep-mgf1p instance retrieval, aes128 key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
rsa-oaep-mgf1p instance retrieval, no base key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
rsa-oaep static embedded, 64-byte provider: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
rsa-oaep static embedded, aes128 key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
rsa-oaep static embedded, no base key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
rsa-oaep static retrieval, 64-byte provider: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
rsa-oaep static retrieval, aes128 key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
rsa-oaep static retrieval, no base key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
rsa-oaep instance embedded, 64-byte provider: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
rsa-oaep instance embedded, aes128 key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
rsa-oaep instance embedded, no base key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
rsa-oaep instance retrieval, 64-byte provider: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
rsa-oaep instance retrieval, aes128 key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
rsa-oaep instance retrieval, no base key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
legacy rsa-oaep-mgf1p static embedded, 64-byte provider: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
legacy rsa-oaep-mgf1p static embedded, aes128 key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
legacy rsa-oaep-mgf1p static embedded, no base key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
legacy rsa-oaep-mgf1p static retrieval, 64-byte provider: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
legacy rsa-oaep-mgf1p static retrieval, aes128 key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
legacy rsa-oaep-mgf1p static retrieval, no base key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
legacy rsa-oaep-mgf1p instance embedded, 64-byte provider: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
legacy rsa-oaep-mgf1p instance embedded, aes128 key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
legacy rsa-oaep-mgf1p instance embedded, no base key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
legacy rsa-oaep-mgf1p instance retrieval, 64-byte provider: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
legacy rsa-oaep-mgf1p instance retrieval, aes128 key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
legacy rsa-oaep-mgf1p instance retrieval, no base key: http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL, data key unwrapped
legacy rsa-oaep static embedded, 64-byte provider: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
legacy rsa-oaep static embedded, aes128 key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
legacy rsa-oaep static embedded, no base key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
legacy rsa-oaep static retrieval, 64-byte provider: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
legacy rsa-oaep static retrieval, aes128 key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
legacy rsa-oaep static retrieval, no base key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
legacy rsa-oaep instance embedded, 64-byte provider: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
legacy rsa-oaep instance embedded, aes128 key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
legacy rsa-oaep instance embedded, no base key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
legacy rsa-oaep instance retrieval, 64-byte provider: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
legacy rsa-oaep instance retrieval, aes128 key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
legacy rsa-oaep instance retrieval, no base key: http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL, data key unwrapped
legacy rsa-1_5 static, 64-byte provider: Expected session key size must be 16, 24 or 32 bytes
legacy rsa-1_5 static, aes128 key: expected=16
legacy rsa-1_5 static, no base key: expected=32
legacy rsa-1_5 instance, 64-byte provider: Expected session key size must be 16, 24 or 32 bytes
legacy rsa-1_5 instance, aes128 key: expected=16
legacy rsa-1_5 instance, no base key: expected=32
legacy rsa-1_5 static, 64-byte provider, random bytes CipherValue: Expected session key size must be 16, 24 or 32 bytes
legacy rsa-1_5 instance, 64-byte provider, random bytes CipherValue: Expected session key size must be 16, 24 or 32 bytes
legacy rsa-1_5 static, 64-byte provider, not base64 CipherValue: Expected session key size must be 16, 24 or 32 bytes
legacy rsa-1_5 instance, 64-byte provider, not base64 CipherValue: Expected session key size must be 16, 24 or 32 bytes
legacy rsa-1_5 static, 64-byte provider, empty CipherValue: Expected session key size must be 16, 24 or 32 bytes
legacy rsa-1_5 instance, 64-byte provider, empty CipherValue: Expected session key size must be 16, 24 or 32 bytes
legacy rsa-oaep-mgf1p static, 64-byte provider, random bytes CipherValue: returned http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL
legacy rsa-oaep-mgf1p instance, 64-byte provider, random bytes CipherValue: returned http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL
legacy rsa-oaep-mgf1p static, 64-byte provider, not base64 CipherValue: returned http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL
legacy rsa-oaep-mgf1p instance, 64-byte provider, not base64 CipherValue: returned http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL
legacy rsa-oaep-mgf1p static, 64-byte provider, empty CipherValue: returned http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL
legacy rsa-oaep-mgf1p instance, 64-byte provider, empty CipherValue: returned http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, expected=NULL
legacy rsa-oaep static, 64-byte provider, random bytes CipherValue: returned http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL
legacy rsa-oaep instance, 64-byte provider, random bytes CipherValue: returned http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL
legacy rsa-oaep static, 64-byte provider, not base64 CipherValue: returned http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL
legacy rsa-oaep instance, 64-byte provider, not base64 CipherValue: returned http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL
legacy rsa-oaep static, 64-byte provider, empty CipherValue: returned http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL
legacy rsa-oaep instance, 64-byte provider, empty CipherValue: returned http://www.w3.org/2009/xmlenc11#rsa-oaep, expected=NULL
