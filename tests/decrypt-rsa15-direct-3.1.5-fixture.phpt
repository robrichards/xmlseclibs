--TEST--
decryptNode() declines EncryptedData encrypted directly with RSA-1.5, including the xmlseclibs 3.1.5 fixture
--FILE--
<?php
/*
 * fixtures/xmlseclibs-3.1.5/rsa15-direct-element.xml was produced by
 * xmlseclibs 3.1.5 (see fixtures/xmlseclibs-3.1.5/README.md): the Item
 * element of <Root xmlns="urn:xmlseclibs-3.1.5"><Item>direct payload</Item></Root>
 * encrypted with encryptNode() and an XMLSecurityKey::RSA_1_5 public key
 * loaded from mycert.pem, Type Element, with no EncryptedKey. Do not
 * regenerate it with the current library.
 *
 * The built-in key implementation does not decrypt this input in any mode.
 * The valid fixture and structurally valid copies with ciphertext that does
 * not decrypt must all reach the same capability error, with and without
 * replacement, and leave the document unchanged.
 */
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Crypt\RSA;

/* A provider-backed reader, as used for a controlled conversion of an archive. */
class ProviderReaderKey extends XMLSecurityKey
{
    public function decryptData($data)
    {
        $key = PublicKeyLoader::load(file_get_contents(dirname(__FILE__) . '/privkey.pem'));
        return $key->withPadding(RSA::ENCRYPTION_PKCS1)->decrypt($data);
    }
}

function fixtureDocument($cipherValue)
{
    $doc = new DOMDocument();
    $doc->load(dirname(__FILE__) . '/fixtures/xmlseclibs-3.1.5/rsa15-direct-element.xml');
    if ($cipherValue !== null) {
        $x = new DOMXPath($doc);
        $x->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
        $x->query('//xenc:CipherValue')->item(0)->textContent = base64_encode($cipherValue);
    }
    return $doc;
}

function decryptFixture($configure, $cipherValue, $replace)
{
    $doc = fixtureDocument($cipherValue);
    $before = $doc->saveXML();
    $enc = new XMLSecEnc();
    $configure($enc);
    try {
        $encData = $enc->locateEncryptedData($doc);
        $enc->setNode($encData);
        $enc->type = $encData->getAttribute('Type');
        $key = $enc->locateKey();
        $key->loadKey(dirname(__FILE__) . '/privkey.pem', true);
        $enc->decryptNode($key, $replace);
        return 'unexpected success';
    } catch (Exception $e) {
        $message = $e->getMessage();
        if (str_starts_with($message, XMLSecurityKey::DIRECT_RSA15_DECRYPTION_UNSUPPORTED)) {
            $result = 'not supported';
        } elseif (str_starts_with($message, 'RSA-1.5 key transport is disabled')) {
            $result = 'rejected (RSA-1.5 key transport is disabled)';
        } else {
            $result = 'unexpected exception: ' . get_class($e) . ': ' . $message;
        }
        return $result . ', document ' . ($doc->saveXML() === $before ? 'unchanged' : 'changed');
    }
}

$modes = array(
    'default' => function ($enc) {},
    'legacy' => function ($enc) { $enc->enableLegacyMode(); },
    'opt-in' => function ($enc) {
        $enc->allowRSA15KeyTransport = true;
        $enc->allowedKeyAlgorithms[] = XMLSecurityKey::RSA_1_5;
    },
);
$inputs = array(
    '3.1.5 fixture' => null,
    /* Integer not below the 2048-bit modulus. */
    'invalid ciphertext (>= modulus)' => str_repeat("\xff", 256),
    /* Below the modulus, so it decrypts to bytes without PKCS#1 v1.5 padding. */
    'invalid ciphertext (bad padding)' => "\x00" . str_repeat("\x5a", 255),
);
foreach ($modes as $label => $configure) {
    foreach ($inputs as $inputLabel => $cipherValue) {
        foreach (array('raw' => false, 'replace' => true) as $replaceLabel => $replace) {
            echo "$label, $inputLabel, $replaceLabel: " . decryptFixture($configure, $cipherValue, $replace) . "\n";
        }
    }
}

/* The full message names the prefix and the sender-side alternative. */
$doc = fixtureDocument(null);
$enc = (new XMLSecEnc())->enableLegacyMode();
$encData = $enc->locateEncryptedData($doc);
$enc->setNode($encData);
$enc->type = $encData->getAttribute('Type');
$key = $enc->locateKey();
$key->loadKey(dirname(__FILE__) . '/privkey.pem', true);
try {
    $enc->decryptNode($key, false);
} catch (Exception $e) {
    echo $e->getMessage() . "\n";
}

/* The fixture itself is valid: a provider-backed reader recovers the exact content and document. */
foreach (array('raw' => false, 'replace' => true) as $replaceLabel => $replace) {
    $doc = fixtureDocument(null);
    $enc = (new XMLSecEnc())->enableLegacyMode();
    $encData = $enc->locateEncryptedData($doc);
    $enc->setNode($encData);
    $enc->type = $encData->getAttribute('Type');
    $out = $enc->decryptNode(new ProviderReaderKey(XMLSecurityKey::RSA_1_5, array('type' => 'private')), $replace);
    echo "provider reader $replaceLabel: " . ($replace ? $doc->saveXML($doc->documentElement) : $out) . "\n";
}
?>
--EXPECT--
default, 3.1.5 fixture, raw: rejected (RSA-1.5 key transport is disabled), document unchanged
default, 3.1.5 fixture, replace: rejected (RSA-1.5 key transport is disabled), document unchanged
default, invalid ciphertext (>= modulus), raw: rejected (RSA-1.5 key transport is disabled), document unchanged
default, invalid ciphertext (>= modulus), replace: rejected (RSA-1.5 key transport is disabled), document unchanged
default, invalid ciphertext (bad padding), raw: rejected (RSA-1.5 key transport is disabled), document unchanged
default, invalid ciphertext (bad padding), replace: rejected (RSA-1.5 key transport is disabled), document unchanged
legacy, 3.1.5 fixture, raw: not supported, document unchanged
legacy, 3.1.5 fixture, replace: not supported, document unchanged
legacy, invalid ciphertext (>= modulus), raw: not supported, document unchanged
legacy, invalid ciphertext (>= modulus), replace: not supported, document unchanged
legacy, invalid ciphertext (bad padding), raw: not supported, document unchanged
legacy, invalid ciphertext (bad padding), replace: not supported, document unchanged
opt-in, 3.1.5 fixture, raw: not supported, document unchanged
opt-in, 3.1.5 fixture, replace: not supported, document unchanged
opt-in, invalid ciphertext (>= modulus), raw: not supported, document unchanged
opt-in, invalid ciphertext (>= modulus), replace: not supported, document unchanged
opt-in, invalid ciphertext (bad padding), raw: not supported, document unchanged
opt-in, invalid ciphertext (bad padding), replace: not supported, document unchanged
Decrypting EncryptedData encrypted directly with RSA-1.5 is not supported by the built-in key implementation; encrypt the XML content with AES-GCM and wrap the AES key with RSA-OAEP in an EncryptedKey
provider reader raw: <Item>direct payload</Item>
provider reader replace: <Root xmlns="urn:xmlseclibs-3.1.5"><Item>direct payload</Item></Root>
