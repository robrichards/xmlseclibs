--TEST--
HMAC signing and verification require a non-empty key
--FILE--
<?php
require dirname(__FILE__) . '/../xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

class HmacEmptyString
{
    public function __toString()
    {
        return '';
    }
}

function signedDocument($algorithm, $secret)
{
    $doc = new DOMDocument();
    $doc->loadXML('<root><value>sample</value></root>');
    $dsig = new XMLSecurityDSig();
    $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $dsig->addReference($doc, XMLSecurityDSig::SHA256,
        array('http://www.w3.org/2000/09/xmldsig#enveloped-signature'), array('force_uri' => true));
    $key = new XMLSecurityKey($algorithm);
    $key->loadKey('fixture secret');
    $dsig->sign($key, $doc->documentElement);

    // Replace the SignatureValue with one computed directly from $secret.
    $reader = new XMLSecurityDSig();
    $reader->locateSignature($doc);
    $value = hash_hmac('sha1', $reader->canonicalizeSignedInfo(), $secret, true);
    $doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'SignatureValue')->item(0)->nodeValue
        = base64_encode($value);
    return $doc->saveXML();
}

function verifyXml($xml, $key)
{
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    $dsig = new XMLSecurityDSig();
    $dsig->locateSignature($doc);
    $dsig->canonicalizeSignedInfo();
    $dsig->validateReference();
    // A null $key uses the key object located in the document, with no key loaded.
    return $dsig->verify($key === null ? $dsig->locateKey() : $key);
}

function checkEmpty($label, $key, $xml)
{
    try {
        $key->signData('sample');
        $sign = false;
    } catch (Exception $e) {
        $sign = $e->getMessage() === 'Invalid HMAC key material';
    }
    $verify = $key->verifySignature('sample', hash_hmac('sha1', 'sample', '', true)) === false;
    echo $label, ': ', ($sign && $verify && verifyXml($xml, $key) === false ? 'ok' : 'failed'), "\n";
}

$xml = signedDocument(XMLSecurityKey::HMAC_SHA1, '');
checkEmpty('unset', new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1), $xml);
foreach (array('null' => null, 'false' => false, 'empty string' => '', 'stringable' => new HmacEmptyString())
    as $label => $value) {
    $key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
    $key->loadKey($value);
    checkEmpty('loaded ' . $label, $key, $xml);
    $key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
    $key->key = $value;
    checkEmpty('assigned ' . $label, $key, $xml);
}

$path = tempnam(sys_get_temp_dir(), 'xmlsec-hmac-');
$key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
$key->loadKey($path, true);
checkEmpty('empty file', $key, $xml);
unlink($path);
$key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
@$key->loadKey($path, true);
checkEmpty('missing file', $key, $xml);
echo 'located key: ', (verifyXml($xml, null) === false ? 'ok' : 'failed'), "\n";

// Any non-empty secret remains usable, including "0", and the object can be reused.
foreach (array('0', 'fixture secret') as $secret) {
    $key->loadKey($secret);
    echo "'$secret': ", (verifyXml(signedDocument(XMLSecurityKey::HMAC_SHA1, $secret), $key) === true
        ? 'ok' : 'failed'), "\n";
}
?>
--EXPECT--
unset: ok
loaded null: ok
assigned null: ok
loaded false: ok
assigned false: ok
loaded empty string: ok
assigned empty string: ok
loaded stringable: ok
assigned stringable: ok
empty file: ok
missing file: ok
located key: ok
'0': ok
'fixture secret': ok
