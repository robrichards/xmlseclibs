--TEST--
HMAC signing and verification require a non-empty key
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

function outcome($call)
{
    try {
        return var_export($call(), true);
    } catch (Exception $e) {
        return 'EXCEPTION: ' . $e->getMessage();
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

function verifyLowLevel($xml, $key)
{
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    $dsig = new XMLSecurityDSig();
    $dsig->enableLegacyMode();
    $dsig->locateSignature($doc);
    $dsig->canonicalizeSignedInfo();
    $dsig->validateReference();
    $result = outcome(function () use ($dsig, $key) { return $dsig->verify($key); });
    return $result . ', nodes: ' . ($dsig->getValidatedNodes() === null ? 'none' : 'set');
}

function verifyHighLevel($xml, $key, $legacy)
{
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    $dsig = new XMLSecurityDSig();
    if ($legacy) {
        $dsig->enableLegacyMode();
    } else {
        $dsig->allowedSignatureAlgorithms = array(XMLSecurityKey::HMAC_SHA1);
    }
    return outcome(function () use ($dsig, $key, $doc) { return count($dsig->verifyDocument($key, $doc)); });
}

$emptyFile = tempnam(sys_get_temp_dir(), 'xmlsec-hmac-');
$loaded = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
$loaded->loadKey('');
$assigned = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
$assigned->key = '';
$file = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
$file->loadKey($emptyFile, true);
unlink($emptyFile);

$xml = signedDocument(XMLSecurityKey::HMAC_SHA1, '');
foreach (array('loaded' => $loaded, 'assigned' => $assigned, 'file' => $file) as $label => $key) {
    echo $label, "\n";
    echo '  sign: ', outcome(function () use ($key) { return $key->signData('sample'); }), "\n";
    echo '  verify: ', outcome(function () use ($key) {
        return $key->verifySignature('sample', hash_hmac('sha1', 'sample', '', true));
    }), "\n";
    echo '  low level: ', verifyLowLevel($xml, $key), "\n";
    echo '  verifyDocument: ', verifyHighLevel($xml, $key, false), "\n";
    echo '  verifyDocument legacy: ', verifyHighLevel($xml, $key, true), "\n";
}

/* Any non-empty secret remains usable, including "0", and the object can be reused. */
foreach (array('0', 'fixture secret') as $secret) {
    $loaded->loadKey($secret);
    $xml = signedDocument(XMLSecurityKey::HMAC_SHA1, $secret);
    echo "'$secret': ", verifyLowLevel($xml, $loaded), ', ', verifyHighLevel($xml, $loaded, true), "\n";
}
?>
--EXPECT--
loaded
  sign: EXCEPTION: HMAC key is empty
  verify: EXCEPTION: Cannot verify signature: the HMAC key is empty
  low level: EXCEPTION: Cannot verify signature: the HMAC key is empty, nodes: none
  verifyDocument: EXCEPTION: Cannot verify signature: the HMAC key is empty
  verifyDocument legacy: EXCEPTION: Cannot verify signature: the HMAC key is empty
assigned
  sign: EXCEPTION: HMAC key is empty
  verify: EXCEPTION: Cannot verify signature: the HMAC key is empty
  low level: EXCEPTION: Cannot verify signature: the HMAC key is empty, nodes: none
  verifyDocument: EXCEPTION: Cannot verify signature: the HMAC key is empty
  verifyDocument legacy: EXCEPTION: Cannot verify signature: the HMAC key is empty
file
  sign: EXCEPTION: HMAC key is empty
  verify: EXCEPTION: Cannot verify signature: the HMAC key is empty
  low level: EXCEPTION: Cannot verify signature: the HMAC key is empty, nodes: none
  verifyDocument: EXCEPTION: Cannot verify signature: the HMAC key is empty
  verifyDocument legacy: EXCEPTION: Cannot verify signature: the HMAC key is empty
'0': 1, nodes: set, 1
'fixture secret': 1, nodes: set, 1
