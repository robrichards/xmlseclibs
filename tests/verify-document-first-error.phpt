--TEST--
verifyDocument() reports the SignatureMethod and SignatureValue checks before SignedInfo structure found during canonicalization
--DESCRIPTION--
verifyDocument() canonicalizes SignedInfo only after verify() has checked
the SignatureMethod, the key type, the algorithm allowlist and the
SignatureValue. For a document with more than one error, the first of
those checks that fails is reported. A document whose only error is a
duplicate CanonicalizationMethod still reports it.
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
$key->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);

$c14n = '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>';
$sha256 = '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>';
$sha1 = '<ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>';
$ref = '<ds:Reference URI="#r1"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>';
function doc($signedInfo, $value = '<ds:SignatureValue>AAAA</ds:SignatureValue>') {
    return '<Root Id="r1"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'.$signedInfo.$value.'</ds:Signature></Root>';
}

$cases = array(
    'duplicate CanonicalizationMethod and rsa-sha1 for an rsa-sha256 key' => doc('<ds:SignedInfo>'.$c14n.$c14n.$sha1.$ref.'</ds:SignedInfo>'),
    'duplicate SignatureMethod' => doc('<ds:SignedInfo>'.$c14n.$sha256.$sha256.$ref.'</ds:SignedInfo>'),
    'no SignedInfo' => doc(''),
    'duplicate CanonicalizationMethod and no SignatureValue' => doc('<ds:SignedInfo>'.$c14n.$c14n.$sha256.$ref.'</ds:SignedInfo>', ''),
    'unknown CanonicalizationMethod and SignatureValue not Base64' => doc('<ds:SignedInfo><ds:CanonicalizationMethod Algorithm="urn:example:c14n"/>'.$sha256.$ref.'</ds:SignedInfo>', '<ds:SignatureValue>***</ds:SignatureValue>'),
    'duplicate CanonicalizationMethod only' => doc('<ds:SignedInfo>'.$c14n.$c14n.$sha256.$ref.'</ds:SignedInfo>'),
);
foreach (array(false, true) as $legacy) {
    foreach ($cases as $label => $xml) {
        $doc = new DOMDocument();
        $doc->loadXML($xml);
        $v = new XMLSecurityDSig();
        if ($legacy) {
            $v->enableLegacyMode();
        }
        try {
            $v->verifyDocument($key, $doc);
            $result = 'verified';
        } catch (Exception $e) {
            $result = $e->getMessage();
        }
        echo $legacy ? 'legacy ' : 'default ', $label, ': ', $result, "\n";
    }
}
?>
--EXPECT--
default duplicate CanonicalizationMethod and rsa-sha1 for an rsa-sha256 key: SignatureMethod algorithm does not match the supplied key type
default duplicate SignatureMethod: Invalid structure - Expected exactly one SignatureMethod element
default no SignedInfo: Invalid structure - Expected exactly one SignatureMethod element
default duplicate CanonicalizationMethod and no SignatureValue: Invalid structure - Expected exactly one SignatureValue element
default unknown CanonicalizationMethod and SignatureValue not Base64: SignatureValue is not valid Base64
default duplicate CanonicalizationMethod only: Invalid structure - Too many CanonicalizationMethod elements found
legacy duplicate CanonicalizationMethod and rsa-sha1 for an rsa-sha256 key: SignatureMethod algorithm does not match the supplied key type
legacy duplicate SignatureMethod: Invalid structure - Expected exactly one SignatureMethod element
legacy no SignedInfo: Invalid structure - Expected exactly one SignatureMethod element
legacy duplicate CanonicalizationMethod and no SignatureValue: Invalid structure - Expected exactly one SignatureValue element
legacy unknown CanonicalizationMethod and SignatureValue not Base64: SignatureValue is not valid Base64
legacy duplicate CanonicalizationMethod only: Invalid structure - Too many CanonicalizationMethod elements found
