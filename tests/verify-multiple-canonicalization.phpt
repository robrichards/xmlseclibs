--TEST--
A Reference with more than one canonicalization transform is rejected on verification unless enabled
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$priv = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
$priv->loadKey(dirname(__FILE__) . '/privkey.pem', true);
$pub = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
$pub->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);

const ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';

function signedDoc(array $transforms) {
    global $priv;
    $doc = new DOMDocument();
    $doc->loadXML('<root xmlns="urn:example:app" xmlns:extra="urn:example:extra"><a>x</a></root>');
    $dsig = new XMLSecurityDSig();
    $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $dsig->addReference($doc, XMLSecurityDSig::SHA256, $transforms, array('force_uri' => true));
    $dsig->sign($priv, $doc->documentElement);
    return $doc->saveXML();
}

function check($xml, $mode, $high) {
    global $pub;
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    $dsig = new XMLSecurityDSig();
    if ($mode === 'legacy') {
        $dsig->enableLegacyMode();
    } elseif ($mode === 'option') {
        $dsig->allowMultipleCanonicalization = true;
    }
    try {
        if ($high) {
            $dsig->verifyDocument($pub, $doc);
            return 'ok';
        }
        $dsig->locateSignature($doc);
        $dsig->canonicalizeSignedInfo();
        $dsig->validateReference();
        return 'ok verify=' . $dsig->verify($pub);
    } catch (Exception $e) {
        return $e->getMessage();
    }
}

$sequences = array(
    'enveloped,exc' => array(ENVELOPED, XMLSecurityDSig::EXC_C14N),
    'enveloped,c14n' => array(ENVELOPED, XMLSecurityDSig::C14N),
    'enveloped,c14n-comments' => array(ENVELOPED, XMLSecurityDSig::C14N_COMMENTS),
    'enveloped,exc-comments' => array(ENVELOPED, XMLSecurityDSig::EXC_C14N_COMMENTS),
    'enveloped,exc,c14n' => array(ENVELOPED, XMLSecurityDSig::EXC_C14N, XMLSecurityDSig::C14N),
    'enveloped,c14n,exc' => array(ENVELOPED, XMLSecurityDSig::C14N, XMLSecurityDSig::EXC_C14N),
    'enveloped,exc,exc' => array(ENVELOPED, XMLSecurityDSig::EXC_C14N, XMLSecurityDSig::EXC_C14N),
);
foreach ($sequences as $label => $transforms) {
    $xml = signedDoc($transforms);
    foreach (array('default', 'option', 'legacy') as $mode) {
        echo "$label $mode low-level: " . check($xml, $mode, false) . "\n";
        echo "$label $mode verifyDocument: " . check($xml, $mode, true) . "\n";
    }
}
?>
--EXPECT--
enveloped,exc default low-level: ok verify=1
enveloped,exc default verifyDocument: ok
enveloped,exc option low-level: ok verify=1
enveloped,exc option verifyDocument: ok
enveloped,exc legacy low-level: ok verify=1
enveloped,exc legacy verifyDocument: ok
enveloped,c14n default low-level: ok verify=1
enveloped,c14n default verifyDocument: ok
enveloped,c14n option low-level: ok verify=1
enveloped,c14n option verifyDocument: ok
enveloped,c14n legacy low-level: ok verify=1
enveloped,c14n legacy verifyDocument: ok
enveloped,c14n-comments default low-level: ok verify=1
enveloped,c14n-comments default verifyDocument: ok
enveloped,c14n-comments option low-level: ok verify=1
enveloped,c14n-comments option verifyDocument: ok
enveloped,c14n-comments legacy low-level: ok verify=1
enveloped,c14n-comments legacy verifyDocument: ok
enveloped,exc-comments default low-level: ok verify=1
enveloped,exc-comments default verifyDocument: ok
enveloped,exc-comments option low-level: ok verify=1
enveloped,exc-comments option verifyDocument: ok
enveloped,exc-comments legacy low-level: ok verify=1
enveloped,exc-comments legacy verifyDocument: ok
enveloped,exc,c14n default low-level: A Reference with more than one canonicalization Transform is not supported; set XMLSecurityDSig::$allowMultipleCanonicalization = true to apply only the last one
enveloped,exc,c14n default verifyDocument: A Reference with more than one canonicalization Transform is not supported; set XMLSecurityDSig::$allowMultipleCanonicalization = true to apply only the last one
enveloped,exc,c14n option low-level: ok verify=1
enveloped,exc,c14n option verifyDocument: ok
enveloped,exc,c14n legacy low-level: ok verify=1
enveloped,exc,c14n legacy verifyDocument: ok
enveloped,c14n,exc default low-level: A Reference with more than one canonicalization Transform is not supported; set XMLSecurityDSig::$allowMultipleCanonicalization = true to apply only the last one
enveloped,c14n,exc default verifyDocument: A Reference with more than one canonicalization Transform is not supported; set XMLSecurityDSig::$allowMultipleCanonicalization = true to apply only the last one
enveloped,c14n,exc option low-level: ok verify=1
enveloped,c14n,exc option verifyDocument: ok
enveloped,c14n,exc legacy low-level: ok verify=1
enveloped,c14n,exc legacy verifyDocument: ok
enveloped,exc,exc default low-level: A Reference with more than one canonicalization Transform is not supported; set XMLSecurityDSig::$allowMultipleCanonicalization = true to apply only the last one
enveloped,exc,exc default verifyDocument: A Reference with more than one canonicalization Transform is not supported; set XMLSecurityDSig::$allowMultipleCanonicalization = true to apply only the last one
enveloped,exc,exc option low-level: ok verify=1
enveloped,exc,exc option verifyDocument: ok
enveloped,exc,exc legacy low-level: ok verify=1
enveloped,exc,exc legacy verifyDocument: ok
