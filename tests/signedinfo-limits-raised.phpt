--TEST--
A SignedInfo over the default limits needs an explicit increase on signer and verifier, including in legacy mode
--DESCRIPTION--
A signature with 1,000 References has more than 10,000 SignedInfo nodes.
With the defaults, sign() rejects it and leaves the document unchanged, and
verifyDocument() rejects a signature of that size in default and legacy
mode. After the limit is raised on the signer and on the verifier (to a
larger value or to PHP_INT_MAX) it signs and verifies. A small rsa-sha1
signature still verifies in legacy mode with the default limits.
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

function loadTestKey($type, $algorithm) {
    $k = new XMLSecurityKey($algorithm, array('type' => $type));
    if ($type === 'private') {
        $k->loadKey(dirname(__FILE__) . '/privkey.pem', true);
    } else {
        $k->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
    }
    return $k;
}

function signDoc($refs, $algorithm, $digest, $limit = null, $legacy = false) {
    $doc = new DOMDocument();
    $doc->loadXML('<app:Response xmlns:app="urn:example:app" Id="r1"><app:Assertion>ok</app:Assertion></app:Response>');
    $before = $doc->saveXML();
    $s = new XMLSecurityDSig();
    if ($legacy) {
        $s->enableLegacyMode();
    }
    if ($limit !== null) {
        $s->maxSignedInfoNodes = $limit;
    }
    $s->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    for ($i = 0; $i < $refs; $i++) {
        $s->addReference($doc->documentElement, $digest, array(XMLSecurityDSig::ENVELOPED, XMLSecurityDSig::EXC_C14N), array('overwrite' => false));
    }
    try {
        $s->sign(loadTestKey('private', $algorithm), $doc->documentElement);
        return $doc->saveXML();
    } catch (Exception $e) {
        return $e->getMessage().($doc->saveXML() === $before ? ' (document unchanged)' : ' (document changed)');
    }
}

function verifyDoc($xml, $algorithm, $legacy, $limit = null) {
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    $v = new XMLSecurityDSig();
    if ($legacy) {
        $v->enableLegacyMode();
    }
    if ($limit !== null) {
        $v->maxSignedInfoNodes = $limit;
    }
    try {
        $nodes = $v->verifyDocument(loadTestKey('public', $algorithm), $doc);
        return isset($nodes['r1']) ? 'verified' : 'unexpected nodes';
    } catch (Exception $e) {
        return $e->getMessage();
    }
}

$small = signDoc(5, XMLSecurityKey::RSA_SHA1, XMLSecurityDSig::SHA1, null, true);
echo 'legacy rsa-sha1, default limits: ', verifyDoc($small, XMLSecurityKey::RSA_SHA1, true), "\n";

echo 'sign 1000 References, default limit: ', signDoc(1000, XMLSecurityKey::RSA_SHA256, XMLSecurityDSig::SHA256), "\n";
echo 'sign 1000 References, legacy, default limit: ', signDoc(1000, XMLSecurityKey::RSA_SHA256, XMLSecurityDSig::SHA256, null, true), "\n";
$large = signDoc(1000, XMLSecurityKey::RSA_SHA256, XMLSecurityDSig::SHA256, 20000);
echo 'sign 1000 References, raised limit: ', strpos($large, '<?xml') === 0 ? 'signed' : $large, "\n";
foreach (array(false, true) as $legacy) {
    $mode = $legacy ? 'legacy' : 'default';
    echo $mode, ' verify, default limit: ', verifyDoc($large, XMLSecurityKey::RSA_SHA256, $legacy), "\n";
    echo $mode, ' verify, limit ', $legacy ? 'PHP_INT_MAX' : '20000', ': ',
        verifyDoc($large, XMLSecurityKey::RSA_SHA256, $legacy, $legacy ? PHP_INT_MAX : 20000), "\n";
}
?>
--EXPECT--
legacy rsa-sha1, default limits: verified
sign 1000 References, default limit: Too many nodes in SignedInfo with a max allowed of 10000 (document unchanged)
sign 1000 References, legacy, default limit: Too many nodes in SignedInfo with a max allowed of 10000 (document unchanged)
sign 1000 References, raised limit: signed
default verify, default limit: Too many nodes in SignedInfo with a max allowed of 10000
default verify, limit 20000: verified
legacy verify, default limit: Too many nodes in SignedInfo with a max allowed of 10000
legacy verify, limit PHP_INT_MAX: verified
