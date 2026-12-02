--TEST--
sign() with a parent node checks the namespace declaration limit in the destination context and rolls back
--DESCRIPTION--
The Signature template alone has one namespace declaration (xmlns:ds) and
is within a limit of 1. Attached to a destination that declares two more
prefixes, SignedInfo has three declarations in scope of its ancestors, so
sign($key, $parent) throws before SignedInfo is canonicalized. The
destination document is unchanged byte for byte, the template is unchanged,
and a retry on the same signer with the limit raised to 3 adds exactly one
Signature, which verifies with a verifier limit of 3 and is rejected with a
verifier limit of 2. Covered in default and legacy mode.
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

class RecordingSigner extends XMLSecurityDSig {
    public $signedInfoCalls = 0;

    protected function canonicalizeData($node, $canonicalmethod, $arXPath = null, $prefixList = null) {
        if ($node instanceof DOMElement && $node->localName === 'SignedInfo'
            && $node->namespaceURI === XMLSecurityDSig::XMLDSIGNS) {
            $this->signedInfoCalls++;
        }
        return parent::canonicalizeData($node, $canonicalmethod, $arXPath, $prefixList);
    }
}

function privateKey() {
    $k = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
    $k->loadKey(dirname(__FILE__) . '/privkey.pem', true);
    return $k;
}
function publicKey() {
    $k = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
    $k->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
    return $k;
}
function newDoc() {
    $doc = new DOMDocument();
    $doc->loadXML('<app:Response xmlns:app="urn:example:app" xmlns:x="urn:example:x" Id="r1"><app:Assertion>ok</app:Assertion></app:Response>');
    return $doc;
}
function newSigner($doc, $legacy, $limit) {
    $s = new RecordingSigner();
    if ($legacy) {
        $s->enableLegacyMode();
    }
    $s->maxSignedInfoNamespaces = $limit;
    $s->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $s->addReference($doc->documentElement, XMLSecurityDSig::SHA256,
        array(XMLSecurityDSig::ENVELOPED, XMLSecurityDSig::EXC_C14N), array('overwrite' => false));
    return $s;
}
function verifyWith($doc, $legacy, $limit) {
    $copy = new DOMDocument();
    $copy->loadXML($doc->saveXML());
    $v = new XMLSecurityDSig();
    if ($legacy) {
        $v->enableLegacyMode();
    }
    $v->maxSignedInfoNamespaces = $limit;
    try {
        $nodes = $v->verifyDocument(publicKey(), $copy);
        return isset($nodes['r1']) ? 'verified' : 'unexpected nodes';
    } catch (Exception $e) {
        return $e->getMessage();
    }
}

foreach (array(false, true) as $legacy) {
    $mode = $legacy ? 'legacy' : 'default';

    /* The template on its own is within a limit of 1. */
    $alone = newSigner(newDoc(), $legacy, 1);
    try {
        $alone->sign(privateKey());
        echo $mode, " template alone, limit 1: signed\n";
    } catch (Exception $e) {
        echo $mode, ' template alone, limit 1: ', $e->getMessage(), "\n";
    }

    /* Attached to the destination it is over the limit. */
    $doc = newDoc();
    $before = $doc->saveXML();
    $s = newSigner($doc, $legacy, 1);
    $templateBefore = $s->sigNode->ownerDocument->saveXML($s->sigNode);
    try {
        $s->sign(privateKey(), $doc->documentElement);
        echo $mode, " attached, limit 1: signed\n";
    } catch (Exception $e) {
        echo $mode, ' attached, limit 1: ', $e->getMessage(), "\n";
    }
    echo $mode, ' SignedInfo canonicalizations: ', $s->signedInfoCalls, "\n";
    echo $mode, ' destination unchanged: ', $doc->saveXML() === $before ? 'yes' : 'no', "\n";
    echo $mode, ' template unchanged: ', $s->sigNode->ownerDocument->saveXML($s->sigNode) === $templateBefore ? 'yes' : 'no', "\n";

    /* Retry on the same signer with the limit raised. */
    $s->maxSignedInfoNamespaces = 3;
    $s->sign(privateKey(), $doc->documentElement);
    $last = $doc->documentElement->lastChild;
    echo $mode, ' retry, limit 3: Signatures=',
        $doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Signature')->length,
        ' last child=', ($last instanceof DOMElement && $last->localName === 'Signature') ? 'Signature' : 'other',
        ' SignedInfo canonicalizations=', $s->signedInfoCalls, "\n";
    echo $mode, ' verify, limit 3: ', verifyWith($doc, $legacy, 3), "\n";
    echo $mode, ' verify, limit 2: ', verifyWith($doc, $legacy, 2), "\n";
}
?>
--EXPECT--
default template alone, limit 1: signed
default attached, limit 1: Too many namespace declarations for SignedInfo with a max allowed of 1
default SignedInfo canonicalizations: 0
default destination unchanged: yes
default template unchanged: yes
default retry, limit 3: Signatures=1 last child=Signature SignedInfo canonicalizations=1
default verify, limit 3: verified
default verify, limit 2: Too many namespace declarations for SignedInfo with a max allowed of 2
legacy template alone, limit 1: signed
legacy attached, limit 1: Too many namespace declarations for SignedInfo with a max allowed of 1
legacy SignedInfo canonicalizations: 0
legacy destination unchanged: yes
legacy template unchanged: yes
legacy retry, limit 3: Signatures=1 last child=Signature SignedInfo canonicalizations=1
legacy verify, limit 3: verified
legacy verify, limit 2: Too many namespace declarations for SignedInfo with a max allowed of 2
