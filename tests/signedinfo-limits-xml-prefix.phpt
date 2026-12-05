--TEST--
Elements and attributes with the predefined xml prefix add no namespace declarations to the SignedInfo count
--DESCRIPTION--
The xml prefix is bound without a declaration. SignedInfo here contains
three xml:note elements (children of CanonicalizationMethod) and an xml:lang
attribute, next to the declarations on its ancestors and one below it. The
namespace declaration count is the same as without them, so a limit equal
to the number of declarations passes and one less fails, on sign() and on
verifyDocument(), in default and legacy mode. canonicalizeSignedInfo()
checks the limits as soon as the single SignedInfo element is found, before
it reads CanonicalizationMethod.
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

const XML_NS = 'http://www.w3.org/XML/1998/namespace';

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

/*
 * Declarations: xmlns:app on the destination, xmlns:ds on Signature and
 * xmlns:p on the Reference, 3 in total.
 */
function signWith($legacy, $limit, $withXml) {
    $doc = new DOMDocument();
    $doc->loadXML('<app:Response xmlns:app="urn:example:app" Id="r1"><app:Assertion>ok</app:Assertion></app:Response>');
    $before = $doc->saveXML();
    $s = new XMLSecurityDSig();
    if ($legacy) {
        $s->enableLegacyMode();
    }
    if ($limit !== null) {
        $s->maxSignedInfoNamespaces = $limit;
    }
    $s->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $s->addReference($doc->documentElement, XMLSecurityDSig::SHA256,
        array(XMLSecurityDSig::ENVELOPED, XMLSecurityDSig::EXC_C14N), array('overwrite' => false));
    $tpl = $s->sigNode->ownerDocument;
    $ref = $s->sigNode->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Reference')->item(0);
    $ref->setAttributeNS('http://www.w3.org/2000/xmlns/', 'xmlns:p', 'urn:example:p');
    if ($withXml) {
        $ref->setAttributeNS(XML_NS, 'xml:lang', 'en');
        $canon = $s->sigNode->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'CanonicalizationMethod')->item(0);
        for ($i = 0; $i < 3; $i++) {
            $canon->appendChild($tpl->createElementNS(XML_NS, 'xml:note', 'n'));
        }
    }
    try {
        $s->sign(privateKey(), $doc->documentElement);
        return array($doc->saveXML(), 'signed');
    } catch (Exception $e) {
        return array(null, $e->getMessage().($doc->saveXML() === $before ? ' (document unchanged)' : ' (document changed)'));
    }
}

function verifyWith($xml, $legacy, $limit) {
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    $v = new XMLSecurityDSig();
    if ($legacy) {
        $v->enableLegacyMode();
    }
    $v->maxSignedInfoNamespaces = $limit;
    try {
        $nodes = $v->verifyDocument(publicKey(), $doc);
        return isset($nodes['r1']) ? 'verified' : 'unexpected nodes';
    } catch (Exception $e) {
        return $e->getMessage();
    }
}

foreach (array(false, true) as $legacy) {
    $mode = $legacy ? 'legacy' : 'default';
    list($signed) = signWith($legacy, null, true);
    $doc = new DOMDocument();
    $doc->loadXML($signed);
    echo $mode, ' xml:note elements in signed SignedInfo: ',
        $doc->getElementsByTagNameNS(XML_NS, 'note')->length, "\n";
    foreach (array(3, 2) as $limit) {
        foreach (array(false, true) as $withXml) {
            list(, $result) = signWith($legacy, $limit, $withXml);
            echo $mode, ' sign, ', $withXml ? 'with' : 'without', ' xml prefix, limit ', $limit, ': ', $result, "\n";
        }
        echo $mode, ' verify, with xml prefix, limit ', $limit, ': ', verifyWith($signed, $legacy, $limit), "\n";
    }
}

/* canonicalizeSignedInfo() checks the limits before it reads CanonicalizationMethod. */
$xml = '<Root xmlns:a="urn:example:a" xmlns:b="urn:example:b"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>'
    .'<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
    .'<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
    .'<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
    .'</ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature></Root>';
foreach (array(3, 2) as $limit) {
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    $v = new XMLSecurityDSig();
    $v->maxSignedInfoNamespaces = $limit;
    $v->locateSignature($doc);
    try {
        $v->canonicalizeSignedInfo();
        echo 'two CanonicalizationMethod, limit ', $limit, ": canonicalized\n";
    } catch (Exception $e) {
        echo 'two CanonicalizationMethod, limit ', $limit, ': ', $e->getMessage(), "\n";
    }
}
?>
--EXPECT--
default xml:note elements in signed SignedInfo: 3
default sign, without xml prefix, limit 3: signed
default sign, with xml prefix, limit 3: signed
default verify, with xml prefix, limit 3: verified
default sign, without xml prefix, limit 2: Too many namespace declarations for SignedInfo with a max allowed of 2 (document unchanged)
default sign, with xml prefix, limit 2: Too many namespace declarations for SignedInfo with a max allowed of 2 (document unchanged)
default verify, with xml prefix, limit 2: Too many namespace declarations for SignedInfo with a max allowed of 2
legacy xml:note elements in signed SignedInfo: 3
legacy sign, without xml prefix, limit 3: signed
legacy sign, with xml prefix, limit 3: signed
legacy verify, with xml prefix, limit 3: verified
legacy sign, without xml prefix, limit 2: Too many namespace declarations for SignedInfo with a max allowed of 2 (document unchanged)
legacy sign, with xml prefix, limit 2: Too many namespace declarations for SignedInfo with a max allowed of 2 (document unchanged)
legacy verify, with xml prefix, limit 2: Too many namespace declarations for SignedInfo with a max allowed of 2
two CanonicalizationMethod, limit 3: Invalid structure - Too many CanonicalizationMethod elements found
two CanonicalizationMethod, limit 2: Too many namespace declarations for SignedInfo with a max allowed of 2
