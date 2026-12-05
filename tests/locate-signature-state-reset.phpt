--TEST--
locateSignature starts a new selection and verify uses the current SignedInfo
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

function makeDoc($payload) {
    $doc = new DOMDocument();
    $doc->loadXML('<Envelope ID="e"><Payload>' . $payload . '</Payload></Envelope>');
    $dsig = new XMLSecurityDSig();
    $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $dsig->addReference($doc->documentElement, XMLSecurityDSig::SHA256,
        array(XMLSecurityDSig::ENVELOPED, XMLSecurityDSig::EXC_C14N),
        array('id_name' => 'ID', 'overwrite' => false));
    $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
    $key->loadKey(dirname(__FILE__) . '/privkey.pem', true);
    $dsig->sign($key);
    $dsig->appendSignature($doc->documentElement);
    return $doc;
}

function pubKey() {
    $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
    $key->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
    return $key;
}

function payloadOf($nodes) {
    return $nodes === null ? 'null' : $nodes['e']->firstChild->textContent;
}

function newVerifier($legacy) {
    $v = new XMLSecurityDSig();
    $v->idKeys = array('ID');
    if ($legacy) {
        $v->enableLegacyMode();
    }
    return $v;
}

function primeWithA($v, $docA) {
    $v->locateSignature($docA);
    $v->canonicalizeSignedInfo();
    echo "  A verify=" . $v->verify(pubKey());
    $v->validateReference();
    echo " nodes=" . payloadOf($v->getValidatedNodes()) . "\n";
}

$docA = makeDoc('A');
$docB = makeDoc('B');

/* Document C: A with an edited DigestValue and A's SignatureValue. */
$docC = new DOMDocument();
$docC->loadXML($docA->saveXML());
$xp = new DOMXPath($docC);
$xp->registerNamespace('d', XMLSecurityDSig::XMLDSIGNS);
$xp->query('//d:DigestValue')->item(0)->nodeValue = base64_encode(str_repeat('z', 32));

$empty = new DOMDocument();
$empty->loadXML('<x/>');

foreach (array(false, true) as $legacy) {
    echo $legacy ? "legacy\n" : "default\n";

    $v = newVerifier($legacy);
    primeWithA($v, $docA);
    $v->locateSignature($docB);
    echo "  after locate(B): nodes=" . payloadOf($v->getValidatedNodes()) . "\n";
    echo "  B verify without canonicalizeSignedInfo=" . $v->verify(pubKey()) . "\n";
    $v->validateReference();
    echo "  B nodes=" . payloadOf($v->getValidatedNodes()) . "\n";

    $v = newVerifier($legacy);
    primeWithA($v, $docA);
    $v->locateSignature($docB);
    $v->canonicalizeSignedInfo();
    echo "  B verify with canonicalizeSignedInfo=" . $v->verify(pubKey()) . "\n";

    $v = newVerifier($legacy);
    primeWithA($v, $docA);
    $v->locateSignature($docC);
    echo "  C verify without canonicalizeSignedInfo=" . $v->verify(pubKey()) . "\n";
    echo "  C nodes=" . payloadOf($v->getValidatedNodes()) . "\n";

    $v = newVerifier($legacy);
    primeWithA($v, $docA);
    var_dump($v->locateSignature($empty));
    echo "  no signature: nodes=" . payloadOf($v->getValidatedNodes()) . " sigNode=" . var_export($v->sigNode, true) . "\n";

    $v = newVerifier($legacy);
    primeWithA($v, $docA);
    $doctypeDoc = new DOMDocument();
    $doctypeDoc->loadXML('<!DOCTYPE r [<!ENTITY e "x">]><r/>');
    $v->forbidDoctype = true;
    try {
        $v->locateSignature($doctypeDoc);
    } catch (Exception $e) {
        echo "  rejected: " . $e->getMessage() . "\n";
    }
    echo "  after rejected selection: nodes=" . payloadOf($v->getValidatedNodes()) . " sigNode=" . var_export($v->sigNode, true) . "\n";

    $v = newVerifier($legacy);
    primeWithA($v, $docA);
    $v->locateSignature($docA);
    echo "  same selection again: nodes=" . payloadOf($v->getValidatedNodes()) . "\n";
    echo "  A verify without canonicalizeSignedInfo=" . $v->verify(pubKey()) . "\n";
    $v->validateReference();
    echo "  A nodes=" . payloadOf($v->getValidatedNodes()) . "\n";

    $v = newVerifier($legacy);
    primeWithA($v, $docA);
    try {
        $v->verifyDocument('not-a-key', $docB);
        echo "  invalid key: unexpected success\n";
    } catch (Exception $e) {
        echo "  invalid key: " . $e->getMessage() . "\n";
    }
    echo "  after invalid key: nodes=" . payloadOf($v->getValidatedNodes()) . " sigNode=" . var_export($v->sigNode, true) . "\n";
    try {
        $r = $v->verify(pubKey());
        echo "  subsequent verify=" . $r . "\n";
    } catch (Throwable $e) {
        echo "  subsequent verify threw\n";
    }

    $dup = new DOMDocument();
    $dup->loadXML($docB->saveXML());
    $dx = new DOMXPath($dup);
    $dx->registerNamespace('d', XMLSecurityDSig::XMLDSIGNS);
    $si = $dx->query('//d:SignedInfo')->item(0);
    $si->parentNode->insertBefore($si->cloneNode(true), $si);
    $v = newVerifier($legacy);
    primeWithA($v, $docA);
    try {
        $v->locateSignature($dup);
        echo "  duplicate SignedInfo: unexpected success\n";
    } catch (Exception $e) {
        echo "  duplicate SignedInfo: " . $e->getMessage() . "\n";
    }
    echo "  after duplicate SignedInfo: nodes=" . payloadOf($v->getValidatedNodes()) . " sigNode=" . var_export($v->sigNode, true) . "\n";
}
?>
--EXPECT--
default
  A verify=1 nodes=A
  after locate(B): nodes=null
  B verify without canonicalizeSignedInfo=1
  B nodes=B
  A verify=1 nodes=A
  B verify with canonicalizeSignedInfo=1
  A verify=1 nodes=A
  C verify without canonicalizeSignedInfo=0
  C nodes=null
  A verify=1 nodes=A
NULL
  no signature: nodes=null sigNode=NULL
  A verify=1 nodes=A
  rejected: A DOCTYPE is not allowed in a document being verified
  after rejected selection: nodes=null sigNode=NULL
  A verify=1 nodes=A
  same selection again: nodes=null
  A verify without canonicalizeSignedInfo=1
  A nodes=A
  A verify=1 nodes=A
  invalid key: A trusted key must be supplied to verifyDocument()
  after invalid key: nodes=null sigNode=NULL
  subsequent verify threw
  A verify=1 nodes=A
  duplicate SignedInfo: Invalid structure - Too many SignedInfo elements found
  after duplicate SignedInfo: nodes=null sigNode=NULL
legacy
  A verify=1 nodes=A
  after locate(B): nodes=null
  B verify without canonicalizeSignedInfo=1
  B nodes=B
  A verify=1 nodes=A
  B verify with canonicalizeSignedInfo=1
  A verify=1 nodes=A
  C verify without canonicalizeSignedInfo=0
  C nodes=null
  A verify=1 nodes=A
NULL
  no signature: nodes=null sigNode=NULL
  A verify=1 nodes=A
  rejected: A DOCTYPE is not allowed in a document being verified
  after rejected selection: nodes=null sigNode=NULL
  A verify=1 nodes=A
  same selection again: nodes=null
  A verify without canonicalizeSignedInfo=1
  A nodes=A
  A verify=1 nodes=A
  invalid key: A trusted key must be supplied to verifyDocument()
  after invalid key: nodes=null sigNode=NULL
  subsequent verify threw
  A verify=1 nodes=A
  duplicate SignedInfo: Invalid structure - Too many SignedInfo elements found
  after duplicate SignedInfo: nodes=null sigNode=NULL
