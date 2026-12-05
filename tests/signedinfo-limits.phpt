--TEST--
SignedInfo node and namespace declaration limits on sign() and verifyDocument()
--DESCRIPTION--
$maxSignedInfoNodes counts SignedInfo, its descendant nodes (including
whitespace-only text) and the ordinary attributes in that subtree.
$maxSignedInfoNamespaces counts the namespace declarations on the ancestors
of SignedInfo, on SignedInfo and below it, each redeclaration separately.
A SignedInfo exactly at a limit is accepted on both sides and one more is
rejected on both sides, with the destination document left unchanged by a
rejected sign(). enableLegacyMode() leaves both limits unchanged. A large
signed payload with a small SignedInfo is not affected.
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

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

/* Independent count: SignedInfo, its descendants and their attributes (XPath @* excludes xmlns). */
function nodeCount($doc) {
    $xpath = new DOMXPath($doc);
    $xpath->registerNamespace('ds', XMLSecurityDSig::XMLDSIGNS);
    return (int) $xpath->evaluate(
        'count(//ds:SignedInfo/descendant-or-self::node()) + count(//ds:SignedInfo/descendant-or-self::*/@*)'
    );
}

/* Sign $xml into its document element. $declare adds declarations to the first Reference. */
function signInto($xml, array $limits, $refs = 2, array $declare = array()) {
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    $before = $doc->saveXML();
    $s = new XMLSecurityDSig();
    foreach ($limits as $name => $value) {
        $s->$name = $value;
    }
    $s->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    for ($i = 0; $i < $refs; $i++) {
        $s->addReference(
            $doc->documentElement,
            XMLSecurityDSig::SHA256,
            array(XMLSecurityDSig::ENVELOPED, XMLSecurityDSig::EXC_C14N),
            array('overwrite' => false)
        );
    }
    $ref = $s->sigNode->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Reference')->item(0);
    foreach ($declare as $qname => $uri) {
        $ref->setAttributeNS('http://www.w3.org/2000/xmlns/', $qname, $uri);
    }
    try {
        $s->sign(privateKey(), $doc->documentElement);
        return array($doc->saveXML(), 'signed');
    } catch (Exception $e) {
        $state = $doc->saveXML() === $before ? 'document unchanged' : 'document changed';
        return array(null, $e->getMessage().' ('.$state.')');
    }
}

function verifyWith($xml, array $limits, $legacy = false) {
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    $v = new XMLSecurityDSig();
    if ($legacy) {
        $v->enableLegacyMode();
    }
    foreach ($limits as $name => $value) {
        $v->$name = $value;
    }
    try {
        $nodes = $v->verifyDocument(publicKey(), $doc);
        return count($nodes) === 1 ? 'verified' : 'unexpected nodes';
    } catch (Exception $e) {
        return $e->getMessage();
    }
}

$plain = '<app:Response xmlns:app="urn:example:app" Id="r1"><app:Assertion>ok</app:Assertion></app:Response>';

/* Defaults, and enableLegacyMode() does not change them. */
$d = new XMLSecurityDSig();
echo 'defaults: ', $d->maxSignedInfoNodes, ' ', $d->maxSignedInfoNamespaces, ' ',
    XMLSecurityDSig::MAX_SIGNEDINFO_NODES, ' ', XMLSecurityDSig::MAX_SIGNEDINFO_NAMESPACES, "\n";
$d->enableLegacyMode();
echo 'legacy: ', $d->maxSignedInfoNodes, ' ', $d->maxSignedInfoNamespaces, "\n";

function countOf($xml) {
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    return nodeCount($doc);
}

/* Node limit: the count of the signed output is the boundary on both sides. */
list($signed) = signInto($plain, array());
$n = countOf($signed);
echo 'nodes: ', $n, "\n";
foreach (array($n, $n - 1) as $limit) {
    list(, $result) = signInto($plain, array('maxSignedInfoNodes' => $limit));
    echo 'sign nodes=', $limit === $n ? 'N' : 'N-1', ': ', $result, "\n";
    echo 'verify nodes=', $limit === $n ? 'N' : 'N-1', ': ', verifyWith($signed, array('maxSignedInfoNodes' => $limit)), "\n";
}

/* Whitespace-only text in SignedInfo counts (the changed bytes no longer verify). */
$spaced = str_replace('<ds:DigestMethod', "\n<ds:DigestMethod", $signed);
$added = countOf($spaced) - $n;
echo 'whitespace text nodes added: ', $added, "\n";
echo 'verify nodes=N+added: ', verifyWith($spaced, array('maxSignedInfoNodes' => $n + $added)), "\n";
echo 'verify nodes=N+added-1: ', verifyWith($spaced, array('maxSignedInfoNodes' => $n + $added - 1)), "\n";

/*
 * Namespace declarations: xmlns:app on the destination and xmlns:ds on
 * Signature are on ancestors of SignedInfo; xmlns:p is below SignedInfo;
 * xmlns:app on the Reference redeclares a prefix that is already in scope.
 */
$cases = array(
    'ancestors only' => array(array(), 2),
    'plus one below SignedInfo' => array(array('xmlns:p' => 'urn:example:p'), 3),
    'plus a prefix redeclaration' => array(array('xmlns:p' => 'urn:example:p', 'xmlns:app' => 'urn:example:other'), 4),
);
foreach ($cases as $label => $case) {
    list($declare, $expected) = $case;
    list($signed) = signInto($plain, array(), 2, $declare);
    foreach (array($expected, $expected - 1) as $limit) {
        $tag = $limit === $expected ? $expected : ($expected - 1);
        list(, $result) = signInto($plain, array('maxSignedInfoNamespaces' => $limit), 2, $declare);
        echo $label, ': sign namespaces=', $tag, ': ', $result, "\n";
        echo $label, ': verify namespaces=', $tag, ': ', verifyWith($signed, array('maxSignedInfoNamespaces' => $limit)), "\n";
    }
}

/* Declarations on an ancestor above the signed element count on verify. */
list($signed) = signInto($plain, array());
$wrapped = '<outer xmlns:a="urn:a" xmlns:b="urn:b">'.preg_replace('/^<\?xml[^>]*>\s*/', '', $signed).'</outer>';
$doc = new DOMDocument();
$doc->loadXML($wrapped);
foreach (array(4, 3) as $limit) {
    $v = new XMLSecurityDSig();
    $v->maxSignedInfoNamespaces = $limit;
    try {
        $v->verifyDocument(publicKey(), $doc);
        echo 'wrapped verify namespaces=', $limit, ": verified\n";
    } catch (Exception $e) {
        echo 'wrapped verify namespaces=', $limit, ': ', $e->getMessage(), "\n";
    }
}

/* A signed payload of 6,000 elements and 6,000 attributes (more than the node limit) with a small SignedInfo is not affected. */
$big = '<app:Response xmlns:app="urn:example:app" Id="r1">'.str_repeat('<app:Item a="1"/>', 6000).'</app:Response>';
list($signed, $result) = signInto($big, array(), 1);
echo 'large payload: ', $result, ', ', verifyWith($signed, array()), ', ', verifyWith($signed, array(), true), "\n";
?>
--EXPECT--
defaults: 10000 1000 10000 1000
legacy: 10000 1000
nodes: 29
sign nodes=N: signed
verify nodes=N: verified
sign nodes=N-1: Too many nodes in SignedInfo with a max allowed of 28 (document unchanged)
verify nodes=N-1: Too many nodes in SignedInfo with a max allowed of 28
whitespace text nodes added: 2
verify nodes=N+added: Signature validation failed
verify nodes=N+added-1: Too many nodes in SignedInfo with a max allowed of 30
ancestors only: sign namespaces=2: signed
ancestors only: verify namespaces=2: verified
ancestors only: sign namespaces=1: Too many namespace declarations for SignedInfo with a max allowed of 1 (document unchanged)
ancestors only: verify namespaces=1: Too many namespace declarations for SignedInfo with a max allowed of 1
plus one below SignedInfo: sign namespaces=3: signed
plus one below SignedInfo: verify namespaces=3: verified
plus one below SignedInfo: sign namespaces=2: Too many namespace declarations for SignedInfo with a max allowed of 2 (document unchanged)
plus one below SignedInfo: verify namespaces=2: Too many namespace declarations for SignedInfo with a max allowed of 2
plus a prefix redeclaration: sign namespaces=4: signed
plus a prefix redeclaration: verify namespaces=4: verified
plus a prefix redeclaration: sign namespaces=3: Too many namespace declarations for SignedInfo with a max allowed of 3 (document unchanged)
plus a prefix redeclaration: verify namespaces=3: Too many namespace declarations for SignedInfo with a max allowed of 3
wrapped verify namespaces=4: verified
wrapped verify namespaces=3: Too many namespace declarations for SignedInfo with a max allowed of 3
large payload: signed, verified, verified
