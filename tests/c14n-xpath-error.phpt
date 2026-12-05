--TEST--
An XPath transform that cannot be evaluated raises an Exception during canonicalization
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/* PHP also reports a warning for an invalid expression; keep the output stable. */
set_error_handler(function () { return true; }, E_WARNING);

$priv = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
$priv->loadKey(dirname(__FILE__) . '/privkey.pem', true);
$pub = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
$pub->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);

const XPATH = 'http://www.w3.org/TR/1999/REC-xpath-19991116';

function signedDoc($query) {
    global $priv;
    $doc = new DOMDocument();
    $doc->loadXML('<root><a>x</a><b>y</b></root>');
    $dsig = new XMLSecurityDSig();
    $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $dsig->addReference(
        $doc,
        XMLSecurityDSig::SHA256,
        array(XMLSecurityDSig::ENVELOPED, array(XPATH => array('query' => $query)), XMLSecurityDSig::EXC_C14N),
        array('force_uri' => true)
    );
    $dsig->sign($priv, $doc->documentElement);
    return $doc;
}

/* Replace the XPath expression after signing; the reference is then evaluated with it. */
function withQuery(DOMDocument $doc, $query) {
    $xp = new DOMXPath($doc);
    $xp->registerNamespace('ds', XMLSecurityDSig::XMLDSIGNS);
    $xp->query('//ds:Transform/ds:XPath')->item(0)->nodeValue = $query;
    return $doc;
}

function lowLevel(DOMDocument $doc, $legacy) {
    global $pub;
    $dsig = new XMLSecurityDSig();
    if ($legacy) {
        $dsig->enableLegacyMode();
    } else {
        $dsig->allowXPathTransforms = true;
    }
    $dsig->locateSignature($doc);
    $dsig->canonicalizeSignedInfo();
    $dsig->validateReference();
    return $dsig->verify($pub);
}

foreach (array('opt-in' => false, 'legacy' => true) as $label => $legacy) {
    /* A valid XPath transform still verifies. */
    try {
        echo "$label valid XPath: verify=" . lowLevel(signedDoc('not(ancestor-or-self::b)'), $legacy) . "\n";
    } catch (Exception $e) {
        echo "$label valid XPath: " . $e->getMessage() . "\n";
    }

    /* An invalid expression is reported as an Exception and the document is left as it was. */
    $doc = withQuery(signedDoc('not(ancestor-or-self::b)'), 'not((((');
    $before = $doc->saveXML();
    try {
        lowLevel($doc, $legacy);
        echo "$label invalid XPath: no exception\n";
    } catch (Exception $e) {
        echo "$label invalid XPath: " . get_class($e) . ': ' . $e->getMessage()
            . ', previous=' . ($e->getPrevious() instanceof Error ? 'Error' : var_export($e->getPrevious(), true))
            . ', document unchanged=' . var_export($before === $doc->saveXML(), true) . "\n";
    }
    $xp = new DOMXPath($doc);
    $xp->registerNamespace('ds', XMLSecurityDSig::XMLDSIGNS);
    echo "$label Signature still under root: "
        . var_export($xp->query('/root/ds:Signature')->length === 1, true) . "\n";

    /* Signing with an invalid expression raises an Exception and adds no Reference. */
    $doc = new DOMDocument();
    $doc->loadXML('<root><a>x</a></root>');
    $dsig = new XMLSecurityDSig();
    if ($legacy) {
        $dsig->enableLegacyMode();
    }
    $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    try {
        $dsig->addReference($doc, XMLSecurityDSig::SHA256, array(array(XPATH => array('query' => 'not(((('))), array('force_uri' => true));
        echo "$label signing: no exception\n";
    } catch (Exception $e) {
        echo "$label signing: " . $e->getMessage() . ', references='
            . $dsig->sigNode->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Reference')->length . "\n";
    }
}

/* verifyDocument() still rejects XPath, in legacy mode too. */
$dsig = new XMLSecurityDSig();
$dsig->enableLegacyMode();
try {
    $dsig->verifyDocument($pub, signedDoc('not(ancestor-or-self::b)'));
    echo "verifyDocument: no exception\n";
} catch (Exception $e) {
    echo 'verifyDocument legacy: ' . $e->getMessage() . "\n";
}
?>
--EXPECT--
opt-in valid XPath: verify=1
opt-in invalid XPath: Exception: Canonicalization failed, previous=Error, document unchanged=true
opt-in Signature still under root: true
opt-in signing: Canonicalization failed, references=0
legacy valid XPath: verify=1
legacy invalid XPath: Exception: Canonicalization failed, previous=Error, document unchanged=true
legacy Signature still under root: true
legacy signing: Canonicalization failed, references=0
verifyDocument legacy: verifyDocument() only accepts canonicalization and enveloped-signature transforms: 'http://www.w3.org/TR/1999/REC-xpath-19991116'
