--TEST--
Document element canonicalization uses DOMDocument::C14N() when output matches DOMElement::C14N()
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;

class TrackingDOMDocument extends DOMDocument
{
    public $documentC14nCalls = 0;

    #[\ReturnTypeWillChange]
    public function C14N(bool $exclusive = false, bool $withComments = false, ?array $xpath = null, ?array $nsPrefixes = null)
    {
        $this->documentC14nCalls++;
        return parent::C14N($exclusive, $withComments, $xpath, $nsPrefixes);
    }
}

class ExposedCanonicalizeDSig extends XMLSecurityDSig
{
    public function callCanonicalizeData($node, $canonicalmethod, $arXPath = null, $prefixList = null)
    {
        return $this->canonicalizeData($node, $canonicalmethod, $arXPath, $prefixList);
    }
}

function checkCase($label, $xml, $method, $expectedPath, $prefixList = null, $arXPath = null, $pre5 = false)
{
    $doc = new TrackingDOMDocument();
    $doc->loadXML($xml);

    $dsig = new ExposedCanonicalizeDSig();
    if ($pre5) {
        $prop = new ReflectionProperty(XMLSecurityDSig::class, 'canonicalizeRootElementAsDocument');
        $prop->setAccessible(true);
        $prop->setValue($dsig, true);
    }

    $exclusive = ($method === XMLSecurityDSig::EXC_C14N || $method === XMLSecurityDSig::EXC_C14N_COMMENTS);
    $withComments = ($method === XMLSecurityDSig::C14N_COMMENTS || $method === XMLSecurityDSig::EXC_C14N_COMMENTS);

    $actual = $dsig->callCanonicalizeData($doc->documentElement, $method, $arXPath, $prefixList);
    $expected = $pre5
        ? parentDocumentC14n($doc, $exclusive, $withComments, $arXPath, $prefixList)
        : $doc->documentElement->C14N($exclusive, $withComments, $arXPath, $prefixList);

    $path = ($doc->documentC14nCalls === 1) ? 'document' : 'element';
    if ($actual !== $expected) {
        echo "FAIL $label: output mismatch\n";
        echo "  expected: $expected\n";
        echo "  actual:   $actual\n";
        return;
    }
    if ($path !== $expectedPath) {
        echo "FAIL $label: expected path=$expectedPath, got path=$path (calls={$doc->documentC14nCalls})\n";
        return;
    }
    echo "PASS $label: path=$path, identical=true\n";
}

function parentDocumentC14n(DOMDocument $doc, $exclusive, $withComments, $arXPath, $prefixList)
{
    $plain = new DOMDocument();
    $plain->loadXML($doc->saveXML());
    return $plain->C14N($exclusive, $withComments, $arXPath, $prefixList);
}

$methods = array(
    'c14n' => XMLSecurityDSig::C14N,
    'c14n-comments' => XMLSecurityDSig::C14N_COMMENTS,
    'exc-c14n' => XMLSecurityDSig::EXC_C14N,
    'exc-c14n-comments' => XMLSecurityDSig::EXC_C14N_COMMENTS,
);

$plain = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n  <root Id=\"r1\"><item>value</item></root> \n";
foreach ($methods as $name => $method) {
    checkCase("plain $name", $plain, $method, 'document');
}

$inner = '<root Id="r1"><!-- inner --><?inner-pi x?><item>value</item></root>';
foreach ($methods as $name => $method) {
    checkCase("inner-nodes $name", $inner, $method, 'document');
}

$nsXml = '<md:Root xmlns:md="urn:md" xmlns:unused="urn:unused" xmlns:keep="urn:keep" Id="r1"><md:Item>v</md:Item></md:Root>';
checkCase('exc-c14n prefixList', $nsXml, XMLSecurityDSig::EXC_C14N, 'document', array('keep'));
checkCase('exc-c14n-comments prefixList', $nsXml, XMLSecurityDSig::EXC_C14N_COMMENTS, 'document', array('keep'));

$commentBefore = "<!-- before -->\n<root Id=\"r1\"><item>value</item></root>";
checkCase('comment-before c14n', $commentBefore, XMLSecurityDSig::C14N, 'document');
checkCase('comment-before c14n-comments', $commentBefore, XMLSecurityDSig::C14N_COMMENTS, 'element');
checkCase('comment-before exc-c14n', $commentBefore, XMLSecurityDSig::EXC_C14N, 'document');
checkCase('comment-before exc-c14n-comments', $commentBefore, XMLSecurityDSig::EXC_C14N_COMMENTS, 'element');

$commentAfter = "<root Id=\"r1\"><item>value</item></root>\n<!-- after -->";
checkCase('comment-after c14n', $commentAfter, XMLSecurityDSig::C14N, 'document');
checkCase('comment-after c14n-comments', $commentAfter, XMLSecurityDSig::C14N_COMMENTS, 'element');
checkCase('comment-after exc-c14n', $commentAfter, XMLSecurityDSig::EXC_C14N, 'document');
checkCase('comment-after exc-c14n-comments', $commentAfter, XMLSecurityDSig::EXC_C14N_COMMENTS, 'element');

$piBefore = "<?before-pi x?>\n<root Id=\"r1\"><item>value</item></root>";
checkCase('pi-before c14n', $piBefore, XMLSecurityDSig::C14N, 'element');
checkCase('pi-before exc-c14n', $piBefore, XMLSecurityDSig::EXC_C14N, 'element');

$piAfter = "<root Id=\"r1\"><item>value</item></root>\n<?after-pi x?>";
checkCase('pi-after c14n', $piAfter, XMLSecurityDSig::C14N, 'element');
checkCase('pi-after exc-c14n', $piAfter, XMLSecurityDSig::EXC_C14N, 'element');
checkCase('pi-after exc-c14n-comments', $piAfter, XMLSecurityDSig::EXC_C14N_COMMENTS, 'element');

/* Pre-5.0 fallback keeps canonicalizing the document when only a trailing PI exists. */
checkCase('pi-after pre5 exc-c14n', $piAfter, XMLSecurityDSig::EXC_C14N, 'document', null, null, true);

/* Explicit XPath stays on DOMElement::C14N(). */
checkCase('xpath exc-c14n', $plain, XMLSecurityDSig::EXC_C14N, 'element', null, array('query' => '(.//. | .//@* | .//namespace::*)'));
?>
--EXPECT--
PASS plain c14n: path=document, identical=true
PASS plain c14n-comments: path=document, identical=true
PASS plain exc-c14n: path=document, identical=true
PASS plain exc-c14n-comments: path=document, identical=true
PASS inner-nodes c14n: path=document, identical=true
PASS inner-nodes c14n-comments: path=document, identical=true
PASS inner-nodes exc-c14n: path=document, identical=true
PASS inner-nodes exc-c14n-comments: path=document, identical=true
PASS exc-c14n prefixList: path=document, identical=true
PASS exc-c14n-comments prefixList: path=document, identical=true
PASS comment-before c14n: path=document, identical=true
PASS comment-before c14n-comments: path=element, identical=true
PASS comment-before exc-c14n: path=document, identical=true
PASS comment-before exc-c14n-comments: path=element, identical=true
PASS comment-after c14n: path=document, identical=true
PASS comment-after c14n-comments: path=element, identical=true
PASS comment-after exc-c14n: path=document, identical=true
PASS comment-after exc-c14n-comments: path=element, identical=true
PASS pi-before c14n: path=element, identical=true
PASS pi-before exc-c14n: path=element, identical=true
PASS pi-after c14n: path=element, identical=true
PASS pi-after exc-c14n: path=element, identical=true
PASS pi-after exc-c14n-comments: path=element, identical=true
PASS pi-after pre5 exc-c14n: path=document, identical=true
PASS xpath exc-c14n: path=element, identical=true
