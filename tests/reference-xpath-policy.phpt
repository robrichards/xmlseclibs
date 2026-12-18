--TEST--
XPath reference policy follows declarations and reference resolution
--FILE--
<?php
require dirname(__DIR__) . '/xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityDSig;

class XPathPolicyVerifier extends XMLSecurityDSig
{
    public $calls = array();

    public function processTransforms($refNode, $objData, $includeCommentNodes = true)
    {
        $this->calls[] = array('transforms', func_num_args());
        return parent::processTransforms($refNode, $objData, $includeCommentNodes);
    }

    public function validateDigest($refNode, $data)
    {
        $this->calls[] = array('digest', $data);
        // Observe the baseline null data for a URI with a path without
        // depending on runtime-specific diagnostics for hashing null.
        return parent::validateDigest($refNode, $data === null ? '' : $data);
    }
}

function expectSame($expected, $actual, $label)
{
    if ($expected !== $actual) {
        throw new RuntimeException($label);
    }
}

const XPATH_ALGORITHM = 'http://www.w3.org/TR/1999/REC-xpath-19991116';
const POLICY_ERROR = 'XPath transforms are disabled during reference validation.';

function referenceXml($uri, $transforms, $canonical)
{
    return '<ds:Reference URI="' . $uri . '">' . $transforms
        . '<ds:DigestMethod Algorithm="' . XMLSecurityDSig::SHA256 . '"/>'
        . '<ds:DigestValue>' . base64_encode(hash('sha256', $canonical, true))
        . '</ds:DigestValue></ds:Reference>';
}

function loadCase($references, $setting = true)
{
    $document = new DOMDocument();
    $document->loadXML('<root><item Id="item">sample</item><ds:Signature xmlns:ds="'
        . XMLSecurityDSig::XMLDSIGNS . '" xmlns:f="urn:foreign"><ds:SignedInfo>'
        . $references . '</ds:SignedInfo></ds:Signature></root>');
    $verifier = new XPathPolicyVerifier();
    $verifier->allowXPathTransforms = $setting;
    $verifier->locateSignature($document);
    return array($verifier, $document->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Reference'));
}

function outcome($verifier, $reference = null)
{
    try {
        return $reference === null ? $verifier->validateReference() : $verifier->processRefNode($reference);
    } catch (Exception $error) {
        expectSame('Exception', get_class($error), 'Wrong exception class');
        return $error->getMessage();
    }
}

$canonical = '<item Id="item">sample</item>';
$xpath = '<ds:Transform Algorithm="' . XPATH_ALGORITHM . '"><ds:XPath>true()</ds:XPath></ds:Transform>';
$wrap = '<ds:Transforms>' . $xpath . '</ds:Transforms>';
$regular = referenceXml('#item', '', $canonical);
$withXPath = referenceXml('#item', $wrap, $canonical);

expectSame(true, (new XMLSecurityDSig())->allowXPathTransforms, 'Default property');
foreach (array(true, 0, 'false', null) as $setting) {
    foreach (array($regular, $withXPath) as $reference) {
        list($verifier) = loadCase($reference, $setting);
        expectSame(true, outcome($verifier), 'Allowed reference');
        expectSame(array(array('transforms', 3), array('digest', $canonical)), $verifier->calls, 'Dispatch');
    }
}

$xpathDeclaration = ' Algorithm="' . XPATH_ALGORITHM . '"';
$declarations = array(
    'after another transform' => '<ds:Transforms><ds:Transform Algorithm="' . XMLSecurityDSig::C14N . '"/>'
        . $xpath . '</ds:Transforms>',
    'no child' => '<ds:Transforms><ds:Transform' . $xpathDeclaration . '/></ds:Transforms>',
    'foreign child' => '<ds:Transforms><ds:Transform' . $xpathDeclaration
        . '><f:XPath>true()</f:XPath></ds:Transform></ds:Transforms>',
    'alternate prefix' => '<alt:Transforms xmlns:alt="' . XMLSecurityDSig::XMLDSIGNS
        . '"><alt:Transform' . $xpathDeclaration . '/></alt:Transforms>',
    'default namespace' => '<Transforms xmlns="' . XMLSecurityDSig::XMLDSIGNS
        . '"><Transform' . $xpathDeclaration . '/></Transforms>',
);
foreach ($declarations as $label => $transforms) {
    $reference = referenceXml('#item', $transforms, $canonical);
    foreach (array(true, false) as $setting) {
        list($verifier, $refs) = loadCase($reference, $setting);
        expectSame($setting ? true : POLICY_ERROR, outcome($verifier, $refs->item(0)), $label);
        if (!$setting) {
            expectSame(array(), $verifier->calls, $label . ' dispatched');
        }
    }
}

$controls = array(
    '<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2002/06/xmldsig-filter2"/></ds:Transforms>',
    '<ds:Transforms><f:Transform' . $xpathDeclaration . '/></ds:Transforms>',
    '<f:Transforms>' . $xpath . '</f:Transforms>',
);
foreach ($controls as $transforms) {
    list($verifier) = loadCase(referenceXml('#item', $transforms, $canonical), false);
    expectSame(true, outcome($verifier), 'Nonmatching declaration');
    expectSame(array(array('transforms', 3), array('digest', $canonical)), $verifier->calls, 'Control dispatch');
}

$foreignBinding = ' xmlns:secdsig="urn:foreign"';
$foreignTransforms = '<secdsig:Transforms><secdsig:Transform Algorithm="'
    . XMLSecurityDSig::C14N_COMMENTS . '"/></secdsig:Transforms>';
$foreignReference = str_replace('<ds:Reference ', '<ds:Reference' . $foreignBinding . ' ',
    referenceXml('#item', $foreignTransforms, $canonical));
list($verifier, $refs) = loadCase($foreignReference, false);
$ref = $refs->item(0);
$item = $ref->ownerDocument->getElementsByTagName('item')->item(0);
$item->appendChild($item->ownerDocument->createComment('sample comment'));
expectSame($canonical, $verifier->processTransforms($ref, $item),
    'Foreign canonicalization declaration changed the result');

$boundReference = str_replace('<ds:Reference ', '<ds:Reference' . $foreignBinding . ' ', $withXPath);
list($verifier, $refs) = loadCase($boundReference, false);
expectSame(POLICY_ERROR, outcome($verifier, $refs->item(0)), 'XML Signature XPath declaration');
expectSame(array(), $verifier->calls, 'XML Signature XPath declaration dispatched');

$invalidExpression = str_replace('true()', '(', $withXPath);
foreach (array(true, false) as $batch) {
    list($verifier, $refs) = loadCase($invalidExpression, false);
    set_error_handler(function ($severity, $message) {
        throw new ErrorException($message, 0, $severity);
    });
    $result = outcome($verifier, $batch ? null : $refs->item(0));
    restore_error_handler();
    expectSame(POLICY_ERROR, $result, 'Policy precedes expression diagnostics');
}

foreach (array(true, false) as $setting) {
    foreach (array(true, false) as $batch) {
        list($verifier, $refs) = loadCase(referenceXml('#absent', $wrap, ''), $setting);
        expectSame($batch ? 'Reference validation failed' : false,
            outcome($verifier, $batch ? null : $refs->item(0)), 'Unresolved fragment');
        expectSame(array(), $verifier->calls, 'Unresolved fragment dispatched');

        list($verifier, $refs) = loadCase(referenceXml('https://example.invalid/item', $wrap, ''), $setting);
        expectSame($setting ? true : POLICY_ERROR,
            outcome($verifier, $batch ? null : $refs->item(0)), 'External path');
        expectSame($setting ? array(array('transforms', 3), array('digest', null)) : array(),
            $verifier->calls, 'External path dispatch');
    }
}

list($verifier, $refs) = loadCase($regular . $withXPath, false);
expectSame(true, outcome($verifier, $refs->item(0)), 'Prior direct validation');
$priorNodes = $verifier->getValidatedNodes();
expectSame(true, isset($priorNodes['item']), 'Prior validated node missing');
expectSame(POLICY_ERROR, outcome($verifier, $refs->item(1)), 'Blocked direct validation');
expectSame($priorNodes, $verifier->getValidatedNodes(), 'Prior nodes changed');

$verifier->calls = array();
expectSame(POLICY_ERROR, outcome($verifier), 'Blocked batch');
expectSame(array(array('transforms', 3), array('digest', $canonical)), $verifier->calls, 'First reference dispatch');
expectSame(null, $verifier->getValidatedNodes(), 'Failed batch retained nodes');

echo "Reference policy OK\n";
?>
--EXPECT--
Reference policy OK
