--TEST--
XPath reference policy preserves signing and direct transform calls
--FILE--
<?php
require dirname(__DIR__) . '/xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

class XPathPolicySigner extends XMLSecurityDSig
{
    public $argumentCounts = array();

    public function processTransforms($refNode, $objData, $includeCommentNodes = true)
    {
        $this->argumentCounts[] = func_num_args();
        return parent::processTransforms($refNode, $objData, $includeCommentNodes);
    }

    public function processRefNode($refNode)
    {
        return parent::processRefNode($refNode);
    }
}

function expectSame($expected, $actual, $label)
{
    if ($expected !== $actual) {
        throw new RuntimeException($label);
    }
}

$output = array();
foreach (array(true, false) as $setting) {
    $doc = new DOMDocument();
    $doc->loadXML('<root><item Id="stable">sample<ignored>extra</ignored></item></root>');
    $item = $doc->documentElement->firstChild;
    $signer = new XPathPolicySigner();
    $signer->allowXPathTransforms = $setting;
    $signer->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $signer->addReference($item, XMLSecurityDSig::SHA256,
        array(array('http://www.w3.org/TR/1999/REC-xpath-19991116' => array(
            'query' => 'not(ancestor-or-self::ignored)',
        ))),
        array('overwrite' => false));

    $key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
    $key->loadKey('local fixture for deterministic signing');
    $signer->sign($key, $doc->documentElement);

    $ref = $doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Reference')->item(0);
    $digest = $ref->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'DigestValue')->item(0)->textContent;
    $canonical = '<item Id="stable">sample</item>';
    expectSame(base64_encode(hash('sha256', $canonical, true)), $digest, 'Signing did not apply XPath');
    $output[] = $doc->saveXML();

    expectSame($canonical, $signer->processTransforms($ref, $item, false), 'Direct transform call');
    expectSame(array(2, 3), $signer->argumentCounts, 'Signing and direct transform dispatch');

    $signer->canonicalizeSignedInfo();
    expectSame(true, $signer->verify($key), 'SignedInfo verification');
    if ($setting) {
        expectSame(true, $signer->validateReference(), 'Later validation');
        expectSame(array(2, 3, 3), $signer->argumentCounts, 'Validation dispatch');
    } else {
        $failure = null;
        try {
            $signer->validateReference();
        } catch (Exception $error) {
            $failure = $error;
        }
        expectSame(true, $failure !== null, 'Missing policy exception');
        expectSame('Exception', get_class($failure), 'Wrong exception class');
        expectSame('XPath transforms are disabled during reference validation.',
            $failure->getMessage(), 'Wrong exception message');
        expectSame(array(2, 3), $signer->argumentCounts, 'Blocked validation dispatched');
        expectSame(null, $signer->getValidatedNodes(), 'Blocked validation retained nodes');
    }
}
expectSame($output[0], $output[1], 'Signed output depends on verifier policy');

echo "Signing policy OK\n";
?>
--EXPECT--
Signing policy OK
