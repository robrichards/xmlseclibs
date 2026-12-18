--TEST--
Reference validation preserves whole-document and quoted fragment compatibility
--FILE--
<?php
require dirname(__DIR__).'/xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityDSig;

function checkFragment($xml, $uri, $wholeDocument, $id, $duplicate = false)
{
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    $node = $wholeDocument ? $doc : $doc->documentElement->firstChild;
    $signer = new XMLSecurityDSig();
    $signer->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $signer->addReference($node, XMLSecurityDSig::SHA256, array(XMLSecurityDSig::EXC_C14N),
        array('overwrite' => false, 'id_name' => 'Label', 'force_uri' => true));
    $references = $signer->sigNode->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Reference');
    $references->item(0)->setAttribute('URI', $uri);
    $signer->appendSignature($doc->documentElement);

    $reader = new XMLSecurityDSig();
    $reader->locateSignature($doc);
    if ($reader->getRefIDs() !== array($id)) {
        throw new RuntimeException('Unexpected fragment ID');
    }
    if ($duplicate) {
        try {
            $reader->validateReference();
        } catch (Exception $error) {
            if ($error->getMessage() === 'Reference validation failed' && $reader->getValidatedNodes() === null) {
                return;
            }
            throw $error;
        }
        throw new RuntimeException('Expected ambiguous reference to fail');
    }

    if ($reader->validateReference() !== true) {
        throw new RuntimeException('Expected reference validation to succeed');
    }
    $key = $wholeDocument ? 0 : $id;
    $nodes = $reader->getValidatedNodes();
    if (array_keys($nodes) !== array($key) || !$nodes[$key]->isSameNode($node)) {
        throw new RuntimeException('Unexpected validated node');
    }
}

checkFragment('<root><item Id="0" Label="item"/></root>', '#0', true, null);
checkFragment('<root><item/></root>', '#', true, null);
checkFragment('<root><item Id="abc" Label="item"/><item Id="a&quot;bc"/></root>', '#a"bc', false, 'a"bc');
checkFragment('<root><item Id="" Label="item"/></root>', '#"', false, '"');
checkFragment('<root><item Id="abc" Label="item"/><item Id="abc"/></root>', '#a"bc', false, 'a"bc', true);
echo "Fragment compatibility checks passed\n";
?>
--EXPECT--
Fragment compatibility checks passed
