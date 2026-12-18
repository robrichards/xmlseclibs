--TEST--
Reference validation keeps whole-document nodes when integer fragment keys collide
--FILE--
<?php
require dirname(__DIR__).'/xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityDSig;

function check($condition, $message)
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function document($xml)
{
    $doc = new DOMDocument();
    check($doc->loadXML($xml), 'Parsed test document');
    return $doc;
}

function verifier($document, $targets, $signatureObjectId = null)
{
    $signer = new XMLSecurityDSig();
    $signer->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);

    foreach ($targets as $target) {
        $options = array('overwrite' => false, 'force_uri' => true);
        $signer->addReference($target, XMLSecurityDSig::SHA256, array(XMLSecurityDSig::EXC_C14N), $options);
    }

    if ($signatureObjectId !== null) {
        $object = $signer->createNewSignNode('Object', 'Signature metadata');
        $object->setAttribute('Id', $signatureObjectId);
        $signer->sigNode->appendChild($object);
    }
    $signer->appendSignature($document->documentElement);

    $reader = new XMLSecurityDSig();
    check($reader->locateSignature($document) instanceof DOMElement, 'Located signature');
    return $reader;
}

function checkReferenceFailure($reader)
{
    try {
        $reader->validateReference();
        throw new RuntimeException('Expected reference failure');
    } catch (Exception $error) {
        check($error->getMessage() === 'Reference validation failed', 'Expected reference failure message');
    }
    check($reader->getValidatedNodes() === null, 'Failed batch exposes no validated nodes');
}

$doc = document('<root><record Id="1"/><record Id="'.PHP_INT_MAX.'"/></root>');
$record = $doc->documentElement->firstChild;
$highest = $record->nextSibling;
$reader = verifier($doc, array($doc, $doc, $highest, $record));
check($reader->validateReference() === true, 'Relocation can use a free index below the maximum key');
$nodes = $reader->getValidatedNodes();
check(count($nodes) === 4 && $nodes[0]->isSameNode($doc) && $nodes[1]->isSameNode($record) &&
    $nodes[2]->isSameNode($doc) && $nodes[PHP_INT_MAX]->isSameNode($highest), 'All results have distinct array slots');
echo "Relocation works when the maximum integer key is occupied\n";

$doc = document('<root><record Id="'.(PHP_INT_MAX - 2).'"/><record Id="'.(PHP_INT_MAX - 1).'"/></root>');
$first = $doc->documentElement->firstChild;
$second = $first->nextSibling;
$reader = verifier($doc, array($first, $doc, $second, $doc));
check($reader->validateReference() === true, 'Relocation allows a later document reference');
$nodes = $reader->getValidatedNodes();
check(count($nodes) === 4 && $nodes[0]->isSameNode($doc) && $nodes[PHP_INT_MAX]->isSameNode($doc) &&
    $nodes[PHP_INT_MAX - 2]->isSameNode($first) && $nodes[PHP_INT_MAX - 1]->isSameNode($second),
    'Relocation preserves both documents and numeric fragment keys');
echo "Later document references use a free key when the append slot is exhausted\n";


$doc = document('<root><record Id="first"/><record Id="ordinary"/></root>');
$first = $doc->documentElement->firstChild;
$ordinary = $first->nextSibling;
$reader = verifier($doc, array($doc, $ordinary));
check($reader->validateReference() === true, 'Noncolliding references validate');
$nodes = $reader->getValidatedNodes();
check(array_keys($nodes) === array(0, 'ordinary') && $nodes[0]->isSameNode($doc) &&
    $nodes['ordinary']->isSameNode($ordinary), 'Noncolliding keys and nodes are preserved');

$reader = verifier($doc, array($first, $ordinary), 'ordinary');
check($reader->validateReference() === true && $reader->sigNode->parentNode === null, 'Validation removes nested Signature');
$nodes = $reader->getValidatedNodes();
check($nodes['ordinary']->isSameNode($ordinary), 'Attached element is the validated target');
$ordinary->removeAttribute('Id');
checkReferenceFailure($reader);
$ordinary->setAttribute('Id', 'ordinary');
$doc->documentElement->appendChild($ordinary->cloneNode(true));
checkReferenceFailure($reader);
echo "Noncolliding keys and attached-DOM resolution are preserved; failure clears results\n";
?>
--EXPECT--
Relocation works when the maximum integer key is occupied
Later document references use a free key when the append slot is exhausted
Noncolliding keys and attached-DOM resolution are preserved; failure clears results
