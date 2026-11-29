--TEST--
verifyDocument() returned node contains the Signature element
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$doc = new DOMDocument();
$doc->loadXML(
    '<app:Response xmlns:app="urn:example:app" ID="r1">'
    .'<app:Assertion>ok</app:Assertion>'
    .'</app:Response>'
);

$signer = new XMLSecurityDSig();
$signer->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
$signer->addReference(
    $doc->documentElement,
    XMLSecurityDSig::SHA256,
    array(XMLSecurityDSig::ENVELOPED, XMLSecurityDSig::EXC_C14N),
    array('id_name' => 'ID', 'overwrite' => false)
);

$privateKey = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
$privateKey->loadKey(dirname(__FILE__) . '/privkey.pem', true);
$signer->sign($privateKey);
$signer->add509Cert(file_get_contents(dirname(__FILE__) . '/mycert.pem'));
$signer->appendSignature($doc->documentElement);

$signature = $doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Signature')->item(0);
$object = $doc->createElementNS(XMLSecurityDSig::XMLDSIGNS, 'ds:Object');
$object->appendChild($doc->createElementNS('urn:example:app', 'app:Assertion', 'other'));
$signature->appendChild($object);

$verifier = new XMLSecurityDSig();
$verifier->idKeys = array('ID');
$publicKey = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
$publicKey->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);

try {
    $validatedNodes = $verifier->verifyDocument($publicKey, $doc);
    $signature = $verifier->sigNode;
    echo "VERIFY: OK\n";
} catch (Exception $e) {
    echo "VERIFY: ".$e->getMessage()."\n";
    exit(0);
}

$node = $validatedNodes['r1'] ?? reset($validatedNodes);
echo "RETURNED: ".$node->localName."\n";
echo "NAMESPACE: ".$node->namespaceURI."\n";
echo "POSITION: ".(($node === $doc->documentElement) ? 'document-element' : 'other')."\n";

$signatures = $node->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Signature');
echo "SIGNATURE: ".$signatures->length."\n";

$selected = array();
if ($node instanceof DOMElement
    && $node->localName === 'Response'
    && $node->namespaceURI === 'urn:example:app'
    && $node === $doc->documentElement
    && $signature instanceof DOMElement
    && $signature->localName === 'Signature'
    && $signature->namespaceURI === XMLSecurityDSig::XMLDSIGNS
    && $signature->parentNode === $node) {
    foreach ($node->childNodes as $child) {
        if ($child instanceof DOMElement
            && $child->localName === 'Assertion'
            && $child->namespaceURI === 'urn:example:app') {
            $selected[] = $child;
        }
    }
}
echo "SELECTED: ".count($selected)."\n";
echo "SELECTED_TEXT: ".(isset($selected[0]) ? $selected[0]->textContent : '')."\n";
?>
--EXPECTF--
VERIFY: OK
RETURNED: Response
NAMESPACE: urn:example:app
POSITION: document-element
SIGNATURE: 1
SELECTED: 1
SELECTED_TEXT: ok
