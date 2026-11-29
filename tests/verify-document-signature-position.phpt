--TEST--
verifyDocument() example checks that the verified Signature is a direct child of the Response
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/*
 * Sign a Response with an enveloped reference and place the Signature
 * under $parent ('response' or 'assertion'). A ds:Object with text is
 * added to the Signature after signing; the enveloped-signature
 * transform leaves the Signature out of the digest, so the document
 * still verifies.
 */
function buildDoc($parent)
{
    $doc = new DOMDocument();
    $doc->loadXML(
        '<app:Response xmlns:app="urn:example:app" ID="r1">'
        .'<app:Assertion>ok</app:Assertion>'
        .'</app:Response>'
    );
    $response = $doc->documentElement;
    $assertion = $response->firstChild;

    $signer = new XMLSecurityDSig();
    $signer->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $signer->addReference(
        $response,
        XMLSecurityDSig::SHA256,
        array(XMLSecurityDSig::ENVELOPED, XMLSecurityDSig::EXC_C14N),
        array('id_name' => 'ID', 'overwrite' => false)
    );
    $privateKey = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
    $privateKey->loadKey(dirname(__FILE__) . '/privkey.pem', true);
    $signer->sign($privateKey);
    $signer->add509Cert(file_get_contents(dirname(__FILE__) . '/mycert.pem'));
    $signer->appendSignature($parent === 'response' ? $response : $assertion);

    $signature = $doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Signature')->item(0);
    $signature->appendChild($doc->createElementNS(XMLSecurityDSig::XMLDSIGNS, 'ds:Object', '-extra'));
    return $doc;
}

foreach (array('DEFAULT' => false, 'LEGACY' => true) as $mode => $legacy) {
    foreach (array('response', 'assertion') as $parent) {
        $label = $mode.' '.$parent;
        $doc = buildDoc($parent);

        $objKey = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
        $objKey->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
        $objDSig = new XMLSecurityDSig();
        if ($legacy) {
            $objDSig->enableLegacyMode();
        }
        $objDSig->idKeys = array('ID');

        /* The document must verify, so a rejection below comes from the
         * application check and not from verifyDocument(). */
        try {
            $validatedNodes = $objDSig->verifyDocument($objKey, $doc);
        } catch (Exception $e) {
            echo $label.": VERIFY FAILED ".$e->getMessage()."\n";
            continue;
        }
        $signature = $objDSig->sigNode;
        echo $label.": VERIFY OK, NODES ".count($validatedNodes)."\n";

        /* Same checks as the README verifyDocument() example. */
        $values = array();
        try {
            foreach ($validatedNodes as $node) {
                if (! $node instanceof DOMElement
                    || $node->localName !== 'Response'
                    || $node->namespaceURI !== 'urn:example:app'
                    || $node !== $doc->documentElement) {
                    throw new Exception('Unexpected signed element');
                }

                if (! $signature instanceof DOMElement
                    || $signature->localName !== 'Signature'
                    || $signature->namespaceURI !== XMLSecurityDSig::XMLDSIGNS
                    || $signature->parentNode !== $node) {
                    throw new Exception('Unexpected Signature position');
                }

                $assertions = array();
                foreach ($node->childNodes as $child) {
                    if ($child instanceof DOMElement
                        && $child->localName === 'Assertion'
                        && $child->namespaceURI === 'urn:example:app') {
                        $assertions[] = $child;
                    }
                }
                foreach ($assertions as $assertion) {
                    $values[] = $assertion->textContent;
                }
            }
            echo $label.": ACCEPTED ".var_export($values, true)."\n";
        } catch (Exception $e) {
            echo $label.": REJECTED ".$e->getMessage().", VALUES READ ".count($values)."\n";
        }
    }
}
?>
--EXPECT--
DEFAULT response: VERIFY OK, NODES 1
DEFAULT response: ACCEPTED array (
  0 => 'ok',
)
DEFAULT assertion: VERIFY OK, NODES 1
DEFAULT assertion: REJECTED Unexpected Signature position, VALUES READ 0
LEGACY response: VERIFY OK, NODES 1
LEGACY response: ACCEPTED array (
  0 => 'ok',
)
LEGACY assertion: VERIFY OK, NODES 1
LEGACY assertion: REJECTED Unexpected Signature position, VALUES READ 0
