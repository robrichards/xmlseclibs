--TEST--
decryptNode() with replace=true removes partly inserted nodes when inserting a descendant fails
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/*
 * Test-only element class for the caller's document. appendChild() refuses
 * an element named "stop", so inserting the decrypted nodes fails after the
 * top-level copy is already in the document and has some children.
 */
class StopElement extends DOMElement
{
    public static $calls = 0;

    #[\ReturnTypeWillChange]
    public function appendChild(DOMNode $node)
    {
        self::$calls++;
        if ($node instanceof DOMElement && $node->localName === 'stop') {
            throw new DOMException('test: insertion refused', DOM_HIERARCHY_REQUEST_ERR);
        }
        return parent::appendChild($node);
    }
}

function run($type, $plaintext, $legacy)
{
    $key = new XMLSecurityKey($legacy ? XMLSecurityKey::AES128_CBC : XMLSecurityKey::AES256_GCM);
    $key->generateSessionKey();
    $doc = new DOMDocument();
    $doc->registerNodeClass('DOMElement', 'StopElement');
    $doc->loadXML('<env xmlns="urn:d"><box><keep/><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="'
        . $type . '"><xenc:CipherData><xenc:CipherValue>' . base64_encode($key->encryptData($plaintext))
        . '</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData><keep/></box></env>');
    $before = $doc->saveXML();
    $box = $doc->documentElement->firstChild;
    $encNode = $box->childNodes->item(1);
    $enc = new XMLSecEnc();
    if ($legacy) {
        $enc->enableLegacyMode();
    }
    $enc->setNode($enc->locateEncryptedData($doc));
    $enc->type = $type;
    StopElement::$calls = 0;
    try {
        $enc->decryptNode($key, true);
        $result = 'success';
    } catch (Throwable $e) {
        $result = (get_class($e) === 'Exception' && $e->getMessage() === XMLSecurityKey::DECRYPTION_FAILURE
            && $e->getPrevious() === null) ? 'same failure' : get_class($e) . ': ' . $e->getMessage();
    }
    $inPlace = ($encNode->parentNode === $box && $box->childNodes->item(1) === $encNode
        && $box->childNodes->length === 3);
    return $result . ', appendChild calls ' . StopElement::$calls
        . ', EncryptedData ' . ($inPlace ? 'in place' : 'moved or removed')
        . ', document ' . ($doc->saveXML() === $before ? 'unchanged' : 'CHANGED: ' . $doc->saveXML($doc->documentElement));
}

foreach (array('default' => false, 'legacy' => true) as $modeName => $legacy) {
    /* Element: the root copy and its first child are inserted, the second child fails. */
    echo "$modeName Element, nested failure: " . run(XMLSecEnc::Element, '<item a="1"><ok>x</ok><deep><stop/></deep></item>', $legacy) . "\n";
    /* Content: two top-level nodes are inserted before the third one's child fails. */
    echo "$modeName Content, failure in third node: " . run(XMLSecEnc::Content, 'text<one><ok/></one><two><stop/></two>tail', $legacy) . "\n";
    /* Control: the same class without a "stop" element inserts normally. */
    echo "$modeName Element, control: " . run(XMLSecEnc::Element, '<item><ok/></item>', $legacy) . "\n";
}
?>
--EXPECT--
default Element, nested failure: same failure, appendChild calls 4, EncryptedData in place, document unchanged
default Content, failure in third node: same failure, appendChild calls 2, EncryptedData in place, document unchanged
default Element, control: success, appendChild calls 1, EncryptedData moved or removed, document CHANGED: <env xmlns="urn:d"><box><keep/><item><ok/></item><keep/></box></env>
legacy Element, nested failure: same failure, appendChild calls 4, EncryptedData in place, document unchanged
legacy Content, failure in third node: same failure, appendChild calls 2, EncryptedData in place, document unchanged
legacy Element, control: success, appendChild calls 1, EncryptedData moved or removed, document CHANGED: <env xmlns="urn:d"><box><keep/><item><ok/></item><keep/></box></env>
