--TEST--
decryptNode() with replace=true removes partly inserted nodes when an insertion or the final removal fails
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

/*
 * Test-only element class whose DOM methods fail after the call. $method
 * names the method that fails: insertBefore() and appendChild() for an
 * element named "stop", removeChild() for the EncryptedData element. With
 * $after false, the method returns false without doing the work. With
 * $after 'false', it does the work and then returns false. With $after
 * 'throw', it does the work and then throws.
 */
class FalseElement extends DOMElement
{
    public static $method = '';
    public static $after = false;
    public static $calls = 0;

    private static function refuse($method, DOMNode $node)
    {
        if (self::$method !== $method || ! $node instanceof DOMElement) {
            return false;
        }
        if ($node->localName !== ($method === 'removeChild' ? 'EncryptedData' : 'stop')) {
            return false;
        }
        self::$calls++;
        return true;
    }

    private static function fail()
    {
        if (self::$after === 'throw') {
            throw new DOMException('test: failure after the change');
        }
        return false;
    }

    #[\ReturnTypeWillChange]
    public function insertBefore(DOMNode $node, ?DOMNode $child = null)
    {
        if (self::refuse('insertBefore', $node)) {
            if (self::$after) {
                parent::insertBefore($node, $child);
            }
            return self::fail();
        }
        return parent::insertBefore($node, $child);
    }

    #[\ReturnTypeWillChange]
    public function appendChild(DOMNode $node)
    {
        if (self::refuse('appendChild', $node)) {
            if (self::$after) {
                parent::appendChild($node);
            }
            return self::fail();
        }
        return parent::appendChild($node);
    }

    #[\ReturnTypeWillChange]
    public function removeChild(DOMNode $child)
    {
        if (self::refuse('removeChild', $child)) {
            if (self::$after) {
                parent::removeChild($child);
            }
            return self::fail();
        }
        return parent::removeChild($child);
    }
}

/*
 * Test-only element class that also refuses the cleanup. insertBefore()
 * inserts an element named "stop" and then throws, which starts the
 * cleanup. removeChild() throws for every element other than the
 * EncryptedData and records the name of each element it refused.
 */
class CleanupRefusingElement extends DOMElement
{
    public static $refused = array();

    #[\ReturnTypeWillChange]
    public function insertBefore(DOMNode $node, ?DOMNode $child = null)
    {
        $result = parent::insertBefore($node, $child);
        if ($node instanceof DOMElement && $node->localName === 'stop') {
            throw new DOMException('test: insertion failed after the change');
        }
        return $result;
    }

    #[\ReturnTypeWillChange]
    public function removeChild(DOMNode $child)
    {
        if ($child instanceof DOMElement && $child->localName !== 'EncryptedData') {
            self::$refused[] = $child->localName;
            throw new DOMException('cleanup refused');
        }
        return parent::removeChild($child);
    }
}

function run($type, $plaintext, $legacy, $class = 'StopElement')
{
    $key = new XMLSecurityKey($legacy ? XMLSecurityKey::AES128_CBC : XMLSecurityKey::AES256_GCM);
    $key->generateSessionKey();
    $doc = new DOMDocument();
    $doc->registerNodeClass('DOMElement', $class);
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
    FalseElement::$calls = 0;
    try {
        $enc->decryptNode($key, true);
        $result = 'success';
    } catch (Throwable $e) {
        $result = (get_class($e) === 'Exception' && $e->getMessage() === XMLSecurityKey::DECRYPTION_FAILURE
            && $e->getPrevious() === null) ? 'same failure' : get_class($e) . ': ' . $e->getMessage();
    }
    $inPlace = ($encNode->parentNode === $box && $box->childNodes->item(1) === $encNode
        && $box->childNodes->length === 3);
    $calls = ($class === 'StopElement') ? ', appendChild calls ' . StopElement::$calls
        : ', ' . FalseElement::$method . (FalseElement::$after === 'throw' ? ' threw ' : ' returned false ')
            . FalseElement::$calls . 'x';
    return $result . $calls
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

/*
 * The DOM methods fail after the call. Each case is run with the method
 * returning false without doing the work, doing the work and returning
 * false, and doing the work and then throwing.
 */
$falseCases = array(
    /* Element: the top-level copy is refused. */
    array('Element, insertBefore false', XMLSecEnc::Element, 'insertBefore', '<stop a="1"><ok/></stop>'),
    /* Element: a descendant is refused after the top-level copy and its first child are in. */
    array('Element, appendChild false', XMLSecEnc::Element, 'appendChild', '<item><child/><deep><stop/></deep></item>'),
    /* Element: all nodes are inserted, removing the EncryptedData is refused. */
    array('Element, removeChild false', XMLSecEnc::Element, 'removeChild', '<item><child/></item>'),
    /* Content: the second top-level element is refused after "text" and <one> are in. */
    array('Content, insertBefore false', XMLSecEnc::Content, 'insertBefore', 'text<one><ok/></one><stop/>tail'),
    /* Content: a descendant of the second top-level element is refused. */
    array('Content, appendChild false', XMLSecEnc::Content, 'appendChild', 'text<one><ok/></one><two><stop/></two>tail'),
    /* Content: all nodes are inserted, removing the EncryptedData is refused. */
    array('Content, removeChild false', XMLSecEnc::Content, 'removeChild', 'text<one><ok/></one>tail'),
);
foreach (array('default' => false, 'legacy' => true) as $modeName => $legacy) {
    foreach ($falseCases as list($label, $type, $method, $plaintext)) {
        $variants = array(
            $label => false,
            "$label after doing the work" => 'false',
            str_replace(' false', ' throws', $label) . ' after doing the work' => 'throw',
        );
        foreach ($variants as $caseLabel => $after) {
            FalseElement::$method = $method;
            FalseElement::$after = $after;
            echo "$modeName $caseLabel: " . run($type, $plaintext, $legacy, 'FalseElement') . "\n";
        }
    }
    /* Control: the same class with no method returning false inserts normally. */
    FalseElement::$method = 'none';
    FalseElement::$after = false;
    echo "$modeName Content, FalseElement control: " . run(XMLSecEnc::Content, 'text<one><ok/></one>tail', $legacy, 'FalseElement') . "\n";
}

/*
 * The cleanup itself is refused. The exception is still the same one, and
 * every recorded node is still tried: "text" is removed, <one> and <stop>
 * are refused and stay, as the README describes for such a class.
 */
foreach (array('default' => false, 'legacy' => true) as $modeName => $legacy) {
    $key = new XMLSecurityKey($legacy ? XMLSecurityKey::AES128_CBC : XMLSecurityKey::AES256_GCM);
    $key->generateSessionKey();
    $doc = new DOMDocument();
    $doc->registerNodeClass('DOMElement', 'CleanupRefusingElement');
    $doc->loadXML('<env xmlns="urn:d"><box><keep/><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="'
        . XMLSecEnc::Content . '"><xenc:CipherData><xenc:CipherValue>' . base64_encode($key->encryptData('text<one/><stop/>tail'))
        . '</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData><keep/></box></env>');
    $enc = new XMLSecEnc();
    if ($legacy) {
        $enc->enableLegacyMode();
    }
    $enc->setNode($enc->locateEncryptedData($doc));
    $enc->type = XMLSecEnc::Content;
    CleanupRefusingElement::$refused = array();
    try {
        $enc->decryptNode($key, true);
        $result = 'success';
    } catch (Throwable $e) {
        $result = (get_class($e) === 'Exception' && $e->getMessage() === XMLSecurityKey::DECRYPTION_FAILURE
            && $e->getPrevious() === null) ? 'same failure' : get_class($e) . ': ' . $e->getMessage();
    }
    $children = array();
    foreach ($doc->documentElement->firstChild->childNodes as $child) {
        $children[] = ($child instanceof DOMElement) ? $child->localName : '"' . $child->nodeValue . '"';
    }
    echo "$modeName Content, cleanup refused: $result, refused " . implode(' ', CleanupRefusingElement::$refused)
        . ', box ' . implode(' ', $children) . "\n";
}
?>
--EXPECT--
default Element, nested failure: same failure, appendChild calls 4, EncryptedData in place, document unchanged
default Content, failure in third node: same failure, appendChild calls 2, EncryptedData in place, document unchanged
default Element, control: success, appendChild calls 1, EncryptedData moved or removed, document CHANGED: <env xmlns="urn:d"><box><keep/><item><ok/></item><keep/></box></env>
legacy Element, nested failure: same failure, appendChild calls 4, EncryptedData in place, document unchanged
legacy Content, failure in third node: same failure, appendChild calls 2, EncryptedData in place, document unchanged
legacy Element, control: success, appendChild calls 1, EncryptedData moved or removed, document CHANGED: <env xmlns="urn:d"><box><keep/><item><ok/></item><keep/></box></env>
default Element, insertBefore false: same failure, insertBefore returned false 1x, EncryptedData in place, document unchanged
default Element, insertBefore false after doing the work: same failure, insertBefore returned false 1x, EncryptedData in place, document unchanged
default Element, insertBefore throws after doing the work: same failure, insertBefore threw 1x, EncryptedData in place, document unchanged
default Element, appendChild false: same failure, appendChild returned false 1x, EncryptedData in place, document unchanged
default Element, appendChild false after doing the work: same failure, appendChild returned false 1x, EncryptedData in place, document unchanged
default Element, appendChild throws after doing the work: same failure, appendChild threw 1x, EncryptedData in place, document unchanged
default Element, removeChild false: same failure, removeChild returned false 1x, EncryptedData in place, document unchanged
default Element, removeChild false after doing the work: same failure, removeChild returned false 1x, EncryptedData in place, document unchanged
default Element, removeChild throws after doing the work: same failure, removeChild threw 1x, EncryptedData in place, document unchanged
default Content, insertBefore false: same failure, insertBefore returned false 1x, EncryptedData in place, document unchanged
default Content, insertBefore false after doing the work: same failure, insertBefore returned false 1x, EncryptedData in place, document unchanged
default Content, insertBefore throws after doing the work: same failure, insertBefore threw 1x, EncryptedData in place, document unchanged
default Content, appendChild false: same failure, appendChild returned false 1x, EncryptedData in place, document unchanged
default Content, appendChild false after doing the work: same failure, appendChild returned false 1x, EncryptedData in place, document unchanged
default Content, appendChild throws after doing the work: same failure, appendChild threw 1x, EncryptedData in place, document unchanged
default Content, removeChild false: same failure, removeChild returned false 1x, EncryptedData in place, document unchanged
default Content, removeChild false after doing the work: same failure, removeChild returned false 1x, EncryptedData in place, document unchanged
default Content, removeChild throws after doing the work: same failure, removeChild threw 1x, EncryptedData in place, document unchanged
default Content, FalseElement control: success, none returned false 0x, EncryptedData moved or removed, document CHANGED: <env xmlns="urn:d"><box><keep/>text<one><ok/></one>tail<keep/></box></env>
legacy Element, insertBefore false: same failure, insertBefore returned false 1x, EncryptedData in place, document unchanged
legacy Element, insertBefore false after doing the work: same failure, insertBefore returned false 1x, EncryptedData in place, document unchanged
legacy Element, insertBefore throws after doing the work: same failure, insertBefore threw 1x, EncryptedData in place, document unchanged
legacy Element, appendChild false: same failure, appendChild returned false 1x, EncryptedData in place, document unchanged
legacy Element, appendChild false after doing the work: same failure, appendChild returned false 1x, EncryptedData in place, document unchanged
legacy Element, appendChild throws after doing the work: same failure, appendChild threw 1x, EncryptedData in place, document unchanged
legacy Element, removeChild false: same failure, removeChild returned false 1x, EncryptedData in place, document unchanged
legacy Element, removeChild false after doing the work: same failure, removeChild returned false 1x, EncryptedData in place, document unchanged
legacy Element, removeChild throws after doing the work: same failure, removeChild threw 1x, EncryptedData in place, document unchanged
legacy Content, insertBefore false: same failure, insertBefore returned false 1x, EncryptedData in place, document unchanged
legacy Content, insertBefore false after doing the work: same failure, insertBefore returned false 1x, EncryptedData in place, document unchanged
legacy Content, insertBefore throws after doing the work: same failure, insertBefore threw 1x, EncryptedData in place, document unchanged
legacy Content, appendChild false: same failure, appendChild returned false 1x, EncryptedData in place, document unchanged
legacy Content, appendChild false after doing the work: same failure, appendChild returned false 1x, EncryptedData in place, document unchanged
legacy Content, appendChild throws after doing the work: same failure, appendChild threw 1x, EncryptedData in place, document unchanged
legacy Content, removeChild false: same failure, removeChild returned false 1x, EncryptedData in place, document unchanged
legacy Content, removeChild false after doing the work: same failure, removeChild returned false 1x, EncryptedData in place, document unchanged
legacy Content, removeChild throws after doing the work: same failure, removeChild threw 1x, EncryptedData in place, document unchanged
legacy Content, FalseElement control: success, none returned false 0x, EncryptedData moved or removed, document CHANGED: <env xmlns="urn:d"><box><keep/>text<one><ok/></one>tail<keep/></box></env>
default Content, cleanup refused: same failure, refused one stop, box keep one stop EncryptedData keep
legacy Content, cleanup refused: same failure, refused one stop, box keep one stop EncryptedData keep
