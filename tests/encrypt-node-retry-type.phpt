--TEST--
encryptNode() failing with a different Type keeps the Type, EncryptionMethod and CipherValue of the earlier result, including when replacement fails before or after the template changes
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');

use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

function newEnc($legacy) {
    $enc = new XMLSecEnc();
    if ($legacy) {
        $enc->enableLegacyMode();
    }
    return $enc;
}

function decryptCopy($encrypted, $algorithm, $material, $legacy) {
    $doc = new DOMDocument();
    $doc->loadXML('<parent/>');
    $copy = $doc->importNode($encrypted, true);
    $doc->documentElement->appendChild($copy);
    $dec = newEnc($legacy);
    $dec->setNode($copy);
    $dec->type = $copy->getAttribute('Type');
    $key = new XMLSecurityKey($algorithm);
    $key->loadKey($material);
    $dec->decryptNode($key, true);
    return $doc->saveXML($doc->documentElement);
}

/* Document whose importNode() fails for an EncryptedData element once
 * $failEncryptedData is set, so replacement fails after the template changed. */
class ImportFailDocument extends DOMDocument {
    public $failEncryptedData = false;

    public function importNode(DOMNode $node, bool $deep = false): DOMNode|false {
        if ($this->failEncryptedData
            && $node instanceof DOMElement
            && $node->localName === 'EncryptedData'
            && $node->namespaceURI === XMLSecEnc::XMLENCNS) {
            throw new RuntimeException('importNode failed');
        }
        return parent::importNode($node, $deep);
    }
}

$cases = array(
    array('default', false, XMLSecurityKey::AES256_GCM),
    array('legacy', true, XMLSecurityKey::AES256_GCM),
    array('legacy-cbc', true, XMLSecurityKey::AES128_CBC),
);
$types = array(
    'Element' => array(XMLSecEnc::Element, XMLSecEnc::Content),
    'Content' => array(XMLSecEnc::Content, XMLSecEnc::Element),
);

foreach ($cases as $case) {
    list($label, $legacy, $algorithm) = $case;
    foreach ($types as $name => $pair) {
        list($firstType, $retryType) = $pair;
        $doc = new DOMDocument();
        $doc->loadXML('<root><child a="1">payload</child></root>');
        $child = $doc->getElementsByTagName('child')->item(0);
        $enc = newEnc($legacy);
        $enc->setNode($child);
        $enc->type = $firstType;
        $key = new XMLSecurityKey($algorithm);
        $material = $key->generateSessionKey();
        $first = $enc->encryptNode($key, false);
        $before = $first->C14N();

        $enc->type = $retryType;
        try {
            $enc->encryptNode(new XMLSecurityKey($algorithm), false);
            $failed = 'no exception';
        } catch (Exception $e) {
            $failed = $e->getMessage();
        }
        $expectedOutput = $firstType === XMLSecEnc::Element
            ? '<parent><child a="1">payload</child></parent>'
            : '<parent>payload</parent>';
        echo $label, ' ', $name, ': ', $failed,
            ' type=', ($first->getAttribute('Type') === $firstType ? 'kept' : 'changed'),
            ' unchanged=', ($first->C14N() === $before ? 'yes' : 'no'),
            ' decrypt=', (decryptCopy($first, $algorithm, $material, $legacy) === $expectedOutput ? 'yes' : 'no'),
            "\n";

        $retry = $enc->encryptNode($key, false);
        $expectedOutput = $retryType === XMLSecEnc::Element
            ? '<parent><child a="1">payload</child></parent>'
            : '<parent>payload</parent>';
        echo $label, ' ', $name, ' retry: type=',
            ($retry->getAttribute('Type') === $retryType ? 'updated' : 'stale'),
            ' decrypt=', (decryptCopy($retry, $algorithm, $material, $legacy) === $expectedOutput ? 'yes' : 'no'),
            "\n";
    }

    /* Replacement that cannot complete: Content result kept, source child
     * detached, then a retry with Element and $replace = true. */
    $doc = new DOMDocument();
    $doc->loadXML('<root><child a="1">payload</child></root>');
    $child = $doc->getElementsByTagName('child')->item(0);
    $enc = newEnc($legacy);
    $enc->setNode($child);
    $enc->type = XMLSecEnc::Content;
    $key = new XMLSecurityKey($algorithm);
    $material = $key->generateSessionKey();
    $first = $enc->encryptNode($key, false);
    $before = $first->C14N();
    $child->parentNode->removeChild($child);
    $enc->type = XMLSecEnc::Element;
    try {
        $enc->encryptNode($key, true);
        $failed = 'no exception';
    } catch (Exception $e) {
        $failed = $e->getMessage();
    }
    echo $label, ' detached Element: ', $failed,
        ' type=', ($first->getAttribute('Type') === XMLSecEnc::Content ? 'kept' : 'changed'),
        ' unchanged=', ($first->C14N() === $before ? 'yes' : 'no'),
        ' decrypt=', (decryptCopy($first, $algorithm, $material, $legacy) === '<parent>payload</parent>' ? 'yes' : 'no'),
        "\n";

    /* Element result kept, then a retry with Content and $replace = true on
     * a document node, which has no owner document. */
    $doc = new DOMDocument();
    $doc->loadXML('<root><child a="1">payload</child></root>');
    $enc = newEnc($legacy);
    $enc->setNode($doc->getElementsByTagName('child')->item(0));
    $enc->type = XMLSecEnc::Element;
    $first = $enc->encryptNode($key, false);
    $before = $first->C14N();
    $enc->setNode($doc);
    $enc->type = XMLSecEnc::Content;
    try {
        $enc->encryptNode($key, true);
        $failed = 'no exception';
    } catch (Exception $e) {
        $failed = $e->getMessage();
    }
    echo $label, ' document Content: ', $failed,
        ' type=', ($first->getAttribute('Type') === XMLSecEnc::Element ? 'kept' : 'changed'),
        ' unchanged=', ($first->C14N() === $before ? 'yes' : 'no'),
        ' decrypt=', (decryptCopy($first, $algorithm, $material, $legacy) === '<parent><child a="1">payload</child></parent>' ? 'yes' : 'no'),
        ' source=', ($doc->saveXML($doc->documentElement) === '<root><child a="1">payload</child></root>' ? 'intact' : 'changed'),
        "\n";

    /* Replacement failing after the template changed: importNode() throws
     * while the EncryptedData element is put in place of the source node. */
    $late = array(
        'Element' => array(XMLSecEnc::Content, XMLSecEnc::Element, '<parent>payload</parent>'),
        'Content' => array(XMLSecEnc::Element, XMLSecEnc::Content, '<parent><child a="1">payload</child></parent>'),
    );
    foreach ($late as $name => $entry) {
        list($firstType, $retryType, $expectedOutput) = $entry;
        $doc = new ImportFailDocument();
        $doc->loadXML('<root><child a="1">payload</child></root>');
        $enc = newEnc($legacy);
        $enc->setNode($doc->getElementsByTagName('child')->item(0));
        $enc->type = $firstType;
        $first = $enc->encryptNode($key, false);
        $before = $first->C14N();
        $doc->failEncryptedData = true;
        $enc->type = $retryType;
        try {
            $enc->encryptNode($key, true);
            $failed = 'no exception';
        } catch (Throwable $e) {
            $failed = get_class($e) . ': ' . $e->getMessage()
                . ($e->getPrevious() === null ? '' : ' (wrapped)');
        }
        $doc->failEncryptedData = false;
        echo $label, ' late ', $name, ': ', $failed,
            ' type=', ($first->getAttribute('Type') === $firstType ? 'kept' : 'changed'),
            ' unchanged=', ($first->C14N() === $before ? 'yes' : 'no'),
            ' decrypt=', (decryptCopy($first, $algorithm, $material, $legacy) === $expectedOutput ? 'yes' : 'no'),
            ' source=', ($doc->saveXML($doc->documentElement) === '<root><child a="1">payload</child></root>' ? 'intact' : 'changed'),
            "\n";
    }
}
?>
--EXPECT--
default Element: Key is not loaded type=kept unchanged=yes decrypt=yes
default Element retry: type=updated decrypt=yes
default Content: Key is not loaded type=kept unchanged=yes decrypt=yes
default Content retry: type=updated decrypt=yes
default detached Element: Cannot replace node without a parent type=kept unchanged=yes decrypt=yes
default document Content: Cannot resolve owner document for encryption type=kept unchanged=yes decrypt=yes source=intact
default late Element: RuntimeException: importNode failed type=kept unchanged=yes decrypt=yes source=intact
default late Content: RuntimeException: importNode failed type=kept unchanged=yes decrypt=yes source=intact
legacy Element: Key is not loaded type=kept unchanged=yes decrypt=yes
legacy Element retry: type=updated decrypt=yes
legacy Content: Key is not loaded type=kept unchanged=yes decrypt=yes
legacy Content retry: type=updated decrypt=yes
legacy detached Element: Cannot replace node without a parent type=kept unchanged=yes decrypt=yes
legacy document Content: Cannot resolve owner document for encryption type=kept unchanged=yes decrypt=yes source=intact
legacy late Element: RuntimeException: importNode failed type=kept unchanged=yes decrypt=yes source=intact
legacy late Content: RuntimeException: importNode failed type=kept unchanged=yes decrypt=yes source=intact
legacy-cbc Element: Key is not loaded type=kept unchanged=yes decrypt=yes
legacy-cbc Element retry: type=updated decrypt=yes
legacy-cbc Content: Key is not loaded type=kept unchanged=yes decrypt=yes
legacy-cbc Content retry: type=updated decrypt=yes
legacy-cbc detached Element: Cannot replace node without a parent type=kept unchanged=yes decrypt=yes
legacy-cbc document Content: Cannot resolve owner document for encryption type=kept unchanged=yes decrypt=yes source=intact
legacy-cbc late Element: RuntimeException: importNode failed type=kept unchanged=yes decrypt=yes source=intact
legacy-cbc late Content: RuntimeException: importNode failed type=kept unchanged=yes decrypt=yes source=intact
