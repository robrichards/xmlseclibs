--TEST--
Decrypted XML is validated before Element or Content replacement
--FILE--
<?php
require dirname(__FILE__) . '/../xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

function same($expected, $actual, $case)
{
    if ($expected !== $actual) {
        throw new Exception($case);
    }
}

function encryptedNode($key, $plain, $type, $atRoot = false)
{
    $doc = new DOMDocument();
    $node = $doc->createElementNS(XMLSecEnc::XMLENCNS, 'xenc:EncryptedData');
    $cipherData = $node->appendChild($doc->createElementNS(XMLSecEnc::XMLENCNS, 'xenc:CipherData'));
    $cipherValue = $cipherData->appendChild($doc->createElementNS(XMLSecEnc::XMLENCNS, 'xenc:CipherValue'));
    $cipherValue->nodeValue = base64_encode($key->encryptData($plain));
    if ($atRoot) {
        $doc->appendChild($node);
    } else {
        $host = $doc->appendChild($doc->createElement('host'));
        $host->appendChild($doc->createElement('before'));
        $host->appendChild($node);
        $host->appendChild($doc->createElement('after'));
    }
    $enc = new XMLSecEnc();
    $enc->type = $type;
    $enc->setNode($node);
    return array($enc, $doc, $node, $cipherValue);
}

function requireFailure($enc, $key)
{
    try {
        $enc->decryptNode($key);
    } catch (Exception $e) {
        same('Exception', get_class($e), 'parse exception class');
        same('Failure decrypting Data', $e->getMessage(), 'parse exception message');
        same(null, $e->getPrevious(), 'parse exception chain');
        return;
    }
    throw new Exception('expected a parse exception');
}

class DocumentCipher extends XMLSecEnc
{
    public $cipher;

    public function getCipherValue()
    {
        return $this->cipher;
    }
}

$element = XMLSecEnc::Element;
$content = XMLSecEnc::Content;
$algorithms = array(XMLSecurityKey::AES128_CBC);
if (PHP_VERSION_ID >= 70100 && in_array('aes-128-gcm', openssl_get_cipher_methods(), true)) {
    $algorithms[] = XMLSecurityKey::AES128_GCM;
}

$previousErrors = libxml_use_internal_errors(true);
foreach ($algorithms as $algorithm) {
    $key = new XMLSecurityKey($algorithm);
    $key->loadKey(str_repeat('K', 16));
    $latin1 = '<?xml version="1.0" encoding="ISO-8859-1"?><piece>' . chr(233) . '</piece>';
    $utf16 = "\xff\xfe" . implode("\0", str_split('<?xml version="1.0" encoding="UTF-16"?><piece>wide</piece>')) . "\0";
    $invalid = array(
        $element => array('', '<piece>', '<!-- only a comment -->', "\0"),
        $content => array('<piece>', '<?xml version="1.0"?><piece/>', '<!DOCTYPE piece><piece/>', $latin1, $utf16),
    );

    foreach ($invalid as $type => $inputs) {
        foreach ($inputs as $plain) {
            foreach (array(false, true) as $atRoot) {
                list($enc, $doc, $node) = encryptedNode($key, $plain, $type, $atRoot);
                $doc->resolveExternals = true;
                $doc->substituteEntities = true;
                $doc->validateOnParse = true;
                $parent = $node->parentNode;
                $before = $doc->saveXML();
                same($plain, $enc->decryptNode($key, false), 'raw return');
                requireFailure($enc, $key);
                same($before, $doc->saveXML(), 'unchanged document after failure');
                same($parent, $node->parentNode, 'encrypted node stays attached');
                same(true, $doc->resolveExternals, 'host external resolution setting');
                same(true, $doc->substituteEntities, 'host substitution setting');
                same(true, $doc->validateOnParse, 'host validation setting');
                libxml_clear_errors();
            }
        }
    }

    foreach (array("\0", "<piece/>\0<tail/>") as $plain) {
        foreach (array(false, true) as $atRoot) {
            list($enc, $doc, $node) = encryptedNode($key, $plain, $content, $atRoot);
            $expected = new DOMDocument();
            $expected->loadXML($doc->saveXML());
            $encrypted = $expected->getElementsByTagNameNS(XMLSecEnc::XMLENCNS, 'EncryptedData')->item(0);
            $fragment = $expected->createDocumentFragment();
            if ($fragment->appendXML($plain) === false) {
                requireFailure($enc, $key);
            } else {
                $expectedParent = $encrypted->parentNode;
                $expectedParent->replaceChild($fragment, $encrypted);
                $parent = $node->parentNode;
                same($parent, $enc->decryptNode($key), 'Content NUL return follows native parsing');
            }
            same($expected->saveXML(), $doc->saveXML(), 'Content NUL placement follows native parsing');
            libxml_clear_errors();
        }
    }

    $elementCases = array(
        array('<piece>  <item/>  </piece>', '    '),
        array($latin1, "\xc3\xa9"),
        array($utf16, 'wide'),
        array('<!DOCTYPE piece [<!ELEMENT piece (#PCDATA)>]><piece>local</piece>', 'local'),
        array('<piece xmlns="relative">namespace</piece>', 'namespace'),
    );
    foreach ($elementCases as $case) {
        foreach (array(false, true) as $atRoot) {
            list($plain, $expectedText) = $case;
            list($enc, $doc, $node) = encryptedNode($key, $plain, $element, $atRoot);
            $parent = $node->parentNode;
            $result = $enc->decryptNode($key);
            same($parent, $result->parentNode, 'Element return placement');
            same('piece', $result->localName, 'Element return name');
            same($expectedText, $result->textContent, 'Element return text');
            same(null, $node->parentNode, 'Element encrypted node detached');
            libxml_clear_errors();
        }
    }

    foreach (array('', '0', " \n ", 'a<piece/>b', '<piece xmlns="relative"/>') as $plain) {
        list($enc, $doc, $node) = encryptedNode($key, $plain, $content);
        $host = $doc->documentElement;
        $before = $host->firstChild;
        $after = $host->lastChild;
        same($host, $enc->decryptNode($key), 'Content returns its parent');
        same($before, $host->firstChild, 'Content preceding sibling');
        same($after, $host->lastChild, 'Content following sibling');
        same(null, $node->parentNode, 'Content encrypted node detached');
        if ($plain === '' || $plain === '0' || $plain === " \n ") {
            same($plain, $host->textContent, 'Content replacement text');
        }
        libxml_clear_errors();
    }

    list($enc, $doc) = encryptedNode($key, '<piece/>', $content, true);
    same($doc, $enc->decryptNode($key), 'document-root Content returns owner document');
    same('piece', $doc->documentElement->nodeName, 'document-root Content replacement');

    $doc = new DOMDocument();
    $doc->loadXML('<host/>');
    $enc = new DocumentCipher();
    $enc->cipher = $key->encryptData('<piece/>');
    $enc->type = $element;
    $enc->setNode($doc);
    $result = $enc->decryptNode($key);
    same(true, $result instanceof DOMDocument, 'document-node Element returns a document');
    same('piece', $result->documentElement->nodeName, 'document-node Element result');
    same('host', $doc->documentElement->nodeName, 'document-node Element keeps host');
    $enc->type = $content;
    $enc->cipher = $key->encryptData('<piece>');
    requireFailure($enc, $key);
    same('host', $doc->documentElement->nodeName, 'document-node Content keeps host');
    libxml_clear_errors();

    $stock = new XMLSecEnc();
    $stock->type = $element;
    $stock->setNode($doc);
    $stockFailed = false;
    set_error_handler(function ($severity, $message) {
        throw new Exception($message, $severity);
    });
    try {
        $stock->decryptNode($key);
    } catch (Exception $e) {
        $stockFailed = strpos($e->getMessage(), 'DOMXPath::__construct()') !== false;
    } catch (Throwable $e) {
        $stockFailed = strpos($e->getMessage(), 'DOMXPath::__construct()') !== false;
    }
    restore_error_handler();
    same(true, $stockFailed, 'stock document-node failure remains in cipher lookup');

    if ($algorithm === XMLSecurityKey::AES128_GCM) {
        list($enc, $doc, $node, $cipherValue) = encryptedNode($key, '<piece/>', $element);
        $cipher = base64_decode($cipherValue->nodeValue);
        $cipher[strlen($cipher) - 1] = chr(ord($cipher[strlen($cipher) - 1]) ^ 1);
        $cipherValue->nodeValue = base64_encode($cipher);
        $before = $doc->saveXML();
        $authenticationFailed = false;
        try {
            $enc->decryptNode($key);
        } catch (Exception $e) {
            $authenticationFailed = strpos($e->getMessage(), 'Failure decrypting Data (openssl symmetric) - ') === 0;
        }
        same(true, $authenticationFailed, 'existing authentication exception');
        same($before, $doc->saveXML(), 'authentication failure keeps host');
        same(array(), libxml_get_errors(), 'authentication failure precedes XML parsing');
    }
}
libxml_use_internal_errors($previousErrors);
echo "OK\n";
?>
--EXPECT--
OK
