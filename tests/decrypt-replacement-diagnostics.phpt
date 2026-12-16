--TEST--
Decrypted XML parsing preserves caller diagnostics and loader state
--FILE--
<?php
require dirname(__FILE__) . '/../xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

function verify($condition, $case)
{
    if (!$condition) {
        throw new Exception($case);
    }
}

function context($key, $type, $plain)
{
    $doc = new DOMDocument();
    $doc->loadXML('<host xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:EncryptedData>'
        . '<xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedData></host>');
    $node = $doc->documentElement->firstChild;
    $node->firstChild->firstChild->nodeValue = base64_encode($key->encryptData($plain));
    $enc = new XMLSecEnc();
    $enc->setNode($node);
    $enc->type = $type;
    return array($enc, $doc);
}

function flagIs($expected)
{
    if (PHP_VERSION_ID < 80000) {
        $actual = libxml_disable_entity_loader($expected);
        verify($actual === $expected, 'legacy loader flag restored');
    }
}

$key = new XMLSecurityKey(XMLSecurityKey::AES128_CBC);
$key->loadKey(str_repeat('K', 16));
$originalErrors = libxml_use_internal_errors(true);
$initialFlag = PHP_VERSION_ID < 80000 ? libxml_disable_entity_loader(false) : null;
$loaderCalls = 0;
$loader = function () use (&$loaderCalls) {
    ++$loaderCalls;
    return null;
};
if (function_exists('libxml_get_external_entity_loader')) {
    $originalLoader = libxml_get_external_entity_loader();
}
libxml_set_external_entity_loader($loader);

foreach (array(XMLSecEnc::Element, XMLSecEnc::Content) as $type) {
    foreach (array(false, true) as $initial) {
        if (PHP_VERSION_ID < 80000) {
            libxml_disable_entity_loader($initial);
        }
        libxml_use_internal_errors(true);
        $seed = new DOMDocument();
        $seed->loadXML('<seed>');
        $before = libxml_get_errors();
        verify(count($before) > 0, 'seeded caller diagnostics');

        list($enc, $doc) = context($key, $type, '<piece xmlns="relative"/>');
        $enc->decryptNode($key);
        flagIs($initial);
        $afterSuccess = libxml_get_errors();
        verify($afterSuccess[0]->message === $before[0]->message, 'existing diagnostic after success');

        list($enc, $doc) = context($key, $type, '<piece>');
        try {
            $enc->decryptNode($key);
            verify(false, 'malformed XML was accepted');
        } catch (Exception $e) {
            verify($e->getMessage() === 'Failure decrypting Data', 'malformed XML exception');
        }
        $afterFailure = libxml_get_errors();
        verify(count($afterFailure) > count($afterSuccess), 'new parser diagnostics retained');
        verify($afterFailure[0]->message === $before[0]->message, 'existing diagnostic after failure');
        verify(libxml_use_internal_errors() === true, 'caller internal errors still enabled');
        flagIs($initial);

        libxml_clear_errors();
        libxml_use_internal_errors(false);
        list($enc, $doc) = context($key, $type, '<piece>');
        $before = $doc->saveXML();
        $sentinel = new Exception('caller diagnostic handler');
        $calls = 0;
        set_error_handler(function () use ($sentinel, &$calls) {
            ++$calls;
            throw $sentinel;
        });
        try {
            $enc->decryptNode($key);
            verify(false, 'caller handler was bypassed');
        } catch (Exception $e) {
            verify($e === $sentinel, 'caller handler exception identity');
        }
        restore_error_handler();
        verify($calls === 1, 'caller handler called once');
        verify($doc->saveXML() === $before, 'caller exception leaves host unchanged');
        verify(libxml_use_internal_errors() === false, 'caller internal errors still disabled');
        flagIs($initial);

        list($enc, $doc) = context($key, $type, '');
        $calls = 0;
        set_error_handler(function () use (&$calls) {
            ++$calls;
        });
        if ($type === XMLSecEnc::Element) {
            try {
                $enc->decryptNode($key);
                verify(false, 'empty Element accepted');
            } catch (Exception $e) {
                verify($e->getMessage() === 'Failure decrypting Data', 'empty Element exception');
            }
        } else {
            verify($enc->decryptNode($key) === $doc->documentElement, 'empty Content returns parent');
            verify(!$doc->documentElement->hasChildNodes(), 'empty Content removes ciphertext');
        }
        restore_error_handler();
        verify($calls === 0, 'empty plaintext avoids parser diagnostics');
        flagIs($initial);
        if (function_exists('libxml_get_external_entity_loader')) {
            verify(libxml_get_external_entity_loader() === $loader, 'caller entity loader identity');
        }
        verify($loaderCalls === 0, 'ordinary XML does not call the registered loader');
    }
}

libxml_set_external_entity_loader(isset($originalLoader) ? $originalLoader : null);
if (PHP_VERSION_ID < 80000) {
    libxml_disable_entity_loader($initialFlag);
}
libxml_use_internal_errors($originalErrors);
echo "OK\n";
?>
--EXPECT--
OK
