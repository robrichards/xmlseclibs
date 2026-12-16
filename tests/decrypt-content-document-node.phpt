--TEST--
Parseable Content on a document node retains the existing replacement failure
--FILE--
<?php
require dirname(__FILE__) . '/../xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

class DocumentContentCipher extends XMLSecEnc
{
    public $cipher;

    public function getCipherValue()
    {
        return $this->cipher;
    }
}

$doc = new DOMDocument();
$doc->loadXML('<host/>');
$before = $doc->saveXML();
$key = new XMLSecurityKey(XMLSecurityKey::AES128_CBC);
$key->loadKey(str_repeat('K', 16));
$enc = new DocumentContentCipher();
$enc->cipher = $key->encryptData('<piece/>');
$enc->type = XMLSecEnc::Content;
$enc->setNode($doc);

if (PHP_VERSION_ID < 70000) {
    // PHP 5 terminates on the existing null parent method call.
    error_reporting(0);
    register_shutdown_function(function () use ($doc, $before) {
        $error = error_get_last();
        if ($error && $error['type'] === E_ERROR && strpos($error['message'], 'replaceChild()') !== false
            && $doc->saveXML() === $before) {
            echo "OK\n";
        }
    });
    $enc->decryptNode($key);
} else {
    try {
        $enc->decryptNode($key);
    } catch (Throwable $e) {
        if (strpos($e->getMessage(), 'replaceChild()') !== false && $doc->saveXML() === $before) {
            echo "OK\n";
        }
    }
}
?>
--EXPECT--
OK
