--TEST--
encryptNode() failing with a different Type keeps the Type, EncryptionMethod and CipherValue of the earlier result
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
}
?>
--EXPECT--
default Element: Key is not loaded type=kept unchanged=yes decrypt=yes
default Element retry: type=updated decrypt=yes
default Content: Key is not loaded type=kept unchanged=yes decrypt=yes
default Content retry: type=updated decrypt=yes
legacy Element: Key is not loaded type=kept unchanged=yes decrypt=yes
legacy Element retry: type=updated decrypt=yes
legacy Content: Key is not loaded type=kept unchanged=yes decrypt=yes
legacy Content retry: type=updated decrypt=yes
legacy-cbc Element: Key is not loaded type=kept unchanged=yes decrypt=yes
legacy-cbc Element retry: type=updated decrypt=yes
legacy-cbc Content: Key is not loaded type=kept unchanged=yes decrypt=yes
legacy-cbc Content retry: type=updated decrypt=yes
