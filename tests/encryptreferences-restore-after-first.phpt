--TEST--
encryptReferences() restores the previous template when a later reference fails
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$certificate = dirname(__FILE__) . '/mycert.pem';

function describeEncryptedData($doc, $name)
{
    $x = new DOMXPath($doc);
    $x->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
    $encryptedData = $x->query('/Root/xenc:EncryptedData')->item(0);
    if (! $encryptedData instanceof DOMElement) {
        return 'missing EncryptedData';
    }
    $id = $encryptedData->hasAttribute('Id') ? 'present' : 'none';
    $keyCount = $x->query('.//xenc:EncryptedKey', $encryptedData)->length;
    $refs = $x->query('.//xenc:DataReference', $encryptedData)->length;
    return $name.': Id='.$id.' EncryptedKey='.$keyCount.' DataReference='.$refs;
}

function prepare()
{
    global $certificate;
    $doc = new DOMDocument();
    $doc->loadXML('<Root><Item>payload</Item><A>a</A><B>b</B><C>c</C></Root>');
    $enc = new XMLSecEnc();
    $enc->setNode($doc->documentElement->firstChild);
    $enc->type = XMLSecEnc::Element;
    $session = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
    $session->generateSessionKey();
    $wrap = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP, array('type' => 'public'));
    $wrap->loadKey($certificate, true, true);
    $enc->encryptKey($wrap, $session);
    return array($doc, $enc, $session);
}

list($controlDoc, $controlEnc, $controlSession) = prepare();
$controlEnc->encryptNode($controlSession);
$control = describeEncryptedData($controlDoc, 'main');
echo "$control\n";

list($doc, $enc, $session) = prepare();
$root = $doc->documentElement;
$enc->addReference('a', $root->getElementsByTagName('A')->item(0), XMLSecEnc::Element);
$enc->addReference('b', $root->getElementsByTagName('B')->item(0), XMLSecEnc::Element);
$enc->encryptReferences($session);

/* Register 'a' again: it is processed first, then 'b' is no longer a usable template. */
$enc->addReference('a', $root->getElementsByTagName('C')->item(0), XMLSecEnc::Element);
try {
    $enc->encryptReferences($session);
    echo "second pass: unexpected success\n";
} catch (Exception $e) {
    echo "second pass: ".$e->getMessage()."\n";
}
echo "C encrypted before the failure: ".($root->getElementsByTagName('C')->length === 0 ? 'yes' : 'no')."\n";

$enc->encryptNode($session);
$after = describeEncryptedData($doc, 'main');
echo "$after\n";
echo "matches control: ".($after === $control ? 'yes' : 'no')."\n";
?>
--EXPECT--
main: Id=none EncryptedKey=1 DataReference=0
second pass: Encryption template has not been initialized
C encrypted before the failure: yes
main: Id=none EncryptedKey=1 DataReference=0
matches control: yes
