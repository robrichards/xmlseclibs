--TEST--
encryptReferences() leaves the previous template in place after a rejected key
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$certificate = dirname(__FILE__) . '/mycert.pem';

function describeEncryptedData($doc)
{
    $x = new DOMXPath($doc);
    $x->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
    $encryptedData = $x->query('//xenc:EncryptedData')->item(0);
    if (! $encryptedData instanceof DOMElement) {
        return 'missing EncryptedData';
    }
    $id = $encryptedData->hasAttribute('Id') ? 'present' : 'none';
    $keyCount = $x->query('.//xenc:EncryptedKey', $encryptedData)->length;
    $refs = $x->query('.//xenc:DataReference', $encryptedData)->length;
    return 'Id='.$id.' EncryptedKey='.$keyCount.' DataReference='.$refs;
}

function prepare($withReference)
{
    global $certificate;
    $doc = new DOMDocument();
    $doc->loadXML('<Root><Item>payload</Item><Other>other</Other></Root>');
    $enc = new XMLSecEnc();
    $enc->setNode($doc->documentElement->firstChild);
    $enc->type = XMLSecEnc::Element;
    $session = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
    $session->generateSessionKey();
    $wrap = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP, array('type' => 'public'));
    $wrap->loadKey($certificate, true, true);
    $enc->encryptKey($wrap, $session);
    if ($withReference) {
        $enc->addReference('other', $doc->documentElement->lastChild, XMLSecEnc::Element);
    }
    return array($doc, $enc, $session);
}

function rejectedKey()
{
    global $certificate;
    $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
    $key->loadKey($certificate, true, true);
    return $key;
}

list($controlDoc, $controlEnc, $controlSession) = prepare(true);
$controlEnc->encryptNode($controlSession);
$control = describeEncryptedData($controlDoc);
echo "control: $control\n";

list($doc, $enc, $session) = prepare(true);
try {
    $enc->encryptReferences(rejectedKey());
    echo "rejected: unexpected success\n";
} catch (Exception $e) {
    echo "rejected: ".$e->getMessage()."\n";
}
$enc->encryptNode($session);
$after = describeEncryptedData($doc);
echo "after rejection: $after\n";
echo "matches control: ".($after === $control ? 'yes' : 'no')."\n";

list($emptyDoc, $emptyEnc, $emptySession) = prepare(false);
try {
    $emptyEnc->encryptReferences(rejectedKey());
    echo "empty refs: no-op\n";
} catch (Exception $e) {
    echo "empty refs: ".$e->getMessage()."\n";
}
$emptyEnc->encryptNode($emptySession);
$empty = describeEncryptedData($emptyDoc);
echo "empty then encryptNode: $empty\n";
echo "empty matches control: ".($empty === $control ? 'yes' : 'no')."\n";
?>
--EXPECT--
control: Id=none EncryptedKey=1 DataReference=0
rejected: Key algorithm is not supported for encryption: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'
after rejection: Id=none EncryptedKey=1 DataReference=0
matches control: yes
empty refs: no-op
empty then encryptNode: Id=none EncryptedKey=1 DataReference=0
empty matches control: yes
