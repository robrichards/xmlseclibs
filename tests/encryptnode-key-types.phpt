--TEST--
encryptNode() rejects keys that are not encryption keys before changing anything
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$certificate = dirname(__FILE__) . '/mycert.pem';

function encryptWith($key, $viaReferences = false)
{
    $doc = new DOMDocument();
    $doc->loadXML('<Root><Item>payload</Item></Root>');
    $before = $doc->saveXML();
    $enc = new XMLSecEnc();
    $item = $doc->documentElement->firstChild;
    try {
        if ($viaReferences) {
            $enc->addReference('item', $item, XMLSecEnc::Element);
            $enc->encryptReferences($key);
        } else {
            $enc->setNode($item);
            $enc->type = XMLSecEnc::Element;
            $enc->encryptNode($key);
        }
    } catch (Exception $e) {
        return $e->getMessage().' | document '.($doc->saveXML() === $before ? 'unchanged' : 'changed');
    }
    $x = new DOMXPath($doc);
    $x->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
    return 'accepted '.$x->query('//xenc:EncryptionMethod/@Algorithm')->item(0)->nodeValue;
}

$signatureAlgorithms = array(
    'RSA_SHA1' => XMLSecurityKey::RSA_SHA1,
    'RSA_SHA256' => XMLSecurityKey::RSA_SHA256,
    'RSA_SHA384' => XMLSecurityKey::RSA_SHA384,
    'RSA_SHA512' => XMLSecurityKey::RSA_SHA512,
    'ECDSA_SHA256' => XMLSecurityKey::ECDSA_SHA256,
);
foreach ($signatureAlgorithms as $label => $algorithm) {
    $key = new XMLSecurityKey($algorithm, array('type' => 'public'));
    $key->loadKey($certificate, true, true);
    echo $label.': '.encryptWith($key)."\n";
}
echo "RSA_SHA256 references: ".encryptWith(
    (function () use ($certificate) {
        $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
        $key->loadKey($certificate, true, true);
        return $key;
    })(),
    true
)."\n";
$hmac = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
$hmac->loadKey(str_repeat('h', 20));
echo 'HMAC_SHA1: '.encryptWith($hmac)."\n";

/* A rejected key leaves the instance usable for a valid key. */
$doc = new DOMDocument();
$doc->loadXML('<Root><Item>payload</Item></Root>');
$enc = new XMLSecEnc();
$enc->setNode($doc->documentElement->firstChild);
$enc->type = XMLSecEnc::Element;
$bad = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
$bad->loadKey($certificate, true, true);
try {
    $enc->encryptNode($bad);
} catch (Exception $e) {
    echo "retry first: rejected\n";
}
$good = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
$good->generateSessionKey();
$enc->encryptNode($good);
echo 'retry second: '.$doc->documentElement->firstChild->localName."\n";

/* Encryption keys are still accepted. */
$accepted = array(
    'AES256_GCM' => array(XMLSecurityKey::AES256_GCM, null),
    'AES128_CBC' => array(XMLSecurityKey::AES128_CBC, null),
    'TRIPLEDES_CBC' => array(XMLSecurityKey::TRIPLEDES_CBC, null),
    'RSA_OAEP' => array(XMLSecurityKey::RSA_OAEP, 'public'),
    'RSA_OAEP_MGF1P' => array(XMLSecurityKey::RSA_OAEP_MGF1P, 'public'),
    'RSA_1_5' => array(XMLSecurityKey::RSA_1_5, 'public'),
);
foreach ($accepted as $label => $spec) {
    if ($spec[1] === null) {
        $key = new XMLSecurityKey($spec[0]);
        $key->generateSessionKey();
    } else {
        $key = new XMLSecurityKey($spec[0], array('type' => $spec[1]));
        $key->loadKey($certificate, true, true);
    }
    echo $label.': '.encryptWith($key)."\n";
}
?>
--EXPECT--
RSA_SHA1: Key algorithm is not supported for encryption: 'http://www.w3.org/2000/09/xmldsig#rsa-sha1' | document unchanged
RSA_SHA256: Key algorithm is not supported for encryption: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' | document unchanged
RSA_SHA384: Key algorithm is not supported for encryption: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384' | document unchanged
RSA_SHA512: Key algorithm is not supported for encryption: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512' | document unchanged
ECDSA_SHA256: Key algorithm is not supported for encryption: 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256' | document unchanged
RSA_SHA256 references: Key algorithm is not supported for encryption: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' | document unchanged
HMAC_SHA1: Key algorithm is not supported for encryption: 'http://www.w3.org/2000/09/xmldsig#hmac-sha1' | document unchanged
retry first: rejected
retry second: EncryptedData
AES256_GCM: accepted http://www.w3.org/2009/xmlenc11#aes256-gcm
AES128_CBC: accepted http://www.w3.org/2001/04/xmlenc#aes128-cbc
TRIPLEDES_CBC: accepted http://www.w3.org/2001/04/xmlenc#tripledes-cbc
RSA_OAEP: accepted http://www.w3.org/2009/xmlenc11#rsa-oaep
RSA_OAEP_MGF1P: accepted http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p
RSA_1_5: accepted http://www.w3.org/2001/04/xmlenc#rsa-1_5
