--TEST--
encryptNode() rejects keys that are not encryption keys, and direct RSA-1.5 without the opt-in, before changing anything
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$certificate = dirname(__FILE__) . '/mycert.pem';

function templates(XMLSecEnc $enc)
{
    $encdoc = new ReflectionProperty(XMLSecEnc::class, 'encdoc');
    $references = new ReflectionProperty(XMLSecEnc::class, 'references');
    $out = $encdoc->getValue($enc)->saveXML();
    foreach ($references->getValue($enc) as $reference) {
        $out .= $reference['encnode']->saveXML();
    }
    return $out;
}

function encryptWith($key, $viaReferences = false, $configure = null, $type = XMLSecEnc::Element)
{
    $doc = new DOMDocument();
    $doc->loadXML('<Root><Item>payload</Item></Root>');
    $before = $doc->saveXML();
    $enc = new XMLSecEnc();
    if ($configure !== null) {
        $configure($enc);
    }
    $item = $doc->documentElement->firstChild;
    if ($viaReferences) {
        $enc->addReference('item', $item, $type);
    } else {
        $enc->setNode($item);
        $enc->type = $type;
    }
    $templatesBefore = templates($enc);
    try {
        if ($viaReferences) {
            $enc->encryptReferences($key);
        } else {
            $enc->encryptNode($key);
        }
    } catch (Exception $e) {
        return $e->getMessage().' | document '.($doc->saveXML() === $before ? 'unchanged' : 'changed')
            .', template '.(templates($enc) === $templatesBefore ? 'unchanged' : 'changed');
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

/*
 * Direct RSA-1.5 EncryptedData requires allowRSA15KeyTransport (also set by
 * enableLegacyMode()). The output is for a peer that requires it; the
 * built-in key implementation does not decrypt it.
 */
$rsa15 = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'public'));
$rsa15->loadKey($certificate, true, true);
$rsa15Modes = array(
    'default' => null,
    'opt-in' => function ($enc) { $enc->allowRSA15KeyTransport = true; },
    'legacy' => function ($enc) { $enc->enableLegacyMode(); },
    'allowlist only' => function ($enc) { $enc->allowedKeyAlgorithms[] = XMLSecurityKey::RSA_1_5; },
);
foreach ($rsa15Modes as $mode => $configure) {
    foreach (array('Element' => XMLSecEnc::Element, 'Content' => XMLSecEnc::Content) as $typeLabel => $type) {
        echo "RSA_1_5 $mode $typeLabel: ".encryptWith($rsa15, false, $configure, $type)."\n";
        echo "RSA_1_5 $mode $typeLabel references: ".encryptWith($rsa15, true, $configure, $type)."\n";
    }
}

/* A rejected RSA-1.5 key leaves the instance usable, and the opt-in then succeeds. */
$doc = new DOMDocument();
$doc->loadXML('<Root><Item>payload</Item></Root>');
$enc = new XMLSecEnc();
$enc->setNode($doc->documentElement->firstChild);
$enc->type = XMLSecEnc::Element;
try {
    $enc->encryptNode($rsa15);
} catch (Exception $e) {
    echo 'RSA_1_5 retry first: '.(str_starts_with($e->getMessage(), XMLSecEnc::DIRECT_RSA15_ENCRYPTION_DISABLED) ? 'rejected' : $e->getMessage())."\n";
}
$enc->allowRSA15KeyTransport = true;
$encData = $enc->encryptNode($rsa15);
echo 'RSA_1_5 retry second: '.$doc->documentElement->firstChild->localName
    .', EncryptionMethod count '.$encData->getElementsByTagNameNS(XMLSecEnc::XMLENCNS, 'EncryptionMethod')->length."\n";

/* encryptReferences() with no references is still a no-op, whatever the key. */
$doc = new DOMDocument();
$doc->loadXML('<Root><Item>payload</Item></Root>');
$before = $doc->saveXML();
$enc = new XMLSecEnc();
$enc->encryptReferences($rsa15);
echo 'RSA_1_5 empty references: no-op, document '.($doc->saveXML() === $before ? 'unchanged' : 'changed')."\n";
?>
--EXPECT--
RSA_SHA1: Key algorithm is not supported for encryption: 'http://www.w3.org/2000/09/xmldsig#rsa-sha1' | document unchanged, template unchanged
RSA_SHA256: Key algorithm is not supported for encryption: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' | document unchanged, template unchanged
RSA_SHA384: Key algorithm is not supported for encryption: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384' | document unchanged, template unchanged
RSA_SHA512: Key algorithm is not supported for encryption: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512' | document unchanged, template unchanged
ECDSA_SHA256: Key algorithm is not supported for encryption: 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256' | document unchanged, template unchanged
RSA_SHA256 references: Key algorithm is not supported for encryption: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' | document unchanged, template unchanged
HMAC_SHA1: Key algorithm is not supported for encryption: 'http://www.w3.org/2000/09/xmldsig#hmac-sha1' | document unchanged, template unchanged
retry first: rejected
retry second: EncryptedData
AES256_GCM: accepted http://www.w3.org/2009/xmlenc11#aes256-gcm
AES128_CBC: accepted http://www.w3.org/2001/04/xmlenc#aes128-cbc
TRIPLEDES_CBC: accepted http://www.w3.org/2001/04/xmlenc#tripledes-cbc
RSA_OAEP: accepted http://www.w3.org/2009/xmlenc11#rsa-oaep
RSA_OAEP_MGF1P: accepted http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p
RSA_1_5 default Element: Direct RSA-1.5 encryption of EncryptedData is disabled; set allowRSA15KeyTransport = true to opt in for a peer that requires it. The built-in key implementation cannot decrypt the result | document unchanged, template unchanged
RSA_1_5 default Element references: Direct RSA-1.5 encryption of EncryptedData is disabled; set allowRSA15KeyTransport = true to opt in for a peer that requires it. The built-in key implementation cannot decrypt the result | document unchanged, template unchanged
RSA_1_5 default Content: Direct RSA-1.5 encryption of EncryptedData is disabled; set allowRSA15KeyTransport = true to opt in for a peer that requires it. The built-in key implementation cannot decrypt the result | document unchanged, template unchanged
RSA_1_5 default Content references: Direct RSA-1.5 encryption of EncryptedData is disabled; set allowRSA15KeyTransport = true to opt in for a peer that requires it. The built-in key implementation cannot decrypt the result | document unchanged, template unchanged
RSA_1_5 opt-in Element: accepted http://www.w3.org/2001/04/xmlenc#rsa-1_5
RSA_1_5 opt-in Element references: accepted http://www.w3.org/2001/04/xmlenc#rsa-1_5
RSA_1_5 opt-in Content: accepted http://www.w3.org/2001/04/xmlenc#rsa-1_5
RSA_1_5 opt-in Content references: accepted http://www.w3.org/2001/04/xmlenc#rsa-1_5
RSA_1_5 legacy Element: accepted http://www.w3.org/2001/04/xmlenc#rsa-1_5
RSA_1_5 legacy Element references: accepted http://www.w3.org/2001/04/xmlenc#rsa-1_5
RSA_1_5 legacy Content: accepted http://www.w3.org/2001/04/xmlenc#rsa-1_5
RSA_1_5 legacy Content references: accepted http://www.w3.org/2001/04/xmlenc#rsa-1_5
RSA_1_5 allowlist only Element: Direct RSA-1.5 encryption of EncryptedData is disabled; set allowRSA15KeyTransport = true to opt in for a peer that requires it. The built-in key implementation cannot decrypt the result | document unchanged, template unchanged
RSA_1_5 allowlist only Element references: Direct RSA-1.5 encryption of EncryptedData is disabled; set allowRSA15KeyTransport = true to opt in for a peer that requires it. The built-in key implementation cannot decrypt the result | document unchanged, template unchanged
RSA_1_5 allowlist only Content: Direct RSA-1.5 encryption of EncryptedData is disabled; set allowRSA15KeyTransport = true to opt in for a peer that requires it. The built-in key implementation cannot decrypt the result | document unchanged, template unchanged
RSA_1_5 allowlist only Content references: Direct RSA-1.5 encryption of EncryptedData is disabled; set allowRSA15KeyTransport = true to opt in for a peer that requires it. The built-in key implementation cannot decrypt the result | document unchanged, template unchanged
RSA_1_5 retry first: rejected
RSA_1_5 retry second: EncryptedData, EncryptionMethod count 1
RSA_1_5 empty references: no-op, document unchanged
