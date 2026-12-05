--TEST--
Decryption example accepts only an Element or Content Type before calling decryptNode()
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/*
 * Encrypt <app:Assertion> with AES-256-GCM and an RSA-OAEP EncryptedKey,
 * then set the EncryptedData Type attribute to $type (null removes it).
 */
function buildDoc($encryptAs, $type)
{
    $doc = new DOMDocument();
    $doc->loadXML('<app:Response xmlns:app="urn:example:app"><app:Assertion>ok</app:Assertion></app:Response>');
    $sessionKey = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
    $sessionKey->generateSessionKey();
    $rsa = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, array('type' => 'public'));
    $rsa->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
    $enc = new XMLSecEnc();
    $enc->setNode($doc->documentElement->firstChild);
    $enc->type = $encryptAs;
    $enc->encryptKey($rsa, $sessionKey);
    $enc->encryptNode($sessionKey);
    $encData = $doc->getElementsByTagNameNS(XMLSecEnc::XMLENCNS, 'EncryptedData')->item(0);
    if ($type === null) {
        $encData->removeAttribute('Type');
    } else {
        $encData->setAttribute('Type', $type);
    }
    return $doc;
}

/* The README decryption example, with the private key path adjusted. */
function readmeExample(DOMDocument $doc, $checkType = true)
{
    $objenc = new XMLSecEnc();
    $encData = $objenc->locateEncryptedData($doc);
    if (! $encData) {
        throw new Exception('Cannot locate EncryptedData');
    }
    $objenc->setNode($encData);
    $type = $encData->getAttribute('Type');
    if ($checkType && $type !== XMLSecEnc::Element && $type !== XMLSecEnc::Content) {
        throw new Exception('Unexpected EncryptedData Type');
    }
    $objenc->type = $type;

    $objKey = $objenc->locateKey();
    if (! $objKey) {
        throw new Exception('Unknown data encryption algorithm');
    }
    if ($objKeyInfo = $objenc->locateKeyInfo($objKey)) {
        if ($objKeyInfo->isEncrypted) {
            $objKeyInfo->loadKey(dirname(__FILE__) . '/privkey.pem', true);
            $sessionKey = $objKeyInfo->encryptedCtx->decryptKey($objKeyInfo);
            $objKey->loadKey($sessionKey);
        }
    }
    return $objenc->decryptNode($objKey, true);
}

function describe($result, DOMDocument $doc)
{
    if (is_string($result)) {
        return 'string ' . $result;
    }
    return get_class($result) . ' ' . $doc->saveXML($doc->documentElement);
}

$cases = array(
    'Element' => array(XMLSecEnc::Element, XMLSecEnc::Element),
    'Content' => array(XMLSecEnc::Content, XMLSecEnc::Content),
    'missing Type' => array(XMLSecEnc::Element, null),
    'empty Type' => array(XMLSecEnc::Element, ''),
    'unknown Type' => array(XMLSecEnc::Element, 'urn:example:other'),
    'MimeType-like Type' => array(XMLSecEnc::Content, 'text/xml'),
);
foreach ($cases as $label => list($encryptAs, $type)) {
    $doc = buildDoc($encryptAs, $type);
    try {
        echo "$label: " . describe(readmeExample($doc), $doc) . "\n";
    } catch (Exception $e) {
        echo "$label: " . $e->getMessage() . "\n";
    }
}

/* Without the check, a missing Type returns the raw decrypted bytes. */
$doc = buildDoc(XMLSecEnc::Element, null);
echo 'missing Type without the check: ' . describe(readmeExample($doc, false), $doc) . "\n";
?>
--EXPECT--
Element: DOMElement <app:Response xmlns:app="urn:example:app"><app:Assertion>ok</app:Assertion></app:Response>
Content: DOMElement <app:Response xmlns:app="urn:example:app"><app:Assertion>ok</app:Assertion></app:Response>
missing Type: Unexpected EncryptedData Type
empty Type: Unexpected EncryptedData Type
unknown Type: Unexpected EncryptedData Type
MimeType-like Type: Unexpected EncryptedData Type
missing Type without the check: string <app:Assertion xmlns:app="urn:example:app">ok</app:Assertion>
