--TEST--
decryptNode() with replace=true reports the same failure for cipher, padding, XML parsing and DOCTYPE errors
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$warnings = array();
set_error_handler(function ($no, $str) use (&$warnings) {
    $warnings[] = $str;
    return true;
});

function encryptedDataXml($type, $cipherBytes, $algorithm = null)
{
    return '<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="' . $type . '">'
        . ($algorithm === null ? '' : '<xenc:EncryptionMethod Algorithm="' . $algorithm . '"/>')
        . '<xenc:CipherData><xenc:CipherValue>' . base64_encode($cipherBytes)
        . '</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>';
}

/* A document whose <box> holds one EncryptedData. Returns array(doc, XMLSecEnc). */
function setUp($type, $cipherBytes, $legacy)
{
    $doc = new DOMDocument();
    $doc->loadXML('<env xmlns="urn:d" xmlns:p="urn:p"><box>' . encryptedDataXml($type, $cipherBytes) . '</box></env>');
    $enc = new XMLSecEnc();
    if ($legacy) {
        $enc->enableLegacyMode();
    }
    $enc->setNode($enc->locateEncryptedData($doc));
    $enc->type = $type;
    return array($doc, $enc);
}

/*
 * Call decryptNode($key, true) and describe the outcome. "same failure"
 * means: class Exception, message XMLSecurityKey::DECRYPTION_FAILURE, no
 * previous exception, document unchanged, no PHP warnings, no libxml
 * errors left queued and the caller's libxml error setting restored.
 */
function outcome($doc, $enc, $key, $internalErrors)
{
    global $warnings;
    $warnings = array();
    $before = $doc->saveXML();
    libxml_use_internal_errors($internalErrors);
    libxml_clear_errors();
    try {
        $enc->decryptNode($key, true);
        $result = 'success';
    } catch (Throwable $e) {
        $result = get_class($e) . ': ' . $e->getMessage();
        if (get_class($e) === 'Exception'
            && $e->getMessage() === XMLSecurityKey::DECRYPTION_FAILURE
            && $e->getPrevious() === null) {
            $result = 'same failure';
        } elseif ($e->getPrevious() !== null) {
            $result .= ' (has previous)';
        }
        if ($doc->saveXML() !== $before) {
            $result .= ' (document changed)';
        }
    }
    /*
     * Read the queue and the current setting before changing either:
     * switching internal errors off clears the queue.
     */
    if (count(libxml_get_errors()) > 0) {
        $result .= ' (libxml errors left)';
    }
    if (libxml_use_internal_errors() !== $internalErrors) {
        $result .= ' (libxml setting not restored)';
    }
    libxml_clear_errors();
    libxml_use_internal_errors(false);
    if ($warnings) {
        $result .= ' (warnings: ' . implode('; ', $warnings) . ')';
    }
    return $result;
}

function symKey($algorithm)
{
    $key = new XMLSecurityKey($algorithm);
    $key->generateSessionKey();
    return $key;
}

function flipByte($bytes, $index, $mask)
{
    $bytes[$index] = chr(ord($bytes[$index]) ^ $mask);
    return $bytes;
}

$types = array('Element' => XMLSecEnc::Element, 'Content' => XMLSecEnc::Content);
$modes = array(
    'default GCM' => array(XMLSecurityKey::AES256_GCM, false),
    'legacy GCM' => array(XMLSecurityKey::AES128_GCM, true),
    'legacy CBC' => array(XMLSecurityKey::AES128_CBC, true),
    'legacy 3DES' => array(XMLSecurityKey::TRIPLEDES_CBC, true),
);

foreach ($modes as $modeName => list($algorithm, $legacy)) {
    $key = symKey($algorithm);
    $isCbc = ($algorithm !== XMLSecurityKey::AES256_GCM && $algorithm !== XMLSecurityKey::AES128_GCM);
    $block = ($algorithm === XMLSecurityKey::TRIPLEDES_CBC) ? 8 : 16;
    $good = $key->encryptData('<p:item>x</p:item>');

    $cases = array();
    if ($isCbc) {
        /* The byte that decrypts to the padding length is moved out of range. */
        $cases['modified ciphertext, padding rejected'] = flipByte($good, strlen($good) - $block - 1, 0x80);
        /* First IV byte changed: the padding still checks out, the first
         * plaintext character becomes '=' and the XML does not parse. */
        $cases['modified IV, padding accepted'] = flipByte($good, 0, 0x01);
        $cases['ciphertext not a multiple of the block size'] = substr($good, 0, -3);
        $cases['IV only'] = substr($good, 0, $block);
    } else {
        $cases['modified ciphertext'] = flipByte($good, 14, 0x01);
        $cases['modified tag'] = flipByte($good, strlen($good) - 1, 0x01);
        $cases['shorter than the tag'] = substr($good, 0, 20);
    }
    $cases['valid, malformed XML'] = $key->encryptData('<p:item><b></p:item>');
    $cases['valid, DOCTYPE'] = $key->encryptData('<!DOCTYPE p:item [<!ENTITY e "v">]><p:item>&e;</p:item>');
    $cases['valid, XML declaration and DOCTYPE'] = $key->encryptData("<?xml version=\"1.0\"?>\n<!DOCTYPE item><item/>");
    $cases['valid, unclosed XML declaration'] = $key->encryptData('<?xml version="1.0"?><item>');

    foreach ($types as $typeName => $type) {
        $typeCases = $cases;
        if ($type === XMLSecEnc::Element) {
            $typeCases['valid, two elements'] = $key->encryptData('<a/><b/>');
            $typeCases['valid, text only'] = $key->encryptData('text');
            $typeCases['valid, empty'] = $key->encryptData('');
        }
        foreach ($typeCases as $label => $bytes) {
            foreach (array(false, true) as $internal) {
                list($doc, $enc) = setUp($type, $bytes, $legacy);
                $out = outcome($doc, $enc, $key, $internal);
                if ($internal === false) {
                    $first = $out;
                    continue;
                }
                echo "$modeName $typeName $label: "
                    . ($first === $out ? $out : "$first / internal errors on: $out") . "\n";
            }
        }
    }
}

/*
 * RSA-1.5 EncryptedKey with a modified wrapped key (legacy mode). The
 * unwrap yields an unrelated session key, so the data decryption fails in
 * the cipher, in the padding check or in the XML parser depending on the
 * bytes. Every run must report the same failure.
 */
$plain = '<p:item>x</p:item>';
foreach (array('legacy CBC' => XMLSecurityKey::AES128_CBC, 'legacy GCM' => XMLSecurityKey::AES128_GCM) as $name => $dataAlg) {
    $results = array();
    for ($i = 0; $i < 24; $i++) {
        $doc = new DOMDocument();
        $doc->loadXML('<env xmlns="urn:d" xmlns:p="urn:p"><box><p:item>x</p:item></box></env>');
        $sessionKey = symKey($dataAlg);
        $writer = new XMLSecEnc();
        $writer->setNode($doc->getElementsByTagNameNS('urn:p', 'item')->item(0));
        $writer->type = XMLSecEnc::Element;
        $rsa = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'public'));
        $rsa->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
        $writer->encryptKey($rsa, $sessionKey);
        $writer->encryptNode($sessionKey);

        $wrapped = $doc->getElementsByTagNameNS(XMLSecEnc::XMLENCNS, 'EncryptedKey')->item(0)
            ->getElementsByTagNameNS(XMLSecEnc::XMLENCNS, 'CipherValue')->item(0);
        $bytes = base64_decode($wrapped->textContent);
        $wrapped->textContent = base64_encode(flipByte($bytes, 100, 0x01));

        $reader = new XMLSecEnc();
        $reader->enableLegacyMode();
        $encData = $reader->locateEncryptedData($doc);
        $reader->setNode($encData);
        $reader->type = XMLSecEnc::Element;
        $dataKey = $reader->locateKey();
        $keyInfo = $reader->locateKeyInfo($dataKey);
        $keyInfo->loadKey(dirname(__FILE__) . '/privkey.pem', true);
        try {
            $dataKey->loadKey($keyInfo->encryptedCtx->decryptKey($keyInfo));
            $results[outcome($doc, $reader, $dataKey, false)] = true;
        } catch (Throwable $e) {
            $results['unwrap: ' . get_class($e) . ': ' . $e->getMessage()] = true;
        }
    }
    $summary = (array_keys($results) === array('same failure')) ? 'same failure in all 24 runs' : implode(' | ', array_keys($results));
    echo "RSA-1.5 EncryptedKey modified, $name: $summary\n";
}

/* Element on a document whose root is CipherData returns a new DOMDocument. */
foreach (array('default' => false, 'legacy' => true) as $modeName => $legacy) {
    $key = symKey(XMLSecurityKey::AES256_GCM);
    $docCases = array(
        'modified ciphertext' => flipByte($key->encryptData('<item/>'), 14, 0x01),
        'valid, empty' => $key->encryptData(''),
        'valid, malformed XML' => $key->encryptData('<item>'),
        'valid, DOCTYPE' => $key->encryptData('<!DOCTYPE item><item/>'),
    );
    foreach ($docCases as $label => $bytes) {
        $doc = new DOMDocument();
        $doc->loadXML('<xenc:CipherData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:CipherValue>'
            . base64_encode($bytes) . '</xenc:CipherValue></xenc:CipherData>');
        $enc = new XMLSecEnc();
        if ($legacy) {
            $enc->enableLegacyMode();
        }
        $enc->setNode($doc);
        $enc->type = XMLSecEnc::Element;
        echo "$modeName CipherData document $label: " . outcome($doc, $enc, $key, false) . "\n";
    }
}

/* Errors that do not depend on the ciphertext keep their own messages. */
function specific($label, $callable)
{
    try {
        $callable();
        echo "$label: success\n";
    } catch (Throwable $e) {
        echo "$label: " . get_class($e) . ': ' . $e->getMessage() . "\n";
    }
}
$gcm = symKey(XMLSecurityKey::AES256_GCM);
$modified = flipByte($gcm->encryptData('<item/>'), 14, 0x01);
$cbc = symKey(XMLSecurityKey::AES128_CBC);
$cbcModified = flipByte($cbc->encryptData('<item/>'), 0, 0x01);
foreach ($types as $typeName => $type) {
    specific("$typeName policy, CBC in default mode", function () use ($type, $cbc, $cbcModified) {
        list($doc, $enc) = setUp($type, $cbcModified, false);
        $enc->decryptNode($cbc, true);
    });
    specific("$typeName policy, RSA-1.5 not enabled", function () use ($type) {
        list($doc, $enc) = setUp($type, str_repeat('A', 256), false);
        $rsa = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
        $rsa->loadKey(dirname(__FILE__) . '/privkey.pem', true);
        $enc->decryptNode($rsa, true);
    });
    specific("$typeName invalid key", function () use ($type, $modified) {
        list($doc, $enc) = setUp($type, $modified, false);
        $enc->decryptNode('not a key', true);
    });
    specific("$typeName key not loaded", function () use ($type, $modified) {
        list($doc, $enc) = setUp($type, $modified, false);
        $enc->decryptNode(new XMLSecurityKey(XMLSecurityKey::AES256_GCM), true);
    });
    specific("$typeName node not set", function () use ($type, $gcm) {
        $enc = new XMLSecEnc();
        $enc->type = $type;
        $enc->decryptNode($gcm, true);
    });
    specific("$typeName no CipherValue", function () use ($type, $gcm) {
        $doc = new DOMDocument();
        $doc->loadXML('<box><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></box>');
        $enc = new XMLSecEnc();
        $enc->setNode($doc->documentElement->firstChild);
        $enc->type = $type;
        $enc->decryptNode($gcm, true);
    });
    specific("$typeName no parent, modified ciphertext", function () use ($type, $gcm, $modified) {
        $doc = new DOMDocument();
        $doc->loadXML(encryptedDataXml($type, $modified));
        $node = $doc->removeChild($doc->documentElement);
        $enc = new XMLSecEnc();
        $enc->setNode($node);
        $enc->type = $type;
        $enc->decryptNode($gcm, true);
    });
    foreach (array('legacy mode' => 'legacy', 'opt-in' => 'optin') as $modeName => $mode) {
        specific("$typeName direct RSA-1.5, $modeName", function () use ($type, $mode) {
            list($doc, $enc) = setUp($type, str_repeat('A', 256), $mode === 'legacy');
            if ($mode === 'optin') {
                $enc->allowRSA15KeyTransport = true;
                $enc->allowedKeyAlgorithms[] = XMLSecurityKey::RSA_1_5;
            }
            $rsa = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
            $rsa->loadKey(dirname(__FILE__) . '/privkey.pem', true);
            try {
                $enc->decryptNode($rsa, true);
            } catch (Exception $e) {
                if (strpos($e->getMessage(), XMLSecurityKey::DIRECT_RSA15_DECRYPTION_UNSUPPORTED) === 0) {
                    throw new Exception('DIRECT_RSA15_DECRYPTION_UNSUPPORTED');
                }
                throw $e;
            }
        });
    }
}

/*
 * Key subclasses that implement decryptData() themselves. Data such a key
 * returns goes through the same XML replacement and gets the same failure;
 * an exception it throws propagates unchanged.
 */
class MalformedPlaintextKey extends XMLSecurityKey
{
    public function decryptData($data)
    {
        return '<p:item><b></p:item>';
    }
}
class ThrowingProviderKey extends XMLSecurityKey
{
    public function decryptData($data)
    {
        throw new RuntimeException('provider: key unavailable', 42);
    }
}
foreach ($types as $typeName => $type) {
    foreach (array('default' => false, 'legacy' => true) as $modeName => $legacy) {
        list($doc, $enc) = setUp($type, str_repeat('c', 48), $legacy);
        echo "$modeName $typeName override returns malformed XML: "
            . outcome($doc, $enc, new MalformedPlaintextKey(XMLSecurityKey::AES256_GCM), false) . "\n";
        list($doc, $enc) = setUp($type, str_repeat('c', 48), $legacy);
        echo "$modeName $typeName override throws: "
            . outcome($doc, $enc, new ThrowingProviderKey(XMLSecurityKey::AES256_GCM), false) . "\n";
    }
}

/* Content with no children encrypts and decrypts back to an empty element. */
foreach ($modes as $modeName => list($algorithm, $legacy)) {
    $doc = new DOMDocument();
    $doc->loadXML('<env xmlns="urn:d"><box/></env>');
    $key = symKey($algorithm);
    $writer = new XMLSecEnc();
    $writer->setNode($doc->getElementsByTagName('box')->item(0));
    $writer->type = XMLSecEnc::Content;
    $writer->encryptNode($key);
    $reader = new XMLSecEnc();
    if ($legacy) {
        $reader->enableLegacyMode();
    }
    $reader->setNode($reader->locateEncryptedData($doc));
    $reader->type = XMLSecEnc::Content;
    $node = $reader->decryptNode($key, true);
    echo "$modeName empty Content round trip: " . get_class($node) . ' ' . $doc->saveXML($doc->documentElement) . "\n";
}

/* Successful decryption is unchanged. */
foreach ($modes as $modeName => list($algorithm, $legacy)) {
    $key = symKey($algorithm);
    list($doc, $enc) = setUp(XMLSecEnc::Element, $key->encryptData('<p:item a="1">x</p:item>'), $legacy);
    $node = $enc->decryptNode($key, true);
    echo "$modeName Element ok: " . get_class($node) . ' ' . $doc->saveXML($doc->documentElement) . "\n";
    list($doc, $enc) = setUp(XMLSecEnc::Content, $key->encryptData('a<p:item/>b'), $legacy);
    $node = $enc->decryptNode($key, true);
    echo "$modeName Content ok: " . get_class($node) . ' ' . $doc->saveXML($doc->documentElement) . "\n";
}
echo 'warnings: ' . count($warnings) . "\n";
?>
--EXPECTF--
default GCM Element modified ciphertext: same failure
default GCM Element modified tag: same failure
default GCM Element shorter than the tag: same failure
default GCM Element valid, malformed XML: same failure
default GCM Element valid, DOCTYPE: same failure
default GCM Element valid, XML declaration and DOCTYPE: same failure
default GCM Element valid, unclosed XML declaration: same failure
default GCM Element valid, two elements: same failure
default GCM Element valid, text only: same failure
default GCM Element valid, empty: same failure
default GCM Content modified ciphertext: same failure
default GCM Content modified tag: same failure
default GCM Content shorter than the tag: same failure
default GCM Content valid, malformed XML: same failure
default GCM Content valid, DOCTYPE: same failure
default GCM Content valid, XML declaration and DOCTYPE: same failure
default GCM Content valid, unclosed XML declaration: same failure
legacy GCM Element modified ciphertext: same failure
legacy GCM Element modified tag: same failure
legacy GCM Element shorter than the tag: same failure
legacy GCM Element valid, malformed XML: same failure
legacy GCM Element valid, DOCTYPE: same failure
legacy GCM Element valid, XML declaration and DOCTYPE: same failure
legacy GCM Element valid, unclosed XML declaration: same failure
legacy GCM Element valid, two elements: same failure
legacy GCM Element valid, text only: same failure
legacy GCM Element valid, empty: same failure
legacy GCM Content modified ciphertext: same failure
legacy GCM Content modified tag: same failure
legacy GCM Content shorter than the tag: same failure
legacy GCM Content valid, malformed XML: same failure
legacy GCM Content valid, DOCTYPE: same failure
legacy GCM Content valid, XML declaration and DOCTYPE: same failure
legacy GCM Content valid, unclosed XML declaration: same failure
legacy CBC Element modified ciphertext, padding rejected: same failure
legacy CBC Element modified IV, padding accepted: same failure
legacy CBC Element ciphertext not a multiple of the block size: same failure
legacy CBC Element IV only: same failure
legacy CBC Element valid, malformed XML: same failure
legacy CBC Element valid, DOCTYPE: same failure
legacy CBC Element valid, XML declaration and DOCTYPE: same failure
legacy CBC Element valid, unclosed XML declaration: same failure
legacy CBC Element valid, two elements: same failure
legacy CBC Element valid, text only: same failure
legacy CBC Element valid, empty: same failure
legacy CBC Content modified ciphertext, padding rejected: same failure
legacy CBC Content modified IV, padding accepted: same failure
legacy CBC Content ciphertext not a multiple of the block size: same failure
legacy CBC Content IV only: same failure
legacy CBC Content valid, malformed XML: same failure
legacy CBC Content valid, DOCTYPE: same failure
legacy CBC Content valid, XML declaration and DOCTYPE: same failure
legacy CBC Content valid, unclosed XML declaration: same failure
legacy 3DES Element modified ciphertext, padding rejected: same failure
legacy 3DES Element modified IV, padding accepted: same failure
legacy 3DES Element ciphertext not a multiple of the block size: same failure
legacy 3DES Element IV only: same failure
legacy 3DES Element valid, malformed XML: same failure
legacy 3DES Element valid, DOCTYPE: same failure
legacy 3DES Element valid, XML declaration and DOCTYPE: same failure
legacy 3DES Element valid, unclosed XML declaration: same failure
legacy 3DES Element valid, two elements: same failure
legacy 3DES Element valid, text only: same failure
legacy 3DES Element valid, empty: same failure
legacy 3DES Content modified ciphertext, padding rejected: same failure
legacy 3DES Content modified IV, padding accepted: same failure
legacy 3DES Content ciphertext not a multiple of the block size: same failure
legacy 3DES Content IV only: same failure
legacy 3DES Content valid, malformed XML: same failure
legacy 3DES Content valid, DOCTYPE: same failure
legacy 3DES Content valid, XML declaration and DOCTYPE: same failure
legacy 3DES Content valid, unclosed XML declaration: same failure
RSA-1.5 EncryptedKey modified, legacy CBC: same failure in all 24 runs%A
RSA-1.5 EncryptedKey modified, legacy GCM: same failure in all 24 runs%A
default CipherData document modified ciphertext: same failure
default CipherData document valid, empty: same failure
default CipherData document valid, malformed XML: same failure
default CipherData document valid, DOCTYPE: same failure
legacy CipherData document modified ciphertext: same failure
legacy CipherData document valid, empty: same failure
legacy CipherData document valid, malformed XML: same failure
legacy CipherData document valid, DOCTYPE: same failure
Element policy, CBC in default mode: Exception: Data encryption algorithm is not allowed: 'http://www.w3.org/2001/04/xmlenc#aes128-cbc'
Element policy, RSA-1.5 not enabled: Exception: RSA-1.5 key transport is disabled (Bleichenbacher risk); set allowRSA15KeyTransport = true to opt in
Element invalid key: Exception: Invalid Key
Element key not loaded: Exception: Key is not loaded
Element node not set: Exception: Node to decrypt has not been set
Element no CipherValue: Exception: Cannot locate encrypted data
Element no parent, modified ciphertext: Exception: Cannot replace node without a parent
Element direct RSA-1.5, legacy mode: Exception: DIRECT_RSA15_DECRYPTION_UNSUPPORTED
Element direct RSA-1.5, opt-in: Exception: DIRECT_RSA15_DECRYPTION_UNSUPPORTED
Content policy, CBC in default mode: Exception: Data encryption algorithm is not allowed: 'http://www.w3.org/2001/04/xmlenc#aes128-cbc'
Content policy, RSA-1.5 not enabled: Exception: RSA-1.5 key transport is disabled (Bleichenbacher risk); set allowRSA15KeyTransport = true to opt in
Content invalid key: Exception: Invalid Key
Content key not loaded: Exception: Key is not loaded
Content node not set: Exception: Node to decrypt has not been set
Content no CipherValue: Exception: Cannot locate encrypted data
Content no parent, modified ciphertext: Exception: Cannot replace node without a parent
Content direct RSA-1.5, legacy mode: Exception: DIRECT_RSA15_DECRYPTION_UNSUPPORTED
Content direct RSA-1.5, opt-in: Exception: DIRECT_RSA15_DECRYPTION_UNSUPPORTED
default Element override returns malformed XML: same failure
default Element override throws: RuntimeException: provider: key unavailable
legacy Element override returns malformed XML: same failure
legacy Element override throws: RuntimeException: provider: key unavailable
default Content override returns malformed XML: same failure
default Content override throws: RuntimeException: provider: key unavailable
legacy Content override returns malformed XML: same failure
legacy Content override throws: RuntimeException: provider: key unavailable
default GCM empty Content round trip: DOMElement <env xmlns="urn:d"><box/></env>
legacy GCM empty Content round trip: DOMElement <env xmlns="urn:d"><box/></env>
legacy CBC empty Content round trip: DOMElement <env xmlns="urn:d"><box/></env>
legacy 3DES empty Content round trip: DOMElement <env xmlns="urn:d"><box/></env>
default GCM Element ok: DOMElement <env xmlns="urn:d" xmlns:p="urn:p"><box><p:item a="1">x</p:item></box></env>
default GCM Content ok: DOMElement <env xmlns="urn:d" xmlns:p="urn:p"><box>a<p:item/>b</box></env>
legacy GCM Element ok: DOMElement <env xmlns="urn:d" xmlns:p="urn:p"><box><p:item a="1">x</p:item></box></env>
legacy GCM Content ok: DOMElement <env xmlns="urn:d" xmlns:p="urn:p"><box>a<p:item/>b</box></env>
legacy CBC Element ok: DOMElement <env xmlns="urn:d" xmlns:p="urn:p"><box><p:item a="1">x</p:item></box></env>
legacy CBC Content ok: DOMElement <env xmlns="urn:d" xmlns:p="urn:p"><box>a<p:item/>b</box></env>
legacy 3DES Element ok: DOMElement <env xmlns="urn:d" xmlns:p="urn:p"><box><p:item a="1">x</p:item></box></env>
legacy 3DES Content ok: DOMElement <env xmlns="urn:d" xmlns:p="urn:p"><box>a<p:item/>b</box></env>
warnings: 0
