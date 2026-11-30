--TEST--
RSA-OAEP decryption accepts zero-byte plaintext (raw and Content replacement)
--FILE--
<?php
error_reporting(0);
ini_set('display_errors', '0');

require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

function keys($alg) {
    $pub = new XMLSecurityKey($alg, array('type' => 'public'));
    $pub->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
    $priv = new XMLSecurityKey($alg, array('type' => 'private'));
    $priv->loadKey(dirname(__FILE__) . '/privkey.pem', true);
    return array($pub, $priv);
}

function outcome(Throwable $e) {
    return (get_class($e) === 'Exception' && $e->getMessage() === XMLSecurityKey::DECRYPTION_FAILURE)
        ? 'uniform failure' : get_class($e) . ': ' . $e->getMessage();
}

function contentRoundTrip($alg, $legacy, $xml) {
    list($pub, $priv) = keys($alg);
    $dom = new DOMDocument();
    $dom->loadXML($xml);
    $enc = new XMLSecEnc();
    if ($legacy) {
        $enc->enableLegacyMode();
    }
    $enc->setNode($dom->documentElement->firstChild);
    $enc->type = XMLSecEnc::Content;
    $enc->encryptNode($pub);

    $dec = new XMLSecEnc();
    if ($legacy) {
        $dec->enableLegacyMode();
    }
    $ed = $dec->locateEncryptedData($dom);
    $dec->setNode($ed);
    $dec->type = $ed->getAttribute('Type');
    try {
        $dec->decryptNode($priv, true);
        return $dom->saveXML($dom->documentElement);
    } catch (Throwable $e) {
        return outcome($e);
    }
}

foreach (array(XMLSecurityKey::RSA_OAEP_MGF1P, XMLSecurityKey::RSA_OAEP) as $alg) {
    $name = substr($alg, strpos($alg, '#') + 1);
    list($pub, $priv) = keys($alg);

    /* Raw decryption. */
    try {
        $out = $priv->decryptData($pub->encryptData(''));
        echo "$name raw empty: " . var_export($out, true) . "\n";
    } catch (Throwable $e) {
        echo "$name raw empty: " . outcome($e) . "\n";
    }
    echo "$name raw nonempty: " . var_export($priv->decryptData($pub->encryptData('abc')), true) . "\n";
    foreach (array('bad' => str_repeat('A', 256), 'short' => 'short') as $label => $ct) {
        try {
            $priv->decryptData($ct);
            echo "$name raw $label: unexpected success\n";
        } catch (Throwable $e) {
            echo "$name raw $label: " . outcome($e) . "\n";
        }
    }

    foreach (array(false, true) as $legacy) {
        $mode = $legacy ? 'legacy' : 'default';
        echo "$name $mode content empty: " . contentRoundTrip($alg, $legacy, '<root><empty/></root>') . "\n";
        echo "$name $mode content nonempty: " . contentRoundTrip($alg, $legacy, '<root><v>a<b/>c</v></root>') . "\n";

        /* decryptNode() without replacement returns the empty plaintext. */
        $dom = new DOMDocument();
        $dom->loadXML('<root><empty/></root>');
        $enc = new XMLSecEnc();
        if ($legacy) {
            $enc->enableLegacyMode();
        }
        $enc->setNode($dom->documentElement->firstChild);
        $enc->type = XMLSecEnc::Content;
        $enc->encryptNode($pub);
        $dec = new XMLSecEnc();
        if ($legacy) {
            $dec->enableLegacyMode();
        }
        $dec->setNode($dec->locateEncryptedData($dom));
        echo "$name $mode no-replace empty: " . var_export($dec->decryptNode($priv, false), true) . "\n";

        /*
         * An EncryptedKey that holds an empty session key: decryptKey()
         * returns exactly '', and loading that into the AES data key is
         * rejected.
         */
        $dataKey = null;
        $keyInfo = null;
        $unwrapped = null;
        $dom = new DOMDocument();
        $dom->loadXML('<root><a>x</a></root>');
        $session = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
        $session->generateSessionKey();
        $enc = new XMLSecEnc();
        if ($legacy) {
            $enc->enableLegacyMode();
        }
        $enc->setNode($dom->documentElement->firstChild);
        $enc->type = XMLSecEnc::Element;
        $enc->encryptKey($pub, $session);
        $enc->encryptNode($session);
        $xpath = new DOMXPath($dom);
        $xpath->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
        $xpath->query('//xenc:EncryptedKey/xenc:CipherData/xenc:CipherValue')->item(0)->nodeValue
            = base64_encode($pub->encryptData(''));
        $dec = new XMLSecEnc();
        if ($legacy) {
            $dec->enableLegacyMode();
        }
        $ed = $dec->locateEncryptedData($dom);
        $dec->setNode($ed);
        $dec->type = $ed->getAttribute('Type');
        try {
            $dataKey = $dec->locateKey();
            $keyInfo = XMLSecEnc::staticLocateKeyInfo($dataKey, $ed);
            $keyInfo->loadKey(dirname(__FILE__) . '/privkey.pem', true);
            echo "$name $mode empty session key lookup: " . $dataKey->getAlgorithm() . ' via ' . $keyInfo->getAlgorithm() . "\n";
        } catch (Throwable $e) {
            echo "$name $mode empty session key lookup: " . get_class($e) . ': ' . $e->getMessage() . "\n";
            continue;
        }
        try {
            $unwrapped = $keyInfo->encryptedCtx->decryptKey($keyInfo);
            echo "$name $mode empty session key decryptKey: "
                . ($unwrapped === '' ? "exactly ''" : 'unexpected ' . var_export($unwrapped, true)) . "\n";
        } catch (Throwable $e) {
            echo "$name $mode empty session key decryptKey: " . outcome($e) . "\n";
            continue;
        }
        try {
            $dataKey->loadKey($unwrapped);
            echo "$name $mode empty session key loadKey: unexpected success\n";
        } catch (Throwable $e) {
            echo "$name $mode empty session key loadKey: " . outcome($e) . "\n";
        }
    }
}
?>
--EXPECT--
rsa-oaep-mgf1p raw empty: ''
rsa-oaep-mgf1p raw nonempty: 'abc'
rsa-oaep-mgf1p raw bad: uniform failure
rsa-oaep-mgf1p raw short: uniform failure
rsa-oaep-mgf1p default content empty: <root><empty/></root>
rsa-oaep-mgf1p default content nonempty: <root><v>a<b/>c</v></root>
rsa-oaep-mgf1p default no-replace empty: ''
rsa-oaep-mgf1p default empty session key lookup: http://www.w3.org/2009/xmlenc11#aes256-gcm via http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p
rsa-oaep-mgf1p default empty session key decryptKey: exactly ''
rsa-oaep-mgf1p default empty session key loadKey: uniform failure
rsa-oaep-mgf1p legacy content empty: <root><empty/></root>
rsa-oaep-mgf1p legacy content nonempty: <root><v>a<b/>c</v></root>
rsa-oaep-mgf1p legacy no-replace empty: ''
rsa-oaep-mgf1p legacy empty session key lookup: http://www.w3.org/2009/xmlenc11#aes256-gcm via http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p
rsa-oaep-mgf1p legacy empty session key decryptKey: exactly ''
rsa-oaep-mgf1p legacy empty session key loadKey: uniform failure
rsa-oaep raw empty: ''
rsa-oaep raw nonempty: 'abc'
rsa-oaep raw bad: uniform failure
rsa-oaep raw short: uniform failure
rsa-oaep default content empty: <root><empty/></root>
rsa-oaep default content nonempty: <root><v>a<b/>c</v></root>
rsa-oaep default no-replace empty: ''
rsa-oaep default empty session key lookup: http://www.w3.org/2009/xmlenc11#aes256-gcm via http://www.w3.org/2009/xmlenc11#rsa-oaep
rsa-oaep default empty session key decryptKey: exactly ''
rsa-oaep default empty session key loadKey: uniform failure
rsa-oaep legacy content empty: <root><empty/></root>
rsa-oaep legacy content nonempty: <root><v>a<b/>c</v></root>
rsa-oaep legacy no-replace empty: ''
rsa-oaep legacy empty session key lookup: http://www.w3.org/2009/xmlenc11#aes256-gcm via http://www.w3.org/2009/xmlenc11#rsa-oaep
rsa-oaep legacy empty session key decryptKey: exactly ''
rsa-oaep legacy empty session key loadKey: uniform failure
