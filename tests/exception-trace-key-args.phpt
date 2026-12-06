--TEST--
Key and passphrase values are not recorded in exception trace arguments
--DESCRIPTION--
With zend.exception_ignore_args=0, PHP records the arguments of every
frame in an exception trace. For failures while loading or using a key
(a wrong passphrase, a key of the wrong type, an HMAC or symmetric key
that is rejected, a failed RSA decryption), no string argument in
getTrace() or getTraceAsString(), including those of previous exceptions,
contains the passphrase or key bytes, and no frame has a phpseclib
private key object or an XMLSecurityKey object as an argument: the
methods of XMLSecurityDSig and XMLSecEnc that take a key object, such as
sign(), signData(), verifyDocument(), encryptKey() and decryptNode(),
show a SensitiveParameterValue in its place. Exception classes and
messages are unchanged. XMLSecurityDSig and XMLSecEnc are run in default
and legacy mode.
--INI--
zend.exception_ignore_args=0
zend.exception_string_param_max_len=15
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use RobRichards\XMLSecLibs\XMLSecEnc;
use phpseclib3\Crypt\PublicKeyLoader;

$dir = dirname(__FILE__);
$rsaPem = file_get_contents($dir . '/privkey.pem');
$ecPem = file_get_contents($dir . '/ec-p256-key.pem');
$right = 'right-pass-5678';
$wrong = 'pw-trace-1234';
$rsaEnc = PublicKeyLoader::load($rsaPem)->withPassword($right)->toString('PKCS8');
$ecEnc = PublicKeyLoader::load($ecPem)->withPassword($right)->toString('PKCS8');
$symKey = 'sym-trace-0123456789';

function pemLine($pem) {
    $lines = explode("\n", trim($pem));
    return trim($lines[2]);
}
$secrets = array(
    'passphrase' => $wrong,
    'right passphrase' => $right,
    'RSA key' => pemLine($rsaPem),
    'encrypted RSA key' => pemLine($rsaEnc),
    'EC key' => pemLine($ecPem),
    'encrypted EC key' => pemLine($ecEnc),
    'symmetric key' => $symKey,
);

function collectStrings($value, array &$out) {
    if (is_string($value)) {
        $out[] = $value;
    } elseif (is_array($value)) {
        foreach ($value as $v) {
            collectStrings($v, $out);
        }
    }
}

function findings(Throwable $e, array $secrets) {
    $found = array();
    for ($depth = 0; $e !== null; $e = $e->getPrevious(), $depth++) {
        foreach ($e->getTrace() as $i => $frame) {
            $name = (isset($frame['class']) ? $frame['class'] . $frame['type'] : '') . $frame['function'];
            if ($name === 'check' || strpos($name, '{closure') !== false) {
                continue;
            }
            $strings = array();
            foreach ($frame['args'] ?? array() as $arg) {
                if ($arg instanceof \phpseclib3\Crypt\Common\PrivateKey) {
                    $found[] = "$depth#$i $name: private key object";
                }
                if ($arg instanceof XMLSecurityKey) {
                    $found[] = "$depth#$i $name: XMLSecurityKey object";
                }
                collectStrings($arg, $strings);
            }
            foreach ($strings as $s) {
                foreach ($secrets as $label => $secret) {
                    if (strpos($s, $secret) !== false) {
                        $found[] = "$depth#$i $name: $label";
                    }
                }
            }
        }
        $text = $e->getTraceAsString();
        foreach ($secrets as $label => $secret) {
            if (strpos($text, substr($secret, 0, 15)) !== false) {
                $found[] = "$depth getTraceAsString: $label";
            }
        }
    }
    return array_unique($found);
}

function check($label, callable $fn) {
    global $secrets;
    try {
        $fn();
        echo "$label: no exception\n";
    } catch (Throwable $e) {
        $found = findings($e, $secrets);
        echo "$label: " . get_class($e) . ': ' . $e->getMessage() . ': '
            . ($found ? implode('; ', $found) : 'clean') . "\n";
    }
}

function privateKey($type, #[\SensitiveParameter] $pem, #[\SensitiveParameter] $pass) {
    $k = new XMLSecurityKey($type, array('type' => 'private'));
    $k->passphrase = $pass;
    $k->loadKey($pem);
    return $k;
}

function encryptedDocument() {
    $doc = new DOMDocument();
    $doc->loadXML('<root><item>value</item></root>');
    $session = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
    $session->generateSessionKey();
    $public = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, array('type' => 'public'));
    $public->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
    $enc = new XMLSecEnc();
    $enc->setNode($doc->documentElement->firstChild);
    $enc->type = XMLSecEnc::Element;
    $enc->encryptKey($public, $session);
    $enc->encryptNode($session);
    return $doc->saveXML();
}

function decryptDocument($xml, #[\SensitiveParameter] $pem, #[\SensitiveParameter] $pass, $legacy) {
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    $enc = new XMLSecEnc();
    if ($legacy) {
        $enc->enableLegacyMode();
    }
    $data = $enc->locateEncryptedData($doc);
    $enc->setNode($data);
    $enc->type = $data->getAttribute('Type');
    $objKey = $enc->locateKey();
    $keyInfo = $enc->locateKeyInfo($objKey);
    $keyInfo->passphrase = $pass;
    $keyInfo->loadKey($pem);
    $objKey->loadKey($keyInfo->encryptedCtx->decryptKey($keyInfo));
    $enc->decryptNode($objKey, true);
}

$xml = encryptedDocument();
$broken = new DOMDocument();
$broken->loadXML($xml);
$xpath = new DOMXPath($broken);
$xpath->registerNamespace('xenc', 'http://www.w3.org/2001/04/xmlenc#');
$xpath->query('//xenc:EncryptedKey/xenc:CipherData/xenc:CipherValue')->item(0)->nodeValue
    = base64_encode(str_repeat("\x01", 256));
$brokenXml = $broken->saveXML();

check('signData, wrong passphrase', function () use ($rsaEnc, $wrong) {
    privateKey(XMLSecurityKey::RSA_SHA256, $rsaEnc, $wrong)->signData('data');
});
check('decryptData, wrong passphrase', function () use ($rsaEnc, $wrong) {
    privateKey(XMLSecurityKey::RSA_OAEP_MGF1P, $rsaEnc, $wrong)->decryptData(str_repeat('x', 256));
});
check('getECPublicKeyData, wrong passphrase', function () use ($ecEnc, $wrong) {
    privateKey(XMLSecurityKey::ECDSA_SHA256, $ecEnc, $wrong)->getECPublicKeyData();
});
check('signData, EC key for RSA-SHA256', function () use ($ecPem) {
    privateKey(XMLSecurityKey::RSA_SHA256, $ecPem, '')->signData('data');
});
check('HMAC loadKey, RSA private key', function () use ($rsaPem) {
    $k = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
    $k->loadKey($rsaPem);
});
check('AES-256 loadKey, short key', function () use ($symKey) {
    $k = new XMLSecurityKey(XMLSecurityKey::AES256_CBC);
    $k->loadKey($symKey);
});
check('XMLSecurityDSig::signData(), wrong passphrase', function () use ($rsaEnc, $wrong) {
    $dsig = new XMLSecurityDSig();
    $dsig->signData(privateKey(XMLSecurityKey::RSA_SHA256, $rsaEnc, $wrong), 'data');
});
check('XMLSecEnc::encryptKey(), private key as transport key', function () use ($rsaEnc, $right) {
    $doc = new DOMDocument();
    $doc->loadXML('<root><item>value</item></root>');
    $session = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
    $session->generateSessionKey();
    $enc = new XMLSecEnc();
    $enc->setNode($doc->documentElement->firstChild);
    $enc->type = XMLSecEnc::Element;
    $enc->encryptKey(privateKey(XMLSecurityKey::RSA_OAEP_MGF1P, $rsaEnc, $right), $session);
});
check('XMLSecEnc::encryptNode(), key without data', function () {
    $doc = new DOMDocument();
    $doc->loadXML('<root><item>value</item></root>');
    $enc = new XMLSecEnc();
    $enc->setNode($doc->documentElement->firstChild);
    $enc->type = XMLSecEnc::Element;
    $enc->encryptNode(new XMLSecurityKey(XMLSecurityKey::AES256_GCM));
});
foreach (array(false, true) as $legacy) {
    $mode = $legacy ? 'legacy' : 'default';
    check("sign(), wrong passphrase, $mode", function () use ($rsaEnc, $wrong, $legacy) {
        $doc = new DOMDocument();
        $doc->loadXML('<root><item>value</item></root>');
        $dsig = new XMLSecurityDSig();
        if ($legacy) {
            $dsig->enableLegacyMode();
        }
        $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
        $dsig->addReference($doc, XMLSecurityDSig::SHA256, array('http://www.w3.org/2000/09/xmldsig#enveloped-signature'));
        $dsig->sign(privateKey(XMLSecurityKey::RSA_SHA256, $rsaEnc, $wrong), $doc->documentElement);
    });
    check("verifyDocument(), key type mismatch, $mode", function () use ($rsaPem, $legacy) {
        $doc = new DOMDocument();
        $doc->loadXML('<root><item>value</item></root>');
        $dsig = new XMLSecurityDSig();
        if ($legacy) {
            $dsig->enableLegacyMode();
        }
        $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
        $dsig->addReference($doc, XMLSecurityDSig::SHA256, array('http://www.w3.org/2000/09/xmldsig#enveloped-signature'));
        $private = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
        $private->loadKey($rsaPem);
        $dsig->sign($private, $doc->documentElement);
        $verifier = new XMLSecurityDSig();
        if ($legacy) {
            $verifier->enableLegacyMode();
        }
        $hmac = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
        $hmac->key = $rsaPem;
        $verifier->verifyDocument($hmac, $doc);
    });
    check("decrypt, wrong passphrase, $mode", function () use ($xml, $rsaEnc, $wrong, $legacy) {
        decryptDocument($xml, $rsaEnc, $wrong, $legacy);
    });
    check("decrypt, EncryptedKey does not decrypt, $mode", function () use ($brokenXml, $rsaEnc, $right, $legacy) {
        decryptDocument($brokenXml, $rsaEnc, $right, $legacy);
    });
    check("decrypt, right passphrase, $mode", function () use ($xml, $rsaEnc, $right, $legacy) {
        decryptDocument($xml, $rsaEnc, $right, $legacy);
    });
}
/* The key argument of sign() is recorded as a SensitiveParameterValue. */
try {
    $doc = new DOMDocument();
    $doc->loadXML('<root/>');
    $dsig = new XMLSecurityDSig();
    $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $dsig->addReference($doc, XMLSecurityDSig::SHA256, array('http://www.w3.org/2000/09/xmldsig#enveloped-signature'));
    $dsig->sign(privateKey(XMLSecurityKey::RSA_SHA256, $rsaEnc, $wrong), $doc->documentElement);
} catch (Throwable $e) {
    foreach ($e->getTrace() as $frame) {
        if (($frame['function'] ?? '') === 'sign') {
            echo 'sign() argument: ', get_class($frame['args'][0]), "\n";
        }
    }
}
?>
--EXPECT--
signData, wrong passphrase: phpseclib3\Exception\NoKeyLoadedException: Unable to read key: clean
decryptData, wrong passphrase: phpseclib3\Exception\NoKeyLoadedException: Unable to read key: clean
getECPublicKeyData, wrong passphrase: phpseclib3\Exception\NoKeyLoadedException: Unable to read key: clean
signData, EC key for RSA-SHA256: Exception: Expected an RSA key: clean
HMAC loadKey, RSA private key: Exception: Asymmetric key material cannot be used as an HMAC key: clean
AES-256 loadKey, short key: Exception: Failure decrypting Data: clean
XMLSecurityDSig::signData(), wrong passphrase: phpseclib3\Exception\NoKeyLoadedException: Unable to read key: clean
XMLSecEnc::encryptKey(), private key as transport key: Exception: Encrypting with a private key is not supported: clean
XMLSecEnc::encryptNode(), key without data: Exception: Key is not loaded: clean
sign(), wrong passphrase, default: phpseclib3\Exception\NoKeyLoadedException: Unable to read key: clean
verifyDocument(), key type mismatch, default: Exception: SignatureMethod algorithm does not match the supplied key type: clean
decrypt, wrong passphrase, default: phpseclib3\Exception\NoKeyLoadedException: Unable to read key: clean
decrypt, EncryptedKey does not decrypt, default: Exception: Failure decrypting Data: clean
decrypt, right passphrase, default: no exception
sign(), wrong passphrase, legacy: phpseclib3\Exception\NoKeyLoadedException: Unable to read key: clean
verifyDocument(), key type mismatch, legacy: Exception: SignatureMethod algorithm does not match the supplied key type: clean
decrypt, wrong passphrase, legacy: phpseclib3\Exception\NoKeyLoadedException: Unable to read key: clean
decrypt, EncryptedKey does not decrypt, legacy: Exception: Failure decrypting Data: clean
decrypt, right passphrase, legacy: no exception
sign() argument: SensitiveParameterValue
