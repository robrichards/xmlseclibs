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
show a SensitiveParameterValue in its place. The trace arguments are
walked recursively, so key objects and strings inside arrays are found,
and the exception message and trace text are checked too. Failures inside
phpseclib (a wrong passphrase, a passphrase that is not a string, data
longer than the RSA modulus allows) are reported without phpseclib frames.
Exception classes and messages are unchanged. XMLSecurityDSig and XMLSecEnc are run in default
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

/*
 * Walk one trace argument, including strings and objects nested in arrays,
 * and record every secret string and every key object found.
 */
function walkArgument($value, $where, array $secrets, array &$found, $depth = 0) {
    if ($value instanceof \SensitiveParameterValue || $value instanceof \Closure || $depth > 8) {
        return;
    }
    if (is_string($value)) {
        foreach ($secrets as $label => $secret) {
            if (strpos($value, $secret) !== false) {
                $found[] = "$where: $label";
            }
        }
    } elseif (is_array($value)) {
        foreach ($value as $v) {
            walkArgument($v, $where, $secrets, $found, $depth + 1);
        }
    } elseif ($value instanceof \phpseclib3\Crypt\Common\PrivateKey) {
        $found[] = "$where: private key object";
    } elseif ($value instanceof XMLSecurityKey) {
        $found[] = "$where: XMLSecurityKey object";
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
            foreach ($frame['args'] ?? array() as $arg) {
                walkArgument($arg, "$depth#$i $name", $secrets, $found);
            }
        }
        /* The message and the text form used by an uncaught exception. */
        $text = $e->getMessage() . "\n" . $e->getTraceAsString();
        foreach ($secrets as $label => $secret) {
            if (strpos($text, substr($secret, 0, 15)) !== false) {
                $found[] = "$depth message or trace text: $label";
            }
        }
    }
    return array_unique($found);
}

/* $showMessage is false for messages that come from phpseclib or PHP itself. */
function check($label, callable $fn, $showMessage = true) {
    global $secrets;
    try {
        $fn();
        echo "$label: no exception\n";
    } catch (Throwable $e) {
        $found = findings($e, $secrets);
        echo "$label: " . get_class($e) . ': ' . ($showMessage ? $e->getMessage() : '(message not shown)') . ': '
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
/* Data that does not fit a small RSA modulus fails inside phpseclib. */
$smallPublic = \phpseclib3\Crypt\RSA::createKey(512)->getPublicKey()->toString('PKCS8');
$sessionKey = 'session-trace-0123456789-abcdef';
$secrets['session key'] = $sessionKey;
check('encryptData, data longer than the RSA modulus allows', function () use ($smallPublic, $sessionKey) {
    $k = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, array('type' => 'public'));
    $k->loadKey($smallPublic);
    $k->encryptData($sessionKey);
});
check('XMLSecEnc::encryptKey(), session key longer than the RSA modulus allows', function () use ($smallPublic) {
    $doc = new DOMDocument();
    $doc->loadXML('<root><item>value</item></root>');
    $session = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
    $session->key = 'session-trace-0123456789-abcdef';
    $public = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, array('type' => 'public'));
    $public->loadKey($smallPublic);
    $enc = new XMLSecEnc();
    $enc->setNode($doc->documentElement->firstChild);
    $enc->type = XMLSecEnc::Element;
    $enc->encryptKey($public, $session);
});
check('signData, passphrase that is an array', function () use ($rsaEnc, $wrong) {
    $k = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
    $k->key = $rsaEnc;
    $k->passphrase = array($wrong);
    $k->signData('data');
}, false);
check('getECPublicKeyData, passphrase that is an array', function () use ($ecEnc, $wrong) {
    $k = new XMLSecurityKey(XMLSecurityKey::ECDSA_SHA256, array('type' => 'private'));
    $k->key = $ecEnc;
    $k->passphrase = array($wrong);
    $k->getECPublicKeyData();
}, false);
foreach (array('encrypted RSA key' => $rsaEnc, 'truncated key' => substr($rsaEnc, 0, 120) . "\n", 'private key' => $rsaPem) as $name => $pem) {
    check("encryptData, $name as public key, passphrase set", function () use ($pem, $wrong, $sessionKey) {
        $k = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, array('type' => 'public'));
        $k->passphrase = $wrong;
        $k->key = $pem;
        $k->encryptData($sessionKey);
    });
    check("verifySignature RSA, $name as public key, passphrase set", function () use ($pem, $wrong) {
        $k = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
        $k->passphrase = $wrong;
        $k->key = $pem;
        $k->verifySignature('data', str_repeat("\1", 256));
    });
    check("verifySignature EC, $name as public key, passphrase set", function () use ($pem, $wrong) {
        $k = new XMLSecurityKey(XMLSecurityKey::ECDSA_SHA256, array('type' => 'public'));
        $k->passphrase = $wrong;
        $k->key = $pem;
        $k->verifySignature('data', str_repeat("\1", 64));
    });
}

/* The helper itself: nested key objects, nested strings, messages and previous exceptions. */
function holder(array $argument) {
    throw new Exception('failure');
}
function holderWithSecretMessage($message) {
    throw new Exception($message, 0, new Exception('inner ' . $message));
}
$nestedKey = new XMLSecurityKey(XMLSecurityKey::AES256_CBC);
foreach (array(
    'nested XMLSecurityKey' => function () use ($nestedKey) { holder(array('a' => array($nestedKey))); },
    'nested string' => function () use ($wrong) { holder(array('a' => array('b' => $wrong))); },
    'nested phpseclib key' => function () use ($rsaPem) { holder(array(PublicKeyLoader::load($rsaPem))); },
    'secret in message' => function () use ($wrong) { holderWithSecretMessage('failed with ' . $wrong); },
    'sensitive argument' => function () use ($nestedKey) { (function (#[\SensitiveParameter] $k) { throw new Exception('x'); })(array($nestedKey)); },
) as $label => $fn) {
    check("helper: $label", $fn);
}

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
encryptData, data longer than the RSA modulus allows: LengthException: Message too long: clean
XMLSecEnc::encryptKey(), session key longer than the RSA modulus allows: LengthException: Message too long: clean
signData, passphrase that is an array: TypeError: (message not shown): clean
getECPublicKeyData, passphrase that is an array: TypeError: (message not shown): clean
encryptData, encrypted RSA key as public key, passphrase set: phpseclib3\Exception\NoKeyLoadedException: Unable to read key: clean
verifySignature RSA, encrypted RSA key as public key, passphrase set: Exception: Cannot verify signature: Unable to read key: clean
verifySignature EC, encrypted RSA key as public key, passphrase set: Exception: Cannot verify signature: Unable to read key: clean
encryptData, truncated key as public key, passphrase set: phpseclib3\Exception\NoKeyLoadedException: Unable to read key: clean
verifySignature RSA, truncated key as public key, passphrase set: Exception: Cannot verify signature: Unable to read key: clean
verifySignature EC, truncated key as public key, passphrase set: Exception: Cannot verify signature: Unable to read key: clean
encryptData, private key as public key, passphrase set: Exception: Expected an RSA public key: clean
verifySignature RSA, private key as public key, passphrase set: Exception: Cannot verify signature: the key is not an RSA public key: clean
verifySignature EC, private key as public key, passphrase set: Exception: Cannot verify signature: Expected an EC key: clean
helper: nested XMLSecurityKey: Exception: failure: 0#0 holder: XMLSecurityKey object
helper: nested string: Exception: failure: 0#0 holder: passphrase
helper: nested phpseclib key: Exception: failure: 0#0 holder: private key object
helper: secret in message: Exception: failed with pw-trace-1234: 0#0 holderWithSecretMessage: passphrase; 0 message or trace text: passphrase; 1#0 holderWithSecretMessage: passphrase; 1 message or trace text: passphrase
helper: sensitive argument: Exception: x: clean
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