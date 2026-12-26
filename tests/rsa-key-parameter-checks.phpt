--TEST--
RSA key parameters are validated before the key is given to phpseclib
--DESCRIPTION--
A recording key format shows whether a key reached phpseclib's key loader, and
a recording exponentiation engine shows whether an RSA operation was started,
so the test does not depend on timing.
--FILE--
<?php
namespace phpseclib3\Math\BigInteger\Engines\PHP {
    use phpseclib3\Math\BigInteger\Engines\PHP;

    require(dirname(__FILE__) . '/../xmlseclibs.php');

    abstract class RecordingEngine extends DefaultEngine
    {
        public static $calls = 0;

        public static function isValidEngine()
        {
            return true;
        }

        protected static function powModHelper(PHP $x, PHP $e, PHP $n, $class)
        {
            self::$calls++;
            return parent::powModHelper($x, $e, $n, $class);
        }
    }
}

namespace {
use phpseclib3\Crypt\EC;
use phpseclib3\Math\BigInteger;
use phpseclib3\Math\BigInteger\Engines\PHP\RecordingEngine;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/* Registered for EC, whose formats PublicKeyLoader tries first. */
abstract class RecordingFormat
{
    public static $calls = 0;

    public static function load($key, $password = '')
    {
        self::$calls++;
        throw new Exception('not this format');
    }
}

/* Select the engine first: phpseclib keeps constants made with the engine in
 * use when a key class is first set up, and engines cannot be mixed. */
BigInteger::setEngine('PHP64', array('RecordingEngine'));
EC::addFileFormat('RecordingFormat');

function der($tag, $content)
{
    $length = strlen($content);
    if ($length < 128) {
        return chr($tag) . chr($length) . $content;
    }
    $bytes = ltrim(pack('N', $length), "\0");
    return chr($tag) . chr(0x80 | strlen($bytes)) . $bytes . $content;
}

function number($bytes, $last = "\x01")
{
    return "\x80" . str_repeat("\x5a", $bytes - 2) . $last;
}

function oneBitOver()
{
    return "\x01" . str_repeat("\x5a", 2047) . "\x01";
}

function extension($oid, $value)
{
    return der(0x30, hex2bin($oid) . der(0x04, $value));
}

function withExtensions($extensions)
{
    return pem('CERTIFICATE', certificate(spki(number(256)), "\x02", der(0xa3, der(0x30, $extensions))));
}

function spki($modulus, $exponent = "\x01\x00\x01", $wrapped = false)
{
    $key = der(0x30, der(0x02, "\0" . $modulus) . der(0x02, $exponent));
    if ($wrapped) {
        $key = base64_encode($key);
    }
    return der(0x30, der(0x30, hex2bin('06092a864886f70d0101010500')) . der(0x03, "\0" . $key));
}

function certificate($spki, $version = "\x02", $extensions = '')
{
    $algorithm = der(0x30, hex2bin('06092a864886f70d01010b0500'));
    $name = der(0x30, der(0x31, der(0x30, hex2bin('0603550403') . der(0x0c, 'test'))));
    $validity = der(0x30, der(0x17, '250101000000Z') . der(0x17, '350101000000Z'));
    $tbs = der(0x30, der(0xa0, der(0x02, $version)) . der(0x02, "\x01") . $algorithm
        . $name . $validity . $name . $spki . $extensions);
    return der(0x30, $tbs . $algorithm . der(0x03, "\0" . str_repeat("\x01", 256)));
}

function pem($label, $der)
{
    return "-----BEGIN $label-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END $label-----\n";
}

function report($label, $callback)
{
    RecordingFormat::$calls = 0;
    RecordingEngine::$calls = 0;
    try {
        $result = var_export($callback(), true);
    } catch (Exception $e) {
        $result = get_class($e) . ': ' . $e->getMessage();
    }
    echo $label, ': ', $result,
        '; parsed: ', RecordingFormat::$calls > 0 ? 'yes' : 'no',
        '; computed: ', RecordingEngine::$calls > 0 ? 'yes' : 'no', "\n";
}

function verifyWith($pem, $isCert = false, $signatureBytes = 256)
{
    return function () use ($pem, $isCert, $signatureBytes) {
        $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
        $key->loadKey($pem, false, $isCert);
        return $key->verifySignature('data', str_repeat("\x01", $signatureBytes));
    };
}

function verifyDocumentKey($keyInfo, $signatureBytes, $legacy = false)
{
    return function () use ($keyInfo, $signatureBytes, $legacy) {
        $doc = new DOMDocument();
        $doc->loadXML('<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature><ds:SignedInfo>'
            . '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
            . '<ds:SignatureMethod Algorithm="' . ($legacy ? XMLSecurityKey::RSA_SHA1 : XMLSecurityKey::RSA_SHA256) . '"/>'
            . '<ds:Reference URI=""><ds:DigestMethod Algorithm="' . XMLSecurityDSig::SHA256 . '"/>'
            . '<ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo>'
            . '<ds:SignatureValue>' . base64_encode(str_repeat("\x01", $signatureBytes)) . '</ds:SignatureValue>'
            . '<ds:KeyInfo>' . $keyInfo . '</ds:KeyInfo></ds:Signature></root>');
        $dsig = new XMLSecurityDSig();
        if ($legacy) {
            $dsig->enableLegacyMode();
        }
        $signature = $dsig->locateSignature($doc);
        $dsig->canonicalizeSignedInfo();
        $key = $dsig->locateKey();
        XMLSecEnc::staticLocateKeyInfo($key, $signature);
        return $dsig->verify($key);
    };
}

function rsaKeyValue($modulus, $exponent = "\x01\x00\x01")
{
    return '<ds:KeyValue><ds:RSAKeyValue><ds:Modulus>' . base64_encode($modulus) . '</ds:Modulus>'
        . '<ds:Exponent>' . base64_encode($exponent) . '</ds:Exponent></ds:RSAKeyValue></ds:KeyValue>';
}

echo "Supported keys\n";
$signer = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
$signer->loadKey(dirname(__FILE__) . '/privkey.pem', true);
$signature = $signer->signData('data');
report('valid signature', function () use ($signature) {
    $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
    $key->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
    return $key->verifySignature('data', $signature);
});
report('16384-bit public key', verifyWith(pem('PUBLIC KEY', spki(number(2048))), false, 2048));
report('16384-bit certificate', verifyWith(pem('CERTIFICATE', certificate(spki(number(2048)))), true, 2048));

report('16384-bit public key, extra zeros', verifyWith(pem('PUBLIC KEY', spki("\0\0" . number(2048))), false, 2048));
report('16384-bit certificate, extra zeros', verifyWith(pem('CERTIFICATE', certificate(spki("\0\0" . number(2048)))), true, 2048));
report('16384-bit RSAKeyValue, extra zeros', verifyDocumentKey(rsaKeyValue("\0\0" . number(2048)), 2048));

echo "Integers over the limit\n";
report('16385-bit public key, extra zeros', verifyWith(pem('PUBLIC KEY', spki("\0\0" . oneBitOver())), false, 2048));
report('16385-bit public key', verifyWith(pem('PUBLIC KEY', spki(oneBitOver())), false, 2048));
report('16385-bit certificate', verifyWith(pem('CERTIFICATE', certificate(spki(oneBitOver()))), true, 2048));
report('16392-bit public key', verifyWith(pem('PUBLIC KEY', spki(number(2049)))));
report('public key in DER', verifyWith(spki(number(2049))));
report('public key in base64', verifyWith(base64_encode(spki(number(2049)))));
report('base64 inside the public key', verifyWith(pem('PUBLIC KEY', spki(number(2049), "\x01\x00\x01", true))));
report('exponent', verifyWith(pem('PUBLIC KEY', spki(number(256), "\0" . number(2049)))));
report('certificate key', verifyWith(pem('CERTIFICATE', certificate(spki(number(2049)))), true));
report('certificate version', verifyWith(pem('CERTIFICATE', certificate(spki(number(256)), number(2050))), true));
report('certificate extension', verifyWith(withExtensions(
    extension('0603551d24', der(0x30, der(0x80, "\0") . der(0x02, number(2050))))), true));
report('authorityCertSerialNumber', verifyWith(withExtensions(
    extension('0603551d23', der(0x30, der(0x82, number(2050))))), true));
report('nameConstraints minimum', verifyWith(withExtensions(
    extension('0603551d1e', der(0x30, der(0xa0, der(0x30, der(0x82, 'a.test') . der(0x80, number(2050))))))), true));
report('after an indefinite length', verifyWith(withExtensions(
    extension('0603551d25', der(0x30, der(0x30, "\x8f\x80abc") . der(0x02, number(2050))))), true));
report('many integers', verifyWith(withExtensions(
    str_repeat(extension('0603551d14', der(0x02, number(1024))), 17)), true));
report('many object identifiers', verifyWith(withExtensions(
    extension('0603551d25', der(0x30, str_repeat(der(0x06, "\x2a" . str_repeat("\xff", 120) . "\x01"), 140)))), true));
report('encryptData', function () {
    $key = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, array('type' => 'public'));
    $key->loadKey(pem('PUBLIC KEY', spki(number(2049))));
    return $key->encryptData('data');
});

function privateKey($modulus)
{
    $numbers = der(0x02, "\0") . der(0x02, "\0" . $modulus) . der(0x02, "\x01\x00\x01");
    for ($i = 0; $i < 6; $i++) {
        $numbers .= der(0x02, "\x03");
    }
    return pem('RSA PRIVATE KEY', der(0x30, $numbers));
}
report('signData', function () {
    $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
    $key->loadKey(privateKey(number(2049)));
    return $key->signData('data');
});
report('decryptData', function () {
    $key = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, array('type' => 'private'));
    $key->loadKey(privateKey(number(2049)));
    return $key->decryptData(str_repeat("\x01", 2049));
});

echo "Previous key is kept\n";
$key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
$key->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
try {
    $key->loadKey(pem('CERTIFICATE', certificate(spki(number(2049)))), false, true);
} catch (Exception $e) {
    echo $e->getMessage(), "\n";
}
var_dump($key->verifySignature('data', $signature));

echo "Even modulus\n";
report('public key', verifyWith(pem('PUBLIC KEY', spki(number(384, "\x02"), "\x01\x00\x01")), false, 384));
report('certificate', verifyWith(pem('CERTIFICATE', certificate(spki(number(384, "\x02")))), true, 384));
report('wrong signature length', verifyWith(pem('PUBLIC KEY', spki(number(384, "\x02"))), false, 383));
report('RSA-SHA1', function () {
    $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA1, array('type' => 'public'));
    $key->loadKey(pem('PUBLIC KEY', spki(number(384, "\x02"))));
    return $key->verifySignature('data', str_repeat("\x01", 384));
});

echo "Key from KeyInfo\n";
report('RSAKeyValue', verifyDocumentKey(rsaKeyValue(number(256)), 256));
report('RSAKeyValue 16392-bit', verifyDocumentKey(rsaKeyValue(number(2049)), 2049));
report('RSAKeyValue even', verifyDocumentKey(rsaKeyValue(number(256, "\x02")), 256));
report('X509Certificate 16392-bit', verifyDocumentKey('<ds:X509Data><ds:X509Certificate>'
    . base64_encode(certificate(spki(number(2049)))) . '</ds:X509Certificate></ds:X509Data>', 2049));
report('legacy RSAKeyValue', verifyDocumentKey(rsaKeyValue(number(256)), 256, true));
report('legacy RSAKeyValue 16385-bit', verifyDocumentKey(rsaKeyValue(oneBitOver()), 2049, true));
report('legacy RSAKeyValue even', verifyDocumentKey(rsaKeyValue(number(256, "\x02")), 256, true));
}
?>
--EXPECT--
Supported keys
valid signature: 1; parsed: yes; computed: yes
16384-bit public key: 0; parsed: yes; computed: yes
16384-bit certificate: 0; parsed: yes; computed: yes
16384-bit public key, extra zeros: 0; parsed: yes; computed: yes
16384-bit certificate, extra zeros: 0; parsed: yes; computed: yes
16384-bit RSAKeyValue, extra zeros: 0; parsed: yes; computed: yes
Integers over the limit
16385-bit public key, extra zeros: Exception: Cannot verify signature: Unable to read key; parsed: no; computed: no
16385-bit public key: Exception: Cannot verify signature: Unable to read key; parsed: no; computed: no
16385-bit certificate: Exception: Unable to extract certificate; parsed: no; computed: no
16392-bit public key: Exception: Cannot verify signature: Unable to read key; parsed: no; computed: no
public key in DER: Exception: Cannot verify signature: Unable to read key; parsed: no; computed: no
public key in base64: Exception: Cannot verify signature: Unable to read key; parsed: no; computed: no
base64 inside the public key: Exception: Cannot verify signature: Unable to read key; parsed: no; computed: no
exponent: Exception: Cannot verify signature: Unable to read key; parsed: no; computed: no
certificate key: Exception: Unable to extract certificate; parsed: no; computed: no
certificate version: Exception: Unable to extract certificate; parsed: no; computed: no
certificate extension: Exception: Unable to extract certificate; parsed: no; computed: no
authorityCertSerialNumber: Exception: Unable to extract certificate; parsed: no; computed: no
nameConstraints minimum: Exception: Unable to extract certificate; parsed: no; computed: no
after an indefinite length: Exception: Unable to extract certificate; parsed: no; computed: no
many integers: Exception: Unable to extract certificate; parsed: no; computed: no
many object identifiers: Exception: Unable to extract certificate; parsed: no; computed: no
encryptData: phpseclib3\Exception\NoKeyLoadedException: Unable to read key; parsed: no; computed: no
signData: phpseclib3\Exception\NoKeyLoadedException: Unable to read key; parsed: no; computed: no
decryptData: phpseclib3\Exception\NoKeyLoadedException: Unable to read key; parsed: no; computed: no
Previous key is kept
Unable to extract certificate
int(1)
Even modulus
public key: 0; parsed: yes; computed: no
certificate: 0; parsed: yes; computed: no
wrong signature length: 0; parsed: yes; computed: no
RSA-SHA1: 0; parsed: yes; computed: no
Key from KeyInfo
RSAKeyValue: 0; parsed: yes; computed: yes
RSAKeyValue 16392-bit: Exception: Cannot verify signature: Unable to read key; parsed: no; computed: no
RSAKeyValue even: 0; parsed: yes; computed: no
X509Certificate 16392-bit: Exception: Unable to extract certificate; parsed: no; computed: no
legacy RSAKeyValue: 0; parsed: yes; computed: yes
legacy RSAKeyValue 16385-bit: Exception: Cannot verify signature: Unable to read key; parsed: no; computed: no
legacy RSAKeyValue even: 0; parsed: yes; computed: no
