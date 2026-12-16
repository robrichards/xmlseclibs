--TEST--
HMAC recognizes disposable key and certificate fixtures across encodings and entry points
--FILE--
<?php
require dirname(__FILE__) . '/../xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityKey;

class MaterialString
{
    private $bytes;
    private $name;

    public function __construct($bytes, $name)
    {
        $this->bytes = $bytes;
        $this->name = $name;
    }

    public function __toString()
    {
        $GLOBALS['conversions'][] = $this->name;
        return $this->bytes;
    }
}

function check($condition, $name)
{
    if (! $condition) {
        echo 'Failed: ', $name, "\n";
    }
}

function rejectedLoad($key, $bytes, $isFile = false)
{
    try {
        $key->loadKey($bytes, $isFile);
    } catch (Exception $error) {
        return $error->getMessage() === 'Invalid HMAC key material';
    }
    return false;
}

function rejectedSign($key, $data)
{
    try {
        $key->signData($data);
    } catch (Exception $error) {
        return $error->getMessage() === 'Invalid HMAC key material';
    }
    return false;
}

function pem($label, $body)
{
    return "-----BEGIN $label-----\n" . $body . "\n-----END $label-----";
}

$key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
$fixtureDir = dirname(__FILE__) . '/fixtures/hmac-key-material';
$files = array_merge(glob($fixtureDir . '/*.der'), glob($fixtureDir . '/pbe/*.der'));
check(count($files) === 29, 'fixture inventory');
foreach ($files as $file) {
    $der = file_get_contents($file);
    $ber = $der[1] === "\x82"
        ? "\x30\x83\x00" . implode('', array_slice(str_split($der), 2))
        : ($der[1] === "\x81"
            ? "\x30\x82\x00" . implode('', array_slice(str_split($der), 2))
            : "\x30\x81" . implode('', array_slice(str_split($der), 1)));
    $b64 = base64_encode($der);
    $name = basename($file);
    foreach (array(
        'DER' => $der,
        'DER newline' => $der . "\n",
        'DER suffix' => $der . "\xfftail",
        'BER' => $ber,
        'Base64' => $b64,
        'Base64 LF' => chunk_split($b64, 64, "\n"),
        'Base64 CRLF' => chunk_split($b64, 76, "\r\n"),
        'Base64 unpadded' => rtrim($b64, '='),
        'Base64 with decoded suffix' => base64_encode($der . "\xfftail"),
        'EC PARAMETERS armor' => pem('EC PARAMETERS', $b64),
        'PARAMETERS armor' => pem('PARAMETERS', $b64),
        'empty-label armor' => pem('', $b64),
        'FOO armor with headers' => pem('FOO', "Comment: disposable\n\n" . $b64),
    ) as $encoding => $bytes) {
        $key->loadKey('prior secret');
        check(rejectedLoad($key, $bytes) && $key->key === 'prior secret', "$name $encoding load");
        $key->key = $bytes;
        check(rejectedSign($key, 'data'), "$name $encoding sign");
        check($key->verifySignature('data', 'signature') === false, "$name $encoding verify");
    }
}
$key->loadKey('prior secret');
check(rejectedLoad($key, $fixtureDir . '/rsa.spki.der', true) && $key->key === 'prior secret', 'file load');

$data = new MaterialString('data', 'data');
$signature = new MaterialString(hash_hmac('sha1', 'data', 'key', true), 'signature');
$badKey = new MaterialString(file_get_contents($fixtureDir . '/rsa.spki.der'), 'key');
$GLOBALS['conversions'] = array();
$key->loadKey($badKey);
check($GLOBALS['conversions'] === array() && $key->key === $badKey, 'load leaves object untouched');
check(rejectedSign($key, $data) && $GLOBALS['conversions'] === array('data', 'key'), 'sign conversion order');
$GLOBALS['conversions'] = array();
check($key->verifySignature($data, $signature) === false
    && $GLOBALS['conversions'] === array('data', 'key'), 'verify rejection order');
$key->loadKey(new MaterialString('key', 'key'));
$GLOBALS['conversions'] = array();
check($key->verifySignature($data, $signature) === true
    && $GLOBALS['conversions'] === array('data', 'key', 'signature'), 'verify success order');

function readOpenSslErrors()
{
    $errors = array();
    while (($message = openssl_error_string()) !== false) {
        $errors[] = $message;
    }
    return $errors;
}

readOpenSslErrors();
openssl_pkey_get_public('disposable invalid public key');
$expectedErrors = readOpenSslErrors();
openssl_pkey_get_public('disposable invalid public key');
$key->key = file_get_contents($fixtureDir . '/rsa.spki.der');
check($key->verifySignature('data', 'signature') === false, 'verify rejects fixture');
check(readOpenSslErrors() === $expectedErrors, 'OpenSSL error queue');

echo "done\n";
?>
--EXPECT--
done
