--TEST--
HMAC accepts binary secrets and checks key material when loaded and used
--FILE--
<?php
namespace RobRichards\XMLSecLibs;

use Exception;

require dirname(__FILE__) . '/../xmlseclibs.php';

function hash_hmac($algorithm, $data, $key, $binary = false)
{
    if (isset($GLOBALS['materialHashCalls'])) {
        $GLOBALS['materialHashCalls']++;
        return '';
    }
    return \hash_hmac($algorithm, $data, $key, $binary);
}

function checkResult($label, $result)
{
    echo $label, ': ', ($result ? 'ok' : 'failed'), "\n";
}

function rejectsLoad($key, $input, $isFile = false, $isCert = false)
{
    try {
        $key->loadKey($input, $isFile, $isCert);
        return false;
    } catch (Exception $e) {
        return true;
    }
}

function rejectsSigning($key)
{
    try {
        $key->signData('sample');
        return false;
    } catch (Exception $e) {
        return true;
    }
}

// The existing test certificate and key are disposable fixtures.
$certificatePath = dirname(__FILE__) . '/mycert.pem';
$certificate = file_get_contents($certificatePath);
$publicKey = openssl_pkey_get_details(openssl_pkey_get_public($certificate));
$privateKey = file_get_contents(dirname(__FILE__) . '/privkey.pem');
$key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);

foreach (array(
    'binary bytes' => "\x00\xffsample\x00\x80",
    'file URI bytes' => 'file://' . $certificatePath,
    'empty bytes' => '',
    'hyphens in text' => 'prefix-----text-----suffix',
    'bare opener' => '-----BEGIN PUBLIC KEY-----',
    'single opener' => 'literal -----BEGIN PUBLIC KEY----- opener',
    'unrelated pair' => '-----BEGIN APPLICATION NOTE----- text -----END APPLICATION NOTE-----',
    'unmatched labels' => '-----BEGIN PUBLIC KEY----- text -----END RSA PUBLIC KEY-----',
    'closer before opener' => '-----END PUBLIC KEY----- text -----BEGIN PUBLIC KEY-----',
    'lowercase delimiters' => '-----begin PUBLIC KEY----- text -----end PUBLIC KEY-----',
) as $label => $secret) {
    $key->loadKey($secret);
    $signature = $key->signData('sample');
    checkResult($label, $signature === \hash_hmac('sha1', 'sample', $secret, true)
        && $key->verifySignature('sample', $signature) === true
        && $key->verifySignature('different', $signature) === false);
}

$secretPath = tempnam(sys_get_temp_dir(), 'xmlsec-hmac-');
$secret = "\x00local fixture\xff";
file_put_contents($secretPath, $secret);
$key->loadKey($secretPath, true);
unlink($secretPath);
checkResult('secret file', $key->key === $secret);

$signer = new XMLSecurityDSig();
$signer->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
$signer->sign($key);
$reader = new XMLSecurityDSig();
$reader->locateSignature($signer->sigNode->ownerDocument);
$reader->canonicalizeSignedInfo();
$verificationKey = $reader->locateKey();
$verificationKey->key = $secret;
checkResult('XML HMAC verification', $reader->verify($verificationKey) === true);

$GLOBALS['materialHashCalls'] = 0;
foreach (array(
    'public PEM' => $publicKey['key'],
    'private PEM' => $privateKey,
    'certificate PEM' => $certificate,
    'legacy certificate PEM' => str_replace('CERTIFICATE-----', 'X509 CERTIFICATE-----', $certificate),
    'PEM-like text' => "-----BEGIN PUBLIC KEY-----\nYWJj\n-----END PUBLIC KEY-----",
    'PEM within binary bytes' => "\x00\xff" . $publicKey['key'] . "\x00",
    'literal pair in text' => 'Use -----BEGIN PUBLIC KEY----- and then -----END PUBLIC KEY----- as labels.',
) as $label => $material) {
    $loaded = rejectsLoad($key, $material);
    $key->key = $material;
    $signingRejected = rejectsSigning($key);
    $verificationRejected = $key->verifySignature('sample', 'invalid') === false;
    checkResult($label, $loaded && $signingRejected && $verificationRejected);
}

foreach (array('CERTIFICATE', 'TRUSTED CERTIFICATE', 'X509 CERTIFICATE', 'PUBLIC KEY', 'RSA PUBLIC KEY',
    'PRIVATE KEY', 'ENCRYPTED PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY', 'DSA PRIVATE KEY') as $label) {
    $material = '-----BEGIN ' . $label . "-----\x00---------\r\n-----END " . $label . '-----';
    checkResult($label . ' delimiters', rejectsLoad($key, $material));
}

checkResult('certificate file', rejectsLoad($key, $certificatePath, true));
checkResult('certificate load mode', rejectsLoad($key, $certificate, false, true));

$resource = fopen('php://memory', 'r+');
foreach (array(
    'OpenSSL key' => openssl_pkey_get_public($certificate),
    'resource' => $resource,
    'array' => array('sample'),
    'plain object' => new \stdClass(),
) as $label => $material) {
    $key->loadKey($material);
    $retained = $key->key === $material;
    $signingRejected = rejectsSigning($key);
    $key->key = $material;
    $verificationRejected = $key->verifySignature('sample', 'invalid') === false;
    checkResult($label, $retained && $signingRejected && $verificationRejected);
}
fclose($resource);

class HmacMaterialString
{
    public $value;
    public $conversions = 0;

    public function __toString()
    {
        $this->conversions++;
        return $this->value;
    }
}

$mutable = new HmacMaterialString();
$mutable->value = 'ordinary secret';
$key->loadKey($mutable);
checkResult('deferred object load', $key->key === $mutable && $mutable->conversions === 0);
$mutable->value = $publicKey['key'];
$signingRejected = rejectsSigning($key);
$key->key = $mutable;
$verificationRejected = $key->verifySignature('sample', 'invalid') === false;
checkResult('current object value checked at use', $signingRejected && $verificationRejected
    && $key->key === $mutable && $mutable->conversions === 2);
checkResult('rejected keys do not reach HMAC', $GLOBALS['materialHashCalls'] === 0);
?>
--EXPECT--
binary bytes: ok
file URI bytes: ok
empty bytes: ok
hyphens in text: ok
bare opener: ok
single opener: ok
unrelated pair: ok
unmatched labels: ok
closer before opener: ok
lowercase delimiters: ok
secret file: ok
XML HMAC verification: ok
public PEM: ok
private PEM: ok
certificate PEM: ok
legacy certificate PEM: ok
PEM-like text: ok
PEM within binary bytes: ok
literal pair in text: ok
CERTIFICATE delimiters: ok
TRUSTED CERTIFICATE delimiters: ok
X509 CERTIFICATE delimiters: ok
PUBLIC KEY delimiters: ok
RSA PUBLIC KEY delimiters: ok
PRIVATE KEY delimiters: ok
ENCRYPTED PRIVATE KEY delimiters: ok
RSA PRIVATE KEY delimiters: ok
EC PRIVATE KEY delimiters: ok
DSA PRIVATE KEY delimiters: ok
certificate file: ok
certificate load mode: ok
OpenSSL key: ok
resource: ok
array: ok
plain object: ok
deferred object load: ok
current object value checked at use: ok
rejected keys do not reach HMAC: ok
