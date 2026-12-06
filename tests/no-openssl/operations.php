<?php
/*
 * Child process for no-openssl-engine-fallback.phpt and
 * no-openssl-interop-openssl-side.phpt.
 *
 *   php [-d disable_functions=...] operations.php <legacy: 0|1> [output dir]
 *
 * Runs ECDSA signing and verification and RSA key transport while OpenSSL
 * is unavailable (functions disabled, or ext-openssl not installed) and
 * prints one line per check. With an output directory, it also writes the
 * documents it signed and encrypted there.
 */
require dirname(__DIR__, 2) . '/xmlseclibs.php';

use phpseclib3\Crypt\Common\SymmetricKey;
use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\RSA;
use phpseclib3\Math\BigInteger;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$legacy = ($argv[1] ?? '0') === '1';
$outDir = $argv[2] ?? null;
$tests = dirname(__DIR__);
$fixtures = __DIR__;

/* With ext-openssl loaded and only its functions disabled, phpseclib's
 * BigInteger and symmetric ciphers still select OpenSSL, because they check
 * extension_loaded('openssl'). Point them at their PHP code so that this
 * script covers the RSA and EC engine selection only. Without ext-openssl
 * none of this applies. */
if (extension_loaded('openssl') && ! function_exists('openssl_get_cipher_methods')) {
    if (! extension_loaded('gmp')) {
        BigInteger::setEngine(PHP_INT_SIZE === 8 ? 'PHP64' : 'PHP32');
    }
    (new ReflectionProperty(SymmetricKey::class, 'openssl_cipher_methods'))->setValue(null, []);
}

$available = array_filter(['openssl_sign', 'openssl_verify', 'openssl_get_md_methods', 'openssl_public_encrypt', 'openssl_private_decrypt'], 'function_exists');
echo 'OpenSSL functions: ' . ($available ? 'available (' . implode(', ', $available) . ')' : 'unavailable') . "\n";
echo 'mode: ' . ($legacy ? 'legacy' : 'default') . "\n";

function engines(): string
{
    return 'EC=' . var_export(EC::getForcedEngine(), true) . ' RSA=' . var_export(RSA::getForcedEngine(), true);
}

function describe(Throwable $e): string
{
    return get_class($e) . ': ' . $e->getMessage();
}

function newDSig(bool $legacy): XMLSecurityDSig
{
    $dsig = new XMLSecurityDSig();
    if ($legacy) {
        $dsig->enableLegacyMode();
    }
    return $dsig;
}

function newEnc(bool $legacy): XMLSecEnc
{
    $enc = new XMLSecEnc();
    if ($legacy) {
        $enc->enableLegacyMode();
    } else {
        $enc->allowRSA15KeyTransport = true;
        $enc->allowedKeyAlgorithms[] = XMLSecurityKey::RSA_1_5;
    }
    return $enc;
}

function ecKey(string $alg, string $curve, string $type): XMLSecurityKey
{
    $key = new XMLSecurityKey($alg, ['type' => $type]);
    if ($type === 'private') {
        $key->loadKey(dirname(__DIR__) . "/ec-$curve-key.pem", true);
    } else {
        $key->loadKey(dirname(__DIR__) . "/ec-$curve-cert.pem", true, true);
    }
    return $key;
}

function signDocument(string $alg, string $curve, bool $legacy): DOMDocument
{
    $doc = new DOMDocument();
    $doc->loadXML('<Root xmlns="urn:test"><Item>signed without OpenSSL</Item></Root>');
    $dsig = newDSig($legacy);
    $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $dsig->addReference($doc, XMLSecurityDSig::SHA256, [XMLSecurityDSig::ENVELOPED], ['force_uri' => true]);
    $dsig->sign(ecKey($alg, $curve, 'private'));
    $dsig->appendSignature($doc->documentElement);
    return $doc;
}

function verifyDocument(DOMDocument $doc, string $alg, string $curve, bool $legacy): string
{
    $dsig = newDSig($legacy);
    try {
        return count($dsig->verifyDocument(ecKey($alg, $curve, 'public'), $doc)) > 0 ? 'verified' : 'not verified';
    } catch (Exception $e) {
        return 'not verified (' . $e->getMessage() . ')';
    }
}

function encryptDocument(string $alg, bool $legacy): DOMDocument
{
    $doc = new DOMDocument();
    $doc->loadXML('<Root xmlns="urn:test"><Secret>encrypted without OpenSSL</Secret></Root>');
    $session = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
    $session->generateSessionKey();
    $rsa = new XMLSecurityKey($alg, ['type' => 'public']);
    $rsa->loadKey(dirname(__DIR__) . '/mycert.pem', true, true);
    $enc = newEnc($legacy);
    $enc->setNode($doc->documentElement->firstChild);
    $enc->type = XMLSecEnc::Element;
    $enc->encryptKey($rsa, $session);
    $enc->encryptNode($session);
    return $doc;
}

function decryptDocument(DOMDocument $doc, bool $legacy): string
{
    $enc = newEnc($legacy);
    $encData = $enc->locateEncryptedData($doc);
    $enc->setNode($encData);
    $enc->type = $encData->getAttribute('Type');
    $key = $enc->locateKey();
    $info = $enc->locateKeyInfo($key);
    $info->loadKey(dirname(__DIR__) . '/privkey.pem', true);
    try {
        $key->loadKey($info->encryptedCtx->decryptKey($info));
        $enc->decryptNode($key, true);
    } catch (Exception $e) {
        return describe($e);
    }
    return $doc->getElementsByTagNameNS('urn:test', 'Secret')->item(0)->textContent;
}

$ecdsa = [
    ['p256', XMLSecurityKey::ECDSA_SHA256],
    ['p256', XMLSecurityKey::ECDSA_SHA384],
    ['p256', XMLSecurityKey::ECDSA_SHA512],
    ['p384', XMLSecurityKey::ECDSA_SHA384],
    ['p521', XMLSecurityKey::ECDSA_SHA512],
];
$transport = [
    'rsa-oaep-mgf1p' => XMLSecurityKey::RSA_OAEP_MGF1P,
    'rsa-oaep' => XMLSecurityKey::RSA_OAEP,
    'rsa-1_5' => XMLSecurityKey::RSA_1_5,
];
$message = 'payload';

/* 1. ECDSA: sign and verify keys and documents, reject altered input. */
foreach ($ecdsa as [$curve, $alg]) {
    $label = "ecdsa $curve " . substr($alg, -6);
    $signature = ecKey($alg, $curve, 'private')->signData($message);
    $public = ecKey($alg, $curve, 'public');
    $altered = $signature;
    $altered[0] = chr(ord($altered[0]) ^ 1);
    echo "$label: signData " . strlen($signature) . ' bytes, verifySignature ' . $public->verifySignature($message, $signature)
        . ', altered signature ' . $public->verifySignature($message, $altered)
        . ', altered data ' . $public->verifySignature($message . 'x', $signature) . "\n";

    $doc = signDocument($alg, $curve, $legacy);
    $result = verifyDocument($doc, $alg, $curve, $legacy);
    $doc->getElementsByTagNameNS('urn:test', 'Item')->item(0)->textContent = 'changed';
    echo "$label: document $result, changed document " . verifyDocument($doc, $alg, $curve, $legacy) . "\n";
    if ($outDir !== null) {
        $doc = signDocument($alg, $curve, $legacy);
        file_put_contents("$outDir/ecdsa-$curve-" . substr($alg, -6) . '.xml', $doc->saveXML());
    }
}

/* 2. RSA key transport: encrypt and decrypt, reject altered ciphertext. */
foreach ($transport as $name => $alg) {
    $public = new XMLSecurityKey($alg, ['type' => 'public']);
    $public->loadKey("$tests/mycert.pem", true, true);
    $private = new XMLSecurityKey($alg, ['type' => 'private']);
    $private->loadKey("$tests/privkey.pem", true);
    $sessionKey = random_bytes(32);
    $ciphertext = $public->encryptData($sessionKey);
    $altered = $ciphertext;
    $altered[10] = chr(ord($altered[10]) ^ 1);
    try {
        $result = $private->decryptData($altered);
        $alteredResult = ($result === $sessionKey ? 'same key' : 'different ' . strlen($result) . '-byte key');
    } catch (Exception $e) {
        $alteredResult = describe($e);
    }
    echo "$name: encryptData " . strlen($ciphertext) . ' bytes, decryptData ' . ($private->decryptData($ciphertext) === $sessionKey ? 'same key' : 'DIFFERENT')
        . ", altered ciphertext: $alteredResult\n";

    $doc = encryptDocument($alg, $legacy);
    echo "$name: document " . decryptDocument($doc, $legacy) . "\n";
    if ($outDir !== null) {
        file_put_contents("$outDir/$name.xml", encryptDocument($alg, $legacy)->saveXML());
    }
}

/* 3. Signatures and ciphertext produced with OpenSSL. */
foreach ($ecdsa as [$curve, $alg]) {
    $file = "$fixtures/openssl-ecdsa-$curve-" . substr($alg, -6) . '.xml';
    if (is_file($file)) {
        $doc = new DOMDocument();
        $doc->load($file);
        echo 'OpenSSL ' . basename($file) . ': ' . verifyDocument($doc, $alg, $curve, $legacy) . "\n";
    }
}
foreach ($transport as $name => $alg) {
    $doc = new DOMDocument();
    $doc->load("$fixtures/openssl-$name.xml");
    echo "OpenSSL openssl-$name.xml: " . decryptDocument($doc, $legacy) . "\n";
}

/* 4. Engine selection is automatic again after each operation. */
echo 'after operations: ' . engines() . "\n";

$public = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, ['type' => 'public']);
$public->loadKey("$tests/mycert.pem", true, true);
try {
    $public->encryptData(str_repeat('x', 512));
} catch (Exception $e) {
    echo 'too long for the key: ' . describe($e) . ', ' . engines() . "\n";
}

$run = new ReflectionMethod(XMLSecurityKey::class, 'runWithEngineFallback');
foreach ([EC::class, RSA::class] as $class) {
    $short = substr($class, strrpos($class, '\\') + 1);
    try {
        $run->invoke(null, $class, false, static function () use ($class) {
            throw new RuntimeException('engine inside: ' . var_export($class::getForcedEngine(), true));
        });
    } catch (RuntimeException $e) {
        echo "$short operation that throws: " . $e->getMessage() . ', after: ' . engines() . "\n";
    }
    $inner = $run->invoke(null, $class, false, static function () use ($run, $class) {
        return $run->invoke(null, $class, false, static function () use ($class) {
            return var_export($class::getForcedEngine(), true);
        });
    });
    echo "$short nested call: engine inside $inner, after: " . engines() . "\n";
}

/* 5. An engine configured by the application is used as configured. */
$p256 = ecKey(XMLSecurityKey::ECDSA_SHA256, 'p256', 'private');
$p256Public = ecKey(XMLSecurityKey::ECDSA_SHA256, 'p256', 'public');
$signature = $p256->signData($message);
foreach (['OpenSSL', 'PHP'] as $engine) {
    EC::forceEngine($engine);
    try {
        echo "EC forced $engine: signData " . strlen($p256->signData($message)) . ' bytes';
    } catch (Exception $e) {
        echo "EC forced $engine: signData " . describe($e);
    }
    try {
        echo ', verifySignature ' . $p256Public->verifySignature($message, $signature);
    } catch (Exception $e) {
        echo ', verifySignature ' . describe($e);
    }
    echo ', after: ' . engines() . "\n";
    EC::forceEngine(null);
}
$private = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, ['type' => 'private']);
$private->loadKey("$tests/privkey.pem", true);
$ciphertext = $public->encryptData('0123456789abcdef');
foreach (['OpenSSL', 'PHP'] as $engine) {
    RSA::forceEngine($engine);
    try {
        echo "RSA forced $engine: encryptData " . strlen($public->encryptData('0123456789abcdef')) . ' bytes';
    } catch (Exception $e) {
        echo "RSA forced $engine: encryptData " . describe($e);
    }
    try {
        echo ', decryptData ' . ($private->decryptData($ciphertext) === '0123456789abcdef' ? 'same' : 'DIFFERENT');
    } catch (Exception $e) {
        echo ', decryptData ' . describe($e);
    }
    echo ', after: ' . engines() . "\n";
    RSA::forceEngine(null);
}
echo 'done: ' . engines() . "\n";
