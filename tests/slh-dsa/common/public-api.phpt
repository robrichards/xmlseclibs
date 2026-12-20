--TEST--
Provisional SLH-DSA public API, loading transactions, and XML algorithm policies
--INI--
zend.exception_ignore_args=0
--FILE--
<?php
declare(strict_types=1);

use RobRichards\XMLSecLibs\Internal\SLHDSAAlgorithms;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecEnc;

require dirname(__DIR__, 3) . '/xmlseclibs.php';

function same($expected, $actual): void {
    if ($expected !== $actual) {
        throw new RuntimeException('Unexpected result');
    }
}
function rejects(string $class, string $message, #[\SensitiveParameter] callable $call): Throwable {
    try {
        $call();
    } catch (Throwable $e) {
        same($class, get_class($e));
        same($message, $e->getMessage());
        same(0, $e->getCode());
        same(null, $e->getPrevious());
        return $e;
    }
    throw new RuntimeException('Expected ' . $class);
}

$uris = [];
foreach (['SHA2', 'SHAKE'] as $family) {
    foreach (['128S', '128F', '192S', '192F', '256S', '256F'] as $variant) {
        $uri = constant(XMLSecurityKey::class . "::SLH_DSA_{$family}_{$variant}");
        same('http://www.w3.org/2026/08/xmldsig-more#slh-dsa-' . strtolower("$family-$variant"), $uri);
        same("SLH-DSA-$family-" . strtolower($variant), SLHDSAAlgorithms::lookup($uri)['opensslName']);
        $uris[] = $uri;
    }
}
same(12, count(array_unique($uris)));
foreach ($uris as $uri) {
    foreach ([null, [], ['type' => 'PRIVATE'], ['type' => true]] as $params) {
        rejects(Exception::class, 'Certificate "type" (private/public) must be passed via parameters',
            fn () => new XMLSecurityKey($uri, $params));
    }
    rejects(Exception::class, 'Invalid Key Type', fn () => new XMLSecurityKey($uri . ' ', ['type' => 'private']));
    $signer = new XMLSecurityKey($uri, ['type' => 'private']);
    $verifier = new XMLSecurityKey($uri, ['type' => 'public']);
    same($uri, $signer->getAlgorithm());
    rejects(Exception::class, 'Key is not loaded', fn () => $signer->signData([]));
    rejects(Exception::class, 'Cannot verify signature: no key has been loaded', fn () => $verifier->verifySignature([], []));
    foreach ([$signer, $verifier] as $key) {
        rejects(Exception::class, 'Unsupported key type for encryption', fn () => $key->encryptData('data'));
        rejects(Exception::class, 'Unsupported key type for decryption', fn () => $key->decryptData('data'));
        $key->loadKey('arbitrary bytes');
        same('arbitrary bytes', $key->key);
        $key->passphrase = new stdClass();
        $key->type = XMLSecurityKey::AES128_GCM;
        rejects(Exception::class, 'SLH-DSA key type does not match the configured algorithm', fn () => $key->signData([]));
        same(0, $key->verifySignature([], []));
        rejects(Exception::class, 'Unsupported key type for encryption', fn () => $key->encryptData('data'));
        rejects(Exception::class, 'Unsupported key type for decryption', fn () => $key->decryptData('data'));
        unset($key->type);
        same(0, $key->verifySignature([], []));
        $key->type = $uri;
    }
    rejects(Exception::class, 'Expected an SLH-DSA private key', fn () => $verifier->signData([]));
    rejects(Exception::class, 'Cannot verify signature: the key is not an SLH-DSA public key', fn () => $signer->verifySignature([], []));
    foreach ([false, null, new class { public function __toString(): string { throw new LogicException('not invoked'); } }] as $material) {
        $signer->key = $material;
        rejects(Exception::class, 'Key is not loaded', fn () => $signer->signData(''));
        rejects(TypeError::class, 'SLH-DSA key material or file path must be a string', fn () => $signer->loadKey($material, true, true));
        same($material, $signer->key);
    }
    $signer->loadKey('');
    same('', $signer->key);

    foreach ([false, true] as $legacy) {
        $doc = new DOMDocument();
        $doc->loadXML('<root/>');
        $dsig = new XMLSecurityDSig();
        if ($legacy) {
            $dsig->enableLegacyMode();
        }
        $before = $doc->saveXML();
        rejects(Exception::class, 'SLH-DSA XML signatures are not yet supported', fn () => $dsig->sign($signer, $doc->documentElement));
        same($before, $doc->saveXML());
        rejects(Exception::class, 'Cannot locate Signature Node', fn () => $dsig->verifyDocument($verifier, $doc));
        $doc->loadXML('<Signature xmlns="' . XMLSecurityDSig::XMLDSIGNS . '"><SignedInfo><SignatureMethod Algorithm="' . $uri . '"/></SignedInfo></Signature>');
        $dsig->locateSignature($doc);
        same(null, $dsig->locateKey());
        rejects(Exception::class, "SignatureMethod algorithm is not allowed: '$uri'", fn () => $dsig->verify($verifier));
        $dsig->allowedSignatureAlgorithms[] = $uri;
        rejects(Exception::class, 'SLH-DSA XML signatures are not yet supported', fn () => $dsig->verify($verifier));
        same(null, $dsig->getValidatedNodes());
        rejects(Exception::class, 'SLH-DSA XML signatures are not yet supported', fn () => $dsig->verifyDocument($verifier, $doc));
        same(null, $dsig->getValidatedNodes());
        $beforeLegacy = new XMLSecurityDSig();
        $beforeLegacy->allowedSignatureAlgorithms[] = $uri;
        $beforeLegacy->enableLegacyMode();
        $beforeLegacy->locateSignature($doc);
        rejects(Exception::class, 'SLH-DSA XML signatures are not yet supported', fn () => $beforeLegacy->verify($verifier));

        $enc = new XMLSecEnc();
        if ($legacy) {
            $enc->enableLegacyMode();
        }
        $doc->loadXML('<EncryptedKey xmlns="' . XMLSecEnc::XMLENCNS . '"><EncryptionMethod Algorithm="' . $uri . '"/></EncryptedKey>');
        $enc->allowedKeyAlgorithms[] = $uri;
        $enc->setNode($doc->documentElement);
        rejects(Exception::class, "EncryptedKey algorithm is not a supported key transport algorithm: '$uri'", fn () => $enc->locateKey());
        rejects(Exception::class, "EncryptedKey algorithm is not a supported key transport algorithm: '$uri'",
            fn () => XMLSecurityKey::fromEncryptedKeyElement($doc->documentElement, 0, false, [$uri]));
        $doc->loadXML('<EncryptedData xmlns="' . XMLSecEnc::XMLENCNS . '"><EncryptionMethod Algorithm="' . $uri . '"/></EncryptedData>');
        $enc->setNode($doc->documentElement);
        $enc->allowedKeyAlgorithms = XMLSecEnc::DEFAULT_KEY_ALGORITHMS;
        $enc->allowedDataAlgorithms[] = $uri;
        rejects(Exception::class, "Key transport algorithm is not allowed: '$uri'", fn () => $enc->locateKey());
        $enc->allowedKeyAlgorithms[] = $uri;
        $discovered = $enc->locateKey();
        same($uri, $discovered->getAlgorithm());
        rejects(Exception::class, 'Unsupported key type for decryption', fn () => $discovered->decryptData('data'));

        $transportError = "EncryptedKey algorithm is not a supported key transport algorithm: '$uri'";
        $encryptedKey = static fn (string $algorithm, string $id = '', string $keyInfo = '') =>
            '<xenc:EncryptedKey' . $id . '><xenc:EncryptionMethod Algorithm="' . $algorithm . '"/>'
            . ($keyInfo === '' ? '' : '<ds:KeyInfo>' . $keyInfo . '</ds:KeyInfo>')
            . '<xenc:CipherData><xenc:CipherValue>QUJD</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>';
        $encryptedData = static fn (string $keyInfo, string $after = '') =>
            '<Root xmlns:xenc="' . XMLSecEnc::XMLENCNS . '" xmlns:ds="' . XMLSecurityDSig::XMLDSIGNS . '">'
            . '<xenc:EncryptedData Type="' . XMLSecEnc::Element . '">'
            . '<xenc:EncryptionMethod Algorithm="' . XMLSecurityKey::AES256_GCM . '"/>'
            . '<ds:KeyInfo>' . $keyInfo . '</ds:KeyInfo>'
            . '<xenc:CipherData><xenc:CipherValue>QUJD</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>'
            . $after . '</Root>';
        foreach ([
            $encryptedData($encryptedKey($uri)),
            $encryptedData('<ds:RetrievalMethod URI="#ek1" Type="' . XMLSecEnc::XMLENCNS . 'EncryptedKey"/>',
                $encryptedKey($uri, ' Id="ek1"')),
            $encryptedData($encryptedKey(XMLSecurityKey::RSA_OAEP_MGF1P, '', $encryptedKey($uri))),
        ] as $xml) {
            $doc->loadXML($xml);
            $enc->setNode($enc->locateEncryptedData($doc));
            rejects(Exception::class, $transportError, fn () => $enc->locateKeyInfo($enc->locateKey()));
        }
        $doc->loadXML('<root/>');
        $enc->setNode($doc->documentElement);
        $enc->type = XMLSecEnc::Element;
        rejects(Exception::class, "Key algorithm is not supported for encryption: '$uri'", fn () => $enc->encryptNode($signer));
    }
}

$key = new XMLSecurityKey($uris[0], ['type' => 'private']);
$key->loadKey('original material');
$key->passphrase = 'original passphrase';
$cert = new ReflectionProperty(XMLSecurityKey::class, 'x509Certificate');
$thumb = new ReflectionProperty(XMLSecurityKey::class, 'X509Thumbprint');
$cert->setValue($key, 'certificate metadata');
$thumb->setValue($key, 'thumbprint metadata');
$state = fn () => [$key->key, $key->passphrase, $key->getX509Certificate(), $key->getX509Thumbprint()];
$original = $state();
$warnings = [];
$handler = function ($severity, $message) use (&$warnings) { $warnings[] = $message; return true; };
set_error_handler($handler, E_WARNING);
try {
    $mask = error_reporting();
    rejects(Exception::class, 'X.509 certificates are not yet supported for SLH-DSA keys',
        fn () => $key->loadKey("invalid\0path", true, true));
    same($original, $state());
    foreach (['', "invalid\0path", __DIR__ . '/disposable-nonexistent-key-path'] as $path) {
        $e = rejects(Exception::class, 'Unable to read key from file', fn () => $key->loadKey($path, true));
        same($original, $state());
        if ($path !== '' && str_contains($e->getTraceAsString(), $path)) {
            throw new RuntimeException('Unexpected path in trace');
        }
        foreach ($e->getTrace() as $frame) {
            foreach ($frame['args'] ?? [] as $argument) {
                if (is_string($argument) && $path !== '' && str_contains($argument, $path)) {
                    throw new RuntimeException('Unexpected path in trace argument');
                }
            }
            if (($frame['class'] ?? null) === XMLSecurityKey::class
                && in_array($frame['function'], ['loadKey', 'readSLHDSAKeyFile'], true)) {
                same(true, ($frame['args'][0] ?? null) instanceof SensitiveParameterValue);
            }
        }
        same($handler, set_error_handler($handler, E_WARNING));
        restore_error_handler();
        same($mask, error_reporting());
    }
    $key->loadKey(__FILE__, true);
    same(file_get_contents(__FILE__), $key->key);
    same('original passphrase', $key->passphrase);
    same(null, $key->getX509Certificate());
    same(null, $key->getX509Thumbprint());
    same($handler, set_error_handler($handler, E_WARNING));
    restore_error_handler();
    same($mask, error_reporting());
    same([], $warnings);
} finally {
    restore_error_handler();
}
echo "Public constants, policies and transactional loads passed\n";
?>
--EXPECT--
Public constants, policies and transactional loads passed
