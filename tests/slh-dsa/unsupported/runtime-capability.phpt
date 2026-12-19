--TEST--
SLH-DSA handler rejects operations on unsupported runtimes and providers
--INI--
zend.exception_ignore_args=0
--FILE--
<?php
declare(strict_types=1);

use RobRichards\XMLSecLibs\Internal\SLHDSA;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use phpseclib3\Exception\NoKeyLoadedException;

require dirname(__DIR__, 3) . '/vendor/autoload.php';
require dirname(__DIR__) . '/assert-sanitized.php';

$mode = getenv('SLH_DSA_EXPECT');
if (!in_array($mode, ['php83', 'old-runtime', 'restricted-provider'], true)) {
    throw new RuntimeException('Set SLH_DSA_EXPECT to the expected unsupported runtime.');
}
if (($mode === 'php83' && PHP_VERSION_ID >= 80400) || ($mode === 'restricted-provider' && PHP_VERSION_ID < 80400)) {
    throw new RuntimeException('Unexpected PHP runtime.');
}

// The same public SHA2-128s fixture is exercised in slh-dsa-capability.php.
$der = base64_decode('MDAwCwYJYIZIAWUDBAMUAyEA2Ze/s2Px2q+1/KUHXv6a8f9QSYOVWYm2LCQxjWrG+No=', true);
$uri = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s';
$warnings = [];
$handler = static function (int $severity, string $message) use (&$warnings): bool {
    $warnings[] = $message;
    return true;
};
function rejects(string $type, string $message, #[\SensitiveParameter] callable $operation): Throwable
{
    try {
        $operation();
    } catch (Throwable $failure) {
        if (get_class($failure) === $type && $failure->getMessage() === $message && $failure->getPrevious() === null) {
            return $failure;
        }
        throw $failure;
    }
    throw new RuntimeException('Expected ' . $type);
}

set_error_handler($handler, E_WARNING);
try {
    $call = static fn () => SLHDSA::loadPublicKey($uri, $der);
    if (PHP_VERSION_ID < 80400) {
        $requirement = 'SLH-DSA requires PHP 8.4 or later.';
        rejects(RuntimeException::class, $requirement, $call);
        rejects(RuntimeException::class, $requirement, static fn () => SLHDSA::loadPublicKey('unknown', "\x30\x00"));
    } else {
        rejects(RuntimeException::class, 'Unable to load SLH-DSA public key with the current OpenSSL runtime.', $call);
        rejects(UnexpectedValueException::class, 'Expected canonical SLH-DSA SubjectPublicKeyInfo.',
            static fn () => SLHDSA::loadPublicKey($uri, "\x30\x00"));
        rejects(DomainException::class, 'SLH-DSA public key algorithm does not match the expected URI.',
            static fn () => SLHDSA::loadPublicKey(str_replace('sha2', 'shake', $uri), $der));
        rejects(RuntimeException::class, 'Unable to load SLH-DSA public key with the current OpenSSL runtime.', $call);
    }

    $public = new XMLSecurityKey($uri, ['type' => 'public']);
    $public->loadKey($der);
    rejects(Exception::class, PHP_VERSION_ID < 80400
        ? 'SLH-DSA requires PHP 8.4 or later'
        : 'Unable to load SLH-DSA public key with the current OpenSSL runtime',
        static fn () => $public->verifySignature([], []));
    if ($public->key !== $der) {
        throw new RuntimeException('Public material changed after failed use.');
    }

    $fixtures = getenv('SLH_DSA_FIXTURES');
    if ($fixtures === false) {
        throw new RuntimeException('Set SLH_DSA_FIXTURES to the private control directory.');
    }
    $expected = PHP_VERSION_ID < 80400 ? $requirement
        : 'Unable to load SLH-DSA private key: check the key, passphrase and OpenSSL runtime.';
    foreach (['private.pem', 'private.der', 'encrypted.pem', 'encrypted.der'] as $file) {
        $material = file_get_contents($fixtures . '/' . $file);
        if ($material === false || $material === '') {
            throw new RuntimeException('Missing private-key control.');
        }
        $passphrase = str_starts_with($file, 'encrypted') ? 'xmlseclibs-capability-fixture' : '';
        $failure = rejects(RuntimeException::class, $expected, static fn () => SLHDSA::loadPrivateKey($uri, $material, $passphrase));
        assertSlhDsaSanitized($failure, [$material, $passphrase], 'loadPrivateKey', [1, 2]);
        $key = new XMLSecurityKey($uri, ['type' => 'private']);
        $key->loadKey($material);
        $key->passphrase = $passphrase;
        rejects(PHP_VERSION_ID < 80400 ? Exception::class : NoKeyLoadedException::class,
            PHP_VERSION_ID < 80400 ? 'SLH-DSA requires PHP 8.4 or later'
                : 'Unable to load SLH-DSA private key: check the key, passphrase and OpenSSL runtime',
            static fn () => $key->signData([]));
        if ($key->key !== $material || $key->passphrase !== $passphrase) {
            throw new RuntimeException('Private material changed after failed use.');
        }
        $currentHandler = set_error_handler($handler, E_WARNING);
        restore_error_handler();
        if ($currentHandler !== $handler) {
            throw new RuntimeException('Caller warning handler was changed.');
        }
    }

    if ($mode === 'old-runtime') {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $details = $key instanceof OpenSSLAsymmetricKey ? openssl_pkey_get_details($key) : false;
        $signature = '';
        if ($details === false || openssl_sign('RSA control', $signature, $key, OPENSSL_ALGO_SHA256) !== true
            || openssl_verify('RSA control', $signature, $details['key'], OPENSSL_ALGO_SHA256) !== 1) {
            throw new RuntimeException('RSA control failed after SLH-DSA operations.');
        }
    }
    $currentHandler = set_error_handler($handler, E_WARNING);
    restore_error_handler();
    if ($currentHandler !== $handler || $warnings !== []) {
        throw new RuntimeException('Unexpected warning or changed caller warning handler.');
    }
} finally {
    restore_error_handler();
}
echo "Expected capability failure confirmed\n";
?>
--EXPECT--
Expected capability failure confirmed
