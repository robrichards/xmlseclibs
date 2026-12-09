<?php
/**
 * Test key loading in a fresh PHP process under the expected capability.
 * Only a disposable public key is embedded; no private key is committed.
 * Usage: php tests/slh-dsa-capability.php available|old-runtime|restricted-provider
 */
declare(strict_types=1);

function requireCondition(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

if (PHP_SAPI !== 'cli' || !extension_loaded('openssl')) {
    echo "Requires PHP CLI with ext-openssl\n";
    exit(1);
}

$mode = $argv[1] ?? '';
requireCondition(in_array($mode, ['available', 'old-runtime', 'restricted-provider'], true), 'Invalid test mode');
ob_start();
phpinfo(INFO_MODULES);
$info = ob_get_clean();
requireCondition(preg_match('/^OpenSSL Library Version => OpenSSL (\d+\.\d+\.\d+).*$/m', $info, $match) === 1, 'Cannot identify linked OpenSSL');
printf("PHP %s; %s; mode: %s\n", PHP_VERSION, $match[0], $mode);
requireCondition(version_compare($match[1], '3.5.0', '>=') === ($mode !== 'old-runtime'), 'Unexpected linked OpenSSL version');

// SLH-DSA-SHA2-128s SubjectPublicKeyInfo, generated with OpenSSL 3.5.
// This fixture is only public data and is identical in all control runs.
$spki = 'MDAwCwYJYIZIAWUDBAMUAyEA2Ze/s2Px2q+1/KUHXv6a8f9QSYOVWYm2LCQxjWrG+No=';
$pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split($spki, 64, "\n") . "-----END PUBLIC KEY-----\n";
while (openssl_error_string() !== false) {}
$key = @openssl_pkey_get_public($pem);

if ($mode === 'available') {
    requireCondition($key instanceof OpenSSLAsymmetricKey, 'Known SLH-DSA key should load');
    $details = openssl_pkey_get_details($key);
    requireCondition(is_array($details) && isset($details['key']), 'Public key export failed');
    requireCondition(preg_replace('/\s+/', '', $details['key']) === preg_replace('/\s+/', '', $pem), 'Public key export differs');
} else {
    requireCondition($key === false, 'Unavailable SLH-DSA key unexpectedly loaded');
}
while (openssl_error_string() !== false) {}

// A pre-3.5 runtime still supports ordinary OpenSSL signing. In restricted
// mode, the configuration intentionally disables all algorithm fetches.
if ($mode === 'old-runtime') {
    $rsa = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
    requireCondition($rsa instanceof OpenSSLAsymmetricKey, 'RSA generation failed');
    $signature = '';
    requireCondition(openssl_sign('control', $signature, $rsa, OPENSSL_ALGO_SHA256), 'RSA control signing failed');
    $details = openssl_pkey_get_details($rsa);
    requireCondition(is_array($details) && isset($details['key']), 'RSA public key export failed');
    requireCondition(openssl_verify('control', $signature, $details['key'], OPENSSL_ALGO_SHA256) === 1, 'RSA control verification failed');
}
echo "PASS: expected capability observed\n";
