<?php
/**
 * Runtime feasibility probe, not a production implementation.
 * Run: php tests/slh-dsa-runtime.php
 * Requires ext-openssl linked to OpenSSL 3.5+ and an OpenSSL 3.5+ CLI.
 * PHP 8.4+ must sign and verify all 12 variants. PHP 8.3 must load the
 * keys but reject pure signing and verification (algorithm 0).
 * OPENSSL_BIN overrides the CLI executable.
 * Generates disposable keys in a private temporary directory.
 */
declare(strict_types=1);

use RobRichards\XMLSecLibs\Internal\SLHDSAAlgorithms;

require_once __DIR__ . '/../src/Internal/SLHDSAAlgorithms.php';

function check(bool $ok, string $step): void
{
    if (!$ok) {
        throw new RuntimeException($step);
    }
}

function cli(array $args, string $dir): string
{
    $command = array_merge([getenv('OPENSSL_BIN') ?: 'openssl'], $args);
    $process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, $dir);
    check(is_resource($process), 'Cannot launch OpenSSL CLI');
    fclose($pipes[0]);
    $output = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    check(proc_close($process) === 0, 'OpenSSL CLI failed: ' . $args[0] . ': ' . $output);
    return $output;
}

function pem(string $label, string $der): string
{
    return "-----BEGIN $label-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END $label-----\n";
}

function der(string $label, string $pem): string
{
    $body = str_replace(["-----BEGIN $label-----", "-----END $label-----", "\r", "\n"], '', $pem);
    $bytes = base64_decode($body, true);
    check($bytes !== false && $bytes !== '', 'Invalid PEM export: ' . $label);
    return $bytes;
}

function publicDer(OpenSSLAsymmetricKey $key): string
{
    $details = openssl_pkey_get_details($key);
    check(is_array($details) && isset($details['key']), 'Public-key export failed');
    return der('PUBLIC KEY', $details['key']);
}

/**
 * PHP 8.3 rejects algorithm 0 before attempting a cryptographic operation.
 * Check the specific warning and error result, not just a failed signature.
 */
function expectUnsupportedDigest(callable $operation, string $step): void
{
    $warnings = [];
    set_error_handler(static function (int $severity, string $message) use (&$warnings): bool {
        $warnings[] = [$severity, $message];
        return true;
    }, E_WARNING);
    try {
        $result = $operation();
    } finally {
        restore_error_handler();
    }
    check($result === false || $result === -1, $step . ': expected an API error');
    check(count($warnings) === 1 && $warnings[0][0] === E_WARNING
        && str_contains($warnings[0][1], 'Unknown digest algorithm'), $step . ': expected Unknown digest algorithm warning');
    while (openssl_error_string() !== false) {}
}

function drainOpenSSLErrors(): int
{
    $count = 0;
    while (openssl_error_string() !== false) {
        ++$count;
    }
    return $count;
}

function reportVerificationResults(string $data, string $signature, OpenSSLAsymmetricKey $public): void
{
    $modified = $signature;
    $modified[0] = chr(ord($modified[0]) ^ 1);
    foreach ([
        ['valid', $data, $signature, 0, false, [1]],
        ['different message', $data . '!', $signature, 0, false, [0]],
        ['different signature', $data, $modified, 0, false, [0]],
        ['different message with a seeded queue', $data . '!', $signature, 0, true, [0]],
        ['initialization control with incompatible digest', $data, $signature, OPENSSL_ALGO_SHA256, false, [0, -1]],
        ['valid after initialization control', $data, $signature, 0, false, [1]],
    ] as [$case, $message, $bytes, $digest, $seed, $expected]) {
        drainOpenSSLErrors();
        if ($seed) {
            check(@openssl_pkey_get_public('not a key') === false, 'Could not seed OpenSSL errors');
        }
        $stale = drainOpenSSLErrors();
        $result = openssl_verify($message, $bytes, $public, $digest);
        $fresh = drainOpenSSLErrors();
        check(!$seed || $stale > 0, 'Expected a populated OpenSSL error queue');
        check(in_array($result, $expected, true), 'Unexpected native verification result for ' . $case);
        printf("Native SHA2-128s, %s: %s %d, stale errors %d, fresh errors %d\n",
            $case, get_debug_type($result), $result, $stale, $fresh);
    }
}

function exercise(string $name, int $oid, int $keyBytes, int $sigBytes, string $dir): void
{
    $pass = 'xmlseclibs-disposable-test-only';
    $data = "<SignedInfo>runtime probe</SignedInfo>\x00\xff";
    file_put_contents($dir . '/message', $data);
    cli(['genpkey', '-algorithm', $name, '-out', 'private.pem'], $dir);
    cli(['pkey', '-in', 'private.pem', '-pubout', '-out', 'public.pem'], $dir);
    cli(['pkey', '-in', 'private.pem', '-pubout', '-outform', 'DER', '-out', 'public.der'], $dir);
    cli(['pkcs8', '-topk8', '-nocrypt', '-in', 'private.pem', '-outform', 'DER', '-out', 'private.der'], $dir);
    cli(['pkcs8', '-topk8', '-in', 'private.pem', '-v2', 'aes-256-cbc', '-passout', 'pass:' . $pass, '-out', 'encrypted.pem'], $dir);
    cli(['req', '-new', '-x509', '-key', 'private.pem', '-subj', '/CN=SLH-DSA runtime probe', '-days', '1', '-out', 'cert.pem'], $dir);
    cli(['x509', '-in', 'cert.pem', '-outform', 'DER', '-out', 'cert.der'], $dir);

    $private = openssl_pkey_get_private(file_get_contents($dir . '/private.pem'));
    $public = openssl_pkey_get_public(file_get_contents($dir . '/public.pem'));
    check($private !== false && $public !== false, 'PEM key loading');
    $spki = file_get_contents($dir . '/public.der');
    // Fixed-format fixture assertion, not a general ASN.1 parser: OID,
    // absent parameters, BIT STRING with zero unused bits and exact length.
    $prefix = "\x30" . chr(16 + $keyBytes) . hex2bin('300b06096086480165030403') . chr($oid)
        . "\x03" . chr(1 + $keyBytes) . "\x00";
    check(strlen($spki) === strlen($prefix) + $keyBytes && str_starts_with($spki, $prefix), 'SPKI OID/parameters/key length');
    $expectedUri = 'http://www.w3.org/2026/08/xmldsig-more#' . strtolower($name);
    SLHDSAAlgorithms::assertMatches($spki, $expectedUri);
    foreach ([$private, $public] as $key) {
        $export = publicDer($key);
        check($export === $spki, 'Exact SPKI export from both keys');
        SLHDSAAlgorithms::assertMatches($export, $expectedUri);
    }
    printf("PASS %s: CLI SPKI and both PHP public exports identified\n", $name);

    $privateDer = openssl_pkey_get_private(pem('PRIVATE KEY', file_get_contents($dir . '/private.der')));
    $publicDer = openssl_pkey_get_public(pem('PUBLIC KEY', $spki));
    $encrypted = openssl_pkey_get_private(file_get_contents($dir . '/encrypted.pem'), $pass);
    check($privateDer !== false && $publicDer !== false && $encrypted !== false, 'DER normalization/encrypted PKCS#8 loading');
    foreach ([$privateDer, $publicDer, $encrypted] as $key) {
        check(publicDer($key) === $spki, 'Normalized or encrypted key export');
    }
    check(@openssl_pkey_get_private(file_get_contents($dir . '/encrypted.pem'), 'wrong') === false, 'Wrong passphrase must fail');
    while (openssl_error_string() !== false) {}

    $certDer = file_get_contents($dir . '/cert.der');
    foreach ([file_get_contents($dir . '/cert.pem'), pem('CERTIFICATE', $certDer)] as $certPem) {
        $cert = openssl_x509_read($certPem);
        check($cert !== false, 'X.509 loading');
        $certPublic = openssl_pkey_get_public($cert);
        check($certPublic !== false && publicDer($certPublic) === $spki, 'X.509 public key extraction');
        $export = '';
        check(openssl_x509_export($cert, $export) && der('CERTIFICATE', $export) === $certDer, 'X.509 DER preservation');
    }

    // Key loading alone is not proof that PHP exposes the pure signing API.
    // PHP 8.3 uses the older digest-based API and rejects algorithm 0.
    // Generate and independently verify a valid CLI signature so that the
    // negative PHP verification test cannot pass merely because it is invalid.
    if (PHP_VERSION_ID < 80400) {
        cli(['pkeyutl', '-sign', '-inkey', 'private.pem', '-rawin', '-in', 'message', '-out', 'cli.sig'], $dir);
        $cliSig = file_get_contents($dir . '/cli.sig');
        check(strlen($cliSig) === $sigBytes, 'CLI signature size');
        cli(['pkeyutl', '-verify', '-pubin', '-inkey', 'public.pem', '-rawin', '-in', 'message', '-sigfile', 'cli.sig'], $dir);
        foreach ([$private, $privateDer, $encrypted] as $key) {
            expectUnsupportedDigest(static function () use ($data, $key) {
                $signature = '';
                return openssl_sign($data, $signature, $key, 0);
            }, 'PHP 8.3 pure signing');
        }
        foreach ([$public, $publicDer, $certPublic] as $key) {
            expectUnsupportedDigest(static fn () => openssl_verify($data, $cliSig, $key, 0), 'PHP 8.3 pure verification');
        }
        printf("PASS %s: key loading/export and CLI signing work; PHP 8.3 rejects pure signing/verification as expected\n", $name);
        return;
    }

    $signature = '';
    check(openssl_sign($data, $signature, $private, 0), 'PHP pure signing (algorithm 0)');
    check(strlen($signature) === $sigBytes, 'Exact signature size');
    if ($name === 'SLH-DSA-SHA2-128s') {
        reportVerificationResults($data, $signature, $public);
    }
    foreach ([$public, $publicDer, $certPublic] as $key) {
        check(openssl_verify($data, $signature, $key, 0) === 1, 'PHP verification');
    }
    check(openssl_verify($data . '!', $signature, $public, 0) === 0, 'Modified message must fail');
    $changed = $signature;
    $changed[0] = chr(ord($changed[0]) ^ 1);
    check(openssl_verify($data, $changed, $public, 0) === 0, 'Modified signature must fail');
    file_put_contents($dir . '/php.sig', $signature);
    cli(['pkeyutl', '-verify', '-pubin', '-inkey', 'public.pem', '-rawin', '-in', 'message', '-sigfile', 'php.sig'], $dir);
    cli(['pkeyutl', '-sign', '-inkey', 'private.pem', '-rawin', '-in', 'message', '-out', 'cli.sig'], $dir);
    $cliSig = file_get_contents($dir . '/cli.sig');
    check(strlen($cliSig) === $sigBytes && openssl_verify($data, $cliSig, $public, 0) === 1, 'CLI-to-PHP interoperability');
    foreach ([$privateDer, $encrypted] as $key) {
        $other = '';
        check(openssl_sign($data, $other, $key, 0) && strlen($other) === $sigBytes
            && openssl_verify($data, $other, $public, 0) === 1, 'DER/encrypted private-key signing');
    }
    // PHP's four-argument API must use an empty FIPS 205 context.
    // Prove a valid signature with a non-empty context cannot verify
    // through that API; the CLI must verify the very same signature.
    $contextOptions = ['-pkeyopt', 'context-string:xmlseclibs-context'];
    cli(array_merge(['pkeyutl', '-sign', '-inkey', 'private.pem', '-rawin', '-in', 'message', '-out', 'context.sig'], $contextOptions), $dir);
    $contextSig = file_get_contents($dir . '/context.sig');
    check(strlen($contextSig) === $sigBytes, 'Context signature size');
    cli(array_merge(['pkeyutl', '-verify', '-pubin', '-inkey', 'public.pem', '-rawin', '-in', 'message', '-sigfile', 'context.sig'], $contextOptions), $dir);
    check(openssl_verify($data, $contextSig, $public, 0) === 0, 'Non-empty context must not verify with empty context');
    $details = openssl_pkey_get_details($public);
    printf("PASS %s: %d-byte signature, PHP key type %s\n", $name, $sigBytes, $details['type'] ?? 'not exposed');
}

if (PHP_SAPI !== 'cli' || !extension_loaded('openssl')) {
    echo "Requires PHP CLI with ext-openssl\n";
    exit(1);
}
$dir = sys_get_temp_dir() . '/xmlseclibs-slh-dsa-' . bin2hex(random_bytes(12));
$oldUmask = umask(0077);
if (!mkdir($dir, 0700)) {
    throw new RuntimeException('Cannot create private fixture directory');
}
$failed = 0;
$passed = 0;
try {
    check(PHP_VERSION_ID >= 80300, 'Requires PHP 8.3+');
    printf("PHP %s; OpenSSL headers: %s\n", PHP_VERSION, OPENSSL_VERSION_TEXT);
    printf("Mode: %s\n", PHP_VERSION_ID < 80400 ? 'PHP 8.3 negative signing/verification capability' : 'Full SLH-DSA signing/verification');
    ob_start();
    phpinfo(INFO_MODULES);
    $info = ob_get_clean();
    check(preg_match('/^OpenSSL Library Version => (.+)$/m', $info, $match) === 1, 'Cannot determine linked OpenSSL runtime');
    printf("PHP OpenSSL library: %s\n", $match[1]);
    check(preg_match('/^OpenSSL (\d+\.\d+\.\d+)/', $match[1], $runtime) === 1
        && version_compare($runtime[1], '3.5.0', '>='), 'PHP must be linked to OpenSSL 3.5+');
    $cliVersion = cli(['version'], $dir);
    printf("CLI: %s", $cliVersion);
    check(preg_match('/^OpenSSL (\d+\.\d+\.\d+)/', $cliVersion, $version) === 1
        && version_compare($version[1], '3.5.0', '>='), 'CLI must be OpenSSL 3.5+');
    $variants = ['128s' => [32, 7856], '128f' => [32, 17088], '192s' => [48, 16224], '192f' => [48, 35664], '256s' => [64, 29792], '256f' => [64, 49856]];
    $oid = 20;
    foreach (['SHA2', 'SHAKE'] as $family) {
        foreach ($variants as $variant => [$keyBytes, $sigBytes]) {
            $name = 'SLH-DSA-' . $family . '-' . $variant;
            try {
                exercise($name, $oid, $keyBytes, $sigBytes, $dir);
                $passed++;
            } catch (Throwable $e) {
                fwrite(STDERR, "FAIL $name: " . $e->getMessage() . "\n");
                $failed++;
            }
            $oid++;
        }
    }
} finally {
    foreach (glob($dir . '/*') as $file) {
        unlink($file);
    }
    rmdir($dir);
    umask($oldUmask);
}
printf("%d passed; %d failed (12 required; %s)\n", $passed, $failed, PHP_VERSION_ID < 80400 ? 'negative capability' : 'full support');
exit($passed === 12 && $failed === 0 ? 0 : 1);
