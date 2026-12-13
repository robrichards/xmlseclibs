<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\Internal\SLHDSA;
use RobRichards\XMLSecLibs\Internal\SLHDSAAlgorithms;
use RobRichards\XMLSecLibs\XMLSecurityDSig;

require_once dirname(__DIR__, 3) . '/vendor/autoload.php';
require_once dirname(__DIR__) . '/assert-sanitized.php';

final class SLHDSAKeyTest extends TestCase
{
    private const URI_PREFIX = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-';
    private const PASSPHRASE = 'xmlseclibs-disposable-passphrase';
    private const WRONG_PASSPHRASE = 'xmlseclibs-disposable-wrong-passphrase';
    private const MESSAGE = "SLH-DSA binary message\x00\xff\r\n";
    private const PRIVATE_LOAD_ERROR = 'Unable to load SLH-DSA private key: check the key, passphrase and OpenSSL runtime.';

    public static function variants(): iterable
    {
        foreach (['sha2', 'shake'] as $family) {
            foreach (['128s', '128f', '192s', '192f', '256s', '256f'] as $variant) {
                yield "$family-$variant" => [$family, $variant];
            }
        }
    }

    /** @dataProvider variants */
    public function testKeyFormatsSigningAndVerification(string $family, string $variant): void
    {
        self::assertSame('supported', getenv('SLH_DSA_EXPECT'));
        self::assertGreaterThanOrEqual(80400, PHP_VERSION_ID);
        $uri = self::URI_PREFIX . "$family-$variant";
        $algorithm = SLHDSAAlgorithms::lookup($uri);
        $dir = sys_get_temp_dir() . '/xmlseclibs-slh-dsa-' . bin2hex(random_bytes(12));
        self::assertTrue(mkdir($dir, 0700));

        $ignoreArgs = ini_set('zend.exception_ignore_args', '0');
        $warnings = [];
        $callerHandler = static function (int $severity, string $message) use (&$warnings): bool {
            $warnings[] = $message;
            return true;
        };
        set_error_handler($callerHandler, E_WARNING);
        try {
            $this->openssl($dir, ['genpkey', '-algorithm', $algorithm['opensslName'], '-out', 'private.pem']);
            $this->openssl($dir, ['pkey', '-in', 'private.pem', '-pubout', '-out', 'public.pem']);
            $this->openssl($dir, ['pkey', '-in', 'private.pem', '-pubout', '-outform', 'DER', '-out', 'public.der']);
            $this->openssl($dir, ['pkcs8', '-topk8', '-nocrypt', '-in', 'private.pem', '-outform', 'DER', '-out', 'private.der']);
            foreach (['PEM', 'DER'] as $format) {
                $this->openssl($dir, [
                    'pkcs8', '-topk8', '-in', 'private.pem', '-v2', 'aes-256-cbc', '-passout', 'stdin',
                    '-outform', $format, '-out', 'encrypted.' . strtolower($format),
                ], self::PASSPHRASE . "\n");
            }

            $publicPem = file_get_contents($dir . '/public.pem');
            $publicDer = file_get_contents($dir . '/public.der');
            $loadNanoseconds = 0;
            $start = hrtime(true);
            $public = SLHDSA::loadPublicKey($uri, $publicDer);
            $publicFromPem = SLHDSA::loadPublicKey($uri, "  \r\n" . str_replace("\n", "\r\n", $publicPem));
            $loadNanoseconds += hrtime(true) - $start;
            self::expectFailure(InvalidArgumentException::class, static fn () => $public->sign(self::MESSAGE));
            self::expectFailure(UnexpectedValueException::class, static fn () => SLHDSA::loadPublicKey($uri, "\x30\x00"));
            self::expectFailure(UnexpectedValueException::class, static fn () => SLHDSA::loadPublicKey($uri, $publicDer . "\0"));
            self::expectFailure(RuntimeException::class, static fn () => SLHDSA::loadPrivateKey($uri, $publicDer));
            self::expectFailure(RuntimeException::class, static fn () => SLHDSA::loadPrivateKey($uri, $publicPem));

            $otherFamily = $family === 'sha2' ? 'shake' : 'sha2';
            $level = substr($variant, 0, -1);
            $speed = substr($variant, -1);
            $otherSpeed = $speed === 's' ? 'f' : 's';
            $otherUris = [self::URI_PREFIX . "$otherFamily-$variant", self::URI_PREFIX . "$family-$level$otherSpeed"];
            foreach ($otherUris as $otherUri) {
                self::expectFailure(DomainException::class, static fn () => SLHDSA::loadPublicKey($otherUri, $publicDer));
            }
            foreach (['128', '192', '256'] as $otherLevel) {
                if ($otherLevel !== $level) {
                    $otherUris[] = self::URI_PREFIX . "$family-$otherLevel$speed";
                }
            }

            $signNanoseconds = $verifyNanoseconds = 0;
            foreach (['private.pem', 'private.der', 'encrypted.pem', 'encrypted.der'] as $file) {
                $material = file_get_contents($dir . '/' . $file);
                self::expectFailure(UnexpectedValueException::class, static fn () => SLHDSA::loadPublicKey($uri, $material));
                $passphrase = str_starts_with($file, 'encrypted') ? self::PASSPHRASE : '';
                if ($passphrase !== '') {
                    $failure = self::expectFailure(RuntimeException::class,
                        static fn () => SLHDSA::loadPrivateKey($uri, $material, self::WRONG_PASSPHRASE));
                    self::assertSame(self::PRIVATE_LOAD_ERROR, $failure->getMessage());
                    assertSlhDsaSanitized($failure, [$material, self::WRONG_PASSPHRASE], 'loadPrivateKey', [1, 2]);
                }
                foreach ($otherUris as $otherUri) {
                    self::expectFailure(DomainException::class,
                        static fn () => SLHDSA::loadPrivateKey($otherUri, $material, $passphrase));
                }
                $start = hrtime(true);
                $private = SLHDSA::loadPrivateKey($uri, $material, $passphrase);
                $loadNanoseconds += hrtime(true) - $start;
                self::expectFailure(InvalidArgumentException::class, static fn () => $private->verify(self::MESSAGE, ''));

                $start = hrtime(true);
                $signature = $private->sign(self::MESSAGE);
                $signNanoseconds += hrtime(true) - $start;
                self::assertSame($algorithm['signatureBytes'], strlen($signature));
                self::expectFailure(InvalidArgumentException::class, static fn () => $private->verify(self::MESSAGE, $signature));
                $start = hrtime(true);
                $result = $public->verify(self::MESSAGE, $signature);
                $verifyNanoseconds += hrtime(true) - $start;
                self::assertSame(1, $result);
                self::assertSame(1, $publicFromPem->verify(self::MESSAGE, $signature));
                if ($file === 'private.pem') {
                    $changed = $signature;
                    $changed[0] = chr(ord($changed[0]) ^ 1);
                    self::assertSame(0, $public->verify(self::MESSAGE . '!', $signature));
                    self::assertSame(0, $public->verify(self::MESSAGE, $changed));
                    self::assertSame(0, $public->verify(self::MESSAGE, substr($signature, 1)));
                    self::assertSame(0, $public->verify(self::MESSAGE, $signature . "\0"));
                    self::assertSame(1, $public->verify(self::MESSAGE, $signature));
                }
            }
            self::assertSame([], $warnings);
            $currentHandler = set_error_handler($callerHandler, E_WARNING);
            restore_error_handler();
            self::assertSame($callerHandler, $currentHandler);

            $report = getenv('SLH_DSA_REPORT');
            if ($report !== false) {
                file_put_contents($report, sprintf(
                    "%s: six handler loads %.3f ms; four handler signatures with consistency checks %.3f ms; four handler verifications %.3f ms\n",
                    $algorithm['opensslName'], $loadNanoseconds / 1e6, $signNanoseconds / 1e6, $verifyNanoseconds / 1e6
                ), FILE_APPEND);
            }
        } finally {
            restore_error_handler();
            ini_set('zend.exception_ignore_args', $ignoreArgs);
            foreach (glob($dir . '/*') as $file) {
                unlink($file);
            }
            rmdir($dir);
        }
    }

    public function testTraceCheckInspectsStringArgumentsOutsideHandlerFrames(): void
    {
        $ignoreArgs = ini_set('zend.exception_ignore_args', '0');
        try {
            $uri = self::URI_PREFIX . 'sha2-128s';
            $marker = 'disposable-outer-frame-marker';
            $argument = str_repeat('x', 64) . $marker;
            $load = static fn (string $outerArgument) => SLHDSA::loadPrivateKey($uri, "\x30", '');
            $failure = self::expectFailure(RuntimeException::class, static fn () => $load($argument));
            self::assertSame(self::PRIVATE_LOAD_ERROR, $failure->getMessage());
            $traceFailure = self::expectFailure(LogicException::class,
                static fn () => assertSlhDsaSanitized($failure, [$marker], 'loadPrivateKey', [1, 2]));
            self::assertSame('Unexpected string in an exception stack frame.', $traceFailure->getMessage());
        } finally {
            ini_set('zend.exception_ignore_args', $ignoreArgs);
        }
    }

    public function testPrivateContainerAndPassphraseBoundaries(): void
    {
        $this->withFixture(function (string $dir, string $uri): void {
            $this->openssl($dir, ['pkcs8', '-topk8', '-nocrypt', '-in', 'private.pem', '-outform', 'DER', '-out', 'private.der']);
            $this->openssl($dir, ['pkcs8', '-topk8', '-in', 'private.pem', '-v2', 'aes-256-cbc',
                '-passout', 'stdin', '-outform', 'DER', '-out', 'encrypted.der'], self::PASSPHRASE . "\n");
            foreach (['private.der' => 'PRIVATE KEY', 'encrypted.der' => 'ENCRYPTED PRIVATE KEY'] as $file => $label) {
                $der = file_get_contents($dir . '/' . $file);
                $passphrase = $file === 'encrypted.der' ? self::PASSPHRASE : '';
                foreach ([$der . "\0", $der . $der, substr($der, 0, -1)] as $invalid) {
                    $this->assertPrivateLoadFailure($uri, $invalid, $passphrase);
                    $this->assertPrivateLoadFailure($uri, self::pem($label, $invalid), $passphrase);
                }
            }
            foreach ([
                "\x30",
                "\x30\x80\0\0",
                "\x30\xff",
                "\x30\x82\x01",
                "\x30\x82\0\x80" . str_repeat("\0", 128),
                "\x30\x81\x01\0",
                "\x30" . chr(0x80 + PHP_INT_SIZE) . str_repeat("\xff", PHP_INT_SIZE),
                "\x31\x00",
            ] as $invalid) {
                $this->assertPrivateLoadFailure($uri, $invalid, '');
                $this->assertPrivateLoadFailure($uri, self::pem('PRIVATE KEY', $invalid), '');
            }

            $privatePem = file_get_contents($dir . '/private.pem');
            $this->assertPrivateLoadFailure($uri, $privatePem . $privatePem, '');
            $this->assertPrivateLoadFailure($uri, str_replace('END PRIVATE KEY', 'END ENCRYPTED PRIVATE KEY', $privatePem), '');
            $native = openssl_pkey_get_private($privatePem);
            self::assertInstanceOf(OpenSSLAsymmetricKey::class, $native);
            $this->assertPrivateLoadFailure($uri, file_get_contents($dir . '/encrypted.der'), '');
            SLHDSA::loadPrivateKey($uri, $privatePem, self::PASSPHRASE);

            $this->openssl($dir, ['pkcs8', '-topk8', '-in', 'private.pem', '-v2', 'aes-256-cbc',
                '-passout', 'stdin', '-out', 'empty.pem'], "\n");
            SLHDSA::loadPrivateKey($uri, file_get_contents($dir . '/empty.pem'));
            $binaryPassphrase = " test\0pass\xff ";
            self::assertTrue(openssl_pkey_export($native, $encrypted, $binaryPassphrase));
            SLHDSA::loadPrivateKey($uri, $encrypted, $binaryPassphrase);
            $this->assertPrivateLoadFailure($uri, $encrypted, ' test');
        });
    }

    public function testKeyIdentityAndUnknownUriPrecedence(): void
    {
        self::assertSame('supported', getenv('SLH_DSA_EXPECT'));
        $malformed = "\x30\x00";
        $uri = self::URI_PREFIX . 'sha2-128s';
        $unknown = $uri . '-unknown';
        self::expectFailure(InvalidArgumentException::class, static fn () => SLHDSA::loadPublicKey($unknown, $malformed));
        self::expectFailure(InvalidArgumentException::class, static fn () => SLHDSA::loadPrivateKey($unknown, $malformed));
        self::expectFailure(UnexpectedValueException::class, static fn () => SLHDSA::loadPublicKey($uri, $malformed));
        $this->assertPrivateLoadFailure($uri, $malformed, '');

        foreach ([
            ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048],
            ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'],
        ] as $options) {
            $key = openssl_pkey_new($options);
            self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
            self::assertTrue(openssl_pkey_export($key, $pem));
            self::expectFailure(UnexpectedValueException::class, static fn () => SLHDSA::loadPrivateKey($uri, $pem));
            $details = openssl_pkey_get_details($key);
            self::assertIsArray($details);
            self::expectFailure(UnexpectedValueException::class, static fn () => SLHDSA::loadPublicKey($uri, $details['key']));
        }
    }

    public function testPemRequiresNewlinesAtBothMarkers(): void
    {
        $this->withFixture(function (string $dir, string $uri): void {
            $this->openssl($dir, ['pkcs8', '-topk8', '-in', 'private.pem', '-v2', 'aes-256-cbc',
                '-passout', 'stdin', '-out', 'encrypted.pem'], self::PASSPHRASE . "\n");

            $ignoreArgs = ini_set('zend.exception_ignore_args', '0');
            try {
                foreach ([
                    'PUBLIC KEY' => ['public.pem', ''],
                    'PRIVATE KEY' => ['private.pem', ''],
                    'ENCRYPTED PRIVATE KEY' => ['encrypted.pem', self::PASSPHRASE],
                ] as $label => [$file, $passphrase]) {
                    $pem = file_get_contents($dir . '/' . $file);
                    $begin = "-----BEGIN $label-----";
                    $end = "-----END $label-----";
                    if ($label === 'PUBLIC KEY') {
                        self::assertInstanceOf(SLHDSA::class, SLHDSA::loadPublicKey($uri, $pem));
                    } else {
                        self::assertInstanceOf(SLHDSA::class, SLHDSA::loadPrivateKey($uri, $pem, $passphrase));
                    }
                    foreach ([
                        str_replace("$begin\n", $begin, $pem),
                        str_replace("\n$end", $end, $pem),
                    ] as $invalid) {
                        self::assertTrue($invalid !== $pem, 'Expected the PEM marker newline to be removed.');
                        if ($label === 'PUBLIC KEY') {
                            $failure = self::expectFailure(UnexpectedValueException::class,
                                static fn () => SLHDSA::loadPublicKey($uri, $invalid));
                            self::assertSame('Expected canonical SLH-DSA SubjectPublicKeyInfo.', $failure->getMessage());
                        } else {
                            $failure = self::expectFailure(RuntimeException::class,
                                static fn () => SLHDSA::loadPrivateKey($uri, $invalid, $passphrase));
                            self::assertSame(self::PRIVATE_LOAD_ERROR, $failure->getMessage());
                            assertSlhDsaSanitized($failure, [$invalid, $passphrase], 'loadPrivateKey', [1, 2]);
                        }
                    }
                }
            } finally {
                ini_set('zend.exception_ignore_args', $ignoreArgs);
            }
        });
    }

    public function testSigningConsistencyWithInconsistentDisposableKey(): void
    {
        $this->withFixture(function (string $dir, string $uri): void {
            $this->openssl($dir, ['pkcs8', '-topk8', '-nocrypt', '-in', 'private.pem', '-outform', 'DER', '-out', 'private.der']);
            $this->openssl($dir, ['pkey', '-in', 'private.pem', '-pubout', '-outform', 'DER', '-out', 'public.der']);
            $der = file_get_contents($dir . '/private.der');
            $publicDer = file_get_contents($dir . '/public.der');
            // The OpenSSL SHA2-128s fixture ends with the embedded public key.
            $publicBytes = SLHDSAAlgorithms::lookup($uri)['publicKeyBytes'];
            self::assertTrue(substr($der, -$publicBytes) === substr($publicDer, -$publicBytes));
            $inconsistent = $der;
            $inconsistent[strlen($der) - 1] = chr(ord($der[strlen($der) - 1]) ^ 1);

            $native = @openssl_pkey_get_private(self::pem('PRIVATE KEY', $inconsistent));
            if ($native === false) {
                // Providers may reject an inconsistent key during import.
                $this->assertPrivateLoadFailure($uri, $inconsistent, '');
            } else {
                self::assertInstanceOf(OpenSSLAsymmetricKey::class, $native);
                $nativeDetails = openssl_pkey_get_details($native);
                self::assertIsArray($nativeDetails);
                $public = SLHDSA::loadPublicKey($uri, $nativeDetails['key']);
                self::assertTrue(openssl_sign(self::MESSAGE, $signature, $native, 0));
                self::assertSame(0, $public->verify(self::MESSAGE, $signature));

                $private = SLHDSA::loadPrivateKey($uri, $inconsistent);
                $failure = self::expectFailure(RuntimeException::class, static fn () => $private->sign(self::MESSAGE));
                self::assertSame('SLH-DSA signing failed.', $failure->getMessage());
            }
            $private = SLHDSA::loadPrivateKey($uri, $der);
            self::assertSame(1, SLHDSA::loadPublicKey($uri, $publicDer)->verify(self::MESSAGE, $private->sign(self::MESSAGE)));
        });
    }

    public function testSigningAndVerificationLegacyParityAndCallerDiagnostics(): void
    {
        $this->withFixture(function (string $dir, string $uri): void {
            $private = SLHDSA::loadPrivateKey($uri, file_get_contents($dir . '/private.pem'));
            $public = SLHDSA::loadPublicKey($uri, file_get_contents($dir . '/public.pem'));
            $signature = $private->sign(self::MESSAGE);
            $dsig = new XMLSecurityDSig();
            $before = [$public->verify(self::MESSAGE, $signature), $public->verify('different', $signature)];
            $dsig->enableLegacyMode();
            $legacySignature = $private->sign(self::MESSAGE);
            $after = [$public->verify(self::MESSAGE, $signature), $public->verify('different', $signature)];
            self::assertSame([1, 0], $before);
            self::assertSame($before, $after);
            $signatureBytes = SLHDSAAlgorithms::lookup($uri)['signatureBytes'];
            self::assertSame($signatureBytes, strlen($signature));
            self::assertSame($signatureBytes, strlen($legacySignature));
            self::assertSame($before, [
                $public->verify(self::MESSAGE, $legacySignature),
                $public->verify('different', $legacySignature),
            ]);

            // Keep this diagnostic control separate from handler behavior.
            while (openssl_error_string() !== false) {}
            self::assertFalse(openssl_pkey_get_public('invalid public key control'));
            self::assertSame(1, $public->verify(self::MESSAGE, $signature));
            self::assertIsString(openssl_error_string());
            while (openssl_error_string() !== false) {}
        });
    }

    private function withFixture(callable $operation): void
    {
        self::assertSame('supported', getenv('SLH_DSA_EXPECT'));
        $dir = sys_get_temp_dir() . '/xmlseclibs-slh-dsa-' . bin2hex(random_bytes(12));
        self::assertTrue(mkdir($dir, 0700));
        try {
            $this->openssl($dir, ['genpkey', '-algorithm', 'SLH-DSA-SHA2-128s', '-out', 'private.pem']);
            $this->openssl($dir, ['pkey', '-in', 'private.pem', '-pubout', '-out', 'public.pem']);
            $operation($dir, self::URI_PREFIX . 'sha2-128s');
        } finally {
            foreach (glob($dir . '/*') as $file) {
                unlink($file);
            }
            rmdir($dir);
        }
    }

    private function assertPrivateLoadFailure(
        string $uri,
        #[\SensitiveParameter] string $material,
        #[\SensitiveParameter] string $passphrase
    ): void {
        $failure = self::expectFailure(RuntimeException::class, static fn () => SLHDSA::loadPrivateKey($uri, $material, $passphrase));
        self::assertSame(self::PRIVATE_LOAD_ERROR, $failure->getMessage());
    }

    private static function pem(string $label, #[\SensitiveParameter] string $der): string
    {
        return "-----BEGIN $label-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END $label-----\n";
    }

    private static function expectFailure(string $type, #[\SensitiveParameter] callable $operation): Throwable
    {
        try {
            $operation();
        } catch (Throwable $failure) {
            self::assertSame($type, get_class($failure));
            self::assertNull($failure->getPrevious());
            return $failure;
        }
        self::fail('Expected ' . $type);
    }

    private function openssl(string $dir, array $args, #[\SensitiveParameter] string $input = ''): void
    {
        $command = array_merge([getenv('OPENSSL_BIN') ?: 'openssl'], $args);
        $process = proc_open($command, [['pipe', 'r'], ['pipe', 'w'], ['redirect', 1]], $pipes, $dir);
        self::assertIsResource($process);
        fwrite($pipes[0], $input);
        fclose($pipes[0]);
        stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        self::assertSame(0, proc_close($process), 'OpenSSL CLI command failed: ' . $args[0]);
    }
}
