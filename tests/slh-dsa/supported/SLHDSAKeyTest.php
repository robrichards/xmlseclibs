<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\Internal\SLHDSA;
use RobRichards\XMLSecLibs\Internal\SLHDSAAlgorithms;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use phpseclib3\Exception\NoKeyLoadedException;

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

            $publicApi = new XMLSecurityKey($uri, ['type' => 'public']);
            $publicApi->loadKey($dir . '/public.der', true);
            $publicPemApi = new XMLSecurityKey($uri, ['type' => 'public']);
            $publicPemApi->loadKey($publicPem);
            $publicPemApi->passphrase = new stdClass();
            $this->openssl($dir, ['req', '-new', '-x509', '-key', 'private.pem', '-subj',
                '/CN=Disposable SLH-DSA test certificate', '-days', '1', '-out', 'certificate.pem']);
            $this->openssl($dir, ['x509', '-in', 'certificate.pem', '-outform', 'DER', '-out', 'certificate.der']);
            $certificatePem = file_get_contents($dir . '/certificate.pem');
            $certificateDer = file_get_contents($dir . '/certificate.der');
            foreach ([$publicDer, $publicPem, base64_encode($publicDer),
                $certificatePem, $certificateDer, base64_encode($certificateDer)] as $material) {
                self::assertSecretRejection($material);
            }
            $publicApi->loadKey(base64_encode($publicDer));
            self::expectPublicFailure(Exception::class, 'Invalid SLH-DSA public key',
                fn () => $publicApi->verifySignature([], []));
            $publicApi->loadKey($publicDer);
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
                $wrong = new XMLSecurityKey($otherUri, ['type' => 'public']);
                $wrong->loadKey($publicDer);
                self::expectPublicFailure(Exception::class, 'SLH-DSA key does not match the configured algorithm',
                    fn () => $wrong->verifySignature([], []));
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
                self::assertSecretRejection($material);
                if (str_ends_with($file, '.der')) {
                    self::assertSecretRejection(base64_encode($material));
                }
                $privateApi = new XMLSecurityKey($uri, ['type' => 'private']);
                $privateApi->loadKey($dir . '/' . $file, true);
                $privateApi->passphrase = $passphrase;
                foreach ($otherUris as $otherUri) {
                    $wrong = new XMLSecurityKey($otherUri, ['type' => 'private']);
                    $wrong->key = $material;
                    $wrong->passphrase = $passphrase;
                    self::expectPublicFailure(Exception::class, 'SLH-DSA key does not match the configured algorithm',
                        fn () => $wrong->signData([]));
                }
                if ($passphrase !== '') {
                    $privateApi->passphrase = self::WRONG_PASSPHRASE;
                    self::expectPublicFailure(NoKeyLoadedException::class,
                        'Unable to load SLH-DSA private key: check the key, passphrase and OpenSSL runtime',
                        fn () => $privateApi->signData([]));
                    $privateApi->passphrase = $passphrase;
                }
                $publicSignature = $privateApi->signData(self::MESSAGE);
                self::assertSame($algorithm['signatureBytes'], strlen($publicSignature));
                self::assertSame(1, $publicApi->verifySignature(self::MESSAGE, $publicSignature));
                self::assertSame(1, $publicPemApi->verifySignature(self::MESSAGE, $publicSignature));
                self::assertSame(0, $publicApi->verifySignature('different', $publicSignature));
                self::assertSame(0, $publicApi->verifySignature(self::MESSAGE, substr($publicSignature, 1)));
                self::assertSame(0, $publicApi->verifySignature(self::MESSAGE, 123));
                self::expectPublicFailure(TypeError::class, 'SLH-DSA signature must be a string',
                    fn () => $publicApi->verifySignature(self::MESSAGE, new stdClass()));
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

    public function testPublicConversionsAndRetry(): void
    {
        $this->withFixture(function (string $dir, string $uri): void {
            $signer = new XMLSecurityKey($uri, ['type' => 'private']);
            $verifier = new XMLSecurityKey($uri, ['type' => 'public']);
            $signer->loadKey($dir . '/private.pem', true);
            $verifier->loadKey($dir . '/public.pem', true);
            $savedKey = $signer->key;
            $password = 'disposable-trace-passphrase';
            $signer->passphrase = new class($signer, $password) {
                public int $calls = 0;
                public function __construct(private XMLSecurityKey $key, private string $password) {}
                public function __toString(): string {
                    ++$this->calls;
                    $this->key->key = 'replacement';
                    return $this->password;
                }
            };
            $converter = new class($signer) {
                public int $calls = 0;
                public function __construct(private XMLSecurityKey $key) {}
                public function __toString(): string {
                    ++$this->calls;
                    $this->key->type = XMLSecurityKey::RSA_SHA256;
                    return 'converted';
                }
            };
            $signature = $signer->signData($converter);
            self::assertSame(1, $signer->passphrase->calls);
            self::assertSame(1, $converter->calls);
            self::assertSame(1, $verifier->verifySignature('converted', $signature));
            self::assertSame('replacement', $signer->key);
            $signer->type = $uri;
            $signer->passphrase = $password;
            self::expectPublicFailure(NoKeyLoadedException::class,
                'Unable to load SLH-DSA private key: check the key, passphrase and OpenSSL runtime',
                fn () => $signer->signData('converted'));
            $signer->loadKey($savedKey);
            foreach ([null, false, true, 123, 1.25, ''] as $value) {
                $signature = $signer->signData($value);
                self::assertSame(1, $verifier->verifySignature((string) $value, $signature));
            }

            $ignore = ini_set('zend.exception_ignore_args', '0');
            $stringLimit = ini_set('zend.exception_string_param_max_len', '128');
            try {
                foreach ([Exception::class, Error::class] as $kind) {
                    $throwing = new class($kind) {
                        public ?Throwable $failure = null;
                        public function __construct(private string $kind) {}
                        public function __toString(): string {
                            $this->failure = new ($this->kind)('caller converter', 27, new RuntimeException('caller chain'));
                            throw $this->failure;
                        }
                    };
                    $delegate = new XMLSecurityDSig();
                    foreach ([fn () => $signer->signData($throwing),
                        fn () => $verifier->verifySignature($throwing, []),
                        fn () => $delegate->signData($signer, $throwing)] as $operation) {
                        try {
                            $operation();
                            self::fail('Expected caller converter throwable');
                        } catch (Throwable $failure) {
                            self::assertSame($throwing->failure, $failure);
                            self::assertSame($kind, get_class($failure));
                            self::assertSame(27, $failure->getCode());
                            self::assertSame('caller converter', $failure->getMessage());
                            self::assertSame('caller chain', $failure->getPrevious()->getMessage());
                            foreach ($failure->getTrace() as $frame) {
                                foreach ($frame['args'] ?? [] as $arg) {
                                    self::assertNotInstanceOf(XMLSecurityKey::class, $arg);
                                    if (is_string($arg)) {
                                        self::assertStringNotContainsString($password, $arg);
                                        self::assertStringNotContainsString($savedKey, $arg);
                                    }
                                }
                                if (($frame['class'] ?? null) === XMLSecurityDSig::class
                                    && $frame['function'] === 'signData') {
                                    self::assertInstanceOf(SensitiveParameterValue::class, $frame['args'][0] ?? null);
                                }
                            }
                            $rendered = $failure->getTraceAsString();
                            self::assertStringNotContainsString($password, $rendered);
                            self::assertStringNotContainsString(substr($savedKey, 0, 32), $rendered);
                            self::assertStringNotContainsString('Object(' . XMLSecurityKey::class . ')', $rendered);
                        }
                    }
                    $signer->passphrase = $throwing;
                    $failure = self::expectPublicFailure(NoKeyLoadedException::class,
                        'Unable to load SLH-DSA private key: check the key, passphrase and OpenSSL runtime',
                        fn () => $signer->signData('x'));
                    self::assertNotSame($throwing->failure, $failure);
                    $signer->passphrase = $password;
                }
            } finally {
                ini_set('zend.exception_ignore_args', $ignore);
                ini_set('zend.exception_string_param_max_len', $stringLimit);
            }
            $signer->passphrase = [];
            self::expectPublicFailure(TypeError::class, 'SLH-DSA private key passphrase must be convertible to a string',
                fn () => $signer->signData([]));
            $signer->passphrase = '';
            self::expectPublicFailure(TypeError::class, 'SLH-DSA data must be convertible to a string',
                fn () => $signer->signData([]));
            self::expectPublicFailure(TypeError::class, 'SLH-DSA data must be convertible to a string',
                fn () => $verifier->verifySignature([], []));
            foreach ([OPENSSL_KEYTYPE_RSA, OPENSSL_KEYTYPE_EC] as $type) {
                $native = openssl_pkey_new(['private_key_type' => $type, 'private_key_bits' => 2048, 'curve_name' => 'prime256v1']);
                self::assertTrue(openssl_pkey_export($native, $pem));
                $signer->loadKey($pem);
                self::expectPublicFailure(Exception::class, 'Expected an SLH-DSA private key',
                    fn () => $signer->signData('x'));
                $verifier->loadKey(openssl_pkey_get_details($native)['key']);
                self::expectPublicFailure(Exception::class, 'Invalid SLH-DSA public key',
                    fn () => $verifier->verifySignature('x', ''));
            }
        });
    }

    public function testPublicUnsupportedArgumentTypes(): void
    {
        $this->withFixture(function (string $dir, string $uri): void {
            $signer = new XMLSecurityKey($uri, ['type' => 'private']);
            $verifier = new XMLSecurityKey($uri, ['type' => 'public']);
            $signer->loadKey($dir . '/private.pem', true);
            $verifier->loadKey($dir . '/public.pem', true);
            $signature = $signer->signData(self::MESSAGE);
            $stringableSignature = new class {
                public int $calls = 0;
                public function __toString(): string
                {
                    ++$this->calls;
                    throw new LogicException('Unexpected signature conversion');
                }
            };
            self::expectPublicFailure(TypeError::class, 'SLH-DSA signature must be a string',
                fn () => $verifier->verifySignature(self::MESSAGE, $stringableSignature));
            self::assertSame(0, $stringableSignature->calls);

            $resource = fopen('php://memory', 'r+');
            self::assertIsResource($resource);
            try {
                foreach ([$signer, $verifier] as $key) {
                    $priorKey = $key->key;
                    foreach ([false, true] as $isFile) {
                        self::expectPublicFailure(TypeError::class, 'SLH-DSA key material or file path must be a string',
                            fn () => $key->loadKey($resource, $isFile));
                        self::assertSame($priorKey, $key->key);
                    }
                }
                self::expectPublicFailure(TypeError::class, 'SLH-DSA data must be convertible to a string',
                    fn () => $signer->signData($resource));
                self::expectPublicFailure(TypeError::class, 'SLH-DSA data must be convertible to a string',
                    fn () => $verifier->verifySignature($resource, $signature));
                self::expectPublicFailure(TypeError::class, 'SLH-DSA signature must be a string',
                    fn () => $verifier->verifySignature(self::MESSAGE, $resource));
                $signer->passphrase = $resource;
                self::expectPublicFailure(TypeError::class, 'SLH-DSA private key passphrase must be convertible to a string',
                    fn () => $signer->signData(self::MESSAGE));
                $signer->passphrase = '';
                self::assertSame(1, $verifier->verifySignature(self::MESSAGE, $signer->signData(self::MESSAGE)));
                self::assertSame(1, $verifier->verifySignature(self::MESSAGE, $signature));
            } finally {
                fclose($resource);
            }
        });
    }

    public function testPublicUnsupportedPrivateContainers(): void
    {
        $this->withFixture(function (string $dir, string $uri): void {
            $this->openssl($dir, ['req', '-new', '-x509', '-key', 'private.pem', '-subj',
                '/CN=Disposable SLH-DSA test certificate', '-days', '1', '-out', 'certificate.pem']);
            $this->openssl($dir, ['x509', '-in', 'certificate.pem', '-outform', 'DER', '-out', 'certificate.der']);
            $this->openssl($dir, ['pkcs8', '-topk8', '-nocrypt', '-in', 'private.pem', '-outform', 'DER', '-out', 'private.der']);
            $this->openssl($dir, ['pkcs12', '-export', '-inkey', 'private.pem', '-in', 'certificate.pem',
                '-passout', 'stdin', '-out', 'private.p12'], self::PASSPHRASE . "\n");

            $signer = new XMLSecurityKey($uri, ['type' => 'private']);
            $verifier = new XMLSecurityKey($uri, ['type' => 'public']);
            $privatePem = file_get_contents($dir . '/private.pem');
            $privateDer = file_get_contents($dir . '/private.der');
            $certificatePem = file_get_contents($dir . '/certificate.pem');
            $verifier->loadKey($dir . '/public.pem', true);
            foreach ([
                [file_get_contents($dir . '/private.p12'), self::PASSPHRASE],
                [$certificatePem, ''],
                [file_get_contents($dir . '/certificate.der'), ''],
                [$certificatePem . $privatePem, ''],
                [$privatePem . $certificatePem, ''],
                [base64_encode($privateDer), ''],
            ] as [$material, $passphrase]) {
                $signer->loadKey($privatePem);
                $signer->passphrase = $passphrase;
                $signer->loadKey($material);
                self::assertSame($material, $signer->key);
                self::expectPublicFailure(NoKeyLoadedException::class,
                    'Unable to load SLH-DSA private key: check the key, passphrase and OpenSSL runtime',
                    fn () => $signer->signData(self::MESSAGE));
                self::assertSame($material, $signer->key);
                self::assertSame($passphrase, $signer->passphrase);
            }
            $signer->loadKey($privatePem);
            $signer->passphrase = '';
            self::assertSame(1, $verifier->verifySignature(self::MESSAGE, $signer->signData(self::MESSAGE)));
        });
    }

    public function testPublicSigningAndVerificationWithCallerDiagnostics(): void
    {
        $this->withFixture(function (string $dir, string $uri): void {
            $signer = new XMLSecurityKey($uri, ['type' => 'private']);
            $verifier = new XMLSecurityKey($uri, ['type' => 'public']);
            $signer->loadKey($dir . '/private.pem', true);
            $verifier->loadKey($dir . '/public.pem', true);
            $signatureBytes = SLHDSAAlgorithms::lookup($uri)['signatureBytes'];
            try {
                // Queue operations belong to the caller. Do not assert native diagnostic text.
                while (openssl_error_string() !== false) {}
                $cleanSignature = $signer->signData(self::MESSAGE);
                self::assertSame($signatureBytes, strlen($cleanSignature));
                $clean = [];
                foreach ([self::MESSAGE, 'different'] as $message) {
                    while (openssl_error_string() !== false) {}
                    $clean[] = $verifier->verifySignature($message, $cleanSignature);
                }
                self::assertSame([1, 0], $clean);

                while (openssl_error_string() !== false) {}
                self::assertFalse(openssl_pkey_get_public('invalid public key control'));
                $signature = $signer->signData(self::MESSAGE);
                self::assertSame($signatureBytes, strlen($signature));
                self::assertIsString(openssl_error_string());
                while (openssl_error_string() !== false) {}
                self::assertSame(1, $verifier->verifySignature(self::MESSAGE, $signature));
                foreach ([self::MESSAGE, 'different'] as $i => $message) {
                    while (openssl_error_string() !== false) {}
                    self::assertFalse(openssl_pkey_get_public('invalid public key control'));
                    self::assertSame($clean[$i], $verifier->verifySignature($message, $cleanSignature));
                    self::assertIsString(openssl_error_string());
                }
            } finally {
                while (openssl_error_string() !== false) {}
            }
        });
    }

    private static function assertSecretRejection(#[\SensitiveParameter] string $material): void
    {
        foreach ([
            XMLSecurityKey::HMAC_SHA1, XMLSecurityKey::TRIPLEDES_CBC,
            XMLSecurityKey::AES128_CBC, XMLSecurityKey::AES192_CBC, XMLSecurityKey::AES256_CBC,
            XMLSecurityKey::AES128_GCM, XMLSecurityKey::AES192_GCM, XMLSecurityKey::AES256_GCM,
        ] as $algorithm) {
            $key = new XMLSecurityKey($algorithm);
            $message = $algorithm === XMLSecurityKey::HMAC_SHA1
                ? 'Asymmetric key material cannot be used as an HMAC key'
                : 'Asymmetric key material cannot be used as a symmetric key';
            self::expectPublicFailure(Exception::class, $message, fn () => $key->loadKey($material));
            if ($algorithm === XMLSecurityKey::HMAC_SHA1) {
                $key->key = $material;
                self::expectPublicFailure(Exception::class, $message, fn () => $key->signData('x'));
                self::expectPublicFailure(Exception::class, $message, fn () => $key->verifySignature('x', ''));
            }
        }
    }

    private static function expectPublicFailure(
        string $class,
        string $message,
        #[\SensitiveParameter] callable $operation
    ): Throwable {
        $failure = self::expectFailure($class, $operation);
        self::assertSame($message, $failure->getMessage());
        self::assertSame(0, $failure->getCode());
        return $failure;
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
