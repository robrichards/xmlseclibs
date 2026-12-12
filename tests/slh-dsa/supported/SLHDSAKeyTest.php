<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\Internal\SLHDSA;
use RobRichards\XMLSecLibs\Internal\SLHDSAAlgorithms;

require_once dirname(__DIR__, 3) . '/vendor/autoload.php';

final class SLHDSAKeyTest extends TestCase
{
    private const URI_PREFIX = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-';
    private const PASSPHRASE = 'xmlseclibs-disposable-passphrase';
    private const WRONG_PASSPHRASE = 'xmlseclibs-disposable-wrong-passphrase';
    private const MESSAGE = "SLH-DSA binary message\x00\xff\r\n";

    public static function variants(): iterable
    {
        foreach (['sha2', 'shake'] as $family) {
            foreach (['128s', '128f', '192s', '192f', '256s', '256f'] as $variant) {
                yield "$family-$variant" => [$family, $variant];
            }
        }
    }

    /** @dataProvider variants */
    public function testKeyFormatsAndSigning(string $family, string $variant): void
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
            $nativePublic = openssl_pkey_get_public($publicPem);
            self::assertInstanceOf(OpenSSLAsymmetricKey::class, $nativePublic);

            $loadNanoseconds = 0;
            $start = hrtime(true);
            $public = SLHDSA::loadPublicKey($uri, $publicDer);
            SLHDSA::loadPublicKey($uri, "  \r\n" . str_replace("\n", "\r\n", $publicPem));
            $loadNanoseconds += hrtime(true) - $start;
            self::expectFailure(InvalidArgumentException::class, static fn () => $public->sign(self::MESSAGE));
            self::expectFailure(UnexpectedValueException::class, static fn () => SLHDSA::loadPublicKey($uri, "\x30\x00"));
            self::expectFailure(UnexpectedValueException::class, static fn () => SLHDSA::loadPublicKey($uri, $publicDer . "\0"));
            self::expectFailure(RuntimeException::class, static fn () => SLHDSA::loadPrivateKey($uri, $publicDer));
            self::expectFailure(RuntimeException::class, static fn () => SLHDSA::loadPrivateKey($uri, $publicPem));

            $otherFamily = $family === 'sha2' ? 'shake' : 'sha2';
            $otherSpeed = substr($variant, 0, -1) . (str_ends_with($variant, 's') ? 'f' : 's');
            foreach ([self::URI_PREFIX . "$otherFamily-$variant", self::URI_PREFIX . "$family-$otherSpeed"] as $otherUri) {
                self::expectFailure(DomainException::class, static fn () => SLHDSA::loadPublicKey($otherUri, $publicDer));
            }

            $signNanoseconds = $verifyNanoseconds = 0;
            foreach (['private.pem', 'private.der', 'encrypted.pem', 'encrypted.der'] as $file) {
                $material = file_get_contents($dir . '/' . $file);
                self::expectFailure(UnexpectedValueException::class, static fn () => SLHDSA::loadPublicKey($uri, $material));
                $passphrase = str_starts_with($file, 'encrypted') ? self::PASSPHRASE : '';
                if ($passphrase !== '') {
                    $failure = self::expectFailure(RuntimeException::class,
                        static fn () => SLHDSA::loadPrivateKey($uri, $material, self::WRONG_PASSPHRASE));
                    self::assertStringContainsString('check the key, passphrase and OpenSSL runtime', $failure->getMessage());
                    foreach ([self::WRONG_PASSPHRASE, $material] as $secret) {
                        self::assertStringNotContainsString($secret, (string) $failure);
                    }
                    $frames = array_column($failure->getTrace(), 'args', 'function');
                    self::assertInstanceOf(SensitiveParameterValue::class, $frames['loadPrivateKey'][1]);
                    self::assertInstanceOf(SensitiveParameterValue::class, $frames['loadPrivateKey'][2]);
                }
                self::expectFailure(DomainException::class,
                    static fn () => SLHDSA::loadPrivateKey(self::URI_PREFIX . "$otherFamily-$variant", $material, $passphrase));
                $start = hrtime(true);
                $private = SLHDSA::loadPrivateKey($uri, $material, $passphrase);
                $loadNanoseconds += hrtime(true) - $start;

                $start = hrtime(true);
                $signature = $private->sign(self::MESSAGE);
                $signNanoseconds += hrtime(true) - $start;
                self::assertSame($algorithm['signatureBytes'], strlen($signature));
                $start = hrtime(true);
                $nativeResult = openssl_verify(self::MESSAGE, $signature, $nativePublic, 0);
                $verifyNanoseconds += hrtime(true) - $start;
                self::assertSame(1, $nativeResult);
            }
            self::assertSame([], $warnings);
            $currentHandler = set_error_handler($callerHandler, E_WARNING);
            restore_error_handler();
            self::assertSame($callerHandler, $currentHandler);

            $report = getenv('SLH_DSA_REPORT');
            if ($report !== false) {
                file_put_contents($report, sprintf(
                    "%s: six handler loads %.3f ms; four handler signatures %.3f ms; four native verification controls %.3f ms\n",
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
