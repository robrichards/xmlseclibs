<?php

namespace RobRichards\XMLSecLibs\Internal;

use InvalidArgumentException;
use OpenSSLAsymmetricKey;
use RuntimeException;
use Throwable;
use UnexpectedValueException;

/**
 * An OpenSSL SLH-DSA key bound to an exact pure algorithm and key direction.
 *
 * @internal
 */
final class SLHDSA
{
    private const PUBLIC_KEY = 'PUBLIC KEY';
    private const PRIVATE_KEY = 'PRIVATE KEY';
    private const ENCRYPTED_KEY = 'ENCRYPTED PRIVATE KEY';
    private const PRIVATE_LOAD_ERROR = 'Unable to load SLH-DSA private key: check the key, passphrase and OpenSSL runtime.';
    private const SIGN_ERROR = 'SLH-DSA signing failed.';

    private function __construct(
        #[\SensitiveParameter] private readonly OpenSSLAsymmetricKey $key,
        private readonly int $signatureBytes,
        private readonly bool $private
    ) {
    }

    public static function loadPublicKey(string $uri, #[\SensitiveParameter] string $material): self
    {
        self::requireSupportedPhp();
        SLHDSAAlgorithms::lookup($uri);

        $der = str_starts_with($material, "\x30") ? $material : (self::decodePem($material, self::PUBLIC_KEY) ?? '');
        $algorithm = SLHDSAAlgorithms::assertMatches($der, $uri);

        $pem = self::encodePem($der, self::PUBLIC_KEY);
        $error = 'Unable to load SLH-DSA public key with the current OpenSSL runtime.';
        $key = self::callOpenSSL(static fn () => openssl_pkey_get_public($pem), $error);
        if (!$key instanceof OpenSSLAsymmetricKey) {
            throw new RuntimeException($error);
        }
        if (self::exportPublicDer($key, $uri) !== $der) {
            throw new UnexpectedValueException('SLH-DSA public key export differs from the input.');
        }

        return new self($key, $algorithm['signatureBytes'], false);
    }

    public static function loadPrivateKey(
        string $uri,
        #[\SensitiveParameter] string $material,
        #[\SensitiveParameter] string $passphrase = ''
    ): self {
        self::requireSupportedPhp();
        $algorithm = SLHDSAAlgorithms::lookup($uri);

        // Let the OpenSSL PKCS#8 decoder interpret the DER container.
        $label = str_starts_with(ltrim($material, " \t\r\n"), '-----BEGIN ENCRYPTED PRIVATE KEY-----')
            ? self::ENCRYPTED_KEY : self::PRIVATE_KEY;
        $der = str_starts_with($material, "\x30") ? $material : self::decodePem($material, $label);
        if ($der === null) {
            throw new RuntimeException(self::PRIVATE_LOAD_ERROR);
        }

        $pem = self::encodePem($der, $label);
        $key = self::callOpenSSL(static fn () => openssl_pkey_get_private($pem, $passphrase), self::PRIVATE_LOAD_ERROR);
        if (!$key instanceof OpenSSLAsymmetricKey) {
            throw new RuntimeException(self::PRIVATE_LOAD_ERROR);
        }
        self::exportPublicDer($key, $uri);

        return new self($key, $algorithm['signatureBytes'], true);
    }

    public function sign(#[\SensitiveParameter] string $message): string
    {
        if (!$this->private) {
            throw new InvalidArgumentException('SLH-DSA signing requires a private key.');
        }

        $signature = '';
        $signed = self::callOpenSSL(function () use ($message, &$signature) {
            return openssl_sign($message, $signature, $this->key, 0);
        }, self::SIGN_ERROR);
        if ($signed !== true || strlen($signature) !== $this->signatureBytes) {
            throw new RuntimeException(self::SIGN_ERROR);
        }

        return $signature;
    }

    private static function requireSupportedPhp(): void
    {
        if (PHP_VERSION_ID < 80400) {
            throw new RuntimeException('SLH-DSA requires PHP 8.4 or later.');
        }
    }

    private static function exportPublicDer(#[\SensitiveParameter] OpenSSLAsymmetricKey $key, string $uri): string
    {
        $error = 'Unable to export SLH-DSA public key with the current OpenSSL runtime.';
        $details = self::callOpenSSL(static fn () => openssl_pkey_get_details($key), $error);
        $der = isset($details['key']) ? self::decodePem($details['key'], self::PUBLIC_KEY) : null;
        if ($der === null) {
            throw new RuntimeException($error);
        }
        SLHDSAAlgorithms::assertMatches($der, $uri);

        return $der;
    }

    private static function decodePem(#[\SensitiveParameter] string $pem, string $label): ?string
    {
        $pem = trim($pem, " \t\r\n");
        $begin = "-----BEGIN $label-----";
        $end = "-----END $label-----";
        if (!str_starts_with($pem, $begin) || !str_ends_with($pem, $end)) {
            return null;
        }
        $base64 = substr($pem, strlen($begin), -strlen($end));
        if (!str_starts_with($base64, "\n") && !str_starts_with($base64, "\r\n")) {
            return null;
        }
        if (!str_ends_with($base64, "\n")) {
            return null;
        }

        $der = base64_decode($base64, true);
        return $der === false ? null : $der;
    }

    private static function encodePem(#[\SensitiveParameter] string $der, string $label): string
    {
        return "-----BEGIN $label-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END $label-----\n";
    }

    private static function callOpenSSL(#[\SensitiveParameter] callable $operation, string $error): mixed
    {
        set_error_handler(static fn () => true, E_WARNING);
        try {
            return $operation();
        } catch (Throwable) {
            throw new RuntimeException($error);
        } finally {
            restore_error_handler();
        }
    }
}
