<?php

namespace RobRichards\XMLSecLibs\Internal;

use InvalidArgumentException;
use OpenSSLAsymmetricKey;
use RuntimeException;
use Throwable;
use UnexpectedValueException;

/**
 * xmlseclibs.php
 *
 * Copyright (c) 2007-2026, Robert Richards <rrichards@cdatazone.org>.
 * All rights reserved.
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 *   * Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *   * Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in
 *     the documentation and/or other materials provided with the
 *     distribution.
 *   * Neither the name of Robert Richards nor the names of his
 *     contributors may be used to endorse or promote products derived
 *     from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * @author    Robert Richards <rrichards@cdatazone.org>
 * @copyright 2007-2026 Robert Richards <rrichards@cdatazone.org>
 * @license   http://www.opensource.org/licenses/bsd-license.php  BSD License
 */

/**
 * An OpenSSL SLH-DSA key bound to an exact pure algorithm and key direction.
 *
 * Handler warnings and exceptions are sanitized. The native OpenSSL error
 * queue remains accessible to the caller and can contain native diagnostics.
 *
 * @internal
 */
final class SLHDSA
{
    private const PUBLIC_KEY = 'PUBLIC KEY';
    private const PRIVATE_KEY = 'PRIVATE KEY';
    private const ENCRYPTED_KEY = 'ENCRYPTED PRIVATE KEY';
    private const PUBLIC_LOAD_ERROR = 'Unable to load SLH-DSA public key with the current OpenSSL runtime.';
    private const PRIVATE_LOAD_ERROR = 'Unable to load SLH-DSA private key: check the key, passphrase and OpenSSL runtime.';
    private const SIGN_ERROR = 'SLH-DSA signing failed.';
    private const VERIFY_ERROR = 'SLH-DSA verification failed.';

    private function __construct(
        private readonly string $uri,
        #[\SensitiveParameter] private readonly OpenSSLAsymmetricKey $publicKey,
        #[\SensitiveParameter] private readonly ?OpenSSLAsymmetricKey $privateKey = null
    ) {
    }

    /**
     * Report the validation stage separately from the handler's exception class.
     * The public API distinguishes invalid input from a later native refusal.
     */
    public static function loadPublicKey(
        string $uri,
        #[\SensitiveParameter] string $material,
        ?string &$stage = null
    ): self {
        $stage = 'input';
        self::requireSupportedPhp();
        SLHDSAAlgorithms::lookup($uri);

        $der = str_starts_with($material, "\x30") ? $material : (self::decodePem($material, self::PUBLIC_KEY) ?? '');
        SLHDSAAlgorithms::assertMatches($der, $uri);

        $stage = 'runtime';
        return new self($uri, self::loadPublicHandle($der, $uri, self::PUBLIC_LOAD_ERROR));
    }

    /**
     * The optional stage distinguishes key identity from ambiguous load failures.
     */
    public static function loadPrivateKey(
        string $uri,
        #[\SensitiveParameter] string $material,
        #[\SensitiveParameter] string $passphrase = '',
        ?string &$stage = null
    ): self {
        $stage = 'load';
        self::requireSupportedPhp();
        SLHDSAAlgorithms::lookup($uri);

        // DER input uses the generic PRIVATE KEY wrapper for both container
        // forms. The OpenSSL PKCS#8 decoder handles encrypted DER inside it.
        $label = str_starts_with(ltrim($material, " \t\r\n"), '-----BEGIN ENCRYPTED PRIVATE KEY-----')
            ? self::ENCRYPTED_KEY : self::PRIVATE_KEY;
        $der = str_starts_with($material, "\x30") ? $material : self::decodePem($material, $label);
        if ($der === null || !self::hasCompleteSequence($der)) {
            throw new RuntimeException(self::PRIVATE_LOAD_ERROR);
        }

        $pem = self::encodePem($der, $label);
        $key = self::callOpenSSL(static fn () => openssl_pkey_get_private($pem, $passphrase), self::PRIVATE_LOAD_ERROR);
        if (!$key instanceof OpenSSLAsymmetricKey) {
            throw new RuntimeException(self::PRIVATE_LOAD_ERROR);
        }
        $publicDer = self::exportPublicDer($key, $uri, self::PRIVATE_LOAD_ERROR, $stage);
        $stage = 'load';
        $publicKey = self::loadPublicHandle($publicDer, $uri, self::PRIVATE_LOAD_ERROR);

        return new self($uri, $publicKey, $key);
    }

    public function sign(#[\SensitiveParameter] string $message): string
    {
        if ($this->privateKey === null) {
            throw new InvalidArgumentException('SLH-DSA signing requires a private key.');
        }

        $signature = '';
        $signed = self::callOpenSSL(function () use ($message, &$signature) {
            return openssl_sign($message, $signature, $this->privateKey, 0);
        }, self::SIGN_ERROR);
        if ($signed !== true || strlen($signature) !== SLHDSAAlgorithms::lookup($this->uri)['signatureBytes']) {
            throw new RuntimeException(self::SIGN_ERROR);
        }

        $verified = self::callOpenSSL(
            fn () => openssl_verify($message, $signature, $this->publicKey, 0),
            self::SIGN_ERROR
        );
        if ($verified !== 1) {
            throw new RuntimeException(self::SIGN_ERROR);
        }

        return $signature;
    }

    public function verify(#[\SensitiveParameter] string $message, #[\SensitiveParameter] string $signature): int
    {
        if ($this->privateKey !== null) {
            throw new InvalidArgumentException('SLH-DSA verification requires a public key.');
        }
        if (strlen($signature) !== SLHDSAAlgorithms::lookup($this->uri)['signatureBytes']) {
            return 0;
        }

        $verified = self::callOpenSSL(
            fn () => openssl_verify($message, $signature, $this->publicKey, 0),
            self::VERIFY_ERROR
        );
        // PHP 8.4 also reports some verification initialization failures as 0.
        if ($verified === 1 || $verified === 0) {
            return $verified;
        }

        throw new RuntimeException(self::VERIFY_ERROR);
    }

    private static function requireSupportedPhp(): void
    {
        if (PHP_VERSION_ID < 80400) {
            throw new RuntimeException('SLH-DSA requires PHP 8.4 or later.');
        }
    }

    private static function loadPublicHandle(string $der, string $uri, string $error): OpenSSLAsymmetricKey
    {
        $pem = self::encodePem($der, self::PUBLIC_KEY);
        $key = self::callOpenSSL(static fn () => openssl_pkey_get_public($pem), $error);
        if (!$key instanceof OpenSSLAsymmetricKey) {
            throw new RuntimeException($error);
        }
        if (self::exportPublicDer($key, $uri, $error) !== $der) {
            throw new UnexpectedValueException('SLH-DSA public key export differs from the input.');
        }

        return $key;
    }

    private static function exportPublicDer(
        #[\SensitiveParameter] OpenSSLAsymmetricKey $key,
        string $uri,
        string $error,
        ?string &$stage = null
    ): string {
        $details = self::callOpenSSL(static fn () => openssl_pkey_get_details($key), $error);
        $der = isset($details['key']) ? self::decodePem($details['key'], self::PUBLIC_KEY) : null;
        if ($der === null) {
            throw new RuntimeException($error);
        }
        // Native key types are conclusive for the known non-SLH-DSA families.
        // Unrecognized types and failed exports remain ambiguous.
        $stage = 'binding';
        try {
            SLHDSAAlgorithms::assertMatches($der, $uri);
        } catch (UnexpectedValueException $failure) {
            if (in_array($details['type'] ?? null, [
                OPENSSL_KEYTYPE_RSA, OPENSSL_KEYTYPE_DSA, OPENSSL_KEYTYPE_DH, OPENSSL_KEYTYPE_EC,
                OPENSSL_KEYTYPE_X25519, OPENSSL_KEYTYPE_ED25519, OPENSSL_KEYTYPE_X448, OPENSSL_KEYTYPE_ED448,
            ], true)) {
                $stage = 'other-family';
            }
            throw $failure;
        }

        return $der;
    }

    private static function hasCompleteSequence(#[\SensitiveParameter] string $der): bool
    {
        $size = strlen($der);
        if ($size < 2 || $der[0] !== "\x30") {
            return false;
        }

        $offset = 2;
        $length = ord($der[1]);
        if ($length >= 0x80) {
            $lengthBytes = $length & 0x7f;
            $offset += $lengthBytes;
            if ($lengthBytes === 0 || $lengthBytes > PHP_INT_SIZE || $offset > $size || $der[2] === "\0") {
                return false;
            }

            $length = 0;
            for ($i = 2; $i < $offset; ++$i) {
                if ($length > (PHP_INT_MAX >> 8)) {
                    return false;
                }
                $length = ($length << 8) | ord($der[$i]);
            }
            if ($length < 0x80) {
                return false;
            }
        }

        return $length === $size - $offset;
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
