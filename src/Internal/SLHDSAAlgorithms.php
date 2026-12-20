<?php

namespace RobRichards\XMLSecLibs\Internal;

use DomainException;
use InvalidArgumentException;
use UnexpectedValueException;

/**
 * xmlseclibs.php
 *
 * Copyright (c) 2007-2026, Robert Richards <rrichards@cdatazone.org>.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *   * Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *
 *   * Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in
 *     the documentation and/or other materials provided with the
 *     distribution.
 *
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
 * Provisional algorithm identifiers and canonical public-key encodings for pure SLH-DSA.
 * @internal
 */
final class SLHDSAAlgorithms
{
    private const URI_PREFIX = 'http://www.w3.org/2026/08/xmldsig-more#';
    private const OID_PREFIX = '2.16.840.1.101.3.4.3.';
    private const DER_OID_PREFIX = "\x60\x86\x48\x01\x65\x03\x04\x03";
    private const SPKI_PREFIX_BYTES = 18;

    // OpenSSL name, final OID arc, public key bytes, signature bytes.
    private const ALGORITHMS = [
        self::URI_PREFIX . 'slh-dsa-sha2-128s' => ['SLH-DSA-SHA2-128s', 20, 32, 7856],
        self::URI_PREFIX . 'slh-dsa-sha2-128f' => ['SLH-DSA-SHA2-128f', 21, 32, 17088],
        self::URI_PREFIX . 'slh-dsa-sha2-192s' => ['SLH-DSA-SHA2-192s', 22, 48, 16224],
        self::URI_PREFIX . 'slh-dsa-sha2-192f' => ['SLH-DSA-SHA2-192f', 23, 48, 35664],
        self::URI_PREFIX . 'slh-dsa-sha2-256s' => ['SLH-DSA-SHA2-256s', 24, 64, 29792],
        self::URI_PREFIX . 'slh-dsa-sha2-256f' => ['SLH-DSA-SHA2-256f', 25, 64, 49856],
        self::URI_PREFIX . 'slh-dsa-shake-128s' => ['SLH-DSA-SHAKE-128s', 26, 32, 7856],
        self::URI_PREFIX . 'slh-dsa-shake-128f' => ['SLH-DSA-SHAKE-128f', 27, 32, 17088],
        self::URI_PREFIX . 'slh-dsa-shake-192s' => ['SLH-DSA-SHAKE-192s', 28, 48, 16224],
        self::URI_PREFIX . 'slh-dsa-shake-192f' => ['SLH-DSA-SHAKE-192f', 29, 48, 35664],
        self::URI_PREFIX . 'slh-dsa-shake-256s' => ['SLH-DSA-SHAKE-256s', 30, 64, 29792],
        self::URI_PREFIX . 'slh-dsa-shake-256f' => ['SLH-DSA-SHAKE-256f', 31, 64, 49856],
    ];

    private function __construct()
    {
    }

    /** Whether a value is one of the exact provisional algorithm URIs. */
    public static function recognizes(mixed $uri): bool
    {
        return is_string($uri) && isset(self::ALGORITHMS[$uri]);
    }

    /**
     * @return array{uri: string, opensslName: string, oid: string, publicKeyBytes: int, signatureBytes: int, spkiBytes: int}
     * @throws InvalidArgumentException For an unknown algorithm URI.
     */
    public static function lookup(string $uri): array
    {
        if (!isset(self::ALGORITHMS[$uri])) {
            throw new InvalidArgumentException('Unknown SLH-DSA algorithm URI.');
        }

        [$name, $oidArc, $keyBytes, $signatureBytes] = self::ALGORITHMS[$uri];
        return [
            'uri' => $uri,
            'opensslName' => $name,
            'oid' => self::OID_PREFIX . $oidArc,
            'publicKeyBytes' => $keyBytes,
            'signatureBytes' => $signatureBytes,
            'spkiBytes' => self::SPKI_PREFIX_BYTES + $keyBytes,
        ];
    }

    /**
     * Identify the algorithm encoded in binary DER SubjectPublicKeyInfo.
     * The public-key payload is opaque to this matcher.
     * @return array The same entry shape as lookup().
     * @throws UnexpectedValueException For malformed or unrecognized SPKI.
     */
    public static function identify(#[\SensitiveParameter] string $der): array
    {
        $size = strlen($der);
        foreach (self::ALGORITHMS as $uri => [, $oidArc, $keyBytes]) {
            if ($size !== self::SPKI_PREFIX_BYTES + $keyBytes) {
                continue;
            }
            // Short-form SEQUENCE, OID-only AlgorithmIdentifier, and byte-aligned BIT STRING.
            $prefix = "\x30" . chr(self::SPKI_PREFIX_BYTES - 2 + $keyBytes)
                . "\x30\x0b\x06\x09" . self::DER_OID_PREFIX . chr($oidArc)
                . "\x03" . chr(1 + $keyBytes) . "\x00";
            if (str_starts_with($der, $prefix)) {
                return self::lookup($uri);
            }
        }

        throw new UnexpectedValueException('Expected canonical SLH-DSA SubjectPublicKeyInfo.');
    }

    /**
     * @return array The identified entry on an exact match.
     * @throws InvalidArgumentException For an unknown expected URI (checked first).
     * @throws UnexpectedValueException For malformed or unrecognized SPKI.
     * @throws DomainException For a recognized SPKI with a different algorithm.
     */
    public static function assertMatches(#[\SensitiveParameter] string $der, string $expectedUri): array
    {
        $expected = self::lookup($expectedUri);
        $actual = self::identify($der);
        if ($actual['uri'] !== $expected['uri']) {
            throw new DomainException('SLH-DSA public key algorithm does not match the expected URI.');
        }

        return $actual;
    }
}
