<?php

namespace RobRichards\XMLSecLibs\Internal;

use phpseclib3\File\ASN1;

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
 * Size check for the integers in an encoded key or certificate.
 *
 * phpseclib does not support RSA moduli larger than 16384 bits, but checks
 * that only after the integers have been converted. This check reads just the
 * tags and lengths, so it can run before the key is given to phpseclib.
 * Not part of the supported extension surface.
 *
 * @internal
 */
final class KeyIntegerSize
{
    /** A 16384-bit value, plus the leading zero byte of a positive INTEGER. */
    private const MAX_BYTES = 2049;

    /** Nesting limit for values wrapped in BIT STRING / OCTET STRING. */
    private const MAX_DEPTH = 8;

    private const TAG_INTEGER = 0x02;
    private const TAG_BIT_STRING = 0x03;
    private const TAG_OCTET_STRING = 0x04;
    private const TAG_ENUMERATED = 0x0a;
    private const TAG_SEQUENCE = 0x10;

    private function __construct()
    {
    }

    /**
     * Whether $key contains an ASN.1 INTEGER that is too large for a
     * supported key. False for data that is not ASN.1.
     *
     * @param string $key PEM, DER or base64
     * @return bool
     */
    public static function isExceeded(#[\SensitiveParameter] string $key): bool
    {
        return self::scanEncoded($key, 0);
    }

    private static function scanEncoded(#[\SensitiveParameter] string $data, int $depth): bool
    {
        if (strlen($data) <= self::MAX_BYTES) {
            return false;
        }
        if ($depth > self::MAX_DEPTH) {
            return true;
        }
        /* phpseclib accepts base64 at each level where it decodes a key. */
        $ber = ASN1::extractBER($data);
        if (! is_string($ber)) {
            return false;
        }
        $header = self::readHeader($ber, 0, strlen($ber));
        if ($header === null) {
            return false;
        }
        /* Only the first value is decoded; anything after it is ignored. */
        $end = $header['start'] + $header['length'];
        $signature = self::signatureStart($ber, $header['start'], $end);
        if ($signature !== null) {
            return self::scanValues($ber, $header['start'], $signature, $depth);
        }
        return self::scanValues($ber, 0, $end, $depth);
    }

    /**
     * Position of the signatureValue when the members from $pos to $end are
     * those of a Certificate (SEQUENCE, SEQUENCE, BIT STRING), else null.
     * phpseclib does not decode the signature, and its bytes could look like
     * an INTEGER by chance. In a SubjectPublicKeyInfo the BIT STRING is the
     * second member, so it is never skipped.
     */
    private static function signatureStart(#[\SensitiveParameter] string $ber, int $pos, int $end): ?int
    {
        for ($i = 0; $i < 2; $i++) {
            $member = self::readHeader($ber, $pos, $end);
            if ($member === null || $member['tag'] !== self::TAG_SEQUENCE) {
                return null;
            }
            $pos = $member['start'] + $member['length'];
        }
        $signature = self::readHeader($ber, $pos, $end);
        if ($signature === null || $signature['tag'] !== self::TAG_BIT_STRING || $signature['constructed']
            || $signature['start'] + $signature['length'] !== $end) {
            return null;
        }
        return $pos;
    }

    /**
     * Constructed values are not skipped, so their members are visited by the
     * same loop. This also covers the indefinite length form.
     */
    private static function scanValues(#[\SensitiveParameter] string $ber, int $pos, int $end, int $depth): bool
    {
        while ($pos < $end) {
            $header = self::readHeader($ber, $pos, $end);
            if ($header === null) {
                return false;
            }
            $pos = $header['start'];
            $tag = $header['tag'];
            $isString = $tag === self::TAG_BIT_STRING || $tag === self::TAG_OCTET_STRING;

            if ($header['length'] > self::MAX_BYTES) {
                if ($tag === self::TAG_INTEGER || $tag === self::TAG_ENUMERATED) {
                    return true;
                }
                /* A string split into segments is not valid DER, and its
                 * content cannot be checked segment by segment. */
                if ($isString && $header['constructed']) {
                    return true;
                }
                if ($isString) {
                    $skip = $tag === self::TAG_BIT_STRING ? 1 : 0;
                    if (self::scanEncoded(substr($ber, $pos + $skip, $header['length'] - $skip), $depth + 1)) {
                        return true;
                    }
                }
            }
            if (! $header['constructed']) {
                $pos += $header['length'];
            }
        }
        return false;
    }

    /**
     * Read a tag and length the way phpseclib does, including lengths of more
     * than four bytes, of which only the last four are used.
     *
     * @return array{tag: int|null, constructed: bool, start: int, length: int}|null
     *         tag is null outside the universal class; null when malformed
     */
    private static function readHeader(#[\SensitiveParameter] string $ber, int $pos, int $end): ?array
    {
        if ($pos >= $end) {
            return null;
        }
        $type = ord($ber[$pos++]);
        $tag = $type & 0x1f;
        if ($tag === 0x1f) {
            $tag = 0;
            do {
                if ($pos >= $end) {
                    return null;
                }
                $octet = ord($ber[$pos++]);
                $tag = ($tag << 7) | ($octet & 0x7f);
            } while ($octet & 0x80);
        }
        if ($pos >= $end) {
            return null;
        }
        $length = ord($ber[$pos++]);
        if ($length === 0x80) {
            $length = $end - $pos;
        } elseif ($length & 0x80) {
            $size = $length & 0x7f;
            if ($size > $end - $pos) {
                return null;
            }
            $length = 0;
            foreach (str_split(substr($ber, $pos, $size)) as $octet) {
                $length = (($length << 8) | ord($octet)) & 0xffffffff;
            }
            $pos += $size;
        }
        if ($length > $end - $pos) {
            return null;
        }
        return array(
            'tag' => ($type & 0xc0) === 0 ? $tag : null,
            'constructed' => ($type & 0x20) !== 0,
            'start' => $pos,
            'length' => $length,
        );
    }
}
