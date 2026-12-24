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
    /** A 16384-bit value, without leading zero bytes. */
    private const MAX_INTEGER_BYTES = 2048;

    /**
     * Limit for all integers and object identifiers together. The integers of
     * a 16384-bit RSA private key take about 9 KB.
     */
    private const MAX_TOTAL_BYTES = 16384;

    /** Longest value of an implicitly tagged field that is not counted. */
    private const MAX_NAME_BYTES = 255;

    /**
     * Nesting limit for values wrapped in BIT STRING / OCTET STRING. Keys and
     * certificates use up to two levels. Deeper data that could still hold an
     * oversized integer is rejected.
     */
    private const MAX_DEPTH = 8;

    /** Nesting limit for constructed values, the same as in phpseclib. */
    private const MAX_CONTAINERS = 128;

    private const TAG_INTEGER = 0x02;
    private const TAG_BIT_STRING = 0x03;
    private const TAG_OCTET_STRING = 0x04;
    private const TAG_OBJECT_IDENTIFIER = 0x06;
    private const TAG_ENUMERATED = 0x0a;
    private const TAG_SEQUENCE = 0x10;

    private function __construct()
    {
    }

    /**
     * Whether $key contains ASN.1 integers that are too large for a supported
     * key. False for data that is not ASN.1.
     *
     * @param string $key PEM, DER or base64
     * @return bool
     */
    public static function isExceeded(#[\SensitiveParameter] string $key): bool
    {
        if (strlen($key) <= self::MAX_INTEGER_BYTES) {
            return false;
        }
        $total = 0;
        return self::scanEncoded($key, 0, $total, false);
    }

    private static function scanEncoded(#[\SensitiveParameter] string $data, int $depth, int &$total, bool $isExtension): bool
    {
        if ($depth > self::MAX_DEPTH) {
            return strlen($data) > self::MAX_INTEGER_BYTES;
        }
        /* phpseclib accepts base64 at each level where it decodes a key. With
         * ext-sodium it throws for text that only looks like base64. */
        try {
            $ber = ASN1::extractBER($data);
        } catch (\Exception $e) {
            $ber = $data;
        }
        if (! is_string($ber)) {
            return false;
        }
        $header = self::readHeader($ber, 0, strlen($ber));
        if ($header === null) {
            return false;
        }
        /* Only the first value is decoded; anything after it is ignored. */
        $end = $header['start'] + $header['length'];
        $opaque = self::opaqueStart($ber, $header['start'], $end, $depth);
        if ($opaque !== null) {
            return self::scanValues($ber, $header['start'], $opaque, $depth, $total, $isExtension);
        }
        return self::scanValues($ber, 0, $end, $depth, $total, $isExtension);
    }

    /**
     * Position of a last member that phpseclib does not decode, else null.
     * Its bytes could look like an INTEGER by chance. This is
     *
     * - the signatureValue of a Certificate (SEQUENCE, SEQUENCE, BIT STRING)
     * - the encryptedData of an EncryptedPrivateKeyInfo (SEQUENCE, OCTET
     *   STRING), which can only be the outermost value.
     *
     * In a SubjectPublicKeyInfo the BIT STRING is the second member, and a
     * PrivateKeyInfo starts with an INTEGER, so neither is ever skipped.
     */
    private static function opaqueStart(#[\SensitiveParameter] string $ber, int $pos, int $end, int $depth): ?int
    {
        $sequences = 0;
        while (($member = self::readHeader($ber, $pos, $end)) !== null) {
            $next = $member['start'] + $member['length'];
            if ($member['tag'] === self::TAG_SEQUENCE && $sequences < 2) {
                $sequences++;
                $pos = $next;
                continue;
            }
            if ($next !== $end || $member['constructed']) {
                return null;
            }
            $isSignature = $member['tag'] === self::TAG_BIT_STRING && $sequences === 2;
            $isEncryptedKey = $member['tag'] === self::TAG_OCTET_STRING && $sequences === 1 && $depth === 0;
            return $isSignature || $isEncryptedKey ? $pos : null;
        }
        return null;
    }

    /**
     * Constructed values are not skipped, so their members are visited by the
     * same loop. $ends holds the end of each open constructed value, because
     * phpseclib lets an indefinite length run to the end of its container.
     * Like phpseclib, a member that does not fit its container is read again
     * as a member of the next one out.
     *
     * @param bool $isExtension whether the data is the content of an OCTET
     *        STRING, as certificate extensions are
     */
    private static function scanValues(#[\SensitiveParameter] string $ber, int $pos, int $end, int $depth, int &$total, bool $isExtension): bool
    {
        $ends = array($end);
        while ($pos < $end) {
            while ($pos >= $ends[count($ends) - 1]) {
                array_pop($ends);
            }
            $header = self::readHeader($ber, $pos, $ends[count($ends) - 1]);
            if ($header === null) {
                if (count($ends) === 1) {
                    return false;
                }
                array_pop($ends);
                continue;
            }
            $pos = $header['start'];
            $length = $header['length'];
            $tag = $header['tag'];

            if (self::isInteger($header, $isExtension)) {
                if ($header['indefinite']) {
                    $length = $end - $pos;
                }
                /* Extra leading zero bytes are not valid DER, but phpseclib
                 * accepts them and they do not change the value. */
                $length -= strspn($ber, "\0", $pos, $length);
                if ($length > self::MAX_INTEGER_BYTES) {
                    return true;
                }
                $total += $length;
            } elseif ($tag === self::TAG_OBJECT_IDENTIFIER) {
                $total += $length;
            } elseif ($tag === self::TAG_BIT_STRING || $tag === self::TAG_OCTET_STRING) {
                if ($header['constructed']) {
                    /* A string split into segments is not valid DER, and its
                     * content cannot be checked segment by segment. */
                    if ($length > self::MAX_INTEGER_BYTES) {
                        return true;
                    }
                } else {
                    $skip = $tag === self::TAG_BIT_STRING ? 1 : 0;
                    if ($length > $skip
                        && self::scanEncoded(substr($ber, $pos + $skip, $length - $skip), $depth + 1, $total,
                            $tag === self::TAG_OCTET_STRING)) {
                        return true;
                    }
                }
            }
            if ($total > self::MAX_TOTAL_BYTES) {
                return true;
            }
            if (! $header['constructed']) {
                $pos += $header['length'];
            } elseif (! $header['indefinite']) {
                $ends[] = $pos + $length;
                if (count($ends) > self::MAX_CONTAINERS) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Whether phpseclib may convert the value to an integer. In certificate
     * extensions this includes fields with an implicit tag, which hides the
     * type: authorityCertSerialNumber [2], and minimum [0] and maximum [1] in
     * nameConstraints. The same tags are used for names and key identifiers,
     * which are shorter than MAX_NAME_BYTES.
     *
     * @param array{tag: int|null, implicit: int|null, constructed: bool, indefinite: bool, start: int, length: int} $header
     */
    private static function isInteger(array $header, bool $isExtension): bool
    {
        if ($header['tag'] === self::TAG_INTEGER || $header['tag'] === self::TAG_ENUMERATED) {
            return true;
        }
        return $isExtension && ! $header['constructed'] && $header['length'] > self::MAX_NAME_BYTES
            && $header['implicit'] !== null && $header['implicit'] <= 2;
    }

    /**
     * Read a tag and length the way phpseclib does, including lengths of more
     * than four bytes, of which only the last four are used.
     *
     * @return array{tag: int|null, implicit: int|null, constructed: bool, indefinite: bool, start: int, length: int}|null
     *         tag is set for the universal class and implicit for the other
     *         classes; null when malformed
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
        $isIndefinite = $length === 0x80;
        if ($isIndefinite) {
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
            'implicit' => ($type & 0xc0) === 0 ? null : $tag,
            'constructed' => ($type & 0x20) !== 0,
            'indefinite' => $isIndefinite,
            'start' => $pos,
            'length' => $length,
        );
    }
}
