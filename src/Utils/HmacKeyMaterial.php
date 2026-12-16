<?php
namespace RobRichards\XMLSecLibs\Utils;

/**
 * Recognizes asymmetric key and certificate structures in HMAC key bytes.
 *
 * @internal
 */
final class HmacKeyMaterial
{
    public static function matches($bytes)
    {
        if (! is_string($bytes) || $bytes === '') {
            return false;
        }

        return self::hasDerPrefix($bytes)
            || self::hasBareBase64($bytes)
            || self::hasPemBody($bytes);
    }

    /**
     * Read one definite-length TLV as [tag, content start, content end].
     */
    private static function readTlv($bytes, $offset, $limit)
    {
        if ($limit - $offset < 2) {
            return false;
        }

        $tag = ord($bytes[$offset++]);
        $length = ord($bytes[$offset++]);
        if (($tag & 31) === 31) {
            return false;
        }
        if ($length >= 128) {
            $octets = $length & 127;
            if ($octets === 0 || $octets > 4 || $octets > $limit - $offset) {
                return false;
            }
            $length = 0;
            $available = $limit - $offset - $octets;
            for ($i = 0; $i < $octets; ++$i) {
                // Bound each step before shifting, including on 32-bit PHP.
                if ($length > ($available >> 8)) {
                    return false;
                }
                $length = ($length << 8) | ord($bytes[$offset++]);
            }
        }

        if ($length > $limit - $offset) {
            return false;
        }
        return array($tag, $offset, $offset + $length);
    }

    private static function readChildren($bytes, $sequence, $max)
    {
        $children = array();
        $offset = $sequence[1];
        while ($offset < $sequence[2]) {
            $child = self::readTlv($bytes, $offset, $sequence[2]);
            if ($child === false || count($children) === $max) {
                return false;
            }
            $children[] = $child;
            $offset = $child[2];
        }
        return $children;
    }

    private static function hasDerPrefix($bytes)
    {
        if ($bytes === '' || $bytes[0] !== "\x30") {
            return false;
        }
        $length = (ini_get('mbstring.func_overload') & 2) ? mb_strlen($bytes, '8bit') : strlen($bytes);
        $outer = self::readTlv($bytes, 0, $length);
        if ($outer === false) {
            return false;
        }

        $fields = self::readChildren($bytes, $outer, 16);
        if ($fields === false) {
            return false;
        }
        $count = count($fields);
        if ($count === 2) {
            if ($fields[0][0] === 0x30) {
                return ($fields[1][0] === 0x03 && self::isSpki($bytes, $fields[0], $fields[1]))
                    || ($fields[1][0] === 0x04 && $fields[1][2] - $fields[1][1] >= 8
                        && self::isPbeAlgorithm($bytes, $fields[0]));
            }

            return $fields[0][2] - $fields[0][1] >= 64
                && self::isPositiveInteger($bytes, $fields[0])
                && self::isPositiveInteger($bytes, $fields[1]);
        }
        if ($count === 3 && $fields[0][0] === 0x30 && $fields[1][0] === 0x30 && $fields[2][0] === 0x03) {
            return self::isCertificate($bytes, $fields);
        }
        if ($count < 3 || $fields[0][0] !== 0x02 || $fields[0][2] - $fields[0][1] !== 1) {
            return false;
        }
        $version = ord($bytes[$fields[0][1]]);
        if ($version > 1) {
            return false;
        }
        if ($count <= 5 && $fields[2][0] === 0x04 && self::isAlgorithm($bytes, $fields[1])) {
            return true;
        }
        if ($version === 1 && ($count === 3 || $count === 4) && $fields[1][0] === 0x04) {
            return self::isEcPrivateKey($bytes, $fields);
        }
        if ($count === 6 || $count === 9 || ($count === 10 && $fields[9][0] === 0x30)) {
            $lastInteger = $count === 6 ? 5 : 8;
            for ($i = 1; $i <= $lastInteger; ++$i) {
                if ($fields[$i][0] !== 0x02 || $fields[$i][1] === $fields[$i][2]) {
                    return false;
                }
            }
            return true;
        }
        return false;
    }

    private static function isPositiveInteger($bytes, $field)
    {
        if ($field[0] !== 0x02 || $field[1] === $field[2] || (ord($bytes[$field[1]]) & 128)) {
            return false;
        }

        return strspn($bytes, "\x00", $field[1], $field[2] - $field[1]) < $field[2] - $field[1];
    }

    private static function isOid($bytes, $field)
    {
        if ($field === false || $field[0] !== 0x06 || $field[1] === $field[2]) {
            return false;
        }
        $newArc = true;
        for ($offset = $field[1]; $offset < $field[2]; ++$offset) {
            $octet = ord($bytes[$offset]);
            if ($newArc && $octet === 128) {
                return false;
            }
            $newArc = ($octet & 128) === 0;
        }
        return $newArc;
    }

    private static function isAlgorithm($bytes, $field)
    {
        if ($field[0] !== 0x30) {
            return false;
        }
        $oid = self::readTlv($bytes, $field[1], $field[2]);
        if (! self::isOid($bytes, $oid)) {
            return false;
        }

        return self::hasCompleteChildren($bytes, $oid[2], $field[2]);
    }

    private static function hasCompleteChildren($bytes, $offset, $limit)
    {
        while ($offset < $limit) {
            $field = self::readTlv($bytes, $offset, $limit);
            if ($field === false) {
                return false;
            }
            $offset = $field[2];
        }
        return true;
    }

    private static function isSpki($bytes, $algorithm, $bitString)
    {
        return $bitString[0] === 0x03 && $bitString[2] - $bitString[1] >= 2
            && ord($bytes[$bitString[1]]) < 8 && self::isAlgorithm($bytes, $algorithm);
    }

    private static function isPbeAlgorithm($bytes, $algorithm)
    {
        $fields = self::readChildren($bytes, $algorithm, 2);
        if ($fields === false || count($fields) !== 2 || $fields[0][0] !== 0x06 || $fields[1][0] !== 0x30) {
            return false;
        }

        $oid = $fields[0];
        $length = $oid[2] - $oid[1];
        if (($length !== 9 && $length !== 10)
            || substr_compare($bytes, "\x2a\x86\x48\x86\xf7\x0d\x01", $oid[1], 7) !== 0) {
            return false;
        }

        $family = ord($bytes[$oid[1] + 7]);
        $id = ord($bytes[$oid[1] + 8]);
        if ($length === 9) {
            // PKCS#5 PBES1 (including MD2) and PBES2.
            return $family === 5 && in_array($id, array(1, 3, 4, 6, 10, 11, 13), true);
        }

        // PKCS#12 password-based encryption schemes 1 through 6.
        $scheme = ord($bytes[$oid[1] + 9]);
        return $family === 12 && $id === 1 && $scheme >= 1 && $scheme <= 6;
    }

    private static function isCertificate($bytes, $fields)
    {
        if ($fields[2][2] - $fields[2][1] < 2 || ord($bytes[$fields[2][1]]) >= 8
            || ! self::isAlgorithm($bytes, $fields[1])) {
            return false;
        }

        $tbs = $fields[0];
        $offset = $tbs[1];
        if ($offset < $tbs[2] && $bytes[$offset] === "\xa0") {
            $version = self::readTlv($bytes, $offset, $tbs[2]);
            if ($version === false) {
                return false;
            }
            $offset = $version[2];
        }
        $required = array();
        foreach (array(0x02, 0x30, 0x30, 0x30, 0x30, 0x30) as $tag) {
            $field = self::readTlv($bytes, $offset, $tbs[2]);
            if ($field === false || $field[0] !== $tag) {
                return false;
            }
            $required[] = $field;
            $offset = $field[2];
        }
        $spki = self::readChildren($bytes, $required[5], 2);

        return $required[0][1] !== $required[0][2] && self::isAlgorithm($bytes, $required[1])
            && $spki !== false && count($spki) === 2 && self::isSpki($bytes, $spki[0], $spki[1])
            && self::hasCompleteChildren($bytes, $offset, $tbs[2]);
    }

    private static function isEcPrivateKey($bytes, $fields)
    {
        $length = $fields[1][2] - $fields[1][1];
        if ($length < 16 || $length > 72) {
            return false;
        }

        $previousTag = 0x9f;
        for ($i = 2; $i < count($fields); ++$i) {
            $field = $fields[$i];
            if ($field[0] <= $previousTag || $field[0] > 0xa1) {
                return false;
            }

            $value = self::readTlv($bytes, $field[1], $field[2]);
            if ($value === false || $value[2] !== $field[2]) {
                return false;
            }
            if ($field[0] === 0xa0 ? ($value[0] !== 0x06 && $value[0] !== 0x30) : $value[0] !== 0x03) {
                return false;
            }
            $previousTag = $field[0];
        }
        return true;
    }

    private static function stripBase64Whitespace($body)
    {
        return str_replace(array(' ', "\t", "\r", "\n"), '', $body);
    }

    private static function hasBareBase64($bytes)
    {
        $body = self::stripBase64Whitespace($bytes);
        if (! isset($body[15]) || $body[0] !== 'M') {
            return false;
        }

        return self::hasDecodedDerPrefix($body);
    }

    private static function hasDecodedDerPrefix($body)
    {
        if ($body === '' || $body[0] !== 'M') {
            return false;
        }

        // Older strict decoders also accept surplus padding and embedded NULs.
        $end = strspn($body, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/');
        $remainder = $end % 4;
        if ($remainder === 1) {
            return false;
        }
        if (isset($body[$end])) {
            $padding = 4 - $remainder;
            if (($padding !== 1 && $padding !== 2) || isset($body[$end + $padding])
                || strspn($body, '=', $end) !== $padding) {
                return false;
            }
        }

        $decoded = base64_decode($body, true);
        return $decoded !== false && self::hasDerPrefix($decoded);
    }

    private static function hasPemBody($bytes)
    {
        $pieces = explode('-----', $bytes);
        $last = count($pieces) - 1;
        for ($i = 1; $i + 2 < $last; ++$i) {
            $end = $i + 2;
            if (! self::isMarker($pieces, $i, $last, 'BEGIN ', 6)
                || ! self::isMarker($pieces, $end, $last, 'END ', 4)
                || explode(' ', $pieces[$i], 2)[1] !== explode(' ', $pieces[$end], 2)[1]) {
                continue;
            }

            $body = $pieces[$i + 1];
            if (isset($body[strcspn($body, ':')])) {
                $body = self::withoutLeadingHeaders($body);
            }
            if (self::hasDecodedDerPrefix(self::stripBase64Whitespace($body))) {
                return true;
            }
        }
        return false;
    }

    private static function isMarker($pieces, $index, $last, $prefix, $length)
    {
        $piece = $pieces[$index];
        $next = $pieces[$index + 1];

        return strncmp($piece, $prefix, $length) === 0
            && ! isset($piece[strcspn($piece, "\r\n")])
            && ($index === 1 || $pieces[$index - 1] !== '')
            && ($index + 1 === $last || $next !== '')
            && ($next === '' || $next[0] !== '-');
    }

    private static function withoutLeadingHeaders($body)
    {
        $lines = explode("\n", str_replace(array("\r\n", "\r"), "\n", $body));
        $started = false;
        foreach ($lines as $index => $line) {
            $indent = strspn($line, " \t");
            if (! isset($line[$indent])) {
                if ($started) {
                    return implode("\n", array_slice($lines, $index + 1));
                }
                continue;
            }

            if (isset($line[strcspn($line, ':')])) {
                $started = true;
            } elseif (! $started || $indent === 0) {
                break;
            }
        }
        return $body;
    }
}
