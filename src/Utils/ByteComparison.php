<?php
namespace RobRichards\XMLSecLibs\Utils;

/**
 * @internal
 */
final class ByteComparison
{
    public static function equals($expected, $actual)
    {
        if (! is_string($expected) || ! is_string($actual)) {
            return false;
        }

        if (function_exists('hash_equals')) {
            return \hash_equals($expected, $actual);
        }

        if (ini_get('mbstring.func_overload') & 2) {
            $length = mb_strlen($expected, '8bit');
            $actualLength = mb_strlen($actual, '8bit');
        } else {
            $length = strlen($expected);
            $actualLength = strlen($actual);
        }
        if ($length !== $actualLength) {
            return false;
        }

        $difference = 0;
        for ($i = 0; $i < $length; ++$i) {
            $difference |= ord($expected[$i]) ^ ord($actual[$i]);
        }
        return $difference === 0;
    }
}
