--TEST--
HMAC preserves ordinary secret bytes across deterministic input classes
--FILE--
<?php
require dirname(__FILE__) . '/../xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityKey;

$key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
$classes = array('binary', 'sequence tag', 'sequence header', 'PKCS#8 header', 'SPKI header', 'SEC1 header',
    'base64', 'base64 M', 'embedded base64', 'hex', 'printable', 'decimal', 'PEM-like');
foreach ($classes as $class) {
    for ($index = 0; $index < 10000; ++$index) {
        $bytes = hash('sha256', $class . pack('N', $index), true);
        $encoded = base64_encode($bytes);
        switch ($class) {
            case 'sequence tag':
                $secret = "\x30" . $bytes;
                break;
            case 'sequence header':
                $secret = "\x30\x21\x30" . $bytes;
                break;
            case 'PKCS#8 header':
                $secret = "\x30\x24\x02\x01\x00\x30" . $bytes;
                break;
            case 'SPKI header':
                $secret = "\x30\x24\x30\x04\x06\x02" . $bytes;
                break;
            case 'SEC1 header':
                $secret = "\x30\x24\x02\x01\x01\x04" . $bytes;
                break;
            case 'base64':
                $secret = $encoded;
                break;
            case 'base64 M':
                $secret = $encoded;
                $secret[0] = 'M';
                break;
            case 'embedded base64':
                $secret = 'secret="' . $encoded . '"';
                break;
            case 'hex':
                $secret = bin2hex($bytes);
                break;
            case 'printable':
                $secret = strtr($encoded, '+/=', '!@?');
                break;
            case 'decimal':
                $secret = sprintf('%u%u', crc32($bytes), $index);
                break;
            case 'PEM-like':
                $secret = "-----BEGIN FOO-----\nComment: test\n\n$encoded\n-----END FOO-----";
                break;
            default:
                $secret = $bytes;
                break;
        }

        try {
            $key->loadKey($secret);
            if ($key->signData('sample') !== hash_hmac('sha1', 'sample', $secret, true)) {
                echo "Changed secret: $class at $index\n";
                break;
            }
        } catch (Exception $exception) {
            echo "Rejected secret: $class at $index\n";
            break;
        }
    }
}
echo "done\n";
?>
--EXPECT--
done
