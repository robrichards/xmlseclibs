--TEST--
The key size check reads ASN.1 the same way as phpseclib
--DESCRIPTION--
Generated structures are decoded by phpseclib and checked by KeyIntegerSize.
Every oversized integer that phpseclib decodes has to be found, including in
encodings that are not valid DER but that phpseclib accepts.
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');

use phpseclib3\File\ASN1;
use phpseclib3\Math\BigInteger;
use RobRichards\XMLSecLibs\Internal\KeyIntegerSize;

function der($tag, $content)
{
    $length = strlen($content);
    if ($length < 128) {
        return chr($tag) . chr($length) . $content;
    }
    $bytes = ltrim(pack('N', $length), "\0");
    return chr($tag) . chr(0x80 | strlen($bytes)) . $bytes . $content;
}

/* Fixed seed, so every run checks the same structures. */
mt_srand(20261224);

function bytes($length)
{
    $bytes = '';
    while (strlen($bytes) < $length) {
        $bytes .= pack('N', mt_rand());
    }
    return substr($bytes, 0, $length);
}

function pick(array $values)
{
    return $values[mt_rand(0, count($values) - 1)];
}

function value($tag, $content)
{
    if (mt_rand(0, 9) === 0) {
        return chr($tag) . "\x80" . $content . (($tag & 0x20) ? "\0\0" : '');
    }
    if (mt_rand(0, 5) === 0) {
        /* More length octets than needed. */
        return chr($tag) . "\x86\0\0" . pack('N', strlen($content)) . $content;
    }
    return der($tag, $content);
}

function structure($depth)
{
    if ($depth === 0 || mt_rand(0, 9) < 3) {
        $length = mt_rand(0, 3) === 0 ? mt_rand(2040, 2100) : mt_rand(1, 20);
        return value(pick(array(0x02, 0x02, 0x0a, 0x04, 0x03, 0x0c, 0x82, 0x8f)), bytes($length));
    }
    $content = '';
    for ($i = mt_rand(1, 4); $i > 0; $i--) {
        $content .= structure($depth - 1);
    }
    return value(pick(array(0x30, 0x30, 0x31, 0xa0, 0xa3)), $content);
}

function hasLargeInteger($node)
{
    if (! is_array($node)) {
        return false;
    }
    if (($node['content'] ?? null) instanceof BigInteger) {
        return $node['content']->getLength() > 16384;
    }
    foreach (is_array($node['content'] ?? null) ? $node['content'] : array() as $member) {
        if (hasLargeInteger($member)) {
            return true;
        }
    }
    return false;
}

$found = $missed = $accepted = 0;
for ($i = 0; $i < 6000; $i++) {
    $data = der(0x30, structure(4) . structure(2));
    if (mt_rand(0, 3) === 0) {
        $data[mt_rand(1, strlen($data) - 1)] = chr(mt_rand(0, 255));
    }
    try {
        $decoded = @ASN1::decodeBER($data);
    } catch (\Throwable $e) {
        continue;
    }
    if (! $decoded) {
        continue;
    }
    $exceeded = KeyIntegerSize::isExceeded($data);
    if (hasLargeInteger($decoded[0])) {
        $exceeded ? $found++ : $missed++;
    } elseif (! $exceeded) {
        $accepted++;
    }
}
echo 'large integers: ', $found > 100 ? 'found' : "too few cases ($found)", ', missed: ', $missed, "\n";
echo 'other structures: ', $accepted > 1000 ? 'accepted' : "too few accepted ($accepted)", "\n";

echo "Limits\n";
function check($label, $data)
{
    echo $label, ': ', KeyIntegerSize::isExceeded($data) ? 'exceeded' : 'accepted', "\n";
}
$ones = str_repeat("\xff", 2048);
check('16384 bits', der(0x30, der(0x02, "\0" . $ones)));
check('16385 bits', der(0x30, der(0x02, "\x01" . $ones)));
check('16392 bits', der(0x30, der(0x02, "\0\xff" . $ones)));
check('16384 bits, extra zeros', der(0x30, der(0x02, str_repeat("\0", 5000) . $ones)));
check('16385 bits, extra zeros', der(0x30, der(0x02, str_repeat("\0", 5000) . "\x01" . $ones)));
check('16384 bytes in total', der(0x30, str_repeat(der(0x02, str_repeat("\x01", 1024)), 16)));
check('16385 bytes in total', der(0x30, str_repeat(der(0x02, str_repeat("\x01", 1024)), 16) . der(0x02, "\x01")));

echo "Values that are not decoded\n";
$integer = der(0x02, str_repeat("\x01", 3000));
$algorithm = der(0x30, hex2bin('06092a864886f70d01050d'));
check('encryptedData', der(0x30, $algorithm . der(0x04, $integer)));
check('signatureValue', der(0x30, der(0x30, '') . $algorithm . der(0x03, "\0" . $integer)));
check('subjectPublicKey', der(0x30, $algorithm . der(0x03, "\0" . $integer)));
check('privateKey', der(0x30, der(0x02, "\0") . $algorithm . der(0x04, $integer)));
check('text', str_repeat('not a key ', 500));
check('short text', der(0x30, der(0x04, 'abcde') . der(0x04, str_repeat('abcde', 501))));
check('integer after short text', der(0x30, der(0x04, 'abcde') . $integer));
?>
--EXPECT--
large integers: found, missed: 0
other structures: accepted
Limits
16384 bits: accepted
16385 bits: exceeded
16392 bits: exceeded
16384 bits, extra zeros: accepted
16385 bits, extra zeros: exceeded
16384 bytes in total: accepted
16385 bytes in total: exceeded
Values that are not decoded
encryptedData: accepted
signatureValue: accepted
subjectPublicKey: exceeded
privateKey: exceeded
text: accepted
short text: accepted
integer after short text: exceeded
