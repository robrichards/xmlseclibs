--TEST--
HMAC structural recognition respects ASN.1, armor and password algorithm boundaries
--FILE--
<?php
require dirname(__FILE__) . '/../xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityKey;

function tlv($tag, $body)
{
    // Every synthetic value passed here has a short-form length.
    return chr($tag) . chr(count(str_split($body))) . $body;
}

function checkKey($name, $bytes, $reject)
{
    static $key;
    if ($key === null) {
        $key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
    }
    try {
        $key->loadKey($bytes);
        $result = $key->verifySignature('sample', hash_hmac('sha1', 'sample', $bytes, true));
        if ($reject || $result !== true) {
            echo "Failed: $name\n";
        }
    } catch (Exception $error) {
        if (! $reject || $error->getMessage() !== 'Invalid HMAC key material') {
            echo "Failed: $name\n";
        }
    }
}

function block($body, $label = 'FOO')
{
    return "-----BEGIN $label-----\n" . $body . "\n-----END $label-----";
}

function checkEncodings($name, $bytes, $reject)
{
    checkKey($name . ' DER', $bytes, $reject);
    checkKey($name . ' DER suffix', $bytes . "\n\xfftail", $reject);
    checkKey($name . ' Base64', base64_encode($bytes), $reject);
    checkKey($name . ' Base64 wrapped', chunk_split(base64_encode($bytes), 64, "\r\n"), $reject);
    checkKey($name . ' PEM', block(base64_encode($bytes)), $reject);
}

$algorithmPrefix = "\x2a\x86\x48\x86\xf7\x0d\x01";
$params = tlv(0x30, tlv(4, 'testsalt') . tlv(2, "\x08\x00"));
$ciphertext = tlv(4, str_repeat('a', 48));
foreach (array("\x05\x01", "\x05\x04") as $md2) {
    $oid = tlv(6, $algorithmPrefix . $md2);
    checkEncodings(bin2hex($md2), tlv(0x30, tlv(0x30, $oid . $params) . $ciphertext), true);
}
foreach (array("\x05\x02", "\x05\x05", "\x05\x0c", "\x05\x0e", "\x0c\x01\x00", "\x0c\x01\x07") as $other) {
    $oid = tlv(6, $algorithmPrefix . $other);
    checkEncodings(bin2hex($other), tlv(0x30, tlv(0x30, $oid . $params) . $ciphertext), false);
}
$oid = tlv(6, $algorithmPrefix . "\x05\x01");
foreach (array(
    'no parameters' => tlv(0x30, $oid) . $ciphertext,
    'NULL parameters' => tlv(0x30, $oid . "\x05\x00") . $ciphertext,
    'extra parameters' => tlv(0x30, $oid . $params . "\x05\x00") . $ciphertext,
    'short ciphertext' => tlv(0x30, $oid . $params) . tlv(4, '1234567'),
    'integer ciphertext' => tlv(0x30, $oid . $params) . tlv(2, '12345678'),
    'cipher OID DES-EDE3-CBC' => tlv(0x30, tlv(6, "\x2a\x86\x48\x86\xf7\x0d\x03\x07") . $params) . $ciphertext,
    'cipher OID AES-128-CBC' => tlv(0x30, tlv(6, "\x60\x86\x48\x01\x65\x03\x04\x01\x02") . $params) . $ciphertext,
) as $name => $fields) {
    checkEncodings($name, tlv(0x30, $fields), false);
}

$ec = tlv(2, "\x01") . tlv(4, str_repeat('k', 32));
$curve = tlv(0xa0, tlv(6, "\x2a\x86\x48\xce\x3d\x03\x01\x07"));
$point = tlv(0xa1, tlv(3, "\x00\x04"));
foreach (array('full' => $curve . $point, 'named curve' => $curve, 'public point' => $point,
    'explicit parameters' => tlv(0xa0, tlv(0x30, tlv(2, "\x01")))) as $name => $tail) {
    checkEncodings($name, tlv(0x30, $ec . $tail), true);
}
foreach (array('two fields' => '', 'swapped fields' => $point . $curve, 'duplicate context' => $curve . $curve,
    'empty parameters' => "\xa0\x00", 'wrong parameter tag' => tlv(0xa0, tlv(2, "\x01")),
    'wrong point tag' => tlv(0xa1, tlv(4, 'point')), 'two wrapped TLVs' => tlv(0xa1, "\x03\x01\x00\x05\x00")) as $name => $tail) {
    checkEncodings($name, tlv(0x30, $ec . $tail), false);
}
checkEncodings('short EC secret', tlv(0x30, tlv(2, "\x01") . tlv(4, str_repeat('k', 15)) . $point), false);

$der = file_get_contents(dirname(__FILE__) . '/fixtures/hmac-key-material/ec.spki.der');
$body = base64_encode($der);
foreach (array(4, 6, 10) as $width) {
    for ($boundary = 0; $boundary < 4; ++$boundary) {
        $dash = array_fill(0, 4, '-----');
        $dash[$boundary] = str_repeat('-', $width);
        checkKey("$width dashes at $boundary", $dash[0] . 'BEGIN FOO' . $dash[1] . "\n" . $body . "\n"
            . $dash[2] . 'END FOO' . $dash[3], false);
    }
}
foreach (array("\n", "\r\n", "\r") as $newline) {
    $header = $newline . 'Comment: example' . $newline . "\tcontinuation" . $newline . " \t" . $newline;
    checkKey('leading headers', block($header . $body), true);
}
foreach (array('no blank line' => "Comment: example\n" . $body,
    'late header' => "AAAA\nComment: example\n\n" . $body,
    'second section' => "Comment: first\n\nComment: second\n\n" . $body,
    'mid-body colon' => "AAAA\n:\n" . $body, 'last-line colon' => $body . "\n:",
    'extra padding' => $body . '===', 'embedded NUL' => $body . "\0",
    'empty body' => '') as $name => $text) {
    checkKey($name, block($text), false);
}
checkKey('R0 keeps extra dashes', '-' . block('nothing', 'PUBLIC KEY') . '-', true);
checkKey('mismatched label', "-----BEGIN FOO-----\n$body\n-----END foo-----", false);
checkKey('newline in label', block($body, "FOO\nBAR"), false);
checkKey('missing end', "-----BEGIN FOO-----\n$body", false);
checkKey('nested outer block', block($body . "\n" . block('not a key', 'OTHER')), false);
checkKey('nested inner block', block(block($body, 'OTHER')), true);
checkKey('late valid block', str_repeat(block('not a key') . "\n", 70) . block($body), true);

foreach (array("0\x80" . $der, "0\x85\0\0\0\0\x10" . $der, "0\x84\xff\xff\xff\xff" . $der,
    "0\x06\x3f\x04\0\0\0\0", "\0" . $der, $body . "\v", bin2hex($der)) as $index => $bytes) {
    checkKey("out of scope $index", $bytes, false);
}
echo "done\n";
?>
--EXPECT--
done
