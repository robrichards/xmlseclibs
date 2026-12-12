--TEST--
Internal SLH-DSA registry rejects noncanonical and unrelated SPKI encodings
--FILE--
<?php
declare(strict_types=1);

use RobRichards\XMLSecLibs\Internal\SLHDSAAlgorithms;

require dirname(__DIR__, 3) . '/vendor/autoload.php';

$uri = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s';
$spki = base64_decode('MDAwCwYJYIZIAWUDBAMUAyEA2Ze/s2Px2q+1/KUHXv6a8f9QSYOVWYm2LCQxjWrG+No=', true);
$oid = substr($spki, 4, 11);
$key = substr($spki, 18);
$tlv = static fn (string $tag, string $content): string => $tag . chr(strlen($content)) . $content;
$sequence = static fn (string $content): string => $tlv("\x30", $content);
$algorithm = $sequence($oid);
$bitString = $tlv("\x03", "\x00" . $key);
if (SLHDSAAlgorithms::identify($spki)['uri'] !== $uri || $sequence($algorithm . $bitString) !== $spki) {
    throw new RuntimeException('Canonical fixture does not match its algorithm');
}

$cases = [
    'empty' => '',
    'truncated header' => substr($spki, 0, 17),
    'truncated object' => substr($spki, 0, -1),
    'trailing byte' => $spki . "\x00",
    'leading byte' => "\x00" . $spki,
    'two objects' => $spki . $spki,
    'short key with consistent lengths' => $sequence($algorithm . $tlv("\x03", "\x00" . substr($key, 1))),
    'long key with consistent lengths' => $sequence($algorithm . $tlv("\x03", "\x00" . $key . "\x00")),
    'key size for a different entry' => $sequence($algorithm . $tlv("\x03", "\x00" . $key . str_repeat("\x00", 16))),
    'outer tag' => substr_replace($spki, "\x31", 0, 1),
    'AlgorithmIdentifier tag' => substr_replace($spki, "\x31", 2, 1),
    'OID tag' => substr_replace($spki, "\x04", 4, 1),
    'BIT STRING tag' => substr_replace($spki, "\x04", 15, 1),
    'outer length mismatch' => substr_replace($spki, "\x2f", 1, 1),
    'AlgorithmIdentifier length mismatch' => substr_replace($spki, "\x0c", 3, 1),
    'OID length mismatch' => substr_replace($spki, "\x08", 5, 1),
    'BIT STRING length mismatch' => substr_replace($spki, "\x20", 16, 1),
    'indefinite outer length' => "\x30\x80" . $algorithm . $bitString . "\x00\x00",
    'indefinite AlgorithmIdentifier length' => $sequence("\x30\x80" . $oid . "\x00\x00" . $bitString),
    'long-form outer length' => "\x30\x81\x30" . $algorithm . $bitString,
    'long-form AlgorithmIdentifier length' => $sequence("\x30\x81\x0b" . $oid . $bitString),
    'long-form OID length' => $sequence($sequence("\x06\x81\x09" . substr($oid, 2)) . $bitString),
    'long-form BIT STRING length' => $sequence($algorithm . "\x03\x81\x21\x00" . $key),
    'NULL parameters' => $sequence($sequence($oid . "\x05\x00") . $bitString),
    'other parameters' => $sequence($sequence($oid . "\x04\x01\x00") . $bitString),
    'extra outer field' => $sequence($algorithm . $bitString . "\x05\x00"),
    'nonzero unused bits' => substr_replace($spki, "\x01", 17, 1),
    'wrapped payload' => $sequence($algorithm . $tlv("\x03", "\x00" . $tlv("\x04", $key))),
    'unknown OID' => substr_replace($spki, "\x7f", 14, 1),
    'nonminimal OID arc' => $sequence($sequence($tlv("\x06", substr($oid, 2, 8) . "\x80\x14")) . $bitString),
    'HashSLH-DSA SHA2-128s' => substr_replace($spki, "\x23", 14, 1),
    'ML-DSA-44 OID' => substr_replace($spki, "\x11", 14, 1),
    'Ed25519 SPKI' => $sequence(hex2bin('300506032b6570') . $bitString),
    'OID present only in payload' => $sequence($sequence(substr($oid, 0, -1) . "\x7f")
        . $tlv("\x03", "\x00" . $oid . substr($key, strlen($oid)))),
];

foreach ($cases as $name => $der) {
    foreach ([
        static fn () => SLHDSAAlgorithms::identify($der),
        static fn () => SLHDSAAlgorithms::assertMatches($der, $uri),
    ] as $check) {
        try {
            $check();
        } catch (UnexpectedValueException $e) {
            continue;
        }
        throw new RuntimeException("Unexpected SPKI accepted: $name");
    }
}
echo count($cases), " invalid SPKIs rejected by identification and binding\n";
?>
--EXPECT--
34 invalid SPKIs rejected by identification and binding
