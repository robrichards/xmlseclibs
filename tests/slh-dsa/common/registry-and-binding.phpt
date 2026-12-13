--TEST--
Internal SLH-DSA registry identifies and binds all 12 canonical SPKI variants
--FILE--
<?php
declare(strict_types=1);

use RobRichards\XMLSecLibs\Internal\SLHDSAAlgorithms;

require dirname(__DIR__, 3) . '/vendor/autoload.php';

$uriPrefix = 'http://www.w3.org/2026/08/xmldsig-more#';
$oidPrefix = '2.16.840.1.101.3.4.3.';
$expected = [
    ['slh-dsa-sha2-128s', 'SLH-DSA-SHA2-128s', 20, 32, 7856, 50, '3030300b0609608648016503040314032100'],
    ['slh-dsa-sha2-128f', 'SLH-DSA-SHA2-128f', 21, 32, 17088, 50, '3030300b0609608648016503040315032100'],
    ['slh-dsa-sha2-192s', 'SLH-DSA-SHA2-192s', 22, 48, 16224, 66, '3040300b0609608648016503040316033100'],
    ['slh-dsa-sha2-192f', 'SLH-DSA-SHA2-192f', 23, 48, 35664, 66, '3040300b0609608648016503040317033100'],
    ['slh-dsa-sha2-256s', 'SLH-DSA-SHA2-256s', 24, 64, 29792, 82, '3050300b0609608648016503040318034100'],
    ['slh-dsa-sha2-256f', 'SLH-DSA-SHA2-256f', 25, 64, 49856, 82, '3050300b0609608648016503040319034100'],
    ['slh-dsa-shake-128s', 'SLH-DSA-SHAKE-128s', 26, 32, 7856, 50, '3030300b060960864801650304031a032100'],
    ['slh-dsa-shake-128f', 'SLH-DSA-SHAKE-128f', 27, 32, 17088, 50, '3030300b060960864801650304031b032100'],
    ['slh-dsa-shake-192s', 'SLH-DSA-SHAKE-192s', 28, 48, 16224, 66, '3040300b060960864801650304031c033100'],
    ['slh-dsa-shake-192f', 'SLH-DSA-SHAKE-192f', 29, 48, 35664, 66, '3040300b060960864801650304031d033100'],
    ['slh-dsa-shake-256s', 'SLH-DSA-SHAKE-256s', 30, 64, 29792, 82, '3050300b060960864801650304031e034100'],
    ['slh-dsa-shake-256f', 'SLH-DSA-SHAKE-256f', 31, 64, 49856, 82, '3050300b060960864801650304031f034100'],
];

if (count((new ReflectionClass(SLHDSAAlgorithms::class))->getConstant('ALGORITHMS')) !== 12) {
    throw new RuntimeException('Expected exactly 12 registry entries');
}
$entries = [];
$fixtures = [];
foreach ($expected as [$suffix, $name, $arc, $keyBytes, $signatureBytes, $spkiBytes, $prefix]) {
    $uri = $uriPrefix . $suffix;
    $entry = [
        'uri' => $uri,
        'opensslName' => $name,
        'oid' => $oidPrefix . $arc,
        'publicKeyBytes' => $keyBytes,
        'signatureBytes' => $signatureBytes,
        'spkiBytes' => $spkiBytes,
    ];
    $der = hex2bin($prefix) . str_repeat("\x00\xff\x30\x80", intdiv($keyBytes, 4));
    if (strlen($der) !== $spkiBytes || SLHDSAAlgorithms::lookup($uri) !== $entry
        || SLHDSAAlgorithms::identify($der) !== $entry) {
        throw new RuntimeException("Incorrect lookup or identification for $suffix");
    }
    $entries[$uri] = $entry;
    $fixtures[$uri] = $der;
}
foreach (['uri', 'oid', 'opensslName'] as $field) {
    if (count(array_unique(array_column($entries, $field))) !== 12) {
        throw new RuntimeException("Duplicate $field");
    }
}
echo count($entries), " registry entries identified\n";

$matches = $mismatches = 0;
foreach ($fixtures as $actualUri => $der) {
    foreach ($entries as $requestedUri => $entry) {
        try {
            $identified = SLHDSAAlgorithms::assertMatches($der, $requestedUri);
        } catch (DomainException $e) {
            if ($actualUri === $requestedUri) {
                throw $e;
            }
            $mismatches++;
            continue;
        }
        if ($actualUri !== $requestedUri || $identified !== $entry) {
            throw new RuntimeException('Unexpected binding result');
        }
        $matches++;
    }
}
echo "$matches exact matches, $mismatches variant mismatches rejected\n";

$uri = $uriPrefix . 'slh-dsa-sha2-128s';
$rejected = 0;
foreach ([
    '',
    'slh-dsa-sha2-128s',
    $uriPrefix . 'slh-dsa-sha2-128',
    $uriPrefix . 'slh-dsa-sha2-128S',
    'https' . substr($uri, 4),
    $uri . ' ',
    $uri . "\0",
    $uriPrefix . 'hash-slh-dsa-sha2-128s',
] as $unknown) {
    foreach ([
        static fn () => SLHDSAAlgorithms::lookup($unknown),
        static fn () => SLHDSAAlgorithms::assertMatches($fixtures[$uri], $unknown),
    ] as $check) {
        try {
            $check();
        } catch (InvalidArgumentException $e) {
            $rejected++;
            continue;
        }
        throw new RuntimeException('Unexpected URI accepted');
    }
}
echo "$rejected unknown URI checks rejected\n";

$malformed = "\x30\x00";
try {
    SLHDSAAlgorithms::assertMatches($malformed, $uri . '-unknown');
    throw new RuntimeException('Unexpected URI accepted with malformed DER');
} catch (InvalidArgumentException) {
    echo "Unknown URI rejected before inspecting malformed DER\n";
}
try {
    SLHDSAAlgorithms::assertMatches($malformed, $uri);
    throw new RuntimeException('Malformed DER accepted with a known URI');
} catch (UnexpectedValueException) {
    echo "Malformed DER rejected for known URI\n";
}
?>
--EXPECT--
12 registry entries identified
12 exact matches, 132 variant mismatches rejected
16 unknown URI checks rejected
Unknown URI rejected before inspecting malformed DER
Malformed DER rejected for known URI
