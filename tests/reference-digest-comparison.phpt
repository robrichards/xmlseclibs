--TEST--
Reference digest comparison preserves binary values and Base64 decoding
--FILE--
<?php
require dirname(__FILE__) . '/../xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityDSig;

class ReferenceComparisonDigest extends XMLSecurityDSig
{
    public $raw;

    public function calculateDigest($digestAlgorithm, $data, $encode = true)
    {
        if ($encode !== false) {
            echo "Expected raw digest\n";
        }
        return $this->raw;
    }
}

function checkDigestComparison($label, $actual, $expected)
{
    if ($actual !== $expected) {
        echo $label, " failed\n";
    }
}

$document = new DOMDocument();
$document->loadXML('<Reference xmlns="' . XMLSecurityDSig::XMLDSIGNS . '"><DigestMethod Algorithm="'
    . XMLSecurityDSig::SHA256 . '"/><DigestValue/></Reference>');
$reference = $document->documentElement;
$value = $reference->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'DigestValue')->item(0);
$data = "input\x00\xff";
$digest = new XMLSecurityDSig();
$raw = hash('sha256', $data, true);

foreach (array(base64_encode($raw), " \n" . base64_encode($raw) . "!?\n") as $encoded) {
    $value->nodeValue = $encoded;
    checkDigestComparison('matching digest', $digest->validateDigest($reference, $data), true);
}
foreach (array(0, 16, 31) as $position) {
    $different = $raw;
    $different[$position] = chr(ord($raw[$position]) ^ 1);
    $value->nodeValue = base64_encode($different);
    checkDigestComparison('same length mismatch at ' . $position, $digest->validateDigest($reference, $data), false);
}
foreach (array('', substr($raw, 1), $raw . "\x00") as $different) {
    $value->nodeValue = base64_encode($different);
    checkDigestComparison('different length', $digest->validateDigest($reference, $data), false);
}

$fixture = new ReferenceComparisonDigest();
$fixture->raw = "\xc3\xa9\x00A";
foreach (array(
    array("\xc3\xa9\x00A", true),
    array("\xc3\xa9\x00B", false),
    array("e\x00A", false),
) as $case) {
    $value->nodeValue = base64_encode($case[0]);
    checkDigestComparison('byte comparison', $fixture->validateDigest($reference, $data), $case[1]);
}
$resource = fopen('php://memory', 'r+');
$value->nodeValue = base64_encode('123');
foreach (array(null, false, 123, array(), new stdClass(), $resource) as $raw) {
    $fixture->raw = $raw;
    checkDigestComparison('unsupported digest ' . gettype($raw), $fixture->validateDigest($reference, $data), false);
}
fclose($resource);

$method = $reference->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'DigestMethod')->item(0);
$method->setAttribute('Algorithm', 'urn:unsupported');
try {
    $digest->validateDigest($reference, $data);
    echo "Missing algorithm error\n";
} catch (Exception $error) {
    checkDigestComparison('algorithm error', $error->getMessage(), 'Cannot validate digest: Unsupported Algorithm <urn:unsupported>');
}
echo "OK\n";
?>
--EXPECT--
OK
