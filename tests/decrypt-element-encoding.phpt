--TEST--
decryptNode() replaces Element data given as UTF-16 or as UTF-8 with a byte order mark
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$parentXml = '<env xmlns:p="urn:p" xmlns="urn:d"><box><keep/></box></env>';
$text = "caf\u{e9} \u{2603} \u{1F600}";

/*
 * Pre-encoded UTF-16 inputs (base64; whitespace is ignored), so the test
 * needs no character set conversion extension. Each is shown in UTF-8.
 */
$utf16 = array(
    /* <?xml version="1.0" encoding="UTF-16"?><p:item xmlns:p="urn:p" xmlns:q="urn:q" a="\u{e9}"><q:v>$text</q:v></p:item> */
    'element LE' => base64_decode(<<<'B64'
PAA/AHgAbQBsACAAdgBlAHIAcwBpAG8AbgA9ACIAMQAuADAAIgAgAGUAbgBjAG8AZABpAG4A
ZwA9ACIAVQBUAEYALQAxADYAIgA/AD4APABwADoAaQB0AGUAbQAgAHgAbQBsAG4AcwA6AHAA
PQAiAHUAcgBuADoAcAAiACAAeABtAGwAbgBzADoAcQA9ACIAdQByAG4AOgBxACIAIABhAD0A
IgDpACIAPgA8AHEAOgB2AD4AYwBhAGYA6QAgAAMmIAA92ADePAAvAHEAOgB2AD4APAAvAHAA
OgBpAHQAZQBtAD4A
B64),
    'element BE' => base64_decode(<<<'B64'
ADwAPwB4AG0AbAAgAHYAZQByAHMAaQBvAG4APQAiADEALgAwACIAIABlAG4AYwBvAGQAaQBu
AGcAPQAiAFUAVABGAC0AMQA2ACIAPwA+ADwAcAA6AGkAdABlAG0AIAB4AG0AbABuAHMAOgBw
AD0AIgB1AHIAbgA6AHAAIgAgAHgAbQBsAG4AcwA6AHEAPQAiAHUAcgBuADoAcQAiACAAYQA9
ACIA6QAiAD4APABxADoAdgA+AGMAYQBmAOkAICYDACDYPd4AADwALwBxADoAdgA+ADwALwBw
ADoAaQB0AGUAbQA+
B64),
    /* <?xml version="1.0" encoding="UTF-16"?><p:item xmlns:p="urn:p"><p:a xmlns:p="urn:one">1</p:a><p:b xmlns:p="urn:two">2</p:b></p:item> */
    'siblings LE' => base64_decode(<<<'B64'
PAA/AHgAbQBsACAAdgBlAHIAcwBpAG8AbgA9ACIAMQAuADAAIgAgAGUAbgBjAG8AZABpAG4A
ZwA9ACIAVQBUAEYALQAxADYAIgA/AD4APABwADoAaQB0AGUAbQAgAHgAbQBsAG4AcwA6AHAA
PQAiAHUAcgBuADoAcAAiAD4APABwADoAYQAgAHgAbQBsAG4AcwA6AHAAPQAiAHUAcgBuADoA
bwBuAGUAIgA+ADEAPAAvAHAAOgBhAD4APABwADoAYgAgAHgAbQBsAG4AcwA6AHAAPQAiAHUA
cgBuADoAdAB3AG8AIgA+ADIAPAAvAHAAOgBiAD4APAAvAHAAOgBpAHQAZQBtAD4A
B64),
    /* <?xml version="1.0" encoding="UTF-16"?><!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a> */
    'doctype LE' => base64_decode(<<<'B64'
PAA/AHgAbQBsACAAdgBlAHIAcwBpAG8AbgA9ACIAMQAuADAAIgAgAGUAbgBjAG8AZABpAG4A
ZwA9ACIAVQBUAEYALQAxADYAIgA/AD4APAAhAEQATwBDAFQAWQBQAEUAIABhACAAWwA8ACEA
RQBOAFQASQBUAFkAIAB4ACAAIgB5ACIAPgBdAD4APABhAD4AJgB4ADsAPAAvAGEAPgA=
B64),
);

/* Replace an Element EncryptedData under <box> whose plaintext is $octets. */
function decryptIn($parentXml, $octets, $algorithm, $legacy) {
    $key = new XMLSecurityKey($algorithm);
    $key->generateSessionKey();
    $doc = new DOMDocument();
    $doc->loadXML($parentXml);
    $box = $doc->getElementsByTagName('box')->item(0);
    $cipher = base64_encode($key->encryptData($octets));
    $frag = $doc->createDocumentFragment();
    $frag->appendXML('<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="' . XMLSecEnc::Element . '">'
        . '<xenc:EncryptionMethod Algorithm="' . $algorithm . '"/>'
        . '<xenc:CipherData><xenc:CipherValue>' . $cipher . '</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>');
    $box->appendChild($frag);
    $before = $doc->saveXML();
    $dec = new XMLSecEnc();
    if ($legacy) {
        $dec->enableLegacyMode();
    }
    $dec->setNode($box->lastChild);
    $dec->type = XMLSecEnc::Element;
    try {
        $dec->decryptNode($key, true);
    } catch (Exception $e) {
        return array(null, $e, $before === $doc->saveXML());
    }
    return array($doc, null, true);
}

function describe($doc) {
    $box = $doc->getElementsByTagName('box')->item(0);
    $el = $box->lastChild;
    $inner = $el->firstChild;
    return sprintf(
        '%s {%s} text=%s inner=%s {%s} encrypted-left=%d',
        $el->nodeName,
        $el->namespaceURI,
        json_encode($el->textContent),
        $inner instanceof DOMElement ? $inner->nodeName : '-',
        $inner instanceof DOMElement ? $inner->namespaceURI : '-',
        $doc->getElementsByTagNameNS(XMLSecEnc::XMLENCNS, 'EncryptedData')->length
    );
}

$el = '<p:item xmlns:q="urn:q" a="' . "\u{e9}" . '"><q:v>' . $text . '</q:v></p:item>';
$cases = array(
    'UTF-16LE with BOM and declaration' => "\xFF\xFE" . $utf16['element LE'],
    'UTF-16BE with BOM and declaration' => "\xFE\xFF" . $utf16['element BE'],
    'UTF-16LE declaration without BOM' => $utf16['element LE'],
    'UTF-8 BOM without declaration' => "\xEF\xBB\xBF" . str_replace('<p:item ', '<p:item xmlns:p="urn:p" ', $el),
    'UTF-8 BOM, prefix from the parent' => "\xEF\xBB\xBF" . $el,
    'UTF-8 without BOM (fragment)' => $el,
    'UTF-8 BOM, default namespace from the parent' => "\xEF\xBB\xBF" . '<item>' . $text . '</item>',
);

foreach (array(false, true) as $legacy) {
    $algorithms = $legacy
        ? array(XMLSecurityKey::AES256_GCM, XMLSecurityKey::AES128_CBC)
        : array(XMLSecurityKey::AES256_GCM);
    foreach ($algorithms as $algorithm) {
        $mode = ($legacy ? 'legacy' : 'default') . ' ' . substr($algorithm, strpos($algorithm, '#') + 1);
        foreach ($cases as $label => $octets) {
            list($doc, $e) = decryptIn($parentXml, $octets, $algorithm, $legacy);
            echo "$mode, $label: " . ($doc ? describe($doc) : 'error: ' . $e->getMessage()) . "\n";
        }
        /* A DOCTYPE is still rejected, with the same error, and the document is unchanged. */
        $doctypes = array(
            'UTF-16LE' => "\xFF\xFE" . $utf16['doctype LE'],
            'UTF-8 BOM' => "\xEF\xBB\xBF" . '<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>',
        );
        foreach ($doctypes as $label => $octets) {
            list($doc, $e, $unchanged) = decryptIn($parentXml, $octets, $algorithm, $legacy);
            echo "$mode, DOCTYPE $label: "
                . ($doc ? 'unexpected success' : ($e->getMessage() === XMLSecurityKey::DECRYPTION_FAILURE ? 'uniform error' : $e->getMessage()))
                . ($e && $e->getPrevious() === null ? ', no previous' : '')
                . ($unchanged ? ', document unchanged' : ', document changed') . "\n";
        }
    }
}
/*
 * Namespace declarations stay where the data has them: two children that
 * bind p to different namespaces keep their own declarations, and the
 * replaced element gains none. Inclusive canonicalization of the result
 * matches that of the original element in the same place.
 */
$siblings = '<p:item xmlns:p="urn:p"><p:a xmlns:p="urn:one">1</p:a><p:b xmlns:p="urn:two">2</p:b></p:item>';
$siblingInputs = array(
    'UTF-8 declaration' => '<?xml version="1.0" encoding="UTF-8"?>' . $siblings,
    'UTF-8 without declaration' => $siblings,
    'UTF-8 BOM' => "\xEF\xBB\xBF" . $siblings,
    'UTF-16LE with BOM' => "\xFF\xFE" . $utf16['siblings LE'],
);
$reference = new DOMDocument();
$reference->loadXML(str_replace('<box><keep/></box>', '<box><keep/>' . $siblings . '</box>', $parentXml));
$referenceC14N = $reference->getElementsByTagName('box')->item(0)->lastChild->C14N();
foreach (array(false, true) as $legacy) {
    foreach ($siblingInputs as $label => $octets) {
        list($doc, $e) = decryptIn($parentXml, $octets, XMLSecurityKey::AES256_GCM, $legacy);
        $mode = $legacy ? 'legacy' : 'default';
        if (! $doc) {
            echo "$mode siblings, $label: error: " . $e->getMessage() . "\n";
            continue;
        }
        $box = $doc->getElementsByTagName('box')->item(0);
        echo "$mode siblings, $label: " . $doc->saveXML($box)
            . ' c14n-equal=' . var_export($box->lastChild->C14N() === $referenceC14N, true) . "\n";
    }
}
?>
--EXPECT--
default aes256-gcm, UTF-16LE with BOM and declaration: p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
default aes256-gcm, UTF-16BE with BOM and declaration: p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
default aes256-gcm, UTF-16LE declaration without BOM: p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
default aes256-gcm, UTF-8 BOM without declaration: p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
default aes256-gcm, UTF-8 BOM, prefix from the parent: p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
default aes256-gcm, UTF-8 without BOM (fragment): p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
default aes256-gcm, UTF-8 BOM, default namespace from the parent: item {urn:d} text="caf\u00e9 \u2603 \ud83d\ude00" inner=- {-} encrypted-left=0
default aes256-gcm, DOCTYPE UTF-16LE: uniform error, no previous, document unchanged
default aes256-gcm, DOCTYPE UTF-8 BOM: uniform error, no previous, document unchanged
legacy aes256-gcm, UTF-16LE with BOM and declaration: p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
legacy aes256-gcm, UTF-16BE with BOM and declaration: p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
legacy aes256-gcm, UTF-16LE declaration without BOM: p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
legacy aes256-gcm, UTF-8 BOM without declaration: p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
legacy aes256-gcm, UTF-8 BOM, prefix from the parent: p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
legacy aes256-gcm, UTF-8 without BOM (fragment): p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
legacy aes256-gcm, UTF-8 BOM, default namespace from the parent: item {urn:d} text="caf\u00e9 \u2603 \ud83d\ude00" inner=- {-} encrypted-left=0
legacy aes256-gcm, DOCTYPE UTF-16LE: uniform error, no previous, document unchanged
legacy aes256-gcm, DOCTYPE UTF-8 BOM: uniform error, no previous, document unchanged
legacy aes128-cbc, UTF-16LE with BOM and declaration: p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
legacy aes128-cbc, UTF-16BE with BOM and declaration: p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
legacy aes128-cbc, UTF-16LE declaration without BOM: p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
legacy aes128-cbc, UTF-8 BOM without declaration: p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
legacy aes128-cbc, UTF-8 BOM, prefix from the parent: p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
legacy aes128-cbc, UTF-8 without BOM (fragment): p:item {urn:p} text="caf\u00e9 \u2603 \ud83d\ude00" inner=q:v {urn:q} encrypted-left=0
legacy aes128-cbc, UTF-8 BOM, default namespace from the parent: item {urn:d} text="caf\u00e9 \u2603 \ud83d\ude00" inner=- {-} encrypted-left=0
legacy aes128-cbc, DOCTYPE UTF-16LE: uniform error, no previous, document unchanged
legacy aes128-cbc, DOCTYPE UTF-8 BOM: uniform error, no previous, document unchanged
default siblings, UTF-8 declaration: <box><keep/><p:item><p:a xmlns:p="urn:one">1</p:a><p:b xmlns:p="urn:two">2</p:b></p:item></box> c14n-equal=true
default siblings, UTF-8 without declaration: <box><keep/><p:item><p:a xmlns:p="urn:one">1</p:a><p:b xmlns:p="urn:two">2</p:b></p:item></box> c14n-equal=true
default siblings, UTF-8 BOM: <box><keep/><p:item><p:a xmlns:p="urn:one">1</p:a><p:b xmlns:p="urn:two">2</p:b></p:item></box> c14n-equal=true
default siblings, UTF-16LE with BOM: <box><keep/><p:item><p:a xmlns:p="urn:one">1</p:a><p:b xmlns:p="urn:two">2</p:b></p:item></box> c14n-equal=true
legacy siblings, UTF-8 declaration: <box><keep/><p:item><p:a xmlns:p="urn:one">1</p:a><p:b xmlns:p="urn:two">2</p:b></p:item></box> c14n-equal=true
legacy siblings, UTF-8 without declaration: <box><keep/><p:item><p:a xmlns:p="urn:one">1</p:a><p:b xmlns:p="urn:two">2</p:b></p:item></box> c14n-equal=true
legacy siblings, UTF-8 BOM: <box><keep/><p:item><p:a xmlns:p="urn:one">1</p:a><p:b xmlns:p="urn:two">2</p:b></p:item></box> c14n-equal=true
legacy siblings, UTF-16LE with BOM: <box><keep/><p:item><p:a xmlns:p="urn:one">1</p:a><p:b xmlns:p="urn:two">2</p:b></p:item></box> c14n-equal=true
