--TEST--
SignatureMethod lookup and verification use one declaration and the configured algorithm
--FILE--
<?php
require dirname(__FILE__) . '/../xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

class SignatureMethodTestKey extends XMLSecurityKey
{
    public $verificationCalls = 0;
    public $verifiedData;

    public function verifySignature($data, $signature)
    {
        $this->verificationCalls++;
        $this->verifiedData = $data;
        return 0;
    }
}

function signatureWithMethod($declaration)
{
    $doc = new DOMDocument();
    $doc->loadXML('<ds:Signature xmlns:ds="' . XMLSecurityDSig::XMLDSIGNS . '" xmlns:ext="urn:example">'
        . '<ds:SignedInfo>' . $declaration . '</ds:SignedInfo>'
        . '<ds:SignatureValue>AA==</ds:SignatureValue></ds:Signature>');
    $signature = new XMLSecurityDSig();
    $signature->locateSignature($doc);
    $signature->canonicalizeSignedInfo();
    return $signature;
}

function checkRejected($signature, $key)
{
    $calls = $key->verificationCalls;
    try {
        $signature->verify($key);
        return false;
    } catch (Exception $e) {
        return $key->verificationCalls === $calls;
    }
}

$algorithm = XMLSecurityKey::RSA_SHA256;
$method = '<ds:SignatureMethod Algorithm="' . $algorithm . '"/>';
$key = new SignatureMethodTestKey($algorithm, array('type' => 'public'));
$signature = signatureWithMethod('<ext:SignatureMethod/>' . $method);
$located = $signature->locateKey($signature->sigNode);
echo 'qualified declaration: ', ($located->getAlgorithm() === $algorithm
    && $signature->verify($key) === 0 && $key->verificationCalls === 1 ? 'ok' : 'failed'), "\n";

foreach (array(
    'missing' => '',
    'duplicate' => $method . $method,
    'empty algorithm' => '<ds:SignatureMethod Algorithm=""/>',
    'qualified attribute' => '<ds:SignatureMethod ext:Algorithm="' . $algorithm . '"/>',
    'foreign declaration' => '<ext:SignatureMethod Algorithm="' . $algorithm . '"/>',
) as $label => $declaration) {
    $signature = signatureWithMethod($declaration);
    echo $label, ': ', ($signature->locateKey() === null && checkRejected($signature, $key) ? 'ok' : 'failed'), "\n";
}

$signature = signatureWithMethod($method);
$otherKey = new SignatureMethodTestKey(XMLSecurityKey::RSA_SHA384, array('type' => 'public'));
echo 'different key algorithm: ', (checkRejected($signature, $otherKey) ? 'ok' : 'failed'), "\n";

$withoutCanonicalization = new XMLSecurityDSig();
$withoutCanonicalization->locateSignature($signature->sigNode->ownerDocument);
echo 'verification dispatch without canonicalization: ', ($withoutCanonicalization->verify($key) === 0
    && $key->verifiedData === null ? 'ok' : 'failed'), "\n";

$secret = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
$secret->loadKey("\x00fixture\xff");
$signer = new XMLSecurityDSig();
$signer->setCanonicalMethod(XMLSecurityDSig::C14N);
$signer->sign($secret);
$signedInfo = $signer->sigNode->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'SignedInfo')->item(0);
$signedInfo->setAttributeNS('http://www.w3.org/2000/xmlns/', 'xmlns:secdsig', 'urn:scoped-example');
$signatureValue = $signer->sigNode->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'SignatureValue')->item(0);
$signatureValue->nodeValue = base64_encode($secret->signData($signer->canonicalizeSignedInfo()));
$secondSigner = new XMLSecurityDSig();
$secondSigner->setCanonicalMethod(XMLSecurityDSig::C14N);
$secondSigner->sign($secret);
$doc = new DOMDocument();
$doc->loadXML('<samples/>');
$doc->documentElement->appendChild($doc->importNode($signer->sigNode, true));
$doc->documentElement->appendChild($doc->importNode($secondSigner->sigNode, true));
$reader = new XMLSecurityDSig();
$reader->locateSignature($doc);
$reader->canonicalizeSignedInfo();
$located = $reader->locateKey();
echo 'scoped namespace in a valid signature: ', ($located instanceof XMLSecurityKey
    && $located->getAlgorithm() === XMLSecurityKey::HMAC_SHA1
    && $reader->verify($secret) === true ? 'ok' : 'failed'), "\n";
$reader->locateSignature($doc, 1);
$reader->canonicalizeSignedInfo();
echo 'verification after reselection and canonicalization: ', ($reader->verify($secret) === true ? 'ok' : 'failed'), "\n";
?>
--EXPECT--
qualified declaration: ok
missing: ok
duplicate: ok
empty algorithm: ok
qualified attribute: ok
foreign declaration: ok
different key algorithm: ok
verification dispatch without canonicalization: ok
scoped namespace in a valid signature: ok
verification after reselection and canonicalization: ok
