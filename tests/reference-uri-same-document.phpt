--TEST--
Same-document Reference URIs are the empty URI and URIs starting with '#'
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

function checkGetRefNodeID($uri)
{
    $doc = new DOMDocument();
    $doc->loadXML(
        '<ds:Reference xmlns:ds="http://www.w3.org/2000/09/xmldsig#" URI="'
        .htmlspecialchars($uri, ENT_QUOTES | ENT_XML1, 'UTF-8').'"/>'
    );
    $dsig = new XMLSecurityDSig();
    return $dsig->getRefNodeID($doc->documentElement);
}

function checkReferences($uri, $legacy = false)
{
    $doc = new DOMDocument();
    $doc->loadXML(
        '<?xml version="1.0"?>'
        .'<Root>'
        .'<A Id="id">payload</A>'
        .'<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
        .'  <ds:SignedInfo>'
        .'    <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
        .'    <ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha256"/>'
        .'    <ds:Reference URI="'.htmlspecialchars($uri, ENT_QUOTES | ENT_XML1, 'UTF-8').'">'
        .'      <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
        .'      <ds:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</ds:DigestValue>'
        .'    </ds:Reference>'
        .'  </ds:SignedInfo>'
        .'  <ds:SignatureValue>AA==</ds:SignatureValue>'
        .'</ds:Signature>'
        .'</Root>'
    );
    $dsig = new XMLSecurityDSig();
    if ($legacy) {
        $dsig->enableLegacyMode();
    }
    $dsig->allowedDigestAlgorithms = array(XMLSecurityDSig::SHA256);
    $dsig->locateSignature($doc);
    $dsig->canonicalizeSignedInfo();
    try {
        $dsig->validateReference();
        return 'valid';
    } catch (Exception $e) {
        return $e->getMessage();
    }
}

function verifySigned($target, $uriOptions, $legacy = false)
{
    $doc = new DOMDocument();
    $doc->loadXML('<Root><A Id="id">payload</A></Root>');
    $node = $target === 'document' ? $doc : $doc->getElementsByTagName('A')->item(0);
    $signer = new XMLSecurityDSig();
    $signer->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $signer->addReference(
        $node,
        XMLSecurityDSig::SHA256,
        array(XMLSecurityDSig::ENVELOPED, XMLSecurityDSig::EXC_C14N),
        $uriOptions
    );
    $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
    $key->loadKey(dirname(__FILE__) . '/privkey.pem', true);
    $signer->sign($key);
    $signer->appendSignature($doc->documentElement);

    $verifier = new XMLSecurityDSig();
    if ($legacy) {
        $verifier->enableLegacyMode();
    }
    $pub = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
    $pub->loadKey(dirname(__FILE__) . '/mycert.pem', true);
    $written = $doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Reference')->item(0)->getAttribute('URI');
    $nodes = $verifier->verifyDocument($pub, $doc);
    return 'uri='.var_export($written, true).' verified '.count($nodes);
}

$rejected = array('0#id', '?#id', '//0#id', '0:#id');
foreach ($rejected as $uri) {
    echo 'id '.$uri.': '.var_export(checkGetRefNodeID($uri), true)."\n";
    echo 'ref '.$uri.': '.checkReferences($uri)."\n";
    echo 'ref legacy '.$uri.': '.checkReferences($uri, true)."\n";
}

echo 'id empty: '.var_export(checkGetRefNodeID(''), true)."\n";
echo 'id #id: '.var_export(checkGetRefNodeID('#id'), true)."\n";
echo 'empty: '.verifySigned('document', array('force_uri' => true))."\n";
echo 'empty legacy: '.verifySigned('document', array('force_uri' => true), true)."\n";
echo '#id: '.verifySigned('element', array('id_name' => 'Id', 'overwrite' => false))."\n";
echo '#id legacy: '.verifySigned('element', array('id_name' => 'Id', 'overwrite' => false), true)."\n";
?>
--EXPECTF--
id 0#id: NULL
ref 0#id: Reference URI must be a same-document reference
ref legacy 0#id: Reference URI must be a same-document reference
id ?#id: NULL
ref ?#id: Reference URI must be a same-document reference
ref legacy ?#id: Reference URI must be a same-document reference
id //0#id: NULL
ref //0#id: Reference URI must be a same-document reference
ref legacy //0#id: Reference URI must be a same-document reference
id 0:#id: NULL
ref 0:#id: Reference URI must be a same-document reference
ref legacy 0:#id: Reference URI must be a same-document reference
id empty: NULL
id #id: 'id'
empty: uri='' verified 1
empty legacy: uri='' verified 1
#id: uri='#id' verified 1
#id legacy: uri='#id' verified 1
