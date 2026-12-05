--TEST--
A SignedInfo over a limit is rejected before SignedInfo is canonicalized
--DESCRIPTION--
verifyDocument(), verify(), canonicalizeSignedInfo() and sign() check
SignedInfo against $maxSignedInfoNodes and $maxSignedInfoNamespaces before
canonicalizeData() is called for SignedInfo. Only canonicalizeData() calls
for SignedInfo are counted; reference digests made by addReference() are
not. Covered in default and legacy mode.
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

class RecordingDSig extends XMLSecurityDSig {
    public $signedInfoCalls = 0;

    protected function canonicalizeData($node, $canonicalmethod, $arXPath = null, $prefixList = null) {
        if ($node instanceof DOMElement && $node->localName === 'SignedInfo'
            && $node->namespaceURI === XMLSecurityDSig::XMLDSIGNS) {
            $this->signedInfoCalls++;
        }
        return parent::canonicalizeData($node, $canonicalmethod, $arXPath, $prefixList);
    }
}

function publicKey() {
    $k = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
    $k->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
    return $k;
}
function privateKey() {
    $k = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
    $k->loadKey(dirname(__FILE__) . '/privkey.pem', true);
    return $k;
}

/* Ten References and three declarations on the ancestors of SignedInfo; the signature bytes are wrong. */
$ref = '<ds:Reference URI="#r1"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
    .'<ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>';
$xml = '<app:Response xmlns:app="urn:example:app" xmlns:x="urn:example:x" Id="r1">'
    .'<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>'
    .'<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
    .'<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
    .str_repeat($ref, 10)
    .'</ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature></app:Response>';

$configs = array(
    'nodes over' => array('maxSignedInfoNodes' => 20),
    'namespaces over' => array('maxSignedInfoNamespaces' => 2),
    'within limits' => array(),
);
$entries = array(
    'verifyDocument' => function ($v, $doc) { $v->verifyDocument(publicKey(), $doc); },
    'verify' => function ($v, $doc) { $v->locateSignature($doc); return $v->verify(publicKey()); },
    'canonicalizeSignedInfo' => function ($v, $doc) { $v->locateSignature($doc); $v->canonicalizeSignedInfo(); },
);

foreach (array(false, true) as $legacy) {
    $mode = $legacy ? 'legacy' : 'default';
    foreach ($entries as $entry => $call) {
        foreach ($configs as $label => $limits) {
            $doc = new DOMDocument();
            $doc->loadXML($xml);
            $v = new RecordingDSig();
            if ($legacy) {
                $v->enableLegacyMode();
            }
            foreach ($limits as $name => $value) {
                $v->$name = $value;
            }
            try {
                $result = $call($v, $doc);
                $result = $result === null ? 'returned' : var_export($result, true);
            } catch (Exception $e) {
                $result = $e->getMessage();
            }
            echo $mode, ' ', $entry, ' ', $label, ': SignedInfo canonicalizations=', $v->signedInfoCalls, ' ', $result, "\n";
        }
    }

    /* sign() without a parent node: a SignedInfo with three References is over 10 nodes and has one declaration. */
    $signConfigs = array(
        'nodes over' => array('maxSignedInfoNodes' => 10),
        'namespaces over' => array('maxSignedInfoNamespaces' => 0),
        'within limits' => array(),
    );
    foreach ($signConfigs as $label => $limits) {
        $doc = new DOMDocument();
        $doc->loadXML('<app:Response xmlns:app="urn:example:app" Id="r1"><app:Assertion>ok</app:Assertion></app:Response>');
        $s = new RecordingDSig();
        if ($legacy) {
            $s->enableLegacyMode();
        }
        $s->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
        for ($i = 0; $i < 3; $i++) {
            $s->addReference($doc->documentElement, XMLSecurityDSig::SHA256, array(XMLSecurityDSig::EXC_C14N), array('overwrite' => false));
        }
        foreach ($limits as $name => $value) {
            $s->$name = $value;
        }
        try {
            $s->sign(privateKey());
            $result = 'signed';
        } catch (Exception $e) {
            $result = $e->getMessage();
        }
        echo $mode, ' sign ', $label, ': SignedInfo canonicalizations=', $s->signedInfoCalls, ' ', $result, "\n";
    }
}
?>
--EXPECT--
default verifyDocument nodes over: SignedInfo canonicalizations=0 Too many nodes in SignedInfo with a max allowed of 20
default verifyDocument namespaces over: SignedInfo canonicalizations=0 Too many namespace declarations for SignedInfo with a max allowed of 2
default verifyDocument within limits: SignedInfo canonicalizations=1 Signature validation failed
default verify nodes over: SignedInfo canonicalizations=0 Too many nodes in SignedInfo with a max allowed of 20
default verify namespaces over: SignedInfo canonicalizations=0 Too many namespace declarations for SignedInfo with a max allowed of 2
default verify within limits: SignedInfo canonicalizations=1 0
default canonicalizeSignedInfo nodes over: SignedInfo canonicalizations=0 Too many nodes in SignedInfo with a max allowed of 20
default canonicalizeSignedInfo namespaces over: SignedInfo canonicalizations=0 Too many namespace declarations for SignedInfo with a max allowed of 2
default canonicalizeSignedInfo within limits: SignedInfo canonicalizations=1 returned
default sign nodes over: SignedInfo canonicalizations=0 Too many nodes in SignedInfo with a max allowed of 10
default sign namespaces over: SignedInfo canonicalizations=0 Too many namespace declarations for SignedInfo with a max allowed of 0
default sign within limits: SignedInfo canonicalizations=1 signed
legacy verifyDocument nodes over: SignedInfo canonicalizations=0 Too many nodes in SignedInfo with a max allowed of 20
legacy verifyDocument namespaces over: SignedInfo canonicalizations=0 Too many namespace declarations for SignedInfo with a max allowed of 2
legacy verifyDocument within limits: SignedInfo canonicalizations=1 Signature validation failed
legacy verify nodes over: SignedInfo canonicalizations=0 Too many nodes in SignedInfo with a max allowed of 20
legacy verify namespaces over: SignedInfo canonicalizations=0 Too many namespace declarations for SignedInfo with a max allowed of 2
legacy verify within limits: SignedInfo canonicalizations=1 0
legacy canonicalizeSignedInfo nodes over: SignedInfo canonicalizations=0 Too many nodes in SignedInfo with a max allowed of 20
legacy canonicalizeSignedInfo namespaces over: SignedInfo canonicalizations=0 Too many namespace declarations for SignedInfo with a max allowed of 2
legacy canonicalizeSignedInfo within limits: SignedInfo canonicalizations=1 returned
legacy sign nodes over: SignedInfo canonicalizations=0 Too many nodes in SignedInfo with a max allowed of 10
legacy sign namespaces over: SignedInfo canonicalizations=0 Too many namespace declarations for SignedInfo with a max allowed of 0
legacy sign within limits: SignedInfo canonicalizations=1 signed
