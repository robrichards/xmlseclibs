--TEST--
add509Cert() keeps &, <, > and non-ASCII text of the subject and issuer names
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;

foreach (array('default' => false, 'legacy' => true) as $label => $legacy) {
    $doc = new DOMDocument();
    $doc->loadXML('<root/>');
    $dsig = new XMLSecurityDSig();
    if ($legacy) {
        $dsig->enableLegacyMode();
    }
    $dsig->addReference($doc->documentElement, XMLSecurityDSig::SHA256);
    $dsig->add509Cert(file_get_contents(dirname(__FILE__) . '/cert-markup-chars.pem'), true, false, array('subjectName' => true, 'issuerSerial' => true));

    /* Read the names back from serialized XML, as a receiver would. */
    $xml = new DOMDocument();
    $xml->loadXML($dsig->sigNode->ownerDocument->saveXML());
    $xp = new DOMXPath($xml);
    $xp->registerNamespace('ds', XMLSecurityDSig::XMLDSIGNS);
    foreach (array('X509SubjectName', 'X509IssuerName') as $name) {
        $node = $xp->query('//ds:' . $name)->item(0);
        echo "$label $name: " . ($node === null ? '(absent)' : $node->textContent) . "\n";
    }
}
?>
--EXPECT--
default X509SubjectName: CN=Renée "Q" 'x',OU=Research & Development,O=Acme & Sons <HQ>,C=US
default X509IssuerName: CN=Renée "Q" 'x',OU=Research & Development,O=Acme & Sons <HQ>,C=US
legacy X509SubjectName: CN=Renée "Q" 'x',OU=Research & Development,O=Acme & Sons <HQ>,C=US
legacy X509IssuerName: CN=Renée "Q" 'x',OU=Research & Development,O=Acme & Sons <HQ>,C=US
