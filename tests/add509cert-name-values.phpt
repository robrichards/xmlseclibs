--TEST--
add509Cert() writes every attribute of the subject and issuer names, including multi-valued RDNs
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;

function names($file, $legacy) {
    $doc = new DOMDocument();
    $doc->loadXML('<root/>');
    $dsig = new XMLSecurityDSig();
    if ($legacy) {
        $dsig->enableLegacyMode();
    }
    $dsig->addReference($doc->documentElement, XMLSecurityDSig::SHA256);
    $dsig->add509Cert(file_get_contents(dirname(__FILE__) . '/' . $file), true, false, array('subjectName' => true, 'issuerSerial' => true));
    $xp = new DOMXPath($dsig->sigNode->ownerDocument);
    $xp->registerNamespace('ds', XMLSecurityDSig::XMLDSIGNS);
    $out = array();
    foreach (array('X509SubjectName', 'X509IssuerName') as $name) {
        $node = $xp->query('//ds:' . $name)->item(0);
        $out[] = $name . ': ' . ($node === null ? '(absent)' : $node->nodeValue);
    }
    return implode("\n", $out);
}

foreach (array('default' => false, 'legacy' => true) as $label => $legacy) {
    /* CN and OU share one RDN; UID, GN and street use the OpenSSL names. */
    echo "$label multi-valued RDN\n" . names('cert-multi-rdn.pem', $legacy) . "\n";
    /* Repeated attribute types keep every value. */
    echo "$label repeated types\n" . names('cert-repeated-rdn.pem', $legacy) . "\n";
}
?>
--EXPECT--
default multi-valued RDN
X509SubjectName: CN=Alice,OU=Eng,emailAddress=a@example.com,street=1 Main St,GN=Al,UID=u1,DC=example,O=Acme Inc,ST=New York,C=US
X509IssuerName: CN=Alice,OU=Eng,emailAddress=a@example.com,street=1 Main St,GN=Al,UID=u1,DC=example,O=Acme Inc,ST=New York,C=US
default repeated types
X509SubjectName: CN=Bob,OU=Dept B,OU=Dept A,DC=com,DC=example,O=Acme Inc,C=US
X509IssuerName: CN=Bob,OU=Dept B,OU=Dept A,DC=com,DC=example,O=Acme Inc,C=US
legacy multi-valued RDN
X509SubjectName: CN=Alice,OU=Eng,emailAddress=a@example.com,street=1 Main St,GN=Al,UID=u1,DC=example,O=Acme Inc,ST=New York,C=US
X509IssuerName: CN=Alice,OU=Eng,emailAddress=a@example.com,street=1 Main St,GN=Al,UID=u1,DC=example,O=Acme Inc,ST=New York,C=US
legacy repeated types
X509SubjectName: CN=Bob,OU=Dept B,OU=Dept A,DC=com,DC=example,O=Acme Inc,C=US
X509IssuerName: CN=Bob,OU=Dept B,OU=Dept A,DC=com,DC=example,O=Acme Inc,C=US
