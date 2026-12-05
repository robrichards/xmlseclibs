--TEST--
canonicalizeSignedInfo() passes each InclusiveNamespaces prefix to canonicalization once
--DESCRIPTION--
The PrefixList values of every InclusiveNamespaces child of
CanonicalizationMethod are combined in document order and a prefix listed
more than once is passed once. Canonicalization treats the list as a set,
so the canonical bytes are the same as with the repeated list.
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;

class PrefixRecorder extends XMLSecurityDSig {
    public $prefixList = 'not called';
    protected function canonicalizeData($node, $canonicalmethod, $arXPath = null, $prefixList = null) {
        $this->prefixList = $prefixList;
        return parent::canonicalizeData($node, $canonicalmethod, $arXPath, $prefixList);
    }
}

$xml = '<Root xmlns:a="urn:example:a" xmlns:b="urn:example:b" xmlns:c="urn:example:c">'
    .'<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#"><ds:SignedInfo>'
    .'<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">'
    .'<ec:InclusiveNamespaces PrefixList="b a"/><ec:InclusiveNamespaces PrefixList="a  b #default"/>'
    .'</ds:CanonicalizationMethod>'
    .'<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
    .'</ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature></Root>';
$doc = new DOMDocument();
$doc->loadXML($xml);
$v = new PrefixRecorder();
$v->locateSignature($doc);
$bytes = $v->canonicalizeSignedInfo();
echo 'prefix list: ', json_encode($v->prefixList), "\n";
$signedInfo = $doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'SignedInfo')->item(0);
echo 'same bytes as the repeated list: ',
    $bytes === $signedInfo->C14N(true, false, null, array('b', 'a', 'a', 'b', '#default')) ? 'yes' : 'no', "\n";
echo 'b and a are in the output: ', (strpos($bytes, 'xmlns:a=') !== false && strpos($bytes, 'xmlns:b=') !== false) ? 'yes' : 'no', "\n";
echo 'c is not: ', strpos($bytes, 'xmlns:c=') === false ? 'yes' : 'no', "\n";
?>
--EXPECT--
prefix list: ["b","a","#default"]
same bytes as the repeated list: yes
b and a are in the output: yes
c is not: yes
