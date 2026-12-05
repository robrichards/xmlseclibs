--TEST--
decryptNode() keeps a <!DOCTYPE string in a comment, a CDATA section, an attribute value, or text, and still rejects a document type declaration
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

function decryptOctets($octets, $type, $legacy = false) {
    $key = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
    $key->generateSessionKey();
    $doc = new DOMDocument();
    $doc->loadXML('<root><holder/></root>');
    $holder = $doc->getElementsByTagName('holder')->item(0);
    $cipher = base64_encode($key->encryptData($octets));
    $frag = $doc->createDocumentFragment();
    $frag->appendXML(
        '<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="'.$type.'">'
        . '<xenc:CipherData><xenc:CipherValue>'.$cipher.'</xenc:CipherValue></xenc:CipherData>'
        . '</xenc:EncryptedData>'
    );
    $holder->parentNode->replaceChild($frag, $holder);
    $enc = new XMLSecEnc();
    if ($legacy) {
        $enc->enableLegacyMode();
    }
    $encData = $enc->locateEncryptedData($doc);
    $enc->setNode($encData);
    $enc->type = $type;
    $ret = $enc->decryptNode($key, true);
    return array($doc, $ret);
}

function describe($node) {
    if ($node instanceof DOMComment) {
        return 'comment '.json_encode($node->data, JSON_UNESCAPED_UNICODE);
    }
    if ($node instanceof DOMCdataSection) {
        return 'cdata '.json_encode($node->data, JSON_UNESCAPED_UNICODE);
    }
    if ($node instanceof DOMText) {
        return 'text '.json_encode($node->data, JSON_UNESCAPED_UNICODE);
    }
    if ($node instanceof DOMElement) {
        $attr = $node->hasAttribute('a') ? ' a='.json_encode($node->getAttribute('a'), JSON_UNESCAPED_UNICODE) : '';
        $child = $node->firstChild ? ' / '.describe($node->firstChild) : '';
        return 'element '.$node->tagName.$attr.$child;
    }
    return 'node '.$node->nodeType;
}

function tryIt($label, $octets, $type, $legacy = false) {
    try {
        list($doc, $ret) = decryptOctets($octets, $type, $legacy);
        $node = ($type === XMLSecEnc::Element && $ret instanceof DOMElement) ? $ret : $doc->documentElement;
        echo $label.': '.describe($node).' xml='.$doc->saveXML($node)."\n";
    } catch (Exception $e) {
        echo $label.': '.$e->getMessage()."\n";
    }
}

$E = XMLSecEnc::Element;
$C = XMLSecEnc::Content;
$cases = array(
    'comment' => array(
        $E, '<item><!-- <!DOCTYPE x> --></item>',
        $C, '<!-- <!DOCTYPE x> -->',
    ),
    'cdata' => array(
        $E, '<item><![CDATA[<!DOCTYPE x>]]></item>',
        $C, '<![CDATA[<!DOCTYPE x>]]>',
    ),
    'attr' => array(
        $E, '<item a="&lt;!DOCTYPE x"/>',
        $C, '<child a="&lt;!DOCTYPE x"/>',
    ),
    'text' => array(
        $E, '<item>&lt;!DOCTYPE x</item>',
        $C, '&lt;!DOCTYPE x',
    ),
);

foreach (array(false, true) as $legacy) {
    $mode = $legacy ? 'legacy' : 'default';
    foreach ($cases as $name => $pair) {
        tryIt($mode.' Element '.$name, $pair[1], $pair[0], $legacy);
        tryIt($mode.' Content '.$name, $pair[3], $pair[2], $legacy);
    }
    tryIt($mode.' Element declaration', '<!DOCTYPE item [<!ENTITY e "v">]><item>&e;</item>', $E, $legacy);
    tryIt($mode.' Content declaration', '<!DOCTYPE item><item/>', $C, $legacy);
}
?>
--EXPECT--
default Element comment: element item / comment " <!DOCTYPE x> " xml=<item><!-- <!DOCTYPE x> --></item>
default Content comment: element root / comment " <!DOCTYPE x> " xml=<root><!-- <!DOCTYPE x> --></root>
default Element cdata: element item / cdata "<!DOCTYPE x>" xml=<item><![CDATA[<!DOCTYPE x>]]></item>
default Content cdata: element root / cdata "<!DOCTYPE x>" xml=<root><![CDATA[<!DOCTYPE x>]]></root>
default Element attr: element item a="<!DOCTYPE x" xml=<item a="&lt;!DOCTYPE x"/>
default Content attr: element root / element child a="<!DOCTYPE x" xml=<root><child a="&lt;!DOCTYPE x"/></root>
default Element text: element item / text "<!DOCTYPE x" xml=<item>&lt;!DOCTYPE x</item>
default Content text: element root / text "<!DOCTYPE x" xml=<root>&lt;!DOCTYPE x</root>
default Element declaration: Failure decrypting Data
default Content declaration: Failure decrypting Data
legacy Element comment: element item / comment " <!DOCTYPE x> " xml=<item><!-- <!DOCTYPE x> --></item>
legacy Content comment: element root / comment " <!DOCTYPE x> " xml=<root><!-- <!DOCTYPE x> --></root>
legacy Element cdata: element item / cdata "<!DOCTYPE x>" xml=<item><![CDATA[<!DOCTYPE x>]]></item>
legacy Content cdata: element root / cdata "<!DOCTYPE x>" xml=<root><![CDATA[<!DOCTYPE x>]]></root>
legacy Element attr: element item a="<!DOCTYPE x" xml=<item a="&lt;!DOCTYPE x"/>
legacy Content attr: element root / element child a="<!DOCTYPE x" xml=<root><child a="&lt;!DOCTYPE x"/></root>
legacy Element text: element item / text "<!DOCTYPE x" xml=<item>&lt;!DOCTYPE x</item>
legacy Content text: element root / text "<!DOCTYPE x" xml=<root>&lt;!DOCTYPE x</root>
legacy Element declaration: Failure decrypting Data
legacy Content declaration: Failure decrypting Data
