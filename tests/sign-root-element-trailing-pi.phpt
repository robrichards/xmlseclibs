--TEST--
A reference to the document element by ID digests only that element; a processing instruction after it stays outside the digest
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$priv = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
$priv->loadKey(dirname(__FILE__) . '/privkey.pem', true);
$pub = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
$pub->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);

/*
 * SHA-256 of the exclusive canonical form of <root Id="r1"><item>value</item></root>,
 * on its own and followed by "\n<?app-note trailing?>" (the whole
 * document), computed with lxml (Python) as a separate reference.
 */
const ELEMENT_DIGEST = 'G6kfjD9QCKLVtSxuCrDfDN/uP0+UghqyF7peJSH1byk=';
const DOCUMENT_DIGEST = 'q2nmsC+/DbjcRuS25+a/0S2lA6pGCBwE5OLgsdt6EFg=';

function newVerifier($legacy)
{
    $v = new XMLSecurityDSig();
    if ($legacy) {
        $v->enableLegacyMode();
    }
    return $v;
}

/* $target: 'id' (URI="#id"), 'empty' (URI=""), or 'omit' (no URI). */
function sign($xml, $target, $legacy)
{
    global $priv;
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    $s = newVerifier($legacy);
    $s->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $options = array('overwrite' => false);
    $node = $doc->documentElement;
    if ($target === 'empty') {
        $node = $doc;
        $options['force_uri'] = true;
    } elseif ($target === 'omit') {
        $options['omit_uri'] = true;
    }
    $s->addReference($node, XMLSecurityDSig::SHA256, array(XMLSecurityDSig::ENVELOPED, XMLSecurityDSig::EXC_C14N), $options);
    $s->sign($priv, $doc->documentElement);
    return $doc;
}

function digestOf(DOMDocument $doc)
{
    $x = new DOMXPath($doc);
    $x->registerNamespace('ds', XMLSecurityDSig::XMLDSIGNS);
    return $x->query('//ds:Reference/@URI')->length . ' URI, '
        . $x->query('//ds:DigestValue')->item(0)->textContent;
}

function verify(DOMDocument $doc, $legacy, $option = null)
{
    global $pub;
    $v = newVerifier($legacy);
    if ($option !== null) {
        $v->acceptPre5RootElementDigests = $option;
    }
    try {
        $nodes = $v->verifyDocument($pub, $doc);
        $node = reset($nodes);
        return 'verifies (' . ($node instanceof DOMDocument ? 'document' : $node->nodeName) . ')';
    } catch (Exception $e) {
        return $e->getMessage();
    }
}

function show($digest)
{
    if ($digest === ELEMENT_DIGEST) {
        return 'element digest';
    }
    if ($digest === DOCUMENT_DIGEST) {
        return 'document digest';
    }
    return $digest;
}

$withPi = '<root Id="r1"><item>value</item></root><?app-note trailing?>';
$plain = '<root Id="r1"><item>value</item></root>';

foreach (array('default' => false, 'legacy' => true) as $mode => $legacy) {
    echo "$mode:\n";
    foreach (array('id', 'empty', 'omit') as $target) {
        $doc = sign($withPi, $target, $legacy);
        list($uris, $digest) = explode(', ', digestOf($doc));
        echo "  sign $target with a trailing PI: $uris, " . show($digest) . ', ' . verify($doc, $legacy) . "\n";
    }

    $doc = sign($plain, 'id', $legacy);
    $doc->appendChild($doc->createProcessingInstruction('app-note', 'after signing'));
    echo '  id, PI added after the root after signing: ' . verify($doc, $legacy) . "\n";
    $doc = sign($plain, 'id', $legacy);
    $doc->insertBefore($doc->createProcessingInstruction('app-note', 'after signing'), $doc->documentElement);
    echo '  id, PI added before the root after signing: ' . verify($doc, $legacy) . "\n";
    $doc = sign($plain, 'id', $legacy);
    $doc->documentElement->firstChild->textContent = 'changed';
    $doc->appendChild($doc->createProcessingInstruction('app-note', 'after signing'));
    echo '  id, content changed and PI added: ' . verify($doc, $legacy) . "\n";
    foreach (array('empty', 'omit') as $target) {
        $doc = sign($plain, $target, $legacy);
        $doc->appendChild($doc->createProcessingInstruction('app-note', 'after signing'));
        echo "  $target, PI added after the root after signing: " . verify($doc, $legacy) . "\n";
    }
}

/*
 * root-element-pi-pre5.xml was signed by 5.0.0-dev before this change:
 * <root Id="r1"> by "#r1", with <?app-note trailing?> after the root, so
 * its digest covers the whole document.
 */
$pre5 = file_get_contents(dirname(__FILE__) . '/root-element-pi-pre5.xml');
function pre5($pre5, $edit = null)
{
    $doc = new DOMDocument();
    $doc->loadXML($pre5);
    if ($edit !== null) {
        $edit($doc);
    }
    return $doc;
}
echo "pre-5.0 signature:\n";
$doc = pre5($pre5);
list(, $digest) = explode(', ', digestOf($doc));
echo '  digest: ' . show($digest) . "\n";
echo '  default: ' . verify(pre5($pre5), false) . "\n";
echo '  default, acceptPre5RootElementDigests = true: ' . verify(pre5($pre5), false, true) . "\n";
echo '  legacy: ' . verify(pre5($pre5), true) . "\n";
echo '  legacy, acceptPre5RootElementDigests = false: ' . verify(pre5($pre5), true, false) . "\n";
echo '  legacy, PI removed: ' . verify(pre5($pre5, function ($d) { $d->removeChild($d->lastChild); }), true) . "\n";
echo '  legacy, PI changed: ' . verify(pre5($pre5, function ($d) { $d->lastChild->data = 'other'; }), true) . "\n";
echo '  legacy, content changed: ' . verify(pre5($pre5, function ($d) { $d->documentElement->firstChild->textContent = 'changed'; }), true) . "\n";
echo '  legacy, second PI added: ' . verify(pre5($pre5, function ($d) { $d->appendChild($d->createProcessingInstruction('app-note', 'more')); }), true) . "\n";

/* The low-level path applies the same rule. */
foreach (array('default' => false, 'legacy' => true) as $mode => $legacy) {
    $doc = pre5($pre5);
    $v = newVerifier($legacy);
    $v->locateSignature($doc);
    $v->canonicalizeSignedInfo();
    try {
        $v->validateReference();
        $nodes = $v->getValidatedNodes();
        echo "  validateReference() $mode: valid, " . implode(',', array_keys($nodes)) . ' => ' . $nodes['r1']->nodeName . "\n";
    } catch (Exception $e) {
        echo "  validateReference() $mode: " . $e->getMessage() . "\n";
    }
}
?>
--EXPECT--
default:
  sign id with a trailing PI: 1 URI, element digest, verifies (root)
  sign empty with a trailing PI: 1 URI, document digest, verifies (document)
  sign omit with a trailing PI: 0 URI, document digest, verifies (document)
  id, PI added after the root after signing: verifies (root)
  id, PI added before the root after signing: verifies (root)
  id, content changed and PI added: Reference validation failed
  empty, PI added after the root after signing: Reference validation failed
  omit, PI added after the root after signing: Reference validation failed
legacy:
  sign id with a trailing PI: 1 URI, element digest, verifies (root)
  sign empty with a trailing PI: 1 URI, document digest, verifies (document)
  sign omit with a trailing PI: 0 URI, document digest, verifies (document)
  id, PI added after the root after signing: verifies (root)
  id, PI added before the root after signing: verifies (root)
  id, content changed and PI added: Reference validation failed
  empty, PI added after the root after signing: Reference validation failed
  omit, PI added after the root after signing: Reference validation failed
pre-5.0 signature:
  digest: document digest
  default: Reference validation failed
  default, acceptPre5RootElementDigests = true: verifies (root)
  legacy: verifies (root)
  legacy, acceptPre5RootElementDigests = false: Reference validation failed
  legacy, PI removed: Reference validation failed
  legacy, PI changed: Reference validation failed
  legacy, content changed: Reference validation failed
  legacy, second PI added: Reference validation failed
  validateReference() default: Reference validation failed
  validateReference() legacy: valid, r1 => root
