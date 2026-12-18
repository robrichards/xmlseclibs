--TEST--
Reference validation and retained entity references in ID and non-ID attributes
--FILE--
<?php
require dirname(__DIR__).'/xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityDSig;

/* Records calls to the public transform and digest steps, then delegates to the parent. */
class RecordingXMLSecurityDSig extends XMLSecurityDSig
{
    public $transformCalls = 0;
    public $digestCalls = 0;

    public function processTransforms($refNode, $objData, $includeCommentNodes = true)
    {
        $this->transformCalls++;
        return parent::processTransforms($refNode, $objData, $includeCommentNodes);
    }

    public function validateDigest($refNode, $data)
    {
        $this->digestCalls++;
        return parent::validateDigest($refNode, $data);
    }
}

function check($condition, $message)
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

/* Sign //item (overwrite=false, exclusive C14N) and return the serialized document. */
function signed($xml)
{
    $doc = new DOMDocument();
    check($doc->loadXML($xml), 'Parsed document to sign');
    $item = $doc->getElementsByTagName('item')->item(0);
    $signer = new XMLSecurityDSig();
    $signer->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $signer->addReference($item, XMLSecurityDSig::SHA256, array(XMLSecurityDSig::EXC_C14N),
        array('overwrite' => false, 'force_uri' => true));
    $key = new RobRichards\XMLSecLibs\XMLSecurityKey(
        RobRichards\XMLSecLibs\XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
    $key->loadKey(__DIR__.'/privkey.pem', true);
    $signer->sign($key);
    $signer->appendSignature($doc->documentElement);
    return $doc->saveXML();
}

function publicKey()
{
    $key = new RobRichards\XMLSecLibs\XMLSecurityKey(
        RobRichards\XMLSecLibs\XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
    $key->loadKey(__DIR__.'/mycert.pem', true, true);
    return $key;
}

/*
 * Returns an array:
 *   'result'     'ok', 'failed: <validateReference message>', or
 *                'failed: canonicalizeSignedInfo: <message>' when SignedInfo canonicalization failed
 *   'c14n'       'skipped', 'ok', or the canonicalizeSignedInfo() exception message
 *   'verified'   true only if verify() returned 1
 *   'nodes'      getValidatedNodes() after the call(s)
 *   'transforms' processTransforms() calls
 *   'digest'     validateDigest() calls
 * When $canonicalize is false, canonicalizeSignedInfo() is skipped so that
 * validateReference() itself is exercised.
 */
function validate($xml, $idKeys = array(), $idNS = array(), $canonicalize = true)
{
    $doc = new DOMDocument();
    check((bool) @$doc->loadXML($xml), 'Parsed signed document');
    $reader = new RecordingXMLSecurityDSig();
    $reader->idKeys = $idKeys;
    $reader->idNS = $idNS;
    check($reader->locateSignature($doc) instanceof DOMElement, 'Located signature');
    $out = array('result' => 'ok', 'c14n' => 'skipped');
    if ($canonicalize) {
        try {
            @$reader->canonicalizeSignedInfo();
            $out['c14n'] = 'ok';
        } catch (Exception $error) {
            $out['c14n'] = $error->getMessage();
            $out['result'] = 'failed: canonicalizeSignedInfo: '.$error->getMessage();
        }
    }
    if ($out['result'] === 'ok') {
        try {
            $out['result'] = $reader->validateReference() === true ? 'ok' : 'failed: false';
        } catch (Exception $error) {
            $out['result'] = 'failed: '.$error->getMessage();
        }
    }
    try {
        $out['verified'] = @$reader->verify(publicKey()) === 1;
    } catch (Exception $error) {
        $out['verified'] = false;
    }
    $out['nodes'] = $reader->getValidatedNodes();
    $out['transforms'] = $reader->transformCalls;
    $out['digest'] = $reader->digestCalls;
    return $out;
}

/* Assert a rejection by validateReference(): message, null validated nodes. */
function checkRejected($r, $label)
{
    check($r['result'] === 'failed: Reference validation failed', $label.' rejected (got '.$r['result'].')');
    check($r['nodes'] === null, $label.' leaves no validated nodes (got '.gettype($r['nodes']).')');
}

/* Assert acceptance: ok, verified, and exactly $count validated nodes. */
function checkAccepted($r, $count, $label)
{
    check($r['result'] === 'ok', $label.' accepted (got '.$r['result'].')');
    check($r['verified'] === true, $label.' signature verifies');
    check(is_array($r['nodes']) && count($r['nodes']) === $count,
        $label.' has '.$count.' validated node(s) (got '.(is_array($r['nodes']) ? count($r['nodes']) : gettype($r['nodes'])).')');
}

function withDoctype($xml, $entity, $value)
{
    return preg_replace('/<root([ >])/', '<!DOCTYPE root [<!ENTITY '.$entity.' "'.$value.'">]><root\1', $xml, 1);
}

function retained($xml, $needle)
{
    return strpos($xml, $needle) !== false;
}

$plain = '<root><item Id="a1">v1</item><tail note="plain">t</tail></root>';

/* 1. The target's Id value is a retained entity reference. */
$s = signed('<!DOCTYPE root [<!ENTITY e "a1">]><root><item Id="&e;">v1</item></root>');
$s = str_replace('<item Id="&amp;e;">', '<item Id="&e;">', $s);
check(retained($s, 'Id="&e;"'), 'Entity reference retained in Id');
checkRejected(validate($s), 'Entity-valued target Id');
echo "Entity-valued target Id is rejected with no validated nodes\n";

/* 2. Decoy with an entity-valued Id plus the plain Id elsewhere. */
$s = withDoctype(signed('<root><item Id="a1">v1</item></root>'), 'e', 'a1');
$s = str_replace('</root>', '<item Id="&e;">other</item></root>', $s);
checkRejected(validate($s), 'Entity-valued decoy Id');
echo "Entity-valued decoy Id is rejected with no validated nodes\n";

/* 3. Positive case: entity reference only in a non-ID attribute outside the signed element. */
$s = withDoctype(signed($plain), 'co', 'ACME');
$s = str_replace('note="plain"', 'note="&co;"', $s);
check(retained($s, 'note="&co;"'), 'Entity reference retained in non-ID attribute');
checkAccepted(validate($s), 1, 'Entity reference in a non-ID attribute');
echo "Entity reference in a non-ID attribute keeps a valid reference valid, the signature verifies, one validated node\n";

/* 4. Prefixed idKey matches by local name: wsu:Id decoy, and x:Id decoy in another namespace. */
$s = signed('<root xmlns:wsu="urn:wsu"><item Id="w1">v1</item></root>');
$s = withDoctype($s, 'e', 'w1');
$s = str_replace('</root>', '<decoy wsu:Id="&e;">d</decoy></root>', $s);
checkRejected(validate($s, array('wsu:Id'), array('wsu' => 'urn:wsu')), 'Entity-valued wsu:Id decoy');
$s = signed('<root xmlns:wsu="urn:wsu" xmlns:x="urn:x"><item Id="w1">v1</item></root>');
$s = withDoctype($s, 'e', 'zzz');
$s = str_replace('</root>', '<decoy x:Id="&e;">d</decoy></root>', $s);
checkRejected(validate($s, array('wsu:Id'), array('wsu' => 'urn:wsu')),
    'Entity-valued x:Id decoy with wsu:Id configured (local-name match)');
echo "Entity-valued attributes with the local name of a prefixed idKey are rejected with no validated nodes\n";

/* 5. Configured prefixed local name other than Id: entity-valued wsu:Ticket. */
$s = signed('<root xmlns:wsu="urn:wsu" xmlns:x="urn:x"><item Id="a1">v1</item></root>');
$s = withDoctype($s, 'e', 'zzz');
$s = str_replace('</root>', '<decoy wsu:Ticket="&e;">d</decoy></root>', $s);
check(retained($s, 'wsu:Ticket="&e;"'), 'Entity reference retained in wsu:Ticket');
checkRejected(validate($s, array('wsu:Ticket'), array('wsu' => 'urn:wsu')), 'Entity-valued wsu:Ticket with wsu:Ticket configured');
checkAccepted(validate($s), 1, 'Entity-valued wsu:Ticket with default idKeys');
$s = str_replace('wsu:Ticket="&e;"', 'x:Ticket="&e;"', $s);
check(retained($s, 'x:Ticket="&e;"'), 'Entity reference retained in x:Ticket');
checkRejected(validate($s, array('wsu:Ticket'), array('wsu' => 'urn:wsu')),
    'Entity-valued x:Ticket with wsu:Ticket configured (local-name match)');
echo "Entity-valued Ticket attribute is rejected when wsu:Ticket is configured, and verifies with default idKeys\n";

/* 6. Entity-valued attribute named Id in an unrelated namespace.
      Accepted compatibility departure. */
$s = signed('<root><item Id="a1">v1</item></root>');
$s = withDoctype($s, 'e', 'zzz');
$s = preg_replace('/<root>/', '<root xmlns:o="urn:unrelated">', $s, 1);
$s = str_replace('</root>', '<decoy o:Id="&e;">d</decoy></root>', $s);
check(retained($s, 'o:Id="&e;"'), 'Entity reference retained in o:Id');
checkRejected(validate($s), 'Unrelated-namespace entity-valued Id');
echo "Unrelated-namespace entity-valued Id attribute is rejected with no validated nodes\n";

/* 7. Entity-valued eligible Id decoy whose value differs from the referenced
      fragment, with the valid target present once. Accepted compatibility departure. */
$s = signed('<root><item Id="a1">v1</item></root>');
$s = withDoctype($s, 'e', 'other');
$s = str_replace('</root>', '<decoy Id="&e;">d</decoy></root>', $s);
check(retained($s, 'Id="&e;"'), 'Entity reference retained in decoy Id');
checkRejected(validate($s), 'Entity-valued Id decoy with different value');
echo "Entity-valued Id decoy with a different value is rejected with no validated nodes\n";

/* 8. The local-name match is case-sensitive: entity-valued 'ID' with default idKeys. */
$s = signed('<root><item Id="a1">v1</item></root>');
$s = withDoctype($s, 'e', 'zzz');
$s = str_replace('</root>', '<decoy ID="&e;">d</decoy></root>', $s);
checkAccepted(validate($s), 1, 'Entity-valued ID with default idKeys');
echo "Entity-valued ID attribute with default idKeys is not rejected, the signature verifies, one validated node\n";

/* 9. The same document is rejected when 'ID' is a configured idKey. */
checkRejected(validate($s, array('ID')), 'Entity-valued ID with ID configured');
echo "Entity-valued ID attribute is rejected with no validated nodes when ID is a configured idKey\n";

/* 10. Entity-valued Id outside the signed subtree: the check covers the whole document. */
$s = signed('<root><wrap><item Id="a1">v1</item></wrap><other><deep Id="plain">x</deep></other></root>');
$s = withDoctype($s, 'e', 'zzz');
$s = str_replace('<deep Id="plain">', '<deep Id="&e;">', $s);
check(retained($s, '<deep Id="&e;">'), 'Entity reference retained in Id outside the signed subtree');
checkRejected(validate($s), 'Entity-valued Id outside the signed subtree');
echo "Entity-valued Id outside the signed subtree is rejected with no validated nodes\n";

/* 11. Retained entity reference in element content outside the signed element.
       validateReference() alone must fail before transforms or digest validation. */
$s = withDoctype(signed($plain), 'co', 'ACME');
$s = str_replace('<tail note="plain">t</tail>', '<tail note="plain">&co;</tail>', $s);
check(retained($s, '<tail note="plain">&co;</tail>'), 'Entity reference retained in element content');
$r = validate($s, array(), array(), false);
checkRejected($r, 'Element-content entity outside the signed element, validateReference alone');
check($r['transforms'] === 0, 'No processTransforms call (got '.$r['transforms'].')');
check($r['digest'] === 0, 'No validateDigest call (got '.$r['digest'].')');
echo "Element-content entity outside the signed element: validateReference alone fails with no validated nodes, no transforms, no digest check\n";

/* 12. Same document in the normal verification order: verification fails and no nodes
       are validated. Which step reports the failure is libxml-dependent and not pinned. */
$r = validate($s);
check($r['result'] !== 'ok', 'Element-content entity rejected in normal order');
check($r['verified'] === false, 'Element-content entity: verification fails in normal order');
check($r['nodes'] === null, 'Element-content entity: no validated nodes in normal order');
echo "Element-content entity in the normal verification order: verification fails with no validated nodes\n";

/* Sanity: the recording subclass counts the steps on a valid document. */
$r = validate(signed($plain));
checkAccepted($r, 1, 'Valid document');
check($r['transforms'] === 1 && $r['digest'] === 1, 'Recording subclass counts transforms and digest checks');
echo "Valid document: reference valid, signature verifies, one validated node, transforms and digest checked\n";
?>
--EXPECT--
Entity-valued target Id is rejected with no validated nodes
Entity-valued decoy Id is rejected with no validated nodes
Entity reference in a non-ID attribute keeps a valid reference valid, the signature verifies, one validated node
Entity-valued attributes with the local name of a prefixed idKey are rejected with no validated nodes
Entity-valued Ticket attribute is rejected when wsu:Ticket is configured, and verifies with default idKeys
Unrelated-namespace entity-valued Id attribute is rejected with no validated nodes
Entity-valued Id decoy with a different value is rejected with no validated nodes
Entity-valued ID attribute with default idKeys is not rejected, the signature verifies, one validated node
Entity-valued ID attribute is rejected with no validated nodes when ID is a configured idKey
Entity-valued Id outside the signed subtree is rejected with no validated nodes
Element-content entity outside the signed element: validateReference alone fails with no validated nodes, no transforms, no digest check
Element-content entity in the normal verification order: verification fails with no validated nodes
Valid document: reference valid, signature verifies, one validated node, transforms and digest checked
