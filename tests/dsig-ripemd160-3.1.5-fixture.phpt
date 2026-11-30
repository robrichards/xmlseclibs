--TEST--
A RIPEMD-160 DigestMethod signed by xmlseclibs 3.1.5 verifies in legacy mode only
--FILE--
<?php
/*
 * fixtures/xmlseclibs-3.1.5/rsa-sha256-ripemd160.xml was signed by
 * xmlseclibs 3.1.5 with tests/privkey.pem (see the fixture README).
 * Do not regenerate it with the current library.
 */
require(dirname(__FILE__) . '/../xmlseclibs.php');

use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

function pinnedKey()
{
    $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
    $key->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
    return $key;
}

function loadDoc()
{
    $doc = new DOMDocument();
    $doc->load(dirname(__FILE__) . '/fixtures/xmlseclibs-3.1.5/rsa-sha256-ripemd160.xml');
    return $doc;
}

function lowLevel($doc, $configure)
{
    $dsig = new XMLSecurityDSig();
    $configure($dsig);
    try {
        if (! $dsig->locateSignature($doc)) {
            return 'no signature';
        }
        $dsig->canonicalizeSignedInfo();
        $ref = $dsig->validateReference();
        $sig = $dsig->verify(pinnedKey());
        $nodes = $dsig->getValidatedNodes();
        return 'reference='.var_export($ref, true).' verify='.$sig.' nodes='.count($nodes);
    } catch (Exception $e) {
        return $e->getMessage();
    }
}

function document($doc, $configure)
{
    $dsig = new XMLSecurityDSig();
    $configure($dsig);
    try {
        return 'OK '.count($dsig->verifyDocument(pinnedKey(), $doc));
    } catch (Exception $e) {
        return $e->getMessage();
    }
}

$cases = array(
    'DEFAULT' => function ($d) {
    },
    'LEGACY' => function ($d) {
        $d->enableLegacyMode();
    },
    'LEGACY THEN DEFAULT LIST' => function ($d) {
        $d->enableLegacyMode();
        $d->allowedDigestAlgorithms = XMLSecurityDSig::DEFAULT_DIGEST_ALGORITHMS;
    },
    'LEGACY THEN SHA1 ONLY' => function ($d) {
        $d->enableLegacyMode();
        $d->allowedDigestAlgorithms = array(XMLSecurityDSig::SHA256, XMLSecurityDSig::SHA1);
    },
    'EXPLICIT ENTRY' => function ($d) {
        $d->allowedDigestAlgorithms[] = XMLSecurityDSig::RIPEMD160;
    },
);
foreach ($cases as $name => $configure) {
    echo $name, ' low: ', lowLevel(loadDoc(), $configure), "\n";
    echo $name, ' doc: ', document(loadDoc(), $configure), "\n";
}

/* Changed content still fails in legacy mode. */
$changed = loadDoc();
$changed->getElementsByTagName('Item')->item(0)->textContent = 'changed';
echo 'LEGACY CHANGED doc: ', document($changed, $cases['LEGACY']), "\n";

/* The default list is unchanged, and legacy mode adds RIPEMD-160 once. */
echo 'DEFAULT LIST: ', (XMLSecurityDSig::DEFAULT_DIGEST_ALGORITHMS === array(
    XMLSecurityDSig::SHA256, XMLSecurityDSig::SHA384, XMLSecurityDSig::SHA512) ? 'unchanged' : 'changed'), "\n";
$d = new XMLSecurityDSig();
$d->allowedDigestAlgorithms[] = XMLSecurityDSig::RIPEMD160;
$d->enableLegacyMode();
$d->enableLegacyMode();
echo 'LEGACY LIST: ', implode(' ', array_map(function ($u) {
    return substr($u, strrpos($u, '#') + 1);
}, $d->allowedDigestAlgorithms)), "\n";
?>
--EXPECT--
DEFAULT low: DigestMethod algorithm is not allowed: 'http://www.w3.org/2001/04/xmlenc#ripemd160'
DEFAULT doc: DigestMethod algorithm is not allowed: 'http://www.w3.org/2001/04/xmlenc#ripemd160'
LEGACY low: reference=true verify=1 nodes=1
LEGACY doc: OK 1
LEGACY THEN DEFAULT LIST low: DigestMethod algorithm is not allowed: 'http://www.w3.org/2001/04/xmlenc#ripemd160'
LEGACY THEN DEFAULT LIST doc: DigestMethod algorithm is not allowed: 'http://www.w3.org/2001/04/xmlenc#ripemd160'
LEGACY THEN SHA1 ONLY low: DigestMethod algorithm is not allowed: 'http://www.w3.org/2001/04/xmlenc#ripemd160'
LEGACY THEN SHA1 ONLY doc: DigestMethod algorithm is not allowed: 'http://www.w3.org/2001/04/xmlenc#ripemd160'
EXPLICIT ENTRY low: reference=true verify=1 nodes=1
EXPLICIT ENTRY doc: OK 1
LEGACY CHANGED doc: Reference validation failed
DEFAULT LIST: unchanged
LEGACY LIST: sha256 sha384 sha512 ripemd160 sha1
