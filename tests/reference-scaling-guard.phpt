--TEST--
Reference validation scales linearly with document size (performance guard)
--FILE--
<?php
require dirname(__DIR__).'/xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/*
 * Times validateReference() on a generated document shape at N and 4N elements,
 * REPS times each, interleaved. A linear resolver gives t(4N)/t(N) near 4; a
 * quadratic scan gives a ratio near 16 or more.
 * Bound 8.0: measured ratios are about 4.0 for linear trees and 15-20 for a quadratic scan on PHP 5.4/5.5.
 */
define('GUARD_N', 1500);
define('GUARD_REPS', 7);
define('GUARD_MAX_RATIO', 8.0);

function signedDoc($n)
{
    $xml = '<root>';
    for ($i = 0; $i < $n; $i++) {
        $xml .= '<e Id="e'.$i.'"><c>x</c></e>';
    }
    $xml .= '</root>';
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    $d = new XMLSecurityDSig();
    $d->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $xp = new DOMXPath($doc);
    $d->addReference($xp->query('//e[@Id="e0"]')->item(0), XMLSecurityDSig::SHA256,
        array(XMLSecurityDSig::EXC_C14N), array('overwrite' => false));
    $k = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
    $k->loadKey(__DIR__.'/privkey.pem', true);
    $d->sign($k);
    $d->appendSignature($doc->documentElement);
    return $doc->saveXML();
}

function timeValidate($signed)
{
    $doc = new DOMDocument();
    $doc->loadXML($signed);
    $v = new XMLSecurityDSig();
    $v->locateSignature($doc);
    $v->canonicalizeSignedInfo();
    $t = microtime(true);
    $ok = $v->validateReference();
    $ms = (microtime(true) - $t) * 1000;
    if ($ok !== true) {
        throw new RuntimeException('Reference did not validate');
    }
    return $ms;
}

function median($a)
{
    sort($a);
    return $a[(int) floor(count($a) / 2)];
}

$small = signedDoc(GUARD_N);
$large = signedDoc(4 * GUARD_N);
timeValidate($small);
timeValidate($large);
$ts = array();
$tl = array();
for ($i = 0; $i < GUARD_REPS; $i++) {
    $ts[] = timeValidate($small);
    $tl[] = timeValidate($large);
}
$ratio = median($tl) / median($ts);
if ($ratio > GUARD_MAX_RATIO) {
    printf("Ratio %.2f exceeds %.1f\n", $ratio, GUARD_MAX_RATIO);
} else {
    echo "Scaling ratio within bound\n";
}
?>
--EXPECT--
Scaling ratio within bound
