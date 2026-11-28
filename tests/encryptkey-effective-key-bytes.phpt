--TEST--
encryptKey() wraps the key bytes the data cipher uses, for RSA-OAEP and RSA-1.5, in default and legacy mode
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$publicPem = dirname(__FILE__) . '/mycert.pem';
$privatePem = dirname(__FILE__) . '/privkey.pem';

/*
 * Encrypt with a data key of $length bytes, then decrypt through the public
 * unwrap and data-decrypt calls. Returns the outcome and the unwrapped length.
 */
function roundTrip($dataAlgorithm, $transportAlgorithm, $legacy, $length)
{
    global $publicPem, $privatePem;

    $session = new XMLSecurityKey($dataAlgorithm);
    $session->loadKey(str_repeat('k', $length));

    $doc = new DOMDocument();
    $doc->loadXML('<Root>payload</Root>');
    $enc = new XMLSecEnc();
    $enc->setNode($doc->documentElement);
    $enc->type = XMLSecEnc::Element;
    $wrap = new XMLSecurityKey($transportAlgorithm, array('type' => 'public'));
    $wrap->loadKey($publicPem, true, true);
    $enc->encryptKey($wrap, $session);
    $enc->encryptNode($session);

    $dec = new XMLSecEnc();
    if ($legacy) {
        $dec->enableLegacyMode();
    }
    $dec->setNode($dec->locateEncryptedData($doc));
    $dec->type = XMLSecEnc::Element;
    $dataKey = $dec->locateKey();
    $unwrap = $dec->locateKeyInfo($dataKey);
    $unwrap->loadKey($privatePem, true);
    try {
        $raw = $unwrap->encryptedCtx->decryptKey($unwrap);
        $dataKey->loadKey($raw);
        $dec->decryptNode($dataKey, true);
    } catch (Exception $e) {
        return 'FAILED: '.$e->getMessage();
    }
    $same = $session->key === str_repeat('k', $length) ? 'input kept' : 'input changed';
    return ($doc->documentElement->textContent === 'payload' ? 'ok' : 'wrong')
        .' wrapped='.strlen($raw).' '.$same;
}

$cases = array(
    array('AES256_GCM', XMLSecurityKey::AES256_GCM, 32),
    array('AES256_GCM', XMLSecurityKey::AES256_GCM, 48),
    array('AES128_GCM', XMLSecurityKey::AES128_GCM, 32),
    array('AES192_GCM', XMLSecurityKey::AES192_GCM, 40),
    array('AES256_CBC', XMLSecurityKey::AES256_CBC, 48),
    array('TRIPLEDES_CBC', XMLSecurityKey::TRIPLEDES_CBC, 32),
);
$transports = array(
    array('OAEP', XMLSecurityKey::RSA_OAEP, false),
    array('OAEP', XMLSecurityKey::RSA_OAEP, true),
    array('OAEP_MGF1P', XMLSecurityKey::RSA_OAEP_MGF1P, true),
    array('RSA-1.5', XMLSecurityKey::RSA_1_5, true),
);
foreach ($cases as $case) {
    list($label, $algorithm, $length) = $case;
    foreach ($transports as $transport) {
        list($name, $uri, $legacy) = $transport;
        if (! $legacy && $label === 'AES256_CBC') {
            continue;
        }
        if (! $legacy && $label === 'TRIPLEDES_CBC') {
            continue;
        }
        echo $label.' '.$length.' '.$name.($legacy ? ' legacy' : ' default').': '
            .roundTrip($algorithm, $uri, $legacy, $length)."\n";
    }
}
?>
--EXPECT--
AES256_GCM 32 OAEP default: ok wrapped=32 input kept
AES256_GCM 32 OAEP legacy: ok wrapped=32 input kept
AES256_GCM 32 OAEP_MGF1P legacy: ok wrapped=32 input kept
AES256_GCM 32 RSA-1.5 legacy: ok wrapped=32 input kept
AES256_GCM 48 OAEP default: ok wrapped=32 input kept
AES256_GCM 48 OAEP legacy: ok wrapped=32 input kept
AES256_GCM 48 OAEP_MGF1P legacy: ok wrapped=32 input kept
AES256_GCM 48 RSA-1.5 legacy: ok wrapped=32 input kept
AES128_GCM 32 OAEP default: ok wrapped=16 input kept
AES128_GCM 32 OAEP legacy: ok wrapped=16 input kept
AES128_GCM 32 OAEP_MGF1P legacy: ok wrapped=16 input kept
AES128_GCM 32 RSA-1.5 legacy: ok wrapped=16 input kept
AES192_GCM 40 OAEP default: ok wrapped=24 input kept
AES192_GCM 40 OAEP legacy: ok wrapped=24 input kept
AES192_GCM 40 OAEP_MGF1P legacy: ok wrapped=24 input kept
AES192_GCM 40 RSA-1.5 legacy: ok wrapped=24 input kept
AES256_CBC 48 OAEP legacy: ok wrapped=32 input kept
AES256_CBC 48 OAEP_MGF1P legacy: ok wrapped=32 input kept
AES256_CBC 48 RSA-1.5 legacy: ok wrapped=32 input kept
TRIPLEDES_CBC 32 OAEP legacy: ok wrapped=24 input kept
TRIPLEDES_CBC 32 OAEP_MGF1P legacy: ok wrapped=24 input kept
TRIPLEDES_CBC 32 RSA-1.5 legacy: ok wrapped=24 input kept
