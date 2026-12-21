--TEST--
RSA verification honors a later phpseclib DER-only format policy for certificate and public-key PEMs
--DESCRIPTION--
A successful RSA verification must not keep accepting the same PEM bytes
after phpseclib is switched to DER-only. The later call must raise the same
exception as a new key object loaded after that policy change. Restoring
the default format policy must allow verification of the same bytes again.
The test covers a certificate PEM and the public key exported from it.
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityKey;
use phpseclib3\Crypt\RSA\Formats\Keys\PKCS1;
use phpseclib3\Crypt\RSA\Formats\Keys\PKCS8;

function setFormatPolicy($derOnly)
{
    if ($derOnly) {
        PKCS1::requireDER();
        PKCS8::requireDER();
    } else {
        PKCS1::requireAny();
        PKCS8::requireAny();
    }
}

function verifyPem($pem, $data, $signature)
{
    $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
    $key->loadKey($pem);
    return $key->verifySignature($data, $signature);
}

function captureVerify($pem, $data, $signature)
{
    try {
        return array('result' => verifyPem($pem, $data, $signature));
    } catch (Exception $e) {
        return array(
            'class' => get_class($e),
            'message' => $e->getMessage(),
        );
    }
}

$dir = dirname(__FILE__);
$cert = file_get_contents($dir . '/mycert.pem');
$exported = openssl_pkey_get_details(openssl_pkey_get_public($cert));
if ($exported === false || empty($exported['key']) || $exported['key'] === $cert) {
    echo "FIXTURE: unable to export a distinct public key\n";
    return;
}
$exported = $exported['key'];

$signer = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
$signer->loadKey($dir . '/privkey.pem', true);
$data = 'format-policy-fixture';
$signature = $signer->signData($data);

$forms = array(
    'certificate' => $cert,
    'exported-public-key' => $exported,
);

try {
    foreach ($forms as $label => $pem) {
        setFormatPolicy(false);
        $warm = captureVerify($pem, $data, $signature);
        echo $label, " default: ", isset($warm['result']) ? var_export($warm['result'], true) : 'exception', "\n";

        setFormatPolicy(true);
        $afterWarm = captureVerify($pem, $data, $signature);
        $uncached = captureVerify($pem, $data, $signature);
        $same = ($afterWarm === $uncached) ? 'yes' : 'no';
        echo $label, " der-only: ", isset($afterWarm['class']) ? $afterWarm['class'] . ': ' . $afterWarm['message'] : 'result', "\n";
        echo $label, " der-only matches new key: ", $same, "\n";

        setFormatPolicy(false);
        $restored = captureVerify($pem, $data, $signature);
        echo $label, " restored: ", isset($restored['result']) ? var_export($restored['result'], true) : 'exception', "\n";
    }
} finally {
    setFormatPolicy(false);
}
?>
--EXPECT--
certificate default: 1
certificate der-only: Exception: Cannot verify signature: Unable to read key
certificate der-only matches new key: yes
certificate restored: 1
exported-public-key default: 1
exported-public-key der-only: Exception: Cannot verify signature: Unable to read key
exported-public-key der-only matches new key: yes
exported-public-key restored: 1
