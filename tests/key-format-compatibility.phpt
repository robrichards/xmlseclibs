--TEST--
Supported key and certificate formats load and work, also when they are large
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');

use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\RSA;
use RobRichards\XMLSecLibs\XMLSecurityKey;

const SESSION_KEY = '0123456789abcdef0123456789abcdef';

/** The PEM, DER and base64 forms of a PEM key. */
function encodings($pem)
{
    $base64 = preg_replace('/-----[^-]+-----|\s+/', '', $pem);
    return array('PEM' => $pem, 'DER' => base64_decode($base64), 'base64' => $base64);
}

function loadedKey($type, $usage, $data, $isCert = false, $passphrase = '')
{
    $key = new XMLSecurityKey($type, array('type' => $usage));
    $key->passphrase = $passphrase;
    $key->loadKey($data, false, $isCert);
    return $key;
}

function check($label, $callback)
{
    try {
        $result = $callback();
    } catch (\Throwable $e) {
        $result = get_class($e) . ': ' . $e->getMessage();
    }
    echo $label, ': ', $result === true ? 'ok' : var_export($result, true), "\n";
}

/** Sign with every private form, then verify with every public form. */
function signAndVerify($type, array $privateKeys, array $publicKeys, $passphrase = '')
{
    foreach ($privateKeys as $private) {
        $signature = loadedKey($type, 'private', $private, false, $passphrase)->signData('data');
        foreach ($publicKeys as $public) {
            $key = loadedKey($type, 'public', $public);
            if ($key->verifySignature('data', $signature) !== 1
                || $key->verifySignature('other', $signature) !== 0) {
                return false;
            }
        }
    }
    return true;
}

function encryptAndDecrypt($type, array $privateKeys, array $publicKeys, $passphrase = '')
{
    foreach ($publicKeys as $public) {
        $encrypted = loadedKey($type, 'public', $public)->encryptData(SESSION_KEY);
        foreach ($privateKeys as $private) {
            if (loadedKey($type, 'private', $private, false, $passphrase)->decryptData($encrypted) !== SESSION_KEY) {
                return false;
            }
        }
    }
    return true;
}

/* Large enough that every private form is longer than the limit for a single integer. */
$pkey = openssl_pkey_new(array('private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 4096));
openssl_pkey_export($pkey, $exported);
$rsa = RSA::loadPrivateKey($exported);
$rsaPublic = encodings($rsa->getPublicKey()->toString('PKCS8')) + array('PKCS1' => $rsa->getPublicKey()->toString('PKCS1'));

foreach (array('PKCS1', 'PKCS8') as $format) {
    $forms = encodings($rsa->toString($format));
    check("RSA $format encodings", function () use ($forms, $rsaPublic) {
        return signAndVerify(XMLSecurityKey::RSA_SHA256, $forms, $rsaPublic);
    });
    $forms = array($forms['PEM']);
    foreach (array(XMLSecurityKey::RSA_SHA1, XMLSecurityKey::RSA_SHA384, XMLSecurityKey::RSA_SHA512) as $type) {
        check("RSA $format " . substr(strrchr($type, '#'), 1), function () use ($type, $forms, $rsaPublic) {
            return signAndVerify($type, $forms, array($rsaPublic['PEM']));
        });
    }
    foreach (array(XMLSecurityKey::RSA_1_5, XMLSecurityKey::RSA_OAEP_MGF1P, XMLSecurityKey::RSA_OAEP) as $type) {
        check("RSA $format " . substr(strrchr($type, '#'), 1), function () use ($type, $forms, $rsaPublic) {
            return encryptAndDecrypt($type, $forms, array($rsaPublic['PEM']));
        });
    }
}

check('RSA encrypted PKCS8', function () use ($rsa, $rsaPublic) {
    $forms = encodings($rsa->withPassword('secret')->toString('PKCS8'));
    return signAndVerify(XMLSecurityKey::RSA_SHA256, $forms, $rsaPublic, 'secret')
        && encryptAndDecrypt(XMLSecurityKey::RSA_OAEP_MGF1P, $forms, array($rsaPublic['PEM']), 'secret');
});
check('RSA encrypted PKCS1', function () use ($rsa, $rsaPublic) {
    $forms = array($rsa->withPassword('secret')->toString('PKCS1'));
    return signAndVerify(XMLSecurityKey::RSA_SHA256, $forms, $rsaPublic, 'secret');
});

$hashes = array('p256' => XMLSecurityKey::ECDSA_SHA256, 'p384' => XMLSecurityKey::ECDSA_SHA384, 'p521' => XMLSecurityKey::ECDSA_SHA512);
foreach ($hashes as $curve => $type) {
    check("EC $curve", function () use ($curve, $type) {
        $ec = EC::loadPrivateKey(file_get_contents(dirname(__FILE__) . "/ec-$curve-key.pem"));
        $public = encodings($ec->getPublicKey()->toString('PKCS8'));
        $forms = array_merge(array_values(encodings($ec->toString('PKCS8'))), array($ec->toString('PKCS1')));
        $encrypted = encodings($ec->withPassword('secret')->toString('PKCS8'));
        return signAndVerify($type, $forms, $public) && signAndVerify($type, $encrypted, $public, 'secret');
    });
}

/* Certificates with many, and with large, extensions. */
$names = array();
for ($i = 0; $i < 1200; $i++) {
    $names[] = "DNS:host$i.some-longer-domain.example.test";
}
$policies = array();
for ($i = 0; $i < 200; $i++) {
    $policies[] = "1.3.6.1.4.1.99999.$i";
}
$text = 'https://example.test/' . str_repeat('a', 5000);
$config = tempnam(sys_get_temp_dir(), 'cnf');
file_put_contents($config, "[req]\ndistinguished_name=dn\n[dn]\n[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n"
    . "keyUsage=digitalSignature,keyCertSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
    . 'subjectAltName=@names' . "\ncertificatePolicies=" . implode(',', $policies) . "\n"
    . "nameConstraints=permitted;DNS:example.test\ncrlDistributionPoints=crl\n"
    . "1.3.6.1.4.1.99999.1=ASN1:UTF8String:" . str_repeat('b', 5000) . "\n"
    . "1.3.6.1.4.1.99999.2=DER:" . bin2hex('abcde') . "\n" /* looks like base64, but is not valid */
    . "[crl]\nfullname=URI:$text\n[names]\nURI.1=$text\n");
$config2 = tempnam(sys_get_temp_dir(), 'cnf');
file_put_contents($config2, "[req]\ndistinguished_name=dn\n[dn]\n[v3]\nsubjectAltName=" . implode(',', $names) . "\n");
$keys = array('RSA' => array($pkey, XMLSecurityKey::RSA_SHA256, $exported));
foreach ($hashes as $curve => $type) {
    $pem = file_get_contents(dirname(__FILE__) . "/ec-$curve-key.pem");
    $keys["EC $curve"] = array(openssl_pkey_get_private($pem), $type, $pem);
}
foreach ($keys as $label => list($private, $type, $pem)) {
    foreach (array('large extensions' => $config, 'many names' => $config2) as $kind => $file) {
        check("$label certificate, $kind", function () use ($private, $type, $pem, $file) {
            $options = array('config' => $file, 'x509_extensions' => 'v3', 'digest_alg' => 'sha256');
            $csr = openssl_csr_new(array('commonName' => 'test'), $private, $options);
            openssl_x509_export(openssl_csr_sign($csr, null, $private, 30, $options, mt_rand()), $certificate);
            if (strlen($certificate) < 8192) {
                return 'certificate is too small for this test';
            }
            $signature = loadedKey($type, 'private', $pem)->signData('data');
            foreach (encodings($certificate) as $form) {
                $key = loadedKey($type, 'public', $form, true);
                if ($key->verifySignature('data', $signature) !== 1
                    || $key->verifySignature('other', $signature) !== 0) {
                    return false;
                }
            }
            return true;
        });
    }
}
unlink($config);
unlink($config2);
?>
--EXPECT--
RSA PKCS1 encodings: ok
RSA PKCS1 rsa-sha1: ok
RSA PKCS1 rsa-sha384: ok
RSA PKCS1 rsa-sha512: ok
RSA PKCS1 rsa-1_5: ok
RSA PKCS1 rsa-oaep-mgf1p: ok
RSA PKCS1 rsa-oaep: ok
RSA PKCS8 encodings: ok
RSA PKCS8 rsa-sha1: ok
RSA PKCS8 rsa-sha384: ok
RSA PKCS8 rsa-sha512: ok
RSA PKCS8 rsa-1_5: ok
RSA PKCS8 rsa-oaep-mgf1p: ok
RSA PKCS8 rsa-oaep: ok
RSA encrypted PKCS8: ok
RSA encrypted PKCS1: ok
EC p256: ok
EC p384: ok
EC p521: ok
RSA certificate, large extensions: ok
RSA certificate, many names: ok
EC p256 certificate, large extensions: ok
EC p256 certificate, many names: ok
EC p384 certificate, large extensions: ok
EC p384 certificate, many names: ok
EC p521 certificate, large extensions: ok
EC p521 certificate, many names: ok
