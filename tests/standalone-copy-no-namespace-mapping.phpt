--TEST--
A copy of xmlseclibs.php and src/ works when the application's autoloader knows phpseclib but not this package
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');

use phpseclib3\Crypt\RSA;
use ParagonIE\ConstantTime\Base64;

/* Locate the phpseclib and constant-time-encoding sources the autoloader found. */
$phpseclib = dirname((new ReflectionClass(RSA::class))->getFileName(), 2);
$constantTime = dirname((new ReflectionClass(Base64::class))->getFileName());

function copyTree($from, $to) {
    mkdir($to, 0777, true);
    foreach (scandir($from) as $entry) {
        if ($entry === '.' || $entry === '..') {
            continue;
        }
        is_dir("$from/$entry") ? copyTree("$from/$entry", "$to/$entry") : copy("$from/$entry", "$to/$entry");
    }
}

function removeTree($dir) {
    foreach (scandir($dir) as $entry) {
        if ($entry !== '.' && $entry !== '..') {
            is_dir("$dir/$entry") ? removeTree("$dir/$entry") : unlink("$dir/$entry");
        }
    }
    rmdir($dir);
}

/* The copy lives in a directory with no vendor/ and no autoload.php two levels up. */
$work = sys_get_temp_dir() . '/xmlseclibs-copy-' . bin2hex(random_bytes(4));
mkdir($work);
copyTree(dirname(__FILE__) . '/../src', "$work/app/lib/src");
copy(dirname(__FILE__) . '/../xmlseclibs.php', "$work/app/lib/xmlseclibs.php");

$child = <<<'PHP'
<?php
/* Paths come in as arguments, so no path is ever written into PHP source. */
list(, $phpseclib, $constantTime, $work, $tests) = $argv;
$maps = array(
    'phpseclib3\\' => $phpseclib . '/',
    'ParagonIE\\ConstantTime\\' => $constantTime . '/',
);
spl_autoload_register(function ($class) use ($maps) {
    foreach ($maps as $prefix => $dir) {
        if (strncmp($class, $prefix, strlen($prefix)) === 0) {
            $file = $dir . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
            if (is_file($file)) {
                require $file;
            }
            return;
        }
    }
});
require $phpseclib . '/bootstrap.php';
if (class_exists('RobRichards\\XMLSecLibs\\Internal\\KeyTransportAlgorithms')) {
    echo "setup error: already resolvable\n";
    exit(2);
}
require $work . '/app/lib/xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/* Key transport uses the internal helper. */
$doc = new DOMDocument();
$doc->loadXML('<root><a>x</a></root>');
$session = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
$session->generateSessionKey();
$public = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP, array('type' => 'public'));
$public->loadKey($tests . '/mycert.pem', true, true);
$enc = new XMLSecEnc();
$enc->setNode($doc->documentElement);
$enc->encryptKey($public, $session);
$enc->type = XMLSecEnc::Element;
$enc->encryptNode($session);
echo 'encrypted: ' . $doc->documentElement->localName . "\n";

/* Signing and verification. */
$signed = new DOMDocument();
$signed->loadXML('<root><a>x</a></root>');
$dsig = new XMLSecurityDSig();
$dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
$dsig->addReference($signed, XMLSecurityDSig::SHA256, array('http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N), array('force_uri' => true));
$private = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
$private->loadKey($tests . '/privkey.pem', true);
$dsig->sign($private, $signed->documentElement);
$verify = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
$verify->loadKey($tests . '/mycert.pem', true, true);
$check = new XMLSecurityDSig();
echo 'verified nodes: ' . count($check->verifyDocument($verify, $signed)) . "\n";
PHP;

$script = "$work/child.php";
file_put_contents($script, $child);
$command = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script);
foreach (array($phpseclib, $constantTime, $work, dirname(__FILE__)) as $argument) {
    $command .= ' ' . escapeshellarg($argument);
}
echo trim((string) shell_exec($command . ' 2>&1')), "\n";
removeTree($work);
?>
--EXPECT--
encrypted: EncryptedData
verified nodes: 1
