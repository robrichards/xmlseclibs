--TEST--
README signing and verification examples work together, in default and legacy mode
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');

/* Extract the first php code block after a README heading. */
function readmeBlock($readme, $heading) {
    $start = strpos($readme, "\n" . $heading . "\n");
    if ($start === false) {
        throw new Exception("README heading not found: $heading");
    }
    if (! preg_match('/```php\n(.*?)\n```/s', $readme, $m, 0, $start)) {
        throw new Exception("No php block after: $heading");
    }
    return $m[1];
}

use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$readme = file_get_contents(dirname(__FILE__) . '/../README.md');
$sign = readmeBlock($readme, '## Basic usage');
$verify = readmeBlock($readme, '## Verifying a signature (recommended)');

$dir = sys_get_temp_dir() . '/xmlseclibs-readme-' . bin2hex(random_bytes(6));
mkdir($dir);
$paths = array(
    './path/to/file/tobesigned.xml' => "$dir/tobesigned.xml",
    './path/to/privatekey.pem' => dirname(__FILE__) . '/privkey.pem',
    './path/to/file/mycert.pem' => dirname(__FILE__) . '/mycert.pem',
    './path/to/trusted-cert.pem' => dirname(__FILE__) . '/mycert.pem',
    './path/to/signed.xml' => "$dir/signed.xml",
);
foreach (array_keys($paths) as $path) {
    if (strpos($sign . $verify, $path) === false) {
        throw new Exception("README path not used: $path");
    }
}
$sign = strtr($sign, $paths);
$verify = strtr($verify, $paths);

function run($code) {
    /* Each example runs in its own scope; report how the verifier ended. */
    $result = (function () use ($code) {
        eval($code);
        if (isset($e)) {
            return 'rejected: ' . $e->getMessage();
        }
        return isset($value) ? 'accepted, assertion=' . $value : 'no result';
    })();
    return $result;
}

function legacy($code) {
    return str_replace('$objDSig = new XMLSecurityDSig();', '$objDSig = new XMLSecurityDSig(); $objDSig->enableLegacyMode();', $code);
}

$input = '<app:Response xmlns:app="urn:example:app"><app:Assertion>value</app:Assertion></app:Response>';
foreach (array('default' => false, 'legacy' => true) as $label => $isLegacy) {
    $s = $isLegacy ? legacy($sign) : $sign;
    $v = $isLegacy ? legacy($verify) : $verify;

    file_put_contents("$dir/tobesigned.xml", $input);
    run($s);
    echo "$label: " . run($v) . "\n";

    /* A reference to the document instead of its document element is refused by the example's checks. */
    $whole = str_replace('$doc->documentElement,' . "\n    XMLSecurityDSig::SHA256", '$doc,' . "\n    XMLSecurityDSig::SHA256", $s);
    if ($whole === $s) {
        throw new Exception('Signing example no longer references $doc->documentElement');
    }
    file_put_contents("$dir/tobesigned.xml", $input);
    run($whole);
    echo "$label, whole-document reference: " . run($v) . "\n";

    /* A Signature placed inside Assertion instead of directly under Response is refused by the position check. */
    $nested = str_replace('$objDSig->appendSignature($doc->documentElement);', '$objDSig->appendSignature($doc->documentElement->firstChild);', $s);
    if ($nested === $s) {
        throw new Exception('Signing example no longer appends to $doc->documentElement');
    }
    file_put_contents("$dir/tobesigned.xml", $input);
    run($nested);
    echo "$label, Signature inside Assertion: " . run($v) . "\n";
}
array_map('unlink', glob("$dir/*"));
rmdir($dir);
?>
--EXPECT--
default: accepted, assertion=value
default, whole-document reference: rejected: Unexpected signed element
default, Signature inside Assertion: rejected: Unexpected Signature position
legacy: accepted, assertion=value
legacy, whole-document reference: rejected: Unexpected signed element
legacy, Signature inside Assertion: rejected: Unexpected Signature position
