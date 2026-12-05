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
/* Each README path literal is replaced as a whole by a PHP string literal, so a quote in a directory name cannot break the code. */
$paths = array(
    "'./path/to/file/tobesigned.xml'" => var_export("$dir/tobesigned.xml", true),
    "'./path/to/privatekey.pem'" => var_export(dirname(__FILE__) . '/privkey.pem', true),
    "'./path/to/file/mycert.pem'" => var_export(dirname(__FILE__) . '/mycert.pem', true),
    "'./path/to/trusted-cert.pem'" => var_export(dirname(__FILE__) . '/mycert.pem', true),
    "'./path/to/signed.xml'" => var_export("$dir/signed.xml", true),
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
        if (! isset($value)) {
            return 'no result';
        }
        $ids = array_keys($validatedNodes);
        return 'accepted, assertion=' . $value . ', validated ' . (count($ids) === 1 ? describeId($ids[0]) : count($ids) . ' nodes');
    })();
    return $result;
}

/* Describe an Id written by signing: the expected fixed value, or a generated one. */
function describeId($id) {
    if ($id === 'application-id') {
        return 'application-id';
    }
    return preg_match('/^pfx[0-9a-f-]+$/', (string) $id) ? 'generated Id' : 'unexpected Id ' . var_export($id, true);
}

/* Report the document element's Id after signing and the Reference URI that points to it. */
function signedRoot($file) {
    $doc = new DOMDocument();
    $doc->load($file);
    $ref = $doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Reference')->item(0);
    $id = $doc->documentElement->getAttribute('Id');
    $uri = $ref->getAttribute('URI');
    if ($uri !== '#' . $id) {
        return 'Id ' . describeId($id) . ', Reference URI ' . var_export($uri, true) . ' does not match';
    }
    return 'Id ' . describeId($id) . ', Reference URI ' . ($id === 'application-id' ? $uri : 'matches');
}

function legacy($code) {
    return str_replace('$objDSig = new XMLSecurityDSig();', '$objDSig = new XMLSecurityDSig(); $objDSig->enableLegacyMode();', $code);
}

$input = '<app:Response xmlns:app="urn:example:app"><app:Assertion>value</app:Assertion></app:Response>';
$inputWithId = '<app:Response xmlns:app="urn:example:app" Id="application-id"><app:Assertion>value</app:Assertion></app:Response>';
foreach (array('default' => false, 'legacy' => true) as $label => $isLegacy) {
    $s = $isLegacy ? legacy($sign) : $sign;
    $v = $isLegacy ? legacy($verify) : $verify;

    file_put_contents("$dir/tobesigned.xml", $input);
    run($s);
    echo "$label: " . signedRoot("$dir/signed.xml") . ', ' . run($v) . "\n";

    /* An Id the document element already has is kept and referenced. */
    file_put_contents("$dir/tobesigned.xml", $inputWithId);
    run($s);
    echo "$label, existing Id: " . signedRoot("$dir/signed.xml") . ', ' . run($v) . "\n";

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
default: Id generated Id, Reference URI matches, accepted, assertion=value, validated generated Id
default, existing Id: Id application-id, Reference URI #application-id, accepted, assertion=value, validated application-id
default, whole-document reference: rejected: Unexpected signed element
default, Signature inside Assertion: rejected: Unexpected Signature position
legacy: Id generated Id, Reference URI matches, accepted, assertion=value, validated generated Id
legacy, existing Id: Id application-id, Reference URI #application-id, accepted, assertion=value, validated application-id
legacy, whole-document reference: rejected: Unexpected signed element
legacy, Signature inside Assertion: rejected: Unexpected Signature position
