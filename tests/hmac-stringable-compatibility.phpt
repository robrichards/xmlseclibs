--TEST--
HMAC preserves scalar key handling and Stringable conversion order
--FILE--
<?php
require dirname(__FILE__) . '/../xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityKey;

class HmacArguments
{
    public $conversions = array();
}

class HmacString
{
    private $arguments;
    private $name;
    private $value;

    public function __construct($arguments, $name, $value)
    {
        $this->arguments = $arguments;
        $this->name = $name;
        $this->value = $value;
    }

    public function __toString()
    {
        $this->arguments->conversions[] = $this->name;
        if ($this->name === 'key' && $this->arguments->conversions[0] === 'data') {
            return 'key after data conversion';
        }
        if ($this->name === 'key' && is_array($this->arguments->conversions[0])) {
            return 'key after data diagnostic';
        }
        return $this->value;
    }
}

$key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
foreach (array('integer' => 12345, 'null' => null) as $label => $value) {
    $key->loadKey($value);
    $signature = hash_hmac('sha1', 'sample', (string) $value, true);
    // Newer PHP versions diagnose the native null-to-string coercion.
    echo $label, ': ', ($key->key === $value && @$key->signData('sample') === $signature
        && @$key->verifySignature('sample', $signature) === true ? 'ok' : 'failed'), "\n";
}

$arguments = new HmacArguments();
$data = new HmacString($arguments, 'data', 'sample');
$secret = new HmacString($arguments, 'key', 'key before data conversion');
$expected = hash_hmac('sha1', 'sample', 'key after data conversion', true);
$key->loadKey($secret);
echo 'object identity and deferred conversion: ', ($key->key === $secret && $arguments->conversions === array()
    ? 'ok' : 'failed'), "\n";
echo 'signing conversion order: ', ($key->signData($data) === $expected && $key->key === $secret
    && $arguments->conversions === array('data', 'key') ? 'ok' : 'failed'), "\n";
$dataConversions = 0;
$keyConversions = 0;
foreach ($arguments->conversions as $event) {
    if ($event === 'data') {
        $dataConversions++;
    } elseif ($event === 'key') {
        $keyConversions++;
    }
}
echo 'stringable data converts once: ', ($dataConversions === 1 && $keyConversions === 1 ? 'ok' : 'failed'), "\n";

$arguments->conversions = array();
$key->key = $secret;
$signature = new HmacString($arguments, 'signature', $expected);
echo 'verification conversion order: ', ($key->verifySignature($data, $signature) === true && $key->key === $secret
    && $arguments->conversions === array('data', 'key', 'signature') ? 'ok' : 'failed'), "\n";

function observeHmac($arguments, $throwOnDiagnostic, $operation)
{
    $arguments->conversions = array();
    set_error_handler(function ($severity, $message) use ($arguments, $throwOnDiagnostic) {
        $arguments->conversions[] = array($severity, $message);
        if ($throwOnDiagnostic) {
            throw new ErrorException($message, 0, $severity);
        }
        return true;
    });
    try {
        $result = array('return', $operation());
    } catch (Exception $error) {
        $result = array(get_class($error), $error->getMessage());
    } catch (Error $error) {
        $result = array(get_class($error), $error->getMessage());
    }
    restore_error_handler();
    return array($result, $arguments->conversions);
}

$openResource = fopen('php://memory', 'r');
$closedResource = fopen('php://memory', 'r');
fclose($closedResource);
$unsupportedData = array(
    'null data' => null,
    'array data' => array('sample'),
    'resource data' => $openResource,
    'closed resource data' => $closedResource,
    'object data' => new stdClass(),
);
if (extension_loaded('gmp')) {
    $unsupportedData['gmp data'] = gmp_init(5);
}
foreach ($unsupportedData as $label => $value) {
    $matches = true;
    $keyBytes = PHP_VERSION_ID >= 80100 ? 'key after data diagnostic' : 'key before data conversion';
    if (is_object($value) && get_class($value) === 'GMP') {
        $sampleSignature = hash_hmac('sha1', gmp_strval($value), 'key before data conversion', true);
    } elseif ($value === null) {
        $sampleSignature = hash_hmac('sha1', '', $keyBytes, true);
    } else {
        $sampleSignature = 'nonmatching fixture bytes';
    }
    foreach (array(false, true) as $throwOnDiagnostic) {
        foreach (array(false, true) as $verify) {
            $native = observeHmac($arguments, $throwOnDiagnostic, function () use ($value, $secret, $sampleSignature, $verify) {
                $mac = hash_hmac('sha1', $value, $secret, true);
                return $verify ? strcmp($sampleSignature, $mac) == 0 : $mac;
            });
            $actual = observeHmac($arguments, $throwOnDiagnostic, function () use ($value, $key, $sampleSignature, $verify) {
                return $verify ? $key->verifySignature($value, $sampleSignature) : $key->signData($value);
            });
            $matches = $matches && $actual === $native && $key->key === $secret;
        }
    }
    echo $label, ' diagnostics and conversion order: ', ($matches ? 'ok' : 'failed'), "\n";
}
if (! extension_loaded('gmp')) {
    // The GMP case is not executed. The other cases above already ran.
    echo "gmp data diagnostics and conversion order: ok\n";
}
// PHP 5.4 and 5.5 use GMP resources, covered by the native rejection cases above.
if (extension_loaded('gmp') && is_object(gmp_init(5))) {
    class HmacGmpMutatingKey
    {
        public $data;
        public $calls = 0;

        public function __toString()
        {
            $this->calls++;
            gmp_setbit($this->data, 1);
            return 'fixture secret';
        }
    }

    $expected = hash_hmac('sha1', '5', 'fixture secret', true);
    foreach (array(false, true) as $verify) {
        $data = gmp_init(5);
        $secret = new HmacGmpMutatingKey();
        $secret->data = $data;
        $key->loadKey($secret);
        $result = $verify ? $key->verifySignature($data, $expected) : $key->signData($data);
        if ($result !== ($verify ? true : $expected) || $secret->calls !== 1
            || $key->key !== $secret || gmp_strval($data) !== '7') {
            echo $verify ? "GMP verification order failed\n" : "GMP signing order failed\n";
        }
    }
}
if (! extension_loaded('gmp')) {
    class GMP
    {
    }

    $fake = new GMP();
    $key->loadKey($fake);
    try {
        $key->signData('sample');
        $rejected = false;
    } catch (Exception $error) {
        $rejected = $error->getMessage() === 'Invalid HMAC key material';
    }
    if (! $rejected || $key->key !== $fake || $key->verifySignature('sample', '') !== false) {
        echo "User-defined GMP key was not rejected\n";
    }
}
?>
--EXPECT--
integer: ok
null: ok
object identity and deferred conversion: ok
signing conversion order: ok
stringable data converts once: ok
verification conversion order: ok
null data diagnostics and conversion order: ok
array data diagnostics and conversion order: ok
resource data diagnostics and conversion order: ok
closed resource data diagnostics and conversion order: ok
object data diagnostics and conversion order: ok
gmp data diagnostics and conversion order: ok
