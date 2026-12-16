--TEST--
HMAC signature comparison preserves binary bytes, supported conversions and native data diagnostics
--FILE--
<?php
require dirname(__FILE__) . '/../xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityKey;

class HmacComparisonText
{
    public static $conversions = array();
    private $name;
    private $value;

    public function __construct($name, $value)
    {
        $this->name = $name;
        $this->value = $value;
    }

    public function __toString()
    {
        self::$conversions[] = $this->name;
        return $this->value;
    }
}

function checkHmacComparison($label, $actual, $expected)
{
    if ($actual !== $expected) {
        echo $label, " failed\n";
    }
}

function observeHmacComparison($key, $data, $signature)
{
    $warnings = array();
    set_error_handler(function ($level, $message) use (&$warnings) {
        $warnings[] = array($level, $message);
        return true;
    });
    try {
        $result = $key->verifySignature($data, $signature);
    } catch (Error $error) {
        $result = get_class($error);
    }
    restore_error_handler();
    return array($result, $warnings);
}

$key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
$secret = "key\x00\xff";
$data = "data\x00\xfe";
$key->loadKey($secret);
$mac = hash_hmac('sha1', $data, $secret, true);
checkHmacComparison('matching MAC', $key->verifySignature($data, $mac), true);
foreach (array(0, 10, 19) as $position) {
    $different = $mac;
    $different[$position] = chr(ord($mac[$position]) ^ 1);
    checkHmacComparison('same length mismatch at ' . $position, $key->verifySignature($data, $different), false);
}
foreach (array('', substr($mac, 1), $mac . "\x00", null, false, true, 0, 123, 1.25) as $value) {
    checkHmacComparison('length or scalar ' . gettype($value), observeHmacComparison($key, $data, $value), array(false, array()));
}

$key->loadKey(new HmacComparisonText('key', $secret));
checkHmacComparison('stringable match', $key->verifySignature(
    new HmacComparisonText('data', $data), new HmacComparisonText('signature', $mac)
), true);
checkHmacComparison('conversion order', HmacComparisonText::$conversions, array('data', 'key', 'signature'));

$resource = fopen('php://memory', 'r+');
$unsupported = array(array(), new stdClass(), $resource);
if (extension_loaded('gmp') && is_resource(gmp_init(0))) {
    $unsupported[] = gmp_init(0);
}
foreach ($unsupported as $value) {
    checkHmacComparison('unsupported signature ' . gettype($value), observeHmacComparison($key, $data, $value),
        array(false, array()));
}

if (PHP_VERSION_ID < 80000) {
    $warning = array(array(E_WARNING, 'hash_hmac() expects parameter 2 to be string, object given'));
    $signatures = array(
        '', false, null, true, 0, 1.25,
        new HmacComparisonText('signature', ''),
        new HmacComparisonText('signature', $mac),
    );
    foreach (array_merge($signatures, $unsupported) as $signature) {
        HmacComparisonText::$conversions = array();
        checkHmacComparison('invalid data with ' . gettype($signature) . ' signature',
            observeHmacComparison($key, new stdClass(), $signature), array(false, $warning));
        checkHmacComparison('invalid data skips signature conversion', HmacComparisonText::$conversions, array());
    }
    if (extension_loaded('gmp') && is_object(gmp_init(0)) && !(new ReflectionClass('GMP'))->isFinal()) {
        class HmacComparisonGmp extends GMP
        {
            public function __toString()
            {
                HmacComparisonText::$conversions[] = 'GMP override';
                return '';
            }
        }

        HmacComparisonText::$conversions = array();
        checkHmacComparison('GMP decimal signature', observeHmacComparison($key, new stdClass(), new HmacComparisonGmp()),
            array(false, $warning));
        checkHmacComparison('GMP signature conversion', HmacComparisonText::$conversions, array());
    }

    $key->loadKey($secret);
    checkHmacComparison('null HMAC result', observeHmacComparison($key, array(), ''),
        array(false, array(array(E_WARNING, 'hash_hmac() expects parameter 2 to be string, array given'))));
} else {
    checkHmacComparison('native data error', observeHmacComparison($key, new stdClass(), ''), array('TypeError', array()));
}
fclose($resource);
echo "OK\n";
?>
--EXPECT--
OK
