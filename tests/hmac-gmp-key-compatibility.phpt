--TEST--
HMAC preserves native GMP object key conversion and rejects GMP resources
--SKIPIF--
<?php
if (! extension_loaded('gmp')) {
    die('skip:  ext-gmp is required for GMP key compatibility');
}
?>
--FILE--
<?php
require dirname(__FILE__) . '/../xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityKey;

class HmacGmpKeyMutatingData
{
    public $key;
    public $calls = 0;

    public function __construct($key)
    {
        $this->key = $key;
    }

    public function __toString()
    {
        $this->calls++;
        gmp_setbit($this->key, 1);
        return 'sample';
    }
}

function checkGmpKey($label, $condition)
{
    if (! $condition) {
        echo $label, " failed\n";
    }
}

function observeGmpHmac($call, $secret, $throw)
{
    $diagnostics = array();
    set_error_handler(function ($severity, $message) use (&$diagnostics, $secret, $throw) {
        $diagnostics[] = array($severity, $message);
        gmp_setbit($secret, 1);
        if ($throw) {
            throw new ErrorException($message, 0, $severity);
        }
        return true;
    });
    try {
        $outcome = array('return', $call());
    } catch (Exception $error) {
        $outcome = array(get_class($error), $error->getMessage());
    } catch (Error $error) {
        $outcome = array(get_class($error), $error->getMessage());
    }
    restore_error_handler();
    return array($outcome, $diagnostics, gmp_strval($secret));
}

$key = new XMLSecurityKey(XMLSecurityKey::HMAC_SHA1);
if (is_resource(gmp_init(0))) {
    $secret = gmp_init(5);
    checkGmpKey('resource load identity', $key->loadKey($secret) === null && $key->key === $secret);
    $sign = observeGmpHmac(function () use ($key) {
        return $key->signData('sample');
    }, $secret, true);
    $verify = observeGmpHmac(function () use ($key) {
        return $key->verifySignature('sample', hash_hmac('sha1', 'sample', '5', true));
    }, $secret, true);
    checkGmpKey('resource sign', $sign === array(array('Exception', 'Invalid HMAC key material'), array(), '5'));
    checkGmpKey('resource verify', $verify === array(array('return', false), array(), '5'));
    checkGmpKey('resource retained after use', $key->key === $secret);
} else {
    $gmpClass = new ReflectionClass('GMP');
    if (! $gmpClass->isFinal()) {
        class HmacGmpKeySubclass extends GMP
        {
        }

        $secret = new HmacGmpKeySubclass();
        $key->loadKey($secret);
        $sign = observeGmpHmac(function () use ($key) {
            return $key->signData('sample');
        }, $secret, true);
        $expected = hash_hmac('sha1', 'sample', '0', true);
        checkGmpKey('GMP subclass rejected',
            $sign === array(array('Exception', 'Invalid HMAC key material'), array(), '0')
            && $key->verifySignature('sample', $expected) === false && $key->key === $secret);

        class HmacGmpKeyStringableSubclass extends GMP
        {
            public $calls = 0;

            public function __toString()
            {
                $this->calls++;
                return 'fixture callback text';
            }
        }

        foreach (array('data', 'key') as $role) {
            $operand = new HmacGmpKeyStringableSubclass();
            gmp_setbit($operand, 2);
            $data = $role === 'data' ? $operand : 'sample';
            $secret = $role === 'key' ? $operand : 'fixture secret';
            $expected = hash_hmac('sha1', $role === 'data' ? '4' : 'sample',
                $role === 'key' ? '4' : 'fixture secret', true);
            $key->loadKey($secret);
            $result = observeGmpHmac(function () use ($key, $data, $expected) {
                return array($key->signData($data), $key->verifySignature($data, $expected),
                    $key->verifySignature($data, 'nonmatching signature'));
            }, $operand, true);
            checkGmpKey('GMP override as ' . $role,
                $result === array(array('return', array($expected, true, false)), array(), '4')
                && $operand->calls === 0 && $key->key === $secret);
        }
    }

    foreach (array('0', '-1873', '12345678901234567890123456789012345678901234567890', '5') as $decimal) {
        $secret = gmp_init($decimal, 10);
        checkGmpKey('object load identity', $key->loadKey($secret) === null && $key->key === $secret);
        $expectedBytes = $decimal;
        if ($decimal === '5') {
            gmp_setbit($secret, 1);
            $expectedBytes = '7';
        }
        $expected = hash_hmac('sha1', 'sample', $expectedBytes, true);
        $actual = observeGmpHmac(function () use ($key, $expected) {
            return array($key->signData('sample'), $key->verifySignature('sample', $expected),
                $key->verifySignature('different', $expected));
        }, $secret, true);
        checkGmpKey('object bytes and verification', $actual === array(
            array('return', array($expected, true, false)), array(), $expectedBytes
        ));
        checkGmpKey('object retained after use', $key->key === $secret);
    }

    foreach (array('sign', 'verify-match', 'verify-nonmatch') as $operation) {
        $secret = gmp_init(5);
        $key->loadKey($secret);
        $data = new HmacGmpKeyMutatingData($secret);
        $expected = hash_hmac('sha1', 'sample', '7', true);
        $oldSignature = hash_hmac('sha1', 'sample', '5', true);
        $result = observeGmpHmac(function () use ($key, $data, $operation, $expected, $oldSignature) {
            if ($operation === 'sign') {
                return $key->signData($data);
            }
            return $key->verifySignature($data, $operation === 'verify-match' ? $expected : $oldSignature);
        }, $secret, true);
        $value = $operation === 'sign' ? $expected : $operation === 'verify-match';
        checkGmpKey('data callback before key conversion',
            $result === array(array('return', $value), array(), '7')
            && $data->calls === 1 && $key->key === $secret);
    }

    $stream = fopen('php://memory', 'r');
    $closed = fopen('php://memory', 'r');
    fclose($closed);
    foreach (array(null, array(), $stream, $closed, new stdClass()) as $data) {
        foreach (array(false, true) as $throw) {
            foreach (array('sign', 'verify-match', 'verify-empty') as $operation) {
                $nativeKey = gmp_init(5);
                $candidateKey = gmp_init(5);
                $key->loadKey($candidateKey);
                $signature = $operation === 'verify-empty' ? '' : hash_hmac('sha1', '', '7', true);
                $native = observeGmpHmac(function () use ($data, $nativeKey, $operation, $signature) {
                    $actual = hash_hmac('sha1', $data, $nativeKey, true);
                    if ($operation === 'sign') {
                        return $actual;
                    }
                    if ($actual === null) {
                        // A failed HMAC calculation cannot match the supplied signature.
                        return false;
                    }
                    return strcmp($signature, $actual) == 0;
                }, $nativeKey, $throw);
                $candidate = observeGmpHmac(function () use ($data, $key, $operation, $signature) {
                    return $operation === 'sign' ? $key->signData($data) : $key->verifySignature($data, $signature);
                }, $candidateKey, $throw);
                checkGmpKey('native diagnostics and byte parity',
                    $native === $candidate && $key->key === $candidateKey);
            }
        }
    }
    fclose($stream);
}
echo "GMP key compatibility checked\n";
?>
--EXPECT--
GMP key compatibility checked
