--TEST--
CBC decryption validates framing and padding
--FILE--
<?php
require dirname(__FILE__) . '/../xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityKey;

class CbcKeyWithGetter extends XMLSecurityKey
{
    public $reads = 0;
    public $checks = 0;
    public $storedKey;
    public $reportedAsSet;

    public function __get($name)
    {
        ++$this->reads;
        return $this->storedKey;
    }

    public function __isset($name)
    {
        ++$this->checks;
        return $this->reportedAsSet;
    }
}

function requireSame($expected, $actual, $case)
{
    if ($expected !== $actual) {
        throw new Exception($case);
    }
}

function requireRejection($key, $input)
{
    try {
        $key->decryptData($input);
    } catch (Exception $error) {
        requireSame('Exception', get_class($error), 'CBC exception class');
        requireSame('Failure decrypting Data', $error->getMessage(), 'CBC exception message');
        return;
    }
    throw new Exception('Malformed CBC input was accepted');
}

$ciphers = array(
    XMLSecurityKey::AES128_CBC => array('aes-128-cbc', 16, 16),
    XMLSecurityKey::AES192_CBC => array('aes-192-cbc', 16, 24),
    XMLSecurityKey::AES256_CBC => array('aes-256-cbc', 16, 32),
    XMLSecurityKey::TRIPLEDES_CBC => array('des-ede3-cbc', 8, 24),
);

foreach ($ciphers as $algorithm => $params) {
    list($cipher, $blockSize, $keySize) = $params;
    $iv = str_repeat('I', $blockSize);
    foreach (array(str_repeat('K', $keySize), 'short', '') as $secret) {
        $key = new XMLSecurityKey($algorithm);
        $key->key = $secret;
        foreach (array('', 'I', $iv) as $input) {
            $key->iv = 'previous IV';
            requireRejection($key, $input);
            requireSame(substr($input, 0, $blockSize), $key->iv, 'IV after framing rejection');
        }

        foreach (array(1, 2, $blockSize) as $padding) {
            $plain = str_repeat('P', $blockSize - $padding);
            $padded = $plain . str_repeat("\xad", $padding - 1) . chr($padding);
            $encrypted = openssl_encrypt($padded, $cipher, $secret, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
            requireSame($plain, $key->decryptData($iv . $encrypted), 'CBC plaintext');
        }

        $padded = str_repeat('P', 2 * $blockSize - 1) . chr($blockSize + 1);
        $encrypted = openssl_encrypt($padded, $cipher, $secret, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
        requireRejection($key, $iv . $encrypted);

        foreach (array(0, $blockSize + 1, 255) as $padding) {
            $padded = str_repeat('P', $blockSize - 1) . chr($padding);
            $encrypted = openssl_encrypt($padded, $cipher, $secret, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
            requireRejection($key, $iv . $encrypted);
        }
    }
}

$iv = str_repeat('I', 16);
$padded = str_repeat('P', 15) . chr(1);
$encrypted = openssl_encrypt($padded, 'aes-128-cbc', 'short', OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
foreach (array(true, false) as $reportedAsSet) {
    $key = new CbcKeyWithGetter(XMLSecurityKey::AES128_CBC);
    unset($key->key);
    $key->storedKey = 'short';
    $key->reportedAsSet = $reportedAsSet;
    requireSame(str_repeat('P', 15), $key->decryptData($iv . $encrypted), 'CBC plaintext with getter');
    requireRejection($key, $iv);
    requireSame(2, $key->reads, 'One key read per operation');
    requireSame(0, $key->checks, 'No extra key callbacks');
}
function captureCbc($call)
{
    $diagnostics = array();
    set_error_handler(function ($level, $message) use (&$diagnostics) {
        $diagnostics[] = array($level, $message);
        return true;
    }, E_ALL);
    try {
        $result = array('value', $call());
    } catch (Exception $error) {
        $result = array('exception', get_class($error), $error->getMessage());
    }
    restore_error_handler();
    return array($result, $diagnostics);
}

function baselineCbc($key, $input, $cipher, $blockSize)
{
    $iv = substr($input, 0, $blockSize);
    $data = substr($input, $blockSize);
    $decrypted = openssl_decrypt($data, $cipher, $key->key, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
    if ($decrypted === false) {
        throw new Exception('Failure decrypting Data (openssl symmetric) - ' . openssl_error_string());
    }
    return substr($decrypted, 0, -ord(substr($decrypted, -1)));
}

function clearCbcQueue()
{
    while (openssl_error_string() !== false) {
    }
}

foreach ($ciphers as $algorithm => $params) {
    list($cipher, $blockSize, $keySize) = $params;
    $iv = str_repeat('I', $blockSize);
    $plain = str_repeat('P', $blockSize - 1);
    $valid = $iv . openssl_encrypt($plain . chr(1), $cipher, '', 3, $iv);
    $badPadding = $iv . openssl_encrypt($plain . chr(0), $cipher, '', 3, $iv);
    foreach (array('default', 'null', 'unset') as $state) {
        $key = new XMLSecurityKey($algorithm);
        if ($state === 'null') {
            $key->key = null;
        } elseif ($state === 'unset') {
            unset($key->key);
        }
        clearCbcQueue();
        $baseline = captureCbc(function () use ($key, $valid, $cipher, $blockSize) {
            return baselineCbc($key, $valid, $cipher, $blockSize);
        });
        clearCbcQueue();
        $actual = captureCbc(function () use ($key, $valid) {
            return $key->decryptData($valid);
        });
        requireSame(array('value', $plain), $actual[0], 'Null or unset plaintext');
        requireSame($baseline, $actual, 'Null or unset valid diagnostic parity');
        foreach (array('', substr($iv, 0, -1), $iv) as $input) {
            $actual = captureCbc(function () use ($key, $input) {
                requireRejection($key, $input);
            });
            requireSame(array(), $actual[1], 'Diagnostic-free framing rejection');
        }
        clearCbcQueue();
        $baseline = captureCbc(function () use ($key, $badPadding, $cipher, $blockSize) {
            return baselineCbc($key, $badPadding, $cipher, $blockSize);
        });
        clearCbcQueue();
        $actual = captureCbc(function () use ($key, $badPadding) {
            return $key->decryptData($badPadding);
        });
        requireSame(array('exception', 'Exception', 'Failure decrypting Data'), $actual[0], 'Padding exception');
        requireSame($baseline[1], $actual[1], 'Padding diagnostic parity');

        $partial = $iv . str_repeat('C', $blockSize + 1);
        clearCbcQueue();
        openssl_pkey_get_private('invalid fixture');
        $baseline = captureCbc(function () use ($key, $partial, $cipher, $blockSize) {
            return baselineCbc($key, $partial, $cipher, $blockSize);
        });
        clearCbcQueue();
        openssl_pkey_get_private('invalid fixture');
        $actual = captureCbc(function () use ($key, $partial) {
            return $key->decryptData($partial);
        });
        requireSame($baseline, $actual, 'Partial block complete message and diagnostics');
        requireSame('exception', $actual[0][0], 'Partial block exception');
        requireSame('Exception', $actual[0][1], 'Partial block exception class');
        $prefix = 'Failure decrypting Data (openssl symmetric) - ';
        requireSame($prefix, substr($actual[0][2], 0, strlen($prefix)), 'Partial block message prefix');
        requireSame(true, strlen($actual[0][2]) > strlen($prefix), 'Partial block backend suffix');
    }

    $key = new CbcKeyWithGetter($algorithm);
    unset($key->key);
    $key->storedKey = false;
    $key->reportedAsSet = true;
    clearCbcQueue();
    $baseline = captureCbc(function () use ($key, $iv, $cipher, $blockSize) {
        return baselineCbc($key, $iv, $cipher, $blockSize);
    });
    $key->reads = 0;
    $key->checks = 0;
    clearCbcQueue();
    $actual = captureCbc(function () use ($key, $iv) {
        return $key->decryptData($iv);
    });
    requireSame($baseline, $actual, 'Non-string getter result and diagnostic parity');
    requireSame(array('value', PHP_VERSION_ID < 70000 ? false : ''), $actual[0], 'Legacy getter result');
    requireSame(1, $key->reads, 'Single non-string getter read');
    requireSame(0, $key->checks, 'No non-string isset callback');
}

echo "OK\n";
?>
--EXPECT--
OK
