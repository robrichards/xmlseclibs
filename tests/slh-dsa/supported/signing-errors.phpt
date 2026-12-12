--TEST--
SLH-DSA signing sanitizes simulated native errors and checks the returned length
--INI--
zend.exception_ignore_args=0
--FILE--
<?php
declare(strict_types=1);

namespace RobRichards\XMLSecLibs\Internal {
    function openssl_sign($data, &$signature, $key, $digest)
    {
        switch ($GLOBALS['signMode']) {
            case 'warning':
                fopen('php://slh-dsa-test-warning/' . $data, 'rb');
                return false;
            case 'exception':
                throw new \RuntimeException($data);
            case 'short':
                $signature = 'short';
                return true;
        }
        return \openssl_sign($data, $signature, $key, $digest);
    }
}

namespace {
    use RobRichards\XMLSecLibs\Internal\SLHDSA;

    require dirname(__DIR__, 3) . '/vendor/autoload.php';
    if (getenv('SLH_DSA_EXPECT') !== 'supported' || PHP_VERSION_ID < 80400) {
        throw new RuntimeException('Expected SLH-DSA support.');
    }
    $process = proc_open(
        [getenv('OPENSSL_BIN') ?: 'openssl', 'genpkey', '-algorithm', 'SLH-DSA-SHA2-128s'],
        [['pipe', 'r'], ['pipe', 'w'], ['redirect', 1]],
        $pipes
    );
    fclose($pipes[0]);
    $pem = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    if (proc_close($process) !== 0) {
        throw new RuntimeException('Disposable key generation failed.');
    }
    $key = SLHDSA::loadPrivateKey('http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s', $pem);
    $message = 'disposable-message-for-trace-check';
    $warnings = [];
    $callerHandler = static function (int $severity, string $warning) use (&$warnings): bool {
        $warnings[] = $warning;
        return true;
    };
    set_error_handler($callerHandler, E_WARNING);
    try {
        foreach (['warning', 'exception', 'short'] as $signMode) {
            try {
                $key->sign($message);
                throw new LogicException('Expected signing failure.');
            } catch (RuntimeException $failure) {
                if ($failure->getMessage() !== 'SLH-DSA signing failed.' || $failure->getPrevious() !== null
                    || str_contains((string) $failure, $message)
                    || str_contains(var_export($failure->getTrace(), true), $message)) {
                    throw new LogicException('Unexpected signing exception or trace.');
                }
            }
            $currentHandler = set_error_handler($callerHandler, E_WARNING);
            restore_error_handler();
            if ($currentHandler !== $callerHandler) {
                throw new LogicException('Caller warning handler was changed.');
            }
        }
        $signMode = 'native';
        if (strlen($key->sign($message)) !== 7856 || $warnings !== []) {
            throw new LogicException('Signing reuse or warning check failed.');
        }
    } finally {
        restore_error_handler();
    }
    echo "Simulated signing errors sanitized; native signing still works\n";
}
?>
--EXPECT--
Simulated signing errors sanitized; native signing still works
