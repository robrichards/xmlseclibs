--TEST--
SLH-DSA handles simulated native signing and verification results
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
            case 'long':
                $signature = str_repeat("\0", 7857);
                return true;
        }
        return \openssl_sign($data, $signature, $key, $digest);
    }

    function openssl_verify($data, $signature, $key, $digest)
    {
        ++$GLOBALS['verifyCalls'];
        if ($digest !== 0) {
            throw new \LogicException('Unexpected verification algorithm.');
        }
        if ($GLOBALS['verifyMode'] === 'warning') {
            fopen('php://slh-dsa-test-warning/' . $data, 'rb');
            return false;
        }
        return match ($GLOBALS['verifyMode']) {
            'native' => \openssl_verify($data, $signature, $key, $digest),
            'invalid' => 0,
            'negative' => -1,
            'unexpected-int' => 2,
            'unexpected-string' => '1',
            'unexpected-bool' => true,
            'false' => false,
            'exception' => throw new \RuntimeException($data . $signature),
        };
    }
}

namespace {
    use RobRichards\XMLSecLibs\Internal\SLHDSA;
    use RobRichards\XMLSecLibs\XMLSecurityKey;

    require dirname(__DIR__, 3) . '/vendor/autoload.php';
    require dirname(__DIR__) . '/assert-sanitized.php';
    if (getenv('SLH_DSA_EXPECT') !== 'supported' || PHP_VERSION_ID < 80400) {
        throw new RuntimeException('Expected SLH-DSA support.');
    }
    $process = proc_open(
        [getenv('OPENSSL_BIN') ?: 'openssl', 'genpkey', '-algorithm', 'SLH-DSA-SHA2-128s'],
        [['pipe', 'r'], ['pipe', 'w'], ['redirect', 1]],
        $pipes
    );
    if (!is_resource($process)) {
        throw new RuntimeException('Could not start disposable key generation.');
    }
    fclose($pipes[0]);
    $pem = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    if (proc_close($process) !== 0) {
        throw new RuntimeException('Disposable key generation failed.');
    }
    $uri = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s';
    $private = SLHDSA::loadPrivateKey($uri, $pem);
    $public = SLHDSA::loadPublicKey($uri, openssl_pkey_get_details(openssl_pkey_get_private($pem))['key']);
    $message = 'disposable-message-for-trace-check';
    $verifyMode = 'native';
    $verifyCalls = 0;
    $warnings = [];
    $callerHandler = static function (int $severity, string $warning) use (&$warnings): bool {
        $warnings[] = $warning;
        return true;
    };
    function expectProcessingError(
        #[\SensitiveParameter] callable $call,
        #[\SensitiveParameter] array $sensitive,
        string $method,
        array $redactedPositions
    ): void {
        try {
            $call();
        } catch (RuntimeException $failure) {
            $operation = $method === 'sign' ? 'signing' : 'verification';
            if ($failure->getMessage() !== "SLH-DSA $operation failed.") {
                throw new LogicException('Unexpected processing exception.');
            }
            assertSlhDsaSanitized($failure, $sensitive, $method, $redactedPositions);
            return;
        }
        throw new LogicException('Expected processing failure.');
    }

    set_error_handler($callerHandler, E_WARNING);
    try {
        foreach (['warning', 'exception', 'short', 'long'] as $signMode) {
            expectProcessingError(static fn () => $private->sign($message), [$message], 'sign', [0]);
            $currentHandler = set_error_handler($callerHandler, E_WARNING);
            restore_error_handler();
            if ($currentHandler !== $callerHandler) {
                throw new LogicException('Caller warning handler was changed.');
            }
        }
        if ($verifyCalls !== 0) {
            throw new LogicException('Verification reached after an unsuccessful signing result.');
        }
        $signMode = 'native';
        $signature = $private->sign($message);
        if (strlen($signature) !== 7856 || $verifyCalls !== 1) {
            throw new LogicException('Expected successful signing with consistency check.');
        }

        $verificationErrors = ['negative', 'unexpected-int', 'unexpected-string', 'unexpected-bool', 'false', 'warning', 'exception'];
        foreach (['invalid', ...$verificationErrors] as $verifyMode) {
            $callsBeforeSign = $verifyCalls;
            expectProcessingError(static fn () => $private->sign($message), [$message], 'sign', [0]);
            if ($verifyCalls !== $callsBeforeSign + 1) {
                throw new LogicException('Expected one signing consistency verification.');
            }
            $currentHandler = set_error_handler($callerHandler, E_WARNING);
            restore_error_handler();
            if ($currentHandler !== $callerHandler) {
                throw new LogicException('Caller warning handler was changed.');
            }
        }

        $verifyMode = 'exception';
        $callsAfterSigning = $verifyCalls;
        if ($public->verify($message, substr($signature, 1)) !== 0
            || $public->verify($message, $signature . "\0") !== 0 || $verifyCalls !== $callsAfterSigning) {
            throw new LogicException('Verification reached with an unexpected signature length.');
        }
        foreach ($verificationErrors as $verifyMode) {
            expectProcessingError(static fn () => $public->verify($message, $signature),
                [$message, $signature], 'verify', [0, 1]);
            $currentHandler = set_error_handler($callerHandler, E_WARNING);
            restore_error_handler();
            if ($currentHandler !== $callerHandler) {
                throw new LogicException('Caller warning handler was changed.');
            }
        }
        $verifyMode = 'invalid';
        if ($public->verify($message, $signature) !== 0) {
            throw new LogicException('Expected integer zero for a native mismatch.');
        }
        $verifyMode = 'native';
        if ($public->verify($message, $signature) !== 1 || $warnings !== []) {
            throw new LogicException('Verification reuse or warning check failed.');
        }
    } finally {
        restore_error_handler();
    }
    $publicApi = new XMLSecurityKey($uri, ['type' => 'public']);
    $publicApi->loadKey(openssl_pkey_get_details(openssl_pkey_get_private($pem))['key']);
    $privateApi = new XMLSecurityKey($uri, ['type' => 'private']);
    $privateApi->loadKey($pem);

    $expectPublicError = static function (string $message, #[\SensitiveParameter] callable $operation): void {
        try {
            $operation();
        } catch (Throwable $e) {
            if (get_class($e) !== Exception::class || $e->getMessage() !== $message
                || $e->getCode() !== 0 || $e->getPrevious() !== null) {
                throw new LogicException('Unexpected public processing exception.');
            }
            return;
        }
        throw new LogicException('Expected public processing exception.');
    };
    foreach (['warning', 'exception', 'short', 'long'] as $signMode) {
        $expectPublicError('Unable to sign data with SLH-DSA', static fn () => $privateApi->signData($message));
    }
    $signMode = 'native';
    foreach (['invalid', ...$verificationErrors] as $verifyMode) {
        $expectPublicError('Unable to sign data with SLH-DSA', static fn () => $privateApi->signData($message));
    }
    foreach ($verificationErrors as $verifyMode) {
        $expectPublicError('Cannot verify signature: SLH-DSA verification could not be completed',
            static fn () => $publicApi->verifySignature($message, $signature));
    }
    $verifyMode = 'invalid';
    if ($publicApi->verifySignature($message, $signature) !== 0) {
        throw new LogicException('Expected integer zero for public mismatch.');
    }
    $verifyMode = 'exception';
    $before = $verifyCalls;
    if ($publicApi->verifySignature($message, substr($signature, 1)) !== 0 || $verifyCalls !== $before) {
        throw new LogicException('Unexpected native verification for wrong-length signature.');
    }
    $verifyMode = 'native';
    if ($publicApi->verifySignature($message, $signature) !== 1) {
        throw new LogicException('Public API retry failed.');
    }
    echo "Simulated signing and verification results handled; native operations still work\n";
}
?>
--EXPECT--
Simulated signing and verification results handled; native operations still work
