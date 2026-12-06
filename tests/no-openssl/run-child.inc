<?php
/*
 * Runs no-openssl/operations.php in a new PHP process. When ext-openssl is
 * loaded, every function it provides is disabled in that process; without
 * ext-openssl the process runs as it is. Prints the output, and the exit
 * status and error output when the process fails.
 */
function runWithoutOpenSsl(string $legacy, ?string $outDir = null): void
{
    $command = [PHP_BINARY];
    if (extension_loaded('openssl')) {
        $command[] = '-d';
        $command[] = 'disable_functions=' . implode(',', get_extension_funcs('openssl'));
    }
    $command[] = __DIR__ . '/operations.php';
    $command[] = $legacy;
    if ($outDir !== null) {
        $command[] = $outDir;
    }
    $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (! is_resource($process)) {
        echo "cannot start PHP\n";
        return;
    }
    $output = stream_get_contents($pipes[1]);
    $errors = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $status = proc_close($process);
    echo $output;
    if ($status !== 0 || $errors !== '') {
        echo "exit status $status\n$errors";
    }
}
