<?php

declare(strict_types=1);

use RobRichards\XMLSecLibs\Internal\SLHDSA;

function assertSlhDsaSanitized(
    #[\SensitiveParameter] Throwable $failure,
    #[\SensitiveParameter] array $sensitive,
    string $method,
    array $redactedPositions
): void {
    if ($failure->getPrevious() !== null) {
        throw new LogicException('Unexpected previous exception.');
    }
    $entryArguments = null;
    foreach ($failure->getTrace() as $frame) {
        if (($frame['class'] ?? null) !== SLHDSA::class) {
            continue;
        }
        if ($frame['function'] === $method) {
            $entryArguments = $frame['args'] ?? [];
        }
        foreach ($frame['args'] ?? [] as $argument) {
            if (is_string($argument)) {
                foreach ($sensitive as $secret) {
                    if ($secret !== '' && str_contains($argument, $secret)) {
                        throw new LogicException('Unexpected string in an SLH-DSA stack frame.');
                    }
                }
            }
        }
    }
    foreach ($redactedPositions as $position) {
        if (!(($entryArguments[$position] ?? null) instanceof SensitiveParameterValue)) {
            throw new LogicException('Expected a redacted SLH-DSA argument.');
        }
    }
    foreach ($sensitive as $secret) {
        if ($secret !== '' && (str_contains($failure->getMessage(), $secret)
            || str_contains($failure->getTraceAsString(), $secret))) {
            throw new LogicException('Unexpected string in the exception or formatted trace.');
        }
    }
}
