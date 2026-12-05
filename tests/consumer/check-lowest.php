<?php
// Checks that each package required by a composer.json is installed at the
// lower bound of its constraint, for use after
// "composer update --prefer-lowest --prefer-stable".
//
// Usage: php check-lowest.php <composer.json> <vendor-dir>
//
// Only plain lower bounds are supported ("^X.Y.Z", "~X.Y.Z", ">=X.Y.Z");
// any other form fails so the check is updated with composer.json.
if ($argc !== 3) {
    fwrite(STDERR, "usage: php check-lowest.php <composer.json> <vendor-dir>\n");
    exit(2);
}
$root = json_decode((string) @file_get_contents($argv[1]), true);
$installed = json_decode((string) @file_get_contents($argv[2] . '/composer/installed.json'), true);
if (!is_array($root) || !is_array($installed)) {
    fwrite(STDERR, "check-lowest: cannot read {$argv[1]} or {$argv[2]}/composer/installed.json\n");
    exit(2);
}
$versions = [];
foreach ($installed['packages'] ?? $installed as $package) {
    $versions[strtolower($package['name'])] = ltrim($package['version'], 'v');
}
$status = 0;
foreach ($root['require'] ?? [] as $name => $constraint) {
    if (strpos($name, '/') === false) {
        continue; // php and ext-* are platform requirements
    }
    if (!preg_match('/^\s*(?:\^|~|>=\s*)v?(\d+\.\d+\.\d+)\s*$/', $constraint, $m)) {
        fwrite(STDERR, "check-lowest: $name: unsupported constraint \"$constraint\"\n");
        $status = 1;
        continue;
    }
    $expected = $m[1];
    $actual = $versions[strtolower($name)] ?? null;
    if ($actual === null) {
        fwrite(STDERR, "check-lowest: $name is not installed (expected $expected)\n");
        $status = 1;
    } elseif ($actual !== $expected) {
        fwrite(STDERR, "check-lowest: $name $actual installed, expected the lower bound $expected from \"$constraint\"\n");
        $status = 1;
    } else {
        echo "check-lowest: $name $actual matches the lower bound of \"$constraint\"\n";
    }
}
exit($status);
