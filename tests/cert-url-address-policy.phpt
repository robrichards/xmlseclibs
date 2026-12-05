--TEST--
Certificate URL destination-address checks
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;

/* Offline: only classifies addresses, nothing is resolved or opened. */
$check = new ReflectionMethod(XMLSecurityDSig::class, 'isPublicIpAddress');
function allowed($ip)
{
    global $check;
    return $check->invoke(null, $ip);
}

$cases = array(
    /* Rule 1: unspecified and loopback. */
    '::' => false,
    '::1' => false,
    '0:0:0:0:0:0:0:1' => false,

    /* Rule 2: IPv4-mapped and IPv4-compatible, judged by the IPv4 address. */
    '::ffff:8.8.8.8' => true,
    '::ffff:127.0.0.1' => false,
    '::ffff:10.0.0.1' => false,
    '::ffff:169.254.169.254' => false,
    '::ffff:192.0.2.1' => false,
    '::ffff:224.0.0.1' => false,
    '::ffff:192.0.0.9' => true,
    '::8.8.8.8' => true,
    '::10.0.0.1' => false,
    '::203.0.113.5' => false,
    '::2' => false,

    /* Rule 3: native IPv6 outside 2000::/3. */
    '1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' => false,
    '4000::' => false,
    '64:ff9b::808:808' => false,
    '64:ff9b::7f00:1' => false,
    '64:ff9b:1::1' => false,
    '100::1' => false,
    '100:0:0:1::1' => false,
    '5f00::1' => false,
    'fc00::1' => false,
    'fd12:3456::1' => false,
    'fe80::1' => false,
    'fec0::1' => false,
    'ff02::1' => false,
    'ff0e::1' => false,

    /* Rule 3: inside 2000::/3, table entries. */
    '2000::' => true,
    '2001::1' => false,
    '2001:0:4136:e378:8000:63bf:3fff:fdd2' => false,
    '2002:808:808::1' => false,
    '2002:7f00:1::1' => false,
    '2001:db8::1' => false,
    '2001:2::1' => false,
    '2001:10::1' => false,
    '3fff::1' => false,

    /* Allowed exceptions inside a refused parent (2001::/23). */
    '2001:1::1' => true,
    '2001:1::2' => true,
    '2001:1::3' => true,
    '2001:1::4' => false,
    '2001:3::1' => true,
    '2001:4:112::1' => true,
    '2001:4:113::1' => false,
    '2001:20::1' => true,
    '2001:30::1' => true,
    '2001:40::1' => false,

    /* Allowed exceptions inside a refused parent (192.0.0.0/24). */
    '192.0.0.8' => false,
    '192.0.0.9' => true,
    '192.0.0.10' => true,
    '192.0.0.11' => false,
    '192.0.0.170' => false,
    '192.0.0.171' => false,

    /* Both sides of prefixes that do not end on a byte boundary. */
    '100.63.255.255' => true,
    '100.64.0.0' => false,
    '100.127.255.255' => false,
    '100.128.0.0' => true,
    '172.15.255.255' => true,
    '172.16.0.0' => false,
    '172.31.255.255' => false,
    '172.32.0.0' => true,
    '198.17.255.255' => true,
    '198.18.0.0' => false,
    '198.19.255.255' => false,
    '198.20.0.0' => true,
    '192.0.0.7' => false,
    '3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff' => true,
    '3fff::' => false,
    '3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff' => false,
    '3fff:1000::' => true,
    '2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff' => false,
    '2001:200::' => true,

    /* Other IPv4 special-purpose blocks, multicast, reserved, broadcast. */
    '0.0.0.0' => false,
    '0.1.2.3' => false,
    '10.0.0.5' => false,
    '127.0.0.1' => false,
    '169.254.169.254' => false,
    '192.168.1.1' => false,
    '192.0.2.1' => false,
    '198.51.100.1' => false,
    '203.0.113.1' => false,
    '192.88.99.1' => false,
    '192.88.99.2' => false,
    '223.255.255.255' => true,
    '224.0.0.0' => false,
    '224.0.0.1' => false,
    '239.255.255.250' => false,
    '240.0.0.0' => false,
    '255.255.255.254' => false,
    '255.255.255.255' => false,

    /* Public addresses in both families. */
    '8.8.8.8' => true,
    '1.1.1.1' => true,
    '93.184.216.34' => true,
    '192.31.196.1' => true,
    '2606:4700:4700::1111' => true,
    '2001:4860:4860::8888' => true,
    '2620:4f:8000::1' => true,
    '2a00:1450:4001::1' => true,

    /* Not an address. */
    '' => false,
    'example.com' => false,
    '1.2.3' => false,
    '[::1]' => false,
    'fe80::1%eth0' => false,
);

$mismatch = 0;
foreach ($cases as $ip => $expected) {
    $got = allowed((string) $ip);
    if ($got !== $expected) {
        $mismatch++;
        print "CASE $ip: expected " . ($expected ? 'allowed' : 'refused') . ', got ' . ($got ? 'allowed' : 'refused') . "\n";
    }
}
print 'CASES: ' . count($cases) . ", mismatches: $mismatch\n";

/*
 * Every table entry: the network's first and last address get the entry's
 * verdict, and the entries are well formed.
 */
function lastAddress($binary, $length)
{
    $out = '';
    for ($i = 0; $i < strlen($binary); $i++) {
        $keep = max(0, min(8, $length - 8 * $i));
        $mask = (0xff << (8 - $keep)) & 0xff;
        $out .= chr((ord($binary[$i]) & $mask) | (~$mask & 0xff));
    }
    return $out;
}

foreach (array('CERT_URL_IPV4_TABLE' => 4, 'CERT_URL_IPV6_TABLE' => 16) as $name => $size) {
    $table = (new ReflectionClassConstant(XMLSecurityDSig::class, $name))->getValue();
    $seen = array();
    $problems = 0;
    $checked = 0;
    foreach ($table as $entry) {
        list($cidr, $allow, $label, $ref, $date) = $entry;
        list($net, $len) = explode('/', $cidr);
        $bin = inet_pton($net);
        $len = (int) $len;
        if ($bin === false || strlen($bin) !== $size || $len < 1 || $len > 8 * $size
            || ! is_bool($allow) || $label === '' || strpos($ref, 'https://www.iana.org/assignments/') !== 0
            || ! preg_match('/^\d{4}-\d{2}-\d{2}$/', $date) || isset($seen[$cidr])) {
            $problems++;
            print "ENTRY $cidr: malformed\n";
        }
        $seen[$cidr] = true;
        /* Host bits of the network address must be zero. */
        $hostMask = lastAddress(str_repeat("\x00", $size), $len);
        if (($bin & $hostMask) !== str_repeat("\x00", $size)) {
            $problems++;
            print "ENTRY $cidr: host bits set\n";
        }
        foreach (array($bin, lastAddress($bin, $len)) as $probe) {
            $text = inet_ntop($probe);
            $checked++;
            if (allowed($text) !== $allow) {
                $problems++;
                print "ENTRY $cidr ($label): $text expected " . ($allow ? 'allowed' : 'refused') . "\n";
            }
        }
        /* IPv4 entries give the same verdict through the IPv4-mapped form. */
        if ($size === 4) {
            $text = '::ffff:' . inet_ntop($bin);
            $checked++;
            if (allowed($text) !== $allow) {
                $problems++;
                print "ENTRY $cidr: mapped $text expected " . ($allow ? 'allowed' : 'refused') . "\n";
            }
        }
    }
    print "$name: " . count($table) . " entries, $checked probes, problems: $problems\n";
}
?>
--EXPECT--
CASES: 103, mismatches: 0
CERT_URL_IPV4_TABLE: 24 entries, 72 probes, problems: 0
CERT_URL_IPV6_TABLE: 14 entries, 28 probes, problems: 0
