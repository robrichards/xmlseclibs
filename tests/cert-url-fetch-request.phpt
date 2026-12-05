--TEST--
Certificate URL fetches: dialed address, Host header and TLS settings
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;

/*
 * Offline: the http and https stream wrappers are replaced, so the URL and
 * stream context that the library passes to fopen() are captured and a
 * certificate body is served without a network. Host name lookups go
 * through the library's internal resolver seam.
 */
class CaptureWrapper
{
    public static $opened = 0;
    public static $url = null;
    public static $options = null;
    public static $body = '';
    public $context;
    private $pos = 0;

    public function stream_open($path, $mode, $options, &$opened)
    {
        self::$opened++;
        self::$url = $path;
        self::$options = stream_context_get_options($this->context);
        return true;
    }

    public function stream_read($count)
    {
        $chunk = (string) substr(self::$body, $this->pos, $count);
        $this->pos += strlen($chunk);
        return $chunk;
    }

    public function stream_eof()
    {
        return $this->pos >= strlen(self::$body);
    }

    public function stream_stat()
    {
        return array();
    }

    public function stream_close()
    {
    }
}

CaptureWrapper::$body = file_get_contents(dirname(__FILE__) . '/mycert.pem');

$resolverCalls = array();
$answers = array();
$zone = null;
$seam = null;
if (property_exists(XMLSecurityDSig::class, 'certUrlResolver')) {
    $seam = new ReflectionProperty(XMLSecurityDSig::class, 'certUrlResolver');
    /*
     * One call per name looked up. With a zone (name => records or false) each
     * name gets its own answer and an unknown name is a failed lookup;
     * otherwise every name gets the same answer.
     */
    $seam->setValue(null, function ($host) use (&$resolverCalls, &$answers, &$zone) {
        $resolverCalls[] = $host;
        if ($zone !== null) {
            return array_key_exists($host, $zone) ? $zone[$host] : false;
        }
        return $answers;
    });
} else {
    print "NO RESOLVER SEAM\n";
}

function fetchWith($url, $legacy)
{
    $doc = new DOMDocument();
    $doc->loadXML('<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>');
    $dsig = new XMLSecurityDSig();
    if ($legacy) {
        $dsig->enableLegacyMode();
    }
    $dsig->sigNode = $doc->documentElement;
    CaptureWrapper::$opened = 0;
    CaptureWrapper::$url = null;
    CaptureWrapper::$options = null;
    try {
        $dsig->add509Cert($url, true, true);
        $o = CaptureWrapper::$options;
        $scheme = strtolower(parse_url($url, PHP_URL_SCHEME));
        $h = $o[$scheme];
        $s = $o['ssl'];
        $added = $doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'X509Certificate')->length;
        return 'opened=' . CaptureWrapper::$opened . ' added=' . $added . "\n"
            . '  dial: ' . CaptureWrapper::$url . "\n"
            . '  header: ' . trim($h['header']) . "\n"
            . '  peer_name: ' . $s['peer_name'] . ' SNI_enabled: ' . var_export($s['SNI_enabled'], true)
            . ' verify_peer: ' . var_export($s['verify_peer'], true)
            . ' verify_peer_name: ' . var_export($s['verify_peer_name'], true) . "\n"
            . '  follow_location: ' . $h['follow_location'] . ' max_redirects: ' . $h['max_redirects']
            . ' timeout: ' . $h['timeout'] . ' same-for-http-and-https: '
            . var_export($o['http'] === $o['https'], true);
    } catch (Exception $e) {
        return 'opened=' . CaptureWrapper::$opened . ' error: ' . $e->getMessage();
    }
}

/* Build dns_get_record()-shaped A/AAAA records from address strings. */
function dnsAnswers($ips)
{
    $records = array();
    foreach ($ips as $ip) {
        if (strpos($ip, ':') !== false) {
            $records[] = array('type' => 'AAAA', 'ipv6' => $ip);
        } else {
            $records[] = array('type' => 'A', 'ip' => $ip);
        }
    }
    return $records;
}

/* A CNAME record as dns_get_record() returns it. */
function cname($owner, $target)
{
    return array('host' => $owner, 'type' => 'CNAME', 'target' => $target);
}

/* Run a URL against a zone of per-name answers. */
function runZone($label, $url, $zoneAnswers)
{
    global $zone;
    $zone = $zoneAnswers;
    try {
        run($label, $url, array());
    } finally {
        $zone = null;
    }
}

function run($label, $url, $dns = null)
{
    global $answers, $resolverCalls, $seam;
    if ($dns !== null && $seam === null) {
        print "$label: skipped\n";
        return;
    }
    $answers = ($dns === null) ? array() : $dns;
    $resolverCalls = array();
    $default = fetchWith($url, false);
    $calls = $resolverCalls;
    $resolverCalls = array();
    $legacy = fetchWith($url, true);
    print "$label: $default\n";
    if ($dns !== null) {
        print '  resolved: ' . implode(',', $calls) . "\n";
    }
    print '  legacy mode: ' . ($legacy === $default && $calls === $resolverCalls ? 'same' : "DIFFERENT: $legacy") . "\n";
}

stream_wrapper_unregister('http');
stream_wrapper_register('http', 'CaptureWrapper');
stream_wrapper_unregister('https');
stream_wrapper_register('https', 'CaptureWrapper');
try {
    /* DNS host names: dial a validated address, keep the name for Host, peer name and SNI. */
    run('NAME', 'https://Certs.Example.COM/c.pem', dnsAnswers(array('93.184.216.34')));
    run('NAME_PORT', 'https://certs.example.com:8443/c.pem?x=1', dnsAnswers(array('93.184.216.34')));
    run('NAME_DEFAULT_PORT', 'https://certs.example.com:443/c.pem', dnsAnswers(array('93.184.216.34')));
    run('NAME_HTTP_DEFAULT_PORT', 'http://certs.example.com:80/c.pem', dnsAnswers(array('93.184.216.34')));
    run('NAME_HTTP_443', 'http://certs.example.com:443/c.pem', dnsAnswers(array('93.184.216.34')));
    run('NAME_AAAA', 'https://certs.example.com/c.pem', dnsAnswers(array('2606:4700:4700::1111')));
    run('NAME_FIRST_ANSWER', 'https://certs.example.com/c.pem', dnsAnswers(array('93.184.216.34', '2606:4700:4700::1111')));
    run('NAME_MAPPED_ANSWER', 'https://certs.example.com/c.pem', dnsAnswers(array('::ffff:93.184.216.34')));

    /* IP literals: verify the certificate against the IP, no SNI. */
    run('IPV4', 'https://93.184.216.34/c.pem');
    run('IPV4_PORT', 'http://93.184.216.34:8080/c.pem');
    run('IPV6', 'https://[2606:4700:4700::1111]/c.pem');
    run('IPV6_PORT', 'https://[2606:4700:4700::1111]:8443/c.pem');
    run('IPV6_LONG_UPPER', 'http://[2606:4700:4700:0:0:0:0:AAAA]:80/c.pem');
    run('MAPPED', 'https://[::ffff:93.184.216.34]:8443/c.pem');
    run('COMPAT', 'http://[::93.184.216.34]/c.pem');

    /* Any refused answer: nothing is opened. */
    run('MIXED_NAT64', 'https://certs.example.com/c.pem', dnsAnswers(array('93.184.216.34', '64:ff9b::a00:1')));
    run('MIXED_NAT64_PUBLIC_V4', 'https://certs.example.com/c.pem', dnsAnswers(array('93.184.216.34', '64:ff9b::5db8:d822')));
    run('MIXED_PRIVATE', 'https://certs.example.com/c.pem', dnsAnswers(array('93.184.216.34', '10.0.0.1')));
    run('MIXED_LINKLOCAL_V6', 'https://certs.example.com/c.pem', dnsAnswers(array('2606:4700:4700::1111', 'fe80::1')));
    run('MIXED_MAPPED_LOOPBACK', 'https://certs.example.com/c.pem', dnsAnswers(array('93.184.216.34', '::ffff:127.0.0.1')));
    run('NO_ANSWER', 'https://certs.example.com/c.pem', array());
    /* Incomplete lookups: the library refuses without opening a stream. */
    run('LOOKUP_FAILED', 'https://certs.example.com/c.pem', false);
    run('LOOKUP_NONADDRESS', 'https://certs.example.com/c.pem', array(
        array('type' => 'NS', 'target' => 'ns.example.com'),
        array('type' => 'TXT', 'txt' => 'v=spf1 -all'),
    ));

    /*
     * Aliases (CNAME): followed to the final addresses, all of which are
     * checked. The URL host stays the Host header (including a trailing
     * dot) and, with one trailing dot removed, the TLS peer name and SNI.
     * The connection goes to one of the approved addresses.
     */
    runZone('CNAME_WITH_ADDRESS', 'https://certs.example.com/c.pem', array(
        'certs.example.com' => array(cname('certs.example.com', 'edge.example.net'), array('host' => 'edge.example.net', 'type' => 'A', 'ip' => '93.184.216.34')),
    ));
    runZone('CNAME_ALIAS_ONLY', 'https://certs.example.com:8443/c.pem', array(
        'certs.example.com' => array(cname('certs.example.com', 'edge.example.net.')),
        'edge.example.net.' => dnsAnswers(array('93.184.216.34')),
    ));
    runZone('CNAME_ALIAS_ONLY_UPPER', 'http://Certs.Example.COM/c.pem', array(
        'certs.example.com' => array(cname('certs.example.com', 'Edge.Example.NET')),
        'edge.example.net.' => dnsAnswers(array('2606:4700:4700::1111')),
    ));
    /*
     * A URL host ending in a dot is a valid absolute name. The first answer
     * is CNAME-only; the second holds the public address.
     */
    runZone('CNAME_TRAILING_DOT', 'https://certs.example.com.:8443/cert.pem', array(
        'certs.example.com.' => array(cname('certs.example.com', 'edge.example.net')),
        'edge.example.net.' => dnsAnswers(array('93.184.216.34')),
    ));
    /* First lookup keeps the caller's spelling; follow-ups are absolute. */
    runZone('CNAME_RELATIVE_FIRST', 'https://certs.example.com/c.pem', array(
        'certs.example.com' => array(cname('certs.example.com', 'edge.example.net')),
        'edge.example.net.' => dnsAnswers(array('93.184.216.34')),
    ));
    /*
     * A relative first lookup may receive a CNAME whose owner is the
     * queried name plus a search suffix (certs.example.com for certs).
     */
    runZone('CNAME_SINGLE_LABEL', 'https://certs/c.pem', array(
        'certs' => array(cname('certs.example.com', 'edge.example.net')),
        'edge.example.net.' => dnsAnswers(array('93.184.216.34')),
    ));
    runZone('CNAME_SINGLE_LABEL_BLOCKED', 'https://certs/c.pem', array(
        'certs' => array(cname('certs.example.com', 'edge.example.net')),
        'edge.example.net.' => dnsAnswers(array('10.0.0.1')),
    ));
    runZone('CNAME_ABSOLUTE_NO_SUFFIX', 'https://certs./c.pem', array(
        'certs.' => array(cname('certs.example.com.', 'edge.example.net')),
        'edge.example.net.' => dnsAnswers(array('93.184.216.34')),
    ));
    runZone('CNAME_UNRELATED_OWNER', 'https://certs/c.pem', array(
        'certs' => array(cname('other.example.com', 'edge.example.net')),
        'edge.example.net.' => dnsAnswers(array('93.184.216.34')),
    ));
    /*
     * When both an expanded-owner and an exact-owner CNAME are present,
     * the exact owner is used even if it is listed second.
     */
    runZone('CNAME_EXACT_OVER_SUFFIX', 'https://certs/c.pem', array(
        'certs' => array(
            cname('certs.example.com', 'suffix-target.example.net'),
            cname('certs', 'exact-target.example.net'),
        ),
        'exact-target.example.net.' => dnsAnswers(array('93.184.216.34')),
        'suffix-target.example.net.' => dnsAnswers(array('8.8.8.8')),
    ));
    runZone('CNAME_TRAILING_DOT_OWNER_CASE', 'https://certs.example.com./c.pem', array(
        'certs.example.com.' => array(cname('Certs.Example.COM.', 'Edge.Example.NET.')),
        'edge.example.net.' => dnsAnswers(array('93.184.216.34')),
    ));
    runZone('CNAME_LOOP_DOT_CASE', 'https://certs.example.com./c.pem', array(
        'certs.example.com.' => array(cname('certs.example.com.', 'a.example.')),
        'a.example.' => array(cname('a.example.', 'A.example')),
    ));
    runZone('CNAME_CHAIN', 'https://certs.example.com/c.pem', array(
        'certs.example.com' => array(cname('certs.example.com', 'a.example.net')),
        'a.example.net.' => array(cname('a.example.net', 'b.example.net')),
        'b.example.net.' => array(cname('b.example.net', 'c.example.net')),
        'c.example.net.' => dnsAnswers(array('93.184.216.34')),
    ));
    runZone('CNAME_CHAIN_BLOCKED_TERMINAL', 'https://certs.example.com/c.pem', array(
        'certs.example.com' => array(cname('certs.example.com', 'a.example.net')),
        'a.example.net.' => array(cname('a.example.net', 'b.example.net')),
        'b.example.net.' => dnsAnswers(array('93.184.216.34', '10.0.0.1')),
    ));
    runZone('CNAME_CHAIN_BLOCKED_ONLY', 'https://certs.example.com/c.pem', array(
        'certs.example.com' => array(cname('certs.example.com', 'a.example.net')),
        'a.example.net.' => dnsAnswers(array('64:ff9b::5db8:d822')),
    ));
    runZone('CNAME_TARGET_LOOKUP_FAILED', 'https://certs.example.com/c.pem', array(
        'certs.example.com' => array(cname('certs.example.com', 'gone.example.net')),
        'gone.example.net.' => false,
    ));
    runZone('CNAME_TARGET_EMPTY', 'https://certs.example.com/c.pem', array(
        'certs.example.com' => array(cname('certs.example.com', 'empty.example.net')),
        'empty.example.net.' => array(),
    ));
    runZone('CNAME_TARGET_NONADDRESS', 'https://certs.example.com/c.pem', array(
        'certs.example.com' => array(cname('certs.example.com', 'txt.example.net')),
        'txt.example.net.' => array(array('type' => 'TXT', 'txt' => 'x')),
    ));
    runZone('CNAME_LOOP', 'https://certs.example.com/c.pem', array(
        'certs.example.com' => array(cname('certs.example.com', 'a.example.net')),
        'a.example.net.' => array(cname('a.example.net', 'b.example.net')),
        'b.example.net.' => array(cname('b.example.net', 'A.Example.Net.')),
    ));
    runZone('CNAME_SELF', 'https://certs.example.com/c.pem', array(
        'certs.example.com' => array(cname('certs.example.com', 'certs.example.com')),
    ));
    /* Eight additional lookups for CNAME-only answers; a ninth is too many. */
    $chain = function ($aliases) {
        $z = array();
        $from = 'certs.example.com';
        for ($i = 1; $i <= $aliases; $i++) {
            $to = "h$i.example.net.";
            $z[$from] = array(cname($from, $to));
            $from = $to;
        }
        $z[$from] = dnsAnswers(array('93.184.216.34'));
        return $z;
    };
    runZone('CNAME_DEPTH_8', 'https://certs.example.com/c.pem', $chain(8));
    runZone('CNAME_DEPTH_9', 'https://certs.example.com/c.pem', $chain(9));
    run('LIT_NAT64', 'http://[64:ff9b::808:808]/c.pem');
    run('LIT_6TO4', 'http://[2002:7f00:1::1]/c.pem');
    run('LIT_TEREDO', 'http://[2001::1]/c.pem');
    run('LIT_DOC_3FFF', 'http://[3fff::1]/c.pem');
    run('LIT_TESTNET', 'http://192.0.2.1/c.pem');
    run('LIT_MULTICAST', 'http://224.0.0.1/c.pem');
    run('LIT_MAPPED_LOOPBACK', 'http://[::ffff:127.0.0.1]/c.pem');
    run('LIT_ZONE', 'http://[fe80::1%25eth0]/c.pem');
    run('LIT_BRACKETED_NAME', 'http://[example.com]/c.pem');
} finally {
    stream_wrapper_restore('http');
    stream_wrapper_restore('https');
    if ($seam !== null) {
        $seam->setValue(null, null);
    }
}
?>
--EXPECT--
NAME: opened=1 added=1
  dial: https://93.184.216.34:443/c.pem
  header: Host: certs.example.com
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com
  legacy mode: same
NAME_PORT: opened=1 added=1
  dial: https://93.184.216.34:8443/c.pem?x=1
  header: Host: certs.example.com:8443
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com
  legacy mode: same
NAME_DEFAULT_PORT: opened=1 added=1
  dial: https://93.184.216.34:443/c.pem
  header: Host: certs.example.com
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com
  legacy mode: same
NAME_HTTP_DEFAULT_PORT: opened=1 added=1
  dial: http://93.184.216.34:80/c.pem
  header: Host: certs.example.com
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com
  legacy mode: same
NAME_HTTP_443: opened=1 added=1
  dial: http://93.184.216.34:443/c.pem
  header: Host: certs.example.com:443
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com
  legacy mode: same
NAME_AAAA: opened=1 added=1
  dial: https://[2606:4700:4700::1111]:443/c.pem
  header: Host: certs.example.com
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com
  legacy mode: same
NAME_FIRST_ANSWER: opened=1 added=1
  dial: https://93.184.216.34:443/c.pem
  header: Host: certs.example.com
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com
  legacy mode: same
NAME_MAPPED_ANSWER: opened=1 added=1
  dial: https://93.184.216.34:443/c.pem
  header: Host: certs.example.com
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com
  legacy mode: same
IPV4: opened=1 added=1
  dial: https://93.184.216.34:443/c.pem
  header: Host: 93.184.216.34
  peer_name: 93.184.216.34 SNI_enabled: false verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  legacy mode: same
IPV4_PORT: opened=1 added=1
  dial: http://93.184.216.34:8080/c.pem
  header: Host: 93.184.216.34:8080
  peer_name: 93.184.216.34 SNI_enabled: false verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  legacy mode: same
IPV6: opened=1 added=1
  dial: https://[2606:4700:4700::1111]:443/c.pem
  header: Host: [2606:4700:4700::1111]
  peer_name: 2606:4700:4700::1111 SNI_enabled: false verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  legacy mode: same
IPV6_PORT: opened=1 added=1
  dial: https://[2606:4700:4700::1111]:8443/c.pem
  header: Host: [2606:4700:4700::1111]:8443
  peer_name: 2606:4700:4700::1111 SNI_enabled: false verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  legacy mode: same
IPV6_LONG_UPPER: opened=1 added=1
  dial: http://[2606:4700:4700::aaaa]:80/c.pem
  header: Host: [2606:4700:4700::aaaa]
  peer_name: 2606:4700:4700::aaaa SNI_enabled: false verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  legacy mode: same
MAPPED: opened=1 added=1
  dial: https://93.184.216.34:8443/c.pem
  header: Host: [::ffff:93.184.216.34]:8443
  peer_name: ::ffff:93.184.216.34 SNI_enabled: false verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  legacy mode: same
COMPAT: opened=1 added=1
  dial: http://93.184.216.34:80/c.pem
  header: Host: [::93.184.216.34]
  peer_name: ::93.184.216.34 SNI_enabled: false verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  legacy mode: same
MIXED_NAT64: opened=0 error: Certificate URL host is not allowed
  resolved: certs.example.com
  legacy mode: same
MIXED_NAT64_PUBLIC_V4: opened=0 error: Certificate URL host is not allowed
  resolved: certs.example.com
  legacy mode: same
MIXED_PRIVATE: opened=0 error: Certificate URL host is not allowed
  resolved: certs.example.com
  legacy mode: same
MIXED_LINKLOCAL_V6: opened=0 error: Certificate URL host is not allowed
  resolved: certs.example.com
  legacy mode: same
MIXED_MAPPED_LOOPBACK: opened=0 error: Certificate URL host is not allowed
  resolved: certs.example.com
  legacy mode: same
NO_ANSWER: opened=0 error: Unable to resolve certificate URL host
  resolved: certs.example.com
  legacy mode: same
LOOKUP_FAILED: opened=0 error: Unable to resolve certificate URL host
  resolved: certs.example.com
  legacy mode: same
LOOKUP_NONADDRESS: opened=0 error: Unable to resolve certificate URL host
  resolved: certs.example.com
  legacy mode: same
CNAME_WITH_ADDRESS: opened=1 added=1
  dial: https://93.184.216.34:443/c.pem
  header: Host: certs.example.com
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com
  legacy mode: same
CNAME_ALIAS_ONLY: opened=1 added=1
  dial: https://93.184.216.34:8443/c.pem
  header: Host: certs.example.com:8443
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com,edge.example.net.
  legacy mode: same
CNAME_ALIAS_ONLY_UPPER: opened=1 added=1
  dial: http://[2606:4700:4700::1111]:80/c.pem
  header: Host: certs.example.com
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com,edge.example.net.
  legacy mode: same
CNAME_TRAILING_DOT: opened=1 added=1
  dial: https://93.184.216.34:8443/cert.pem
  header: Host: certs.example.com.:8443
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com.,edge.example.net.
  legacy mode: same
CNAME_RELATIVE_FIRST: opened=1 added=1
  dial: https://93.184.216.34:443/c.pem
  header: Host: certs.example.com
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com,edge.example.net.
  legacy mode: same
CNAME_SINGLE_LABEL: opened=1 added=1
  dial: https://93.184.216.34:443/c.pem
  header: Host: certs
  peer_name: certs SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs,edge.example.net.
  legacy mode: same
CNAME_SINGLE_LABEL_BLOCKED: opened=0 error: Certificate URL host is not allowed
  resolved: certs,edge.example.net.
  legacy mode: same
CNAME_ABSOLUTE_NO_SUFFIX: opened=0 error: Unable to resolve certificate URL host
  resolved: certs.
  legacy mode: same
CNAME_UNRELATED_OWNER: opened=0 error: Unable to resolve certificate URL host
  resolved: certs
  legacy mode: same
CNAME_EXACT_OVER_SUFFIX: opened=1 added=1
  dial: https://93.184.216.34:443/c.pem
  header: Host: certs
  peer_name: certs SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs,exact-target.example.net.
  legacy mode: same
CNAME_TRAILING_DOT_OWNER_CASE: opened=1 added=1
  dial: https://93.184.216.34:443/c.pem
  header: Host: certs.example.com.
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com.,edge.example.net.
  legacy mode: same
CNAME_LOOP_DOT_CASE: opened=0 error: Unable to resolve certificate URL host
  resolved: certs.example.com.,a.example.
  legacy mode: same
CNAME_CHAIN: opened=1 added=1
  dial: https://93.184.216.34:443/c.pem
  header: Host: certs.example.com
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com,a.example.net.,b.example.net.,c.example.net.
  legacy mode: same
CNAME_CHAIN_BLOCKED_TERMINAL: opened=0 error: Certificate URL host is not allowed
  resolved: certs.example.com,a.example.net.,b.example.net.
  legacy mode: same
CNAME_CHAIN_BLOCKED_ONLY: opened=0 error: Certificate URL host is not allowed
  resolved: certs.example.com,a.example.net.
  legacy mode: same
CNAME_TARGET_LOOKUP_FAILED: opened=0 error: Unable to resolve certificate URL host
  resolved: certs.example.com,gone.example.net.
  legacy mode: same
CNAME_TARGET_EMPTY: opened=0 error: Unable to resolve certificate URL host
  resolved: certs.example.com,empty.example.net.
  legacy mode: same
CNAME_TARGET_NONADDRESS: opened=0 error: Unable to resolve certificate URL host
  resolved: certs.example.com,txt.example.net.
  legacy mode: same
CNAME_LOOP: opened=0 error: Unable to resolve certificate URL host
  resolved: certs.example.com,a.example.net.,b.example.net.
  legacy mode: same
CNAME_SELF: opened=0 error: Unable to resolve certificate URL host
  resolved: certs.example.com
  legacy mode: same
CNAME_DEPTH_8: opened=1 added=1
  dial: https://93.184.216.34:443/c.pem
  header: Host: certs.example.com
  peer_name: certs.example.com SNI_enabled: true verify_peer: true verify_peer_name: true
  follow_location: 0 max_redirects: 0 timeout: 10 same-for-http-and-https: true
  resolved: certs.example.com,h1.example.net.,h2.example.net.,h3.example.net.,h4.example.net.,h5.example.net.,h6.example.net.,h7.example.net.,h8.example.net.
  legacy mode: same
CNAME_DEPTH_9: opened=0 error: Unable to resolve certificate URL host
  resolved: certs.example.com,h1.example.net.,h2.example.net.,h3.example.net.,h4.example.net.,h5.example.net.,h6.example.net.,h7.example.net.,h8.example.net.
  legacy mode: same
LIT_NAT64: opened=0 error: Certificate URL host is not allowed
  legacy mode: same
LIT_6TO4: opened=0 error: Certificate URL host is not allowed
  legacy mode: same
LIT_TEREDO: opened=0 error: Certificate URL host is not allowed
  legacy mode: same
LIT_DOC_3FFF: opened=0 error: Certificate URL host is not allowed
  legacy mode: same
LIT_TESTNET: opened=0 error: Certificate URL host is not allowed
  legacy mode: same
LIT_MULTICAST: opened=0 error: Certificate URL host is not allowed
  legacy mode: same
LIT_MAPPED_LOOPBACK: opened=0 error: Certificate URL host is not allowed
  legacy mode: same
LIT_ZONE: opened=0 error: Certificate URL host is not allowed
  legacy mode: same
LIT_BRACKETED_NAME: opened=0 error: Certificate URL host is not allowed
  legacy mode: same
