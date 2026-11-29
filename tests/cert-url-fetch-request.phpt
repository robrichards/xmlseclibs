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
$seam = null;
if (property_exists(XMLSecurityDSig::class, 'certUrlResolver')) {
    $seam = new ReflectionProperty(XMLSecurityDSig::class, 'certUrlResolver');
    $seam->setValue(null, function ($host) use (&$resolverCalls, &$answers) {
        $resolverCalls[] = $host;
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
    run('NAME', 'https://Certs.Example.COM/c.pem', array('93.184.216.34'));
    run('NAME_PORT', 'https://certs.example.com:8443/c.pem?x=1', array('93.184.216.34'));
    run('NAME_DEFAULT_PORT', 'https://certs.example.com:443/c.pem', array('93.184.216.34'));
    run('NAME_HTTP_DEFAULT_PORT', 'http://certs.example.com:80/c.pem', array('93.184.216.34'));
    run('NAME_HTTP_443', 'http://certs.example.com:443/c.pem', array('93.184.216.34'));
    run('NAME_AAAA', 'https://certs.example.com/c.pem', array('2606:4700:4700::1111'));
    run('NAME_FIRST_ANSWER', 'https://certs.example.com/c.pem', array('93.184.216.34', '2606:4700:4700::1111'));
    run('NAME_MAPPED_ANSWER', 'https://certs.example.com/c.pem', array('::ffff:93.184.216.34'));

    /* IP literals: verify the certificate against the IP, no SNI. */
    run('IPV4', 'https://93.184.216.34/c.pem');
    run('IPV4_PORT', 'http://93.184.216.34:8080/c.pem');
    run('IPV6', 'https://[2606:4700:4700::1111]/c.pem');
    run('IPV6_PORT', 'https://[2606:4700:4700::1111]:8443/c.pem');
    run('IPV6_LONG_UPPER', 'http://[2606:4700:4700:0:0:0:0:AAAA]:80/c.pem');
    run('MAPPED', 'https://[::ffff:93.184.216.34]:8443/c.pem');
    run('COMPAT', 'http://[::93.184.216.34]/c.pem');

    /* Any refused answer: nothing is opened. */
    run('MIXED_NAT64', 'https://certs.example.com/c.pem', array('93.184.216.34', '64:ff9b::a00:1'));
    run('MIXED_NAT64_PUBLIC_V4', 'https://certs.example.com/c.pem', array('93.184.216.34', '64:ff9b::5db8:d822'));
    run('MIXED_PRIVATE', 'https://certs.example.com/c.pem', array('93.184.216.34', '10.0.0.1'));
    run('MIXED_LINKLOCAL_V6', 'https://certs.example.com/c.pem', array('2606:4700:4700::1111', 'fe80::1'));
    run('MIXED_MAPPED_LOOPBACK', 'https://certs.example.com/c.pem', array('93.184.216.34', '::ffff:127.0.0.1'));
    run('NO_ANSWER', 'https://certs.example.com/c.pem', array());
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