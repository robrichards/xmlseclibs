#!/usr/bin/env bash
# Runs inside the dedicated Debian PHP container.
set -euo pipefail

apt-get update
apt-get install -y --no-install-recommends git ca-certificates openssl curl unzip

php -v
php --ri openssl
openssl version
openssl list -providers
php -r 'exit(PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION === getenv("EXPECTED_PHP") ? 0 : 1);'
if [[ "$SLH_DSA_EXPECT" == old-runtime ]]; then
  php --ri openssl | grep -E '^OpenSSL Library Version => OpenSSL 3\.0\.[0-9]+([[:space:]]|$)'
else
  php --ri openssl | grep -E '^OpenSSL Library Version => OpenSSL 3\.5\.[0-9]+([[:space:]]|$)'
fi

if ! php -r 'exit(extension_loaded("mbstring") ? 0 : 1);'; then
  apt-get install -y --no-install-recommends libonig-dev
  docker-php-ext-install mbstring
fi

curl --fail --silent --show-error --location https://getcomposer.org/installer -o /tmp/composer-setup.php
curl --fail --silent --show-error --location https://composer.github.io/installer.sig -o /tmp/composer-setup.sig
php -r 'exit(hash_file("sha384", "/tmp/composer-setup.php") === trim(file_get_contents("/tmp/composer-setup.sig")) ? 0 : 1);'
php /tmp/composer-setup.php --2 --install-dir=/usr/local/bin --filename=composer
export COMPOSER_ALLOW_SUPERUSER=1
mkdir -p /tmp/xmlseclibs-test-tools
composer --working-dir=/tmp/xmlseclibs-test-tools require --dev --no-interaction --prefer-dist phpunit/phpunit:^9.6
phpunit=/tmp/xmlseclibs-test-tools/vendor/bin/phpunit
composer --version
"$phpunit" --version

if [[ "$SLH_DSA_EXPECT" == supported-lowest ]]; then
  composer update --prefer-lowest --prefer-stable --no-interaction --prefer-dist
  php tests/consumer/check-lowest.php composer.json vendor
  php -r 'require "vendor/autoload.php"; exit(Composer\InstalledVersions::getVersion("phpseclib/phpseclib") === "3.0.59.0" ? 0 : 1);'
  export SLH_DSA_EXPECT=supported
else
  composer install --no-interaction --prefer-dist
fi
composer show --no-ansi
composer --working-dir=/tmp/xmlseclibs-test-tools show --no-ansi

if [[ "$SLH_DSA_EXPECT" == old-runtime ]]; then
  php tests/slh-dsa-capability.php old-runtime
  "$phpunit" --testsuite unsupported --fail-on-skipped
  exit
fi

# The native probe exercises PHP/CLI interoperability independently of the handler.
bash tests/slh-dsa/make-capability-keys.sh "$SLH_DSA_FIXTURES"
php tests/slh-dsa-runtime.php
php tests/slh-dsa-capability.php available
OPENSSL_CONF="$PWD/tests/slh-dsa-provider-restricted.cnf" php tests/slh-dsa-capability.php restricted-provider

if [[ "$SLH_DSA_EXPECT" == php83 ]]; then
  "$phpunit" --testsuite unsupported --fail-on-skipped
  exit
fi

php -r '
  require "vendor/autoload.php";
  $uri = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s";
  foreach (["private.pem", "private.der", "encrypted.pem", "encrypted.der"] as $file) {
      $key = file_get_contents(getenv("SLH_DSA_FIXTURES") . "/" . $file);
      $passphrase = str_starts_with($file, "encrypted") ? "xmlseclibs-capability-fixture" : "";
      RobRichards\XMLSecLibs\Internal\SLHDSA::loadPrivateKey($uri, $key, $passphrase);
  }
  echo "Ordinary-provider handler private key controls passed\n";
'
OPENSSL_CONF="$PWD/tests/slh-dsa-provider-restricted.cnf" SLH_DSA_EXPECT=restricted-provider \
  "$phpunit" --testsuite unsupported --fail-on-skipped

export SLH_DSA_REPORT="$PWD/slh-dsa-benchmarks.txt"
if [[ "$SLH_DSA_COVERAGE" == 1 ]]; then
  apt-get install -y --no-install-recommends $PHPIZE_DEPS
  pecl install xdebug
  docker-php-ext-enable xdebug
  XDEBUG_MODE=coverage "$phpunit" --testsuite supported --fail-on-skipped --coverage-clover slh-dsa-clover.xml
  php -r '
      $report = new DOMDocument();
      if (!$report->load("slh-dsa-clover.xml")) {
          exit(1);
      }
      $xpath = new DOMXPath($report);
      $handler = realpath("src/Internal/SLHDSA.php");
      $hits = $xpath->evaluate("count(//file[@name=\"$handler\"]/line[@type=\"stmt\" and @count > 0])");
      printf("Executed handler lines in Clover: %d\n", $hits);
      exit($hits > 0 ? 0 : 1);
  '
else
  "$phpunit" --testsuite supported --fail-on-skipped
fi
