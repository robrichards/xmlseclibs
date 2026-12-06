#!/bin/sh
# Runs the test suite with Alpine Linux's PHP packages, which do not include
# ext-openssl unless phpXY-openssl is installed. Used by the no-openssl job
# in .github/workflows/ci.yml:
#
#   docker run --rm -v "$PWD:/app" -w /app alpine:3.23 \
#       sh tests/no-openssl/run-alpine.sh 85 /path/to/phpunit-9.6.phar
#
# The first argument is the Alpine package suffix (83, 84 or 85). Composer
# packages must already be installed in vendor/.
set -eu

v="$1"
phpunit="$2"

packages="php$v php$v-dom php$v-xml php$v-xmlwriter php$v-simplexml php$v-mbstring php$v-tokenizer php$v-phar php$v-ctype php$v-iconv"
for attempt in 1 2 3; do
    # shellcheck disable=SC2086
    if apk add --no-cache $packages >/dev/null; then
        break
    fi
    if [ "$attempt" = 3 ]; then
        exit 1
    fi
    sleep 10
done
ln -sf "/usr/bin/php$v" /usr/local/bin/php
# Without ext-openssl, phpseclib uses its PHP code for RSA, EC and AES.
echo 'memory_limit = -1' > "/etc/php$v/conf.d/99-no-openssl-tests.ini"

php -r '
    if (extension_loaded("openssl") || defined("OPENSSL_VERSION_NUMBER") || function_exists("openssl_sign")) {
        fwrite(STDERR, "ext-openssl is available; this job needs PHP without it\n");
        exit(1);
    }
    echo "PHP ", PHP_VERSION, " without ext-openssl\n";
'
php -m
php "$phpunit" -c tests/no-openssl/phpunit.xml
