#!/usr/bin/env sh
# Regenerates conformance/fixtures from directorytree/ldaprecord and directorytree/ldaprecord-laravel.
# Run through `scripts/kit parity regenerate`, which uses the PHP image pinned in parity.toml.
set -eu
if ! php -m | grep -qi '^ldap$' && command -v install-php-extensions >/dev/null 2>&1; then
    install-php-extensions ldap >/dev/null
fi
cd "$(dirname "$0")/php"
if php -m | grep -qi '^ldap$'; then
    composer install --no-interaction --no-progress --quiet
else
    composer install --no-interaction --no-progress --quiet --ignore-platform-req=ext-ldap
fi
php generate.php
