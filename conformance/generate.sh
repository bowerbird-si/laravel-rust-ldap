#!/usr/bin/env sh
# Regenerates conformance/fixtures from directorytree/ldaprecord and directorytree/ldaprecord-laravel.
# Run through `scripts/kit parity regenerate`, which uses the PHP image pinned in parity.toml.
set -eu
if ! php -m | grep -qi '^ldap$' && command -v install-php-extensions >/dev/null 2>&1; then
    install-php-extensions ldap >/dev/null
fi
if ! php -m | grep -qi '^ldap$'; then
    echo "ext-ldap is required: PHP's ldap_escape and ldap_explode_dn are the oracle." >&2
    exit 1
fi
cd "$(dirname "$0")/php"
composer install --no-interaction --no-progress --quiet
php generate.php
