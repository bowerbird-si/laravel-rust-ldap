# laravel-rust-ldap

Rust port of `directorytree/ldaprecord-laravel` v4.0.6: pure-Rust LDAP client, RFC 4515/4514 escaping, DN parsing, queries, and auth.

`laravel-rust-ldap-core` provides the framework-free LDAP client (`ldap3` + `rustls` `ring`, zero OpenSSL or `libldap`), escaping, DN parser, query builder, AD GUIDs, and `MockTransport`. `laravel-rust-ldap` adds `LdapConfig`, `LdapManager`, `LdapAuthenticator`, and `LdapServiceProvider` for Laravel for Rust `0.3`, verified against 100 PHP 8.4 fixtures.

Community package, not affiliated with Laravel.

## Start here

| If you want to… | Read |
| --- | --- |
| Install the crate, configure `LDAP_*` variables, and run your first authentication flow | [Getting started](getting-started.md) |

## Recipes and operations

| If you want to… | Read |
| --- | --- |
| Follow complete patterns for Active Directory, OpenLDAP groups, queries, DNs, and tests | [Cookbook](cookbook.md) |
| Review StartTLS defaults, RFC 4513 bind guards, filter safety, and secret hygiene | [Security](security.md) |
| Diagnose `LdapError` variants, TLS/CA errors, ambiguous lookups, and referral limits | [Troubleshooting](troubleshooting.md) |

## Migration

| If you want to… | Read |
| --- | --- |
| Map `directorytree/ldaprecord-laravel` and BookStack LDAP calls and env vars to Rust | [Migrating from PHP](migrating-from-php.md) |

## Crates and design documents

- `laravel-rust-ldap` provides `LdapConfig` (`#[derive(Section)]`), `LdapManager`, `LdapAuthenticator`, `LdapUserMapping`, `LdapAuthResult`, and `LdapServiceProvider`, and re-exports every public core item (with `laravel_rust_ldap::core` available as a namespace).
- `laravel-rust-ldap-core` provides `LdapClient`, `LdapConnectionConfig`, `TlsMode`, `QueryBuilder`, `DistinguishedName`, `DistinguishedNameBuilder`, `Guid`, `MockTransport`, and RFC 4515/4514 escaping with `#![forbid(unsafe_code)]`.
- Detailed specification, threat analysis, and PHP parity tracking live in [design/SPEC.md](../design/SPEC.md), [design/threat-model.md](../design/threat-model.md), [parity.toml](../parity.toml), and [SECURITY.md](../SECURITY.md).
