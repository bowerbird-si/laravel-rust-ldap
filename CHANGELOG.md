# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.1.0] - 2026-12-07

### Added

- Two-crate workspace split: framework-free `laravel-rust-ldap-core` and Laravel for Rust `0.2` adapter `laravel-rust-ldap` (`LdapConfig`, `LdapManager`, `LdapAuthenticator`, `LdapAuthResult`, `LdapUserMapping`, `LdapServiceProvider`).
- RFC 4515 filter escaping and RFC 4514 Distinguished Name escaping (`escape_filter_value`, `escape_filter_with_ignore`, `escape_dn_value`, `escape_dn_with_ignore`, `escape_dn_and_filter`, `escape_value`, `unescape_hex`) plus safe `${user}` / `{user}` filter template expansion (`render_user_filter`) with balanced parenthesis validation.
- RFC 4514 `DistinguishedName` parser and `DistinguishedNameBuilder` supporting escaped characters, hex escapes, `components`, `rdns`, `attributes`, `values`, `assoc`, `first_rdn`, `first_value`, `parent`, and case-insensitive ancestry/sibling comparisons.
- Fluent `QueryBuilder` and `Filter` AST mirroring `LdapRecord\Query\Builder` with automatic escaping, readable `compile()`, and PHP-identical `compile_hex()`.
- Case-insensitive `LdapEntry` supporting UTF-8 and raw binary attributes (`objectGUID`, `entryUUID`, `thumbnailPhoto`, `BIN;` prefix hex extraction) and Active Directory mixed-endian `Guid` conversion helpers.
- Pure-Rust async `Ldap3Transport` (`ldap3` with `tls-rustls-ring`, no OpenSSL, `native-tls`, or C `libldap`), failover host resolution, custom PEM CA trust store support, and offline `MockTransport`.
- High-level `LdapClient` supporting `bind_service`, explicit `bind_anonymous`, `bind_user`, `search`, `read`, `find_user`, `find_user_by_filter`, `authenticate_user`, `authenticate_query`, and `user_groups` (bounded recursive `memberOf` traversal and reverse group search).
- PHP 8.4 conformance oracle pinned to `directorytree/ldaprecord` v4.1.3 and `directorytree/ldaprecord-laravel` v4.0.6 (79 fixtures).

### Security

- Enforces RFC 4513 section 5.1.2 empty-password bind guard: rejects empty/whitespace DNs, empty passwords, and NUL bytes before contacting the transport.
- Defaults to `TlsMode::StartTls`, strict TLS verification via `rustls` (`ring`), and `follow_referrals = false` (skipping referral entries).
- Enforces single-match user lookups, failing closed with `LdapError::AmbiguousUser` when more than one entry matches.
- Wraps bind passwords in `Zeroizing<String>`, redacts credentials in all `Debug` implementations, and omits secrets from all error messages.
