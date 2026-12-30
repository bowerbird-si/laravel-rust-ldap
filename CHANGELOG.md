# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.6.0] - 2026-12-30

### Changed

- **Breaking:** Group lookups follow Active Directory ranges under one timeout. Check `ResolvedGroups.truncated` and `LdapAuthResult.groups_truncated` before using a partial list. Add these fields to struct literals.

### Migration from 0.5

Before:

```rust
let groups = ResolvedGroups { dns, names };
```

After, for a known complete list:

```rust
let groups = ResolvedGroups { dns, names, truncated: false };
```

## [0.5.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Migration from 0.4
Update your dependencies in `Cargo.toml`.
Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-ldap = "0.4"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-ldap = "0.5"
```

If you use only `laravel-rust-ldap-core`, update it to `"0.5"`. The core crate remains independent of Laravel.

## [0.4.0] - 2026-12-23

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The install commands and requirement lines in the README and the guides name the current versions.

### Migration from 0.3

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-ldap = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-ldap = "0.4"
```

If you use only `laravel-rust-ldap-core`, update it to `"0.4"`. The core crate remains independent of Laravel.

## [0.3.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.2

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-ldap = "0.2"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-ldap = "0.3"
```

If you use only `laravel-rust-ldap-core`, update it to `"0.3"`. The core crate remains independent of Laravel.

## [0.2.1] - 2026-12-16

### Changed

- Reworded StartTLS default notes in `docs/migrating-from-php.md`, `docs/troubleshooting.md`, `README.md`, `parity.toml`, and `design/SPEC.md` to describe Rust behaviour neutrally.

## [0.2.0] - 2026-12-11

Requires `laravel-rust` 0.3 (was 0.2).

### Changed

- **Breaking:** requires `laravel-rust` 0.3 (was 0.2).

### Migration from 0.1

Update both dependencies if you use the Laravel adapter.

Before

```toml
[dependencies]
laravel-rust = "0.2"
laravel-rust-ldap = "0.1"
```

After

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-ldap = "0.2"
```

If you use only `laravel-rust-ldap-core`, update it to `"0.2"`.
The core crate remains independent of Laravel.

## [0.1.0] - 2026-12-07

### Added

- Two-crate workspace split: framework-free `laravel-rust-ldap-core` and Laravel for Rust `0.2` adapter `laravel-rust-ldap` (`LdapConfig`, `LdapManager`, `LdapAuthenticator`, `LdapAuthResult`, `LdapUserMapping`, `LdapServiceProvider`).
- RFC 4515 filter escaping and RFC 4514 Distinguished Name escaping (`escape_filter_value`, `escape_filter_with_ignore`, `escape_dn_value`, `escape_dn_with_ignore`, `escape_dn_and_filter`, `escape_value`, `unescape_hex`), byte-for-byte equal to PHP ext-ldap's `ldap_escape` except that DN escaping also escapes NUL, plus one-pass `${user}` / `{user}` filter template expansion (`render_user_filter`, and `render_user_filter_hex` for BookStack's exact output) with filter validation.
- RFC 4514 `DistinguishedName` parser (following OpenLDAP's `ldap_explode_dn` whitespace rules) and `DistinguishedNameBuilder` (`build`, `try_build`) supporting escaped characters, hex escapes, `components`, `rdns`, `attributes`, `values`, `assoc`, `first_rdn`, `first_value`, `parent`, and case-insensitive ancestry/sibling comparisons by whole RDN.
- Fluent `QueryBuilder` and `Filter` AST mirroring `LdapRecord\Query\Builder` with automatic escaping, readable `compile()`, and PHP-identical `compile_hex()`.
- Case-insensitive `LdapEntry` supporting UTF-8 and raw binary attributes (`objectGUID`, `entryUUID`, `thumbnailPhoto`, `BIN;` prefix hex extraction) and Active Directory mixed-endian `Guid` conversion helpers.
- Pure-Rust async `Ldap3Transport` (`ldap3` with `tls-rustls-ring`, no OpenSSL, `native-tls`, or C `libldap`), failover host resolution, custom PEM CA trust store support, and offline `MockTransport`.
- High-level `LdapClient` supporting `bind_service`, explicit `bind_anonymous`, `bind_user`, `search`, `read`, `find_user`, `find_user_by_filter`, `authenticate_user`, `authenticate_query`, and `user_groups` (bounded recursive `memberOf` traversal and reverse group search).
- PHP 8.4 conformance oracle pinned to `directorytree/ldaprecord` v4.1.3 and `directorytree/ldaprecord-laravel` v4.0.6, generated with PHP's ext-ldap (100 fixtures).
- `LdapConnectionConfig::default_size_limit` (default `1000`) for searches without a limit.
- Fuzz targets for filter escaping and templates, DN escaping and parsing, and GUIDs, entries and configuration (`fuzz/`).

### Security

- Enforces RFC 4513 section 5.1.2 empty-password bind guard: rejects empty/whitespace DNs, empty passwords, and NUL bytes before contacting the transport, in `LdapClient` and in `Ldap3Transport::bind`. A bind password without a bind DN (`LDAP_PASSWORD` without `LDAP_USERNAME`) is a configuration error, not an anonymous bind.
- Defaults to `TlsMode::StartTls` and strict TLS verification via `rustls` (`ring`); referrals are never followed (referral entries are dropped).
- Enforces single-match user lookups (always 2 entries requested, whatever limit a query sets), failing closed with `LdapError::AmbiguousUser` when more than one entry matches and with `SearchFailed { code: Some(4) }` when the search stopped at `sizeLimitExceeded`. `SearchResponse` (from `LdapTransport::search` and `LdapClient::search_response`) says whether a search completed.
- An `ldap://` host uses StartTLS in every mode except `TlsMode::Plain`; host entries with user information, paths or queries are rejected without repeating them.
- A session lock owned by the transport (`TransportSession`, shared by every client on it) keeps a login's user bind and service-account rebind from interleaving with other operations; a failed rebind closes the connection, and so does the next operation after a login future dropped between the user bind and the rebind. The transport replaces a connection after an I/O error, a timeout, a malformed message or an overlong result.
- Searches are streamed under one overall deadline with a client-side entry cap, and entries are decoded without panicking (`LdapError::Protocol`).
- DN comparison is structural: a multi-valued RDN (`cn=a+uid=b`) never equals a single value holding `+` (`cn=a\+uid\=b`).
- Recursive group lookups are bounded by depth and by `max_groups` (groups and reads), detect cycles, and skip groups that no longer exist.
- `DistinguishedNameBuilder` refuses invalid attribute types instead of building a DN with injected components.
- Threat model in `design/threat-model.md`.
- Wraps bind passwords in `Zeroizing<String>`, redacts credentials and non-plain host entries in all `Debug` implementations, prints metadata only for `SearchRequest`, `LdapEntry`, `AttributeValue` and `LdapAuthResult`, and omits secrets and the directory's diagnostic text from all error messages (bind and search errors carry the result code and its RFC 4511 name).
