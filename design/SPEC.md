# Design Specification: `laravel-rust-ldap`

## Scope

`laravel-rust-ldap` is a pure-Rust port of [`directorytree/ldaprecord`](https://github.com/DirectoryTree/LdapRecord) (`v4.1.3`) and [`directorytree/ldaprecord-laravel`](https://github.com/DirectoryTree/LdapRecord-Laravel) (`v4.0.6`), designed for Laravel for Rust `0.2` applications and directory authentication flows (including BookStack-compatible `LDAP_*` configurations).

## Crate Split

1. `crates/core` (`laravel-rust-ldap-core`): framework-free pure-Rust LDAP library depending on `ldap3` (`default-features = false`, `features = ["tls-rustls-ring"]`) and `rustls` (`ring` provider). No OpenSSL, `native-tls`, or C `libldap` dependency.
2. `crates/laravel-rust-ldap` (`laravel-rust-ldap`): thin Laravel for Rust `0.2` adapter providing `LdapConfig` (`#[derive(Section)]`), `LdapManager`, `LdapAuthenticator`, `LdapAuthResult`, `LdapUserMapping`, and `LdapServiceProvider`.

## Core Modules

- **Escaping (`escape.rs`)**:
  - `escape_filter_value`, `escape_filter_with_ignore`, `escape_dn_value`, `escape_dn_with_ignore`, `escape_dn_and_filter`, `escape_value`, `escape_bytes`, `unescape_hex`, `unescape_hex_bytes`.
  - Matches PHP `ldap_escape` (`LDAP_ESCAPE_FILTER = 1`, `LDAP_ESCAPE_DN = 2`, `flags = 0` all-bytes) and `LdapRecord\Query\EscapedValue`, while hex-escaping control bytes (`< 0x20`, `0x7f`) and non-ASCII UTF-8 bytes (`>= 0x80`) in filter/DN modes.
  - `render_user_filter(template, username)` safely expands `${user}` and `{user}` placeholders with RFC 4515 filter escaping and enforces balanced filter parentheses and NUL-free input.
- **Distinguished Names (`dn.rs`)**:
  - `DistinguishedName`, `Rdn`, and `DistinguishedNameBuilder`.
  - RFC 4514 parser handling backslash-escaped metacharacters, `\XX` hex escapes, quoted legacy values, whitespace around `,` and `=`, and case-insensitive attribute type comparison.
  - Exposes `components`, `rdns`, `attributes`, `values`, `assoc`, `first_rdn` / `relative`, `first_attribute` / `head`, `first_value` / `name`, `parent`, `is_child_of`, `is_parent_of`, `is_descendant_of` / `in_dn`, `is_ancestor_of`, `is_sibling_of`.
- **Query Builder (`filter.rs`)**:
  - `QueryBuilder`, `Filter`, `Operator`, `SearchScope`.
  - Compiles fluent predicates (`where_equals`, `where_not_equals`, `where_contains`, `where_starts_with`, `where_ends_with`, `where_has`, `where_not_has`, `where_in`, `where_between`, `where_anr`, `where_member_of`, `and_group`, `or_group`, `not_group`, `raw_filter`) with automatic value and attribute escaping.
  - Provides both readable RFC 4515 compilation (`compile()`) and PHP `LdapRecord` full-hex compilation (`compile_hex()`).
- **Entries & GUIDs (`entry.rs`, `guid.rs`)**:
  - `LdapEntry` with case-insensitive UTF-8 (`get_first`, `get_all`) and binary (`get_binary_first`, `get_binary_all`) accessors plus BookStack `BIN;`-prefixed hex extraction (`get_property`).
  - `Guid` converts Active Directory 16-byte mixed-endian `objectGUID` values to/from canonical dashed strings and RFC 4515 `\xx` filter encodings; `format_big_endian_uuid` formats standard RFC 4122 16-byte UUIDs (`entryUUID`).
- **Configuration & Security Defaults (`config.rs`, `transport.rs`, `client.rs`)**:
  - `TlsMode::StartTls` is the default transport mode (mandatory RFC 4511 StartTLS before any bind); `TlsMode::Ldaps` (`ldaps://`) and `TlsMode::Plain` (`ldap://`) are supported.
  - TLS verification is strictly enabled by default using `rustls` (`ring`) with OS + Mozilla `webpki-roots` trust anchors and optional custom PEM CA bundles (`tls_ca_cert_pem` / `tls_ca_cert_path`). Disabling verification requires explicit opt-in via `allow_invalid_certs_for_testing`.
  - `follow_referrals` defaults to `false`, and referral `ResultEntry` items are skipped rather than followed automatically.
  - **RFC 4513 §5.1.2 empty-password bind guard**: `bind_user`, `authenticate_user`, and `authenticate_query` reject empty/whitespace DNs, empty passwords, and NUL bytes before contacting the transport. Explicit anonymous service binds use `bind_anonymous()`.
  - **Single-match enforcement**: `find_user` and `find_user_by_filter` fail closed with `LdapError::AmbiguousUser { count }` when more than one entry matches.
  - **Group resolution**: `user_groups` supports both `memberOf` traversal (bounded recursion depth and cycle detection) and reverse directory search (`member` / `memberUid`).
  - **Secret hygiene**: Bind passwords are stored in `Zeroizing<String>`, redacted in all `Debug` implementations, and omitted from all error `Display` outputs.

## Out of Scope / Deliberate Divergences

- Eloquent database synchronization commands, model hydration, and Artisan CLI commands are omitted in favor of stateless `LdapClient` and `LdapAuthenticator` APIs that callers integrate with their own user store.
- Windows Kerberos/NTLM SSO middleware (`WindowsAuthenticate`) and SASL binds are not included in `0.1.0`.
- `allow_insecure_password_changes` and directory write/mutation ORM methods (`create`, `save`, `delete`, password modification) are outside the read-and-authenticate scope of `0.1.0`.
- `LdapRecord` defaults to plaintext `ldap://` without TLS; `laravel-rust-ldap` defaults to `TlsMode::StartTls`.
- `LdapRecord\Query\Builder::getQuery()` hex-encodes every byte of predicate values; `QueryBuilder::compile()` defaults to minimal RFC 4515 escaping while `QueryBuilder::compile_hex()` preserves byte-for-byte PHP output.
