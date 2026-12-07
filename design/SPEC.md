# Design Specification: `laravel-rust-ldap`

## Scope

`laravel-rust-ldap` is a pure-Rust port of [`directorytree/ldaprecord`](https://github.com/DirectoryTree/LdapRecord) (`v4.1.3`) and [`directorytree/ldaprecord-laravel`](https://github.com/DirectoryTree/LdapRecord-Laravel) (`v4.0.6`), designed for Laravel for Rust `0.2` applications and directory authentication flows (including BookStack-compatible `LDAP_*` configurations).

## Crate Split

1. `crates/core` (`laravel-rust-ldap-core`): framework-free pure-Rust LDAP library depending on `ldap3` (`default-features = false`, `features = ["tls-rustls-ring"]`) and `rustls` (`ring` provider). No OpenSSL, `native-tls`, or C `libldap` dependency.
2. `crates/laravel-rust-ldap` (`laravel-rust-ldap`): thin Laravel for Rust `0.2` adapter providing `LdapConfig` (`#[derive(Section)]`), `LdapManager`, `LdapAuthenticator`, `LdapAuthResult`, `LdapUserMapping`, and `LdapServiceProvider`.

## Core Modules

- **Escaping (`escape.rs`)**:
  - `escape_filter_value`, `escape_filter_with_ignore`, `escape_dn_value`, `escape_dn_with_ignore`, `escape_dn_and_filter`, `escape_value`, `escape_bytes`, `unescape_hex`, `unescape_hex_bytes`.
  - Matches PHP ext-ldap `ldap_escape` byte for byte (`LDAP_ESCAPE_FILTER = 1`, `LDAP_ESCAPE_DN = 2`, `flags = 0` all-bytes) and `LdapRecord\Query\EscapedValue`, verified against PHP 8.4 with ext-ldap. Differences: DN mode also escapes NUL (RFC 4514 section 2.4); bytes that are not valid UTF-8 are hex-escaped; a multi-byte character is never split by a partial `ignore` list.
  - `render_user_filter(template, username)` expands `${user}` and `{user}` in one pass (PHP `strtr` semantics) with RFC 4515 filter escaping; `render_user_filter_hex` reproduces BookStack's all-bytes escaping. Both validate the template alone and the rendered filter with `validate_filter_syntax`.
- **Distinguished Names (`dn.rs`)**:
  - `DistinguishedName`, `Rdn`, and `DistinguishedNameBuilder`.
  - RFC 4514 parser following OpenLDAP `ldap_explode_dn`: backslash-escaped metacharacters, `\XX` hex escapes, quoted legacy values, insignificant space/TAB/LF/CR around `,` and `=` (other whitespace is significant), escaped trailing spaces, and case-insensitive attribute type comparison. Relations compare whole RDNs.
  - `DistinguishedNameBuilder::build` returns an empty DN (and `try_build` an error) for an invalid attribute type.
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
  - Referrals are never followed (`follow_referrals` is accepted for compatibility and inert); referral `ResultEntry` items are dropped. An `ldap://` host uses StartTLS unless `TlsMode::Plain`; host entries with user information, paths or queries are rejected.
  - Searches without a limit use `default_size_limit` (1000); `sizeLimitExceeded` keeps the partial results for ordinary searches, and `SearchResponse::size_limit_exceeded` says so. A search is streamed under one overall deadline with a client-side entry cap, and entries are decoded without panicking (`LdapError::Protocol`). After an I/O error, a timeout, a malformed message or an overlong result the transport drops its connection.
  - **RFC 4513 §5.1.2 empty-password bind guard**: `bind_user`, `authenticate_user`, `authenticate_query` and `Ldap3Transport::bind` reject empty/whitespace DNs, empty passwords, and NUL bytes before anything is sent. Explicit anonymous binds use `bind_anonymous()`. A bind password without a bind DN is a configuration error.
  - **Single-match enforcement**: `find_user`, `find_user_by_filter`, `authenticate_user` and `authenticate_query` always request 2 entries and fail closed with `LdapError::AmbiguousUser { count }` when more than one matches, and with `SearchFailed { code: Some(4) }` when the search did not complete.
  - **Session lock**: the lock lives in the transport (`LdapTransport::session`), so every client on one transport shares it; each method holds it for its whole operation, so a login's user bind and service rebind are never interleaved with other operations. A failed rebind closes the connection, and so does the next operation after a login future dropped mid-way.
  - **Group resolution**: `user_groups` supports both `memberOf` traversal (bounded depth, visited-set cycle detection, `max_groups` cap on groups and reads, dangling groups skipped) and reverse directory search (`member` / `memberUid`).
  - **Secret hygiene**: Bind passwords are stored in `Zeroizing<String>`, redacted in all `Debug` implementations, and omitted from all error `Display` outputs. Host entries that are not a plain host are redacted in `Debug`; `SearchRequest`, `LdapEntry`, `AttributeValue` and `LdapAuthResult` print metadata only; server errors carry result codes and fixed descriptions, never the directory's diagnostic text.

## Out of Scope / Deliberate Divergences

- Eloquent database synchronization commands, model hydration, and Artisan CLI commands are omitted in favor of stateless `LdapClient` and `LdapAuthenticator` APIs that callers integrate with their own user store.
- Windows Kerberos/NTLM SSO middleware (`WindowsAuthenticate`) and SASL binds are not included in `0.1.0`.
- `allow_insecure_password_changes` and directory write/mutation ORM methods (`create`, `save`, `delete`, password modification) are outside the read-and-authenticate scope of `0.1.0`.
- `LdapRecord` defaults to plaintext `ldap://` without TLS; `laravel-rust-ldap` defaults to `TlsMode::StartTls`.
- `LdapRecord\Query\Builder::getQuery()` hex-encodes every byte of predicate values; `QueryBuilder::compile()` defaults to minimal RFC 4515 escaping while `QueryBuilder::compile_hex()` preserves byte-for-byte PHP output.
