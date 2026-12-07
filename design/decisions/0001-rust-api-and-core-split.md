# ADR 0001: Rust API Design, Two-Crate Split, and Pure-Rust TLS

## Status

Accepted (2026-12-07)

## Context

`directorytree/ldaprecord-laravel` wraps `directorytree/ldaprecord` on top of PHP's C `ext-ldap` (`libldap`) extension and couples directory queries to Eloquent ORM models. In Laravel for Rust, applications need an async, pure-Rust LDAP client without system C libraries (`libldap`, `openssl-sys`, `native-tls`) and with explicit compile-time separation between framework-free LDAP logic and Laravel configuration/container glue.

## Decisions

1. **Two-crate workspace (`laravel-rust-ldap-core` + `laravel-rust-ldap`)**:
   - `crates/core` has zero dependency on `laravel-rust` and exposes escaping, DN parsing, query compilation, entry/GUID helpers, `LdapConnectionConfig`, `LdapTransport`, `Ldap3Transport`, `MockTransport`, and `LdapClient`.
   - `crates/laravel-rust-ldap` depends on `laravel-rust = { version = "0.2", default-features = false }`, re-exports the core API, and adds `LdapConfig` (`#[derive(Section)]`), `LdapManager`, `LdapAuthenticator`, `LdapAuthResult`, `LdapUserMapping`, and `LdapServiceProvider`.
2. **Pure-Rust TLS via `ldap3` (`tls-rustls-ring`) + `rustls`**:
   - Avoids OpenSSL, `native-tls`, and C `libldap` build dependencies across Linux, macOS, and container builds.
   - Custom PEM CA certificates are loaded into a `rustls::RootCertStore` alongside native and `webpki-roots` anchors using the `ring` crypto provider.
3. **Object-safe `LdapTransport` trait + `MockTransport`**:
   - Storing `Arc<dyn LdapTransport>` inside `LdapClient` allows `LdapManager` and the Laravel DI container to hold live and mock clients with one concrete type and enables deterministic offline testing without network sockets.
4. **`Zeroizing<String>` secrets without custom `Drop` on `#[derive(Section)]`**:
   - `laravel::config::Section` moves fields out of the struct during derivation, so `LdapConfig` wraps `password` in `Zeroizing<String>` via a custom `#[env(with = ...)]` helper rather than implementing `Drop` directly on `LdapConfig`.
5. **Security-first defaults**:
   - Default `TlsMode::StartTls`, `follow_referrals = false`, `allow_invalid_certs_for_testing = false`, unconditional RFC 4513 §5.1.2 empty-password/NUL guard before transport calls, and single-match enforcement failing closed on ambiguous user lookups.

## Consequences

- Downstream consumers can use `laravel-rust-ldap-core` in non-Laravel Rust services or `laravel-rust-ldap` inside Laravel for Rust apps.
- `cargo-deny` passes with zero OpenSSL or `native-tls` entries in the dependency graph.
- Every security boundary is testable offline with `MockTransport`.
