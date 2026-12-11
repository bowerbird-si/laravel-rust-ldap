# Getting started

Install `laravel-rust-ldap`, configure `LDAP_*` environment variables, run an offline login with `MockTransport`, and register `LdapServiceProvider`.

## Choose a crate

| Crate | Framework dependency | Use when |
| --- | --- | --- |
| `laravel-rust-ldap` | `laravel-rust` 0.3 | Integrating LDAP login, named connections, and group sync into a Laravel for Rust app. |
| `laravel-rust-ldap-core` | none | Using pure-Rust LDAP searches, escaping, DN parsing, and GUIDs in a standalone service or CLI. |

Both crates enforce `#![forbid(unsafe_code)]` and run TLS in pure Rust via `ldap3` + `rustls` (`ring`) with zero system `libldap` or OpenSSL libraries.

## Installation

Add the Laravel adapter from crates.io:

```sh
cargo add laravel-rust-ldap@0.2
```

Or add it to `Cargo.toml`:

```toml
[dependencies]
laravel-rust-ldap = "0.2"
```

If you only need the framework-free client, escaping, DN parser, and query builder:

```toml
[dependencies]
laravel-rust-ldap-core = "0.2"
```

## Quick example

This example escapes filter input, parses a Distinguished Name, compiles an RFC 4515 query, and runs an offline authentication check with `MockTransport` (runnable via `cargo run --example quickstart`):

```rust
use std::sync::Arc;
use laravel_rust_ldap::{
    DistinguishedName, GroupQueryOptions, LdapAuthenticator, LdapClient, LdapConnectionConfig,
    LdapEntry, LdapError, LdapUserMapping, MockTransport, QueryBuilder, escape_filter_value,
};

#[tokio::main]
async fn main() -> Result<(), LdapError> {
    let safe = escape_filter_value("alice)(|(uid=*");
    assert_eq!(safe, r"alice\29\28|\28uid=\2a");

    let dn = DistinguishedName::parse(r"cn=Doe\, Alice,ou=Users,dc=example,dc=com")?;
    assert_eq!(dn.first_value(), Some("Doe, Alice"));

    let filter = QueryBuilder::new()
        .where_equals("objectclass", "person")
        .or_group(|q| {
            q.where_equals("uid", "alice")
                .where_equals("cn", "Alice Doe")
        })
        .compile();
    assert_eq!(
        filter,
        "(&(objectclass=person)(|(uid=alice)(cn=Alice Doe)))"
    );

    let user_dn = "cn=Alice Doe,ou=Users,dc=example,dc=com";
    let user_entry = LdapEntry::new(user_dn)
        .with_attr("uid", ["alice"])
        .with_attr("cn", ["Alice Doe"])
        .with_attr("memberOf", ["cn=Engineering,ou=Groups,dc=example,dc=com"]);

    let transport = Arc::new(
        MockTransport::new()
            .with_credential("cn=svc,dc=example,dc=com", "svc-demo")
            .with_credential(user_dn, "alice-demo")
            .with_search_result("(&(uid=alice))", vec![user_entry])
            .with_entry(LdapEntry::new("cn=Engineering,ou=Groups,dc=example,dc=com")),
    );

    let config = LdapConnectionConfig::new("ldap.example.com")
        .with_base_dn("dc=example,dc=com")
        .with_bind_credentials("cn=svc,dc=example,dc=com", "svc-demo");
    let client = LdapClient::with_transport(config, transport)?;

    let mapping = LdapUserMapping {
        sync_groups: true,
        group_options: GroupQueryOptions::member_of("memberOf", true),
        ..LdapUserMapping::default()
    };
    let auth = LdapAuthenticator::new(client, mapping);
    let user = auth.attempt("alice", "alice-demo").await?;
    assert_eq!(
        user.as_ref().map(|u| u.groups.clone()),
        Some(vec!["Engineering".to_owned()])
    );
    Ok(())
}
```

## Laravel for Rust setup

Register `LdapServiceProvider` during application boot:

```rust
use laravel::foundation::Application;
use laravel_rust_ldap::LdapServiceProvider;

fn configure() {
    let _app = Application::configure().with_providers(|providers| {
        providers.add(LdapServiceProvider::new());
    });
}
```

Then configure your directory connection in `.env`:

```dotenv
LDAP_HOST=ldap.example.com
LDAP_PORT=389
LDAP_BASE_DN=dc=example,dc=com
LDAP_USERNAME=cn=svc,dc=example,dc=com
LDAP_PASSWORD=change-me
LDAP_STARTTLS=true
LDAP_USER_FILTER=(&(uid={user}))
LDAP_USER_TO_GROUPS=true
```

| Environment variable | Alias(es) | Default | Purpose |
| --- | --- | --- | --- |
| `LDAP_CONNECTION` | — | `"default"` | Default connection name registered on `LdapManager`. |
| `LDAP_HOSTS` | `LDAP_HOST`, `LDAP_SERVER` | `[]` | Comma- or space-separated hosts (`host[:port]`, `ldap://...`, `ldaps://...`). |
| `LDAP_PORT` | — | `389` (`636` for `ldaps://`) | Default TCP port when not present on a host entry. |
| `LDAP_BASE_DN` | — | `""` | Base Distinguished Name for searches. |
| `LDAP_USERNAME` | `LDAP_DN` | unset | Service-account bind DN (must be set if `LDAP_PASSWORD` is non-empty). |
| `LDAP_PASSWORD` | `LDAP_PASS` | `""` | Service-account bind password (redacted in `Debug`, zeroized on drop). |
| `LDAP_TIMEOUT` | — | `5` | Connection and operation timeout in seconds. |
| `LDAP_SSL` | — | `false` | Use implicit TLS over `ldaps://`. |
| `LDAP_STARTTLS` | `LDAP_START_TLS`, `LDAP_TLS` | `true` | Require RFC 4511 StartTLS before binding over `ldap://`. |
| `LDAP_TLS_CA_CERT` | — | unset | Custom CA certificate (inline `-----BEGIN` PEM or file path). |
| `LDAP_TLS_INSECURE` | — | `false` | Test-only flag disabling certificate checks; never enable in production. |
| `LDAP_FOLLOW_REFERRALS` | — | `false` | Accepted for config parity; referrals are never followed. |
| `LDAP_VERSION` | — | `3` | LDAP protocol version. |
| `LDAP_USER_FILTER` | — | `(&(uid={user}))` | Lookup filter template containing `{user}` or `${user}`. |
| `LDAP_ID_ATTRIBUTE` | — | `"uid"` | Unique user ID attribute (supports `BIN;` prefix, e.g. `BIN;objectGUID`). |
| `LDAP_EMAIL_ATTRIBUTE` | — | `"mail"` | User email attribute. |
| `LDAP_DISPLAY_NAME_ATTRIBUTE` | — | `"cn"` | Display name attribute(s), optionally `\|`-separated (`givenName\|sn`). |
| `LDAP_GROUP_ATTRIBUTE` | — | `"memberOf"` | Group membership attribute name. |
| `LDAP_THUMBNAIL_ATTRIBUTE` | — | unset | Optional binary avatar attribute (e.g. `thumbnailPhoto`). |
| `LDAP_USER_TO_GROUPS` | — | `false` | Resolve user groups automatically during `LdapAuthenticator::attempt`. |

`LdapServiceProvider::boot` validates `LdapConfig::to_connection_config()` eagerly when hosts are configured (failing fast on invalid hosts, unreadable CA PEMs, or a password without a username). Resolve `LdapManager`, `LdapClient`, or `LdapAuthenticator` from the container as singletons backed by pure-Rust `Ldap3Transport`.

## Error handling

All fallible operations return `Result<T, LdapError>`:

- `LdapError::UsernameRequired` / `LdapError::PasswordRequired`: empty or NUL-containing credentials rejected before contacting the server.
- `LdapError::AmbiguousUser { count }`: user lookup matched more than one entry and failed closed.
- `LdapError::BindFailed { code, message }`: directory server rejected bind credentials (`LdapAuthenticator::attempt` converts user bind rejection into `Ok(None)`).
- `LdapError::SearchFailed { code, message }`: search error, referral (`code: Some(10)`), or truncated lookup (`code: Some(4)`, `sizeLimitExceeded`).
- `LdapError::InvalidFilter` / `LdapError::InvalidDn` / `LdapError::InvalidGuid`: malformed filter template, DN, or 16-byte GUID.
- `LdapError::Tls` / `LdapError::Connection` / `LdapError::Timeout`: TLS verification, CA PEM parsing, network connection, or timeout failures.

## Next steps

- Copy end-to-end recipes for Active Directory, OpenLDAP reverse groups, fluent queries, DNs, and tests in the [Cookbook](cookbook.md).
- Review TLS defaults, empty-password bind guards, and secret hygiene in [Security](security.md).
- Diagnose `LdapError` variants and directory quirks in [Troubleshooting](troubleshooting.md).
- Map `directorytree/ldaprecord-laravel` and BookStack LDAP calls in [Migrating from PHP](migrating-from-php.md).
