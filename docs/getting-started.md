# Getting started

Install `laravel-rust-ldap`, configure `LDAP_*` environment variables, run a query and login flow offline with `MockTransport`, and register `LdapServiceProvider`.

## Prerequisites

- Rust 1.99 or newer (edition 2024).
- Laravel for Rust `0.2` when using the framework adapter (`laravel-rust-ldap-core` needs no framework).
- No system `libldap` or OpenSSL libraries are required; TLS runs in pure Rust via `rustls` and `ring`.

## Installation

Add `laravel-rust-ldap` to `Cargo.toml`:

```toml
[dependencies]
laravel-rust-ldap = "0.1"
```

If you only need the framework-free client, escaping, DN parser, and query builder:

```toml
[dependencies]
laravel-rust-ldap-core = "0.1"
```

## Quick example

This example escapes filter input, parses a Distinguished Name, compiles an RFC 4515 query, and runs an offline authentication check with `MockTransport`. The same runnable program lives in [`examples/quickstart.rs`](../crates/laravel-rust-ldap/examples/quickstart.rs).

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
    assert_eq!(user.as_ref().map(|u| u.groups.clone()), Some(vec!["Engineering".to_owned()]));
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

Resolving `LdapManager`, `LdapClient`, or `LdapAuthenticator` from the container returns configured singletons backed by the pure-Rust `Ldap3Transport`.

## Error handling

All fallible operations return `Result<T, LdapError>`. Key variants callers handle:

- `LdapError::UsernameRequired` / `LdapError::PasswordRequired`: empty or NUL-containing credentials rejected before contacting the server.
- `LdapError::AmbiguousUser { count }`: user lookup matched more than one entry and failed closed.
- `LdapError::BindFailed { code, message }`: directory server rejected bind credentials (`LdapAuthenticator::attempt` converts user bind rejection into `Ok(None)`).
- `LdapError::InvalidFilter` / `LdapError::InvalidDn`: malformed filter template, unbalanced parentheses, or invalid DN.
- `LdapError::Tls` / `LdapError::Connection` / `LdapError::Timeout`: TLS verification, CA PEM parsing, network connection, or timeout failures.

## Next

- Moving from PHP? Read [Migrating from PHP](migrating-from-php.md).
- Deploying to production? Read [Security](security.md).
