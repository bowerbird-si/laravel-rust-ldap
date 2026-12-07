# Cookbook

Practical recipes for Active Directory authentication, OpenLDAP reverse group search, fluent queries, DN handling, custom CAs, and offline tests.

## 1. Active Directory login with `BIN;objectGUID`, composite display name, and nested groups

**Goal:** Authenticate against Active Directory using `sAMAccountName`, map an immutable `BIN;objectGUID` identifier, combine `givenName|sn`, decode nested `memberOf` group names, and fetch `thumbnailPhoto`.

```rust
use laravel_rust_ldap::{
    GroupQueryOptions, LdapAuthResult, LdapAuthenticator, LdapClient, LdapConnectionConfig,
    LdapError, LdapUserMapping, TlsMode,
};

async fn authenticate_ad_user(
    username: &str,
    password: &str,
) -> Result<Option<LdapAuthResult>, LdapError> {
    let config = LdapConnectionConfig::new("ad.example.com")
        .with_port(636)
        .with_tls_mode(TlsMode::Ldaps)
        .with_base_dn("dc=corp,dc=example,dc=com")
        .with_bind_credentials("cn=svc-bind,ou=Service,dc=corp,dc=example,dc=com", "svc-secret");
    let client = LdapClient::new(config)?;

    let mapping = LdapUserMapping {
        user_filter: "(&(sAMAccountName=${user}))".to_owned(),
        id_attribute: "BIN;objectGUID".to_owned(),
        email_attribute: "mail".to_owned(),
        display_name_attribute: "givenName|sn".to_owned(),
        thumbnail_attribute: Some("thumbnailPhoto".to_owned()),
        group_attribute: "memberOf".to_owned(),
        sync_groups: true,
        // Bounded recursive memberOf traversal (default max depth 8, max 256 groups).
        group_options: GroupQueryOptions::member_of("memberOf", true),
    };

    let auth = LdapAuthenticator::new(client, mapping);
    auth.attempt(username, password).await
}
```

**How it works and pitfalls:**
- `BIN;objectGUID` formats the raw binary attribute as lowercase hex, providing a stable account key that survives username or email renames.
- `LdapAuthenticator::attempt` returns `Ok(None)` when the user is missing or the password is wrong, `Err(LdapError::PasswordRequired)` on empty/NUL passwords, and `Err(LdapError::AmbiguousUser { count })` if the filter matches multiple accounts.
- Escaped group RDNs such as `cn=Platform\, Core,ou=Groups,...` decode cleanly to `"Platform, Core"` in `result.groups`.

## 2. Reverse group lookup for OpenLDAP and FreeIPA

**Goal:** Resolve group memberships on directories that store group members on group entries (`member` or `memberUid`) rather than populating `memberOf` on user entries.

```rust
use laravel_rust_ldap::{GroupQueryOptions, LdapClient, LdapEntry, LdapError};

async fn load_openldap_groups(
    client: &LdapClient,
    user: &LdapEntry,
) -> Result<Vec<String>, LdapError> {
    let options = GroupQueryOptions::reverse_search(
        "member",
        Some("groupOfNames".to_owned()),
    );
    let resolved = client.user_groups(user, &options).await?;
    Ok(resolved.names)
}
```

To use reverse search inside `LdapAuthenticator`, set `mapping.sync_groups = true` and assign `mapping.group_options = GroupQueryOptions::reverse_search("member", Some("groupOfNames".to_owned()))`.

## 3. Fluent directory queries, AD nested groups, and `Guid` filtering

**Goal:** Build injection-safe LDAP searches with nested boolean groups, Active Directory recursive membership matching (`1.2.840.113556.1.4.1941`), and `Guid` lookups.

```rust
use laravel_rust_ldap::{Guid, LdapClient, LdapEntry, LdapError, QueryBuilder};

async fn find_active_engineers(
    client: &LdapClient,
    guid_bytes: &[u8; 16],
) -> Result<(Vec<LdapEntry>, String), LdapError> {
    let query = QueryBuilder::new()
        .in_dn("ou=Users,dc=example,dc=com")
        .where_equals("objectclass", "person")
        .where_member_of("cn=Engineering,ou=Groups,dc=example,dc=com", true)
        .not_group(|q| q.where_equals("accountStatus", "disabled"))
        .select(["uid", "cn", "mail"])
        .limit(100);

    client.bind_service().await?;
    let entries = client.search(&query).await?;

    // Format a 16-byte AD objectGUID for an RFC 4515 filter:
    let guid = Guid::from_bytes(guid_bytes)?;
    let guid_filter = format!("(objectGUID={})", guid.to_encoded_hex());
    Ok((entries, guid_filter))
}
```

**Pitfalls:**
- `QueryBuilder::compile()` produces readable RFC 4515 filters escaping only special characters; call `QueryBuilder::compile_hex()` if an external test or log comparator expects PHP LdapRecord's byte-by-byte hex encoding.
- Searches without `.limit(...)` default to `LdapConnectionConfig::default_size_limit` (`1000`); set `default_size_limit = 0` only when unbounded searches are explicitly intended.

## 4. Safe Distinguished Name parsing, hierarchy checks, and construction

**Goal:** Verify that a user entry belongs to an allowed OU using whole-RDN matching (immune to substring suffix bugs) and construct new DNs with validated attribute types.

```rust
use laravel_rust_ldap::{DistinguishedName, DistinguishedNameBuilder, LdapError};

fn verify_and_build_dn() -> Result<String, LdapError> {
    let user = DistinguishedName::parse(r"cn=Doe\, Jane,ou=Users,dc=example,dc=com")?;
    let allowed_ou = DistinguishedName::parse("ou=Users,dc=example,dc=com")?;
    let spoofed_ou = DistinguishedName::parse("u=Users,dc=example,dc=com")?;

    assert!(user.is_descendant_of(&allowed_ou));
    assert!(!user.is_descendant_of(&spoofed_ou));
    assert_eq!(user.first_value(), Some("Doe, Jane"));

    // Build a DN safely: special characters are escaped and attribute types validated.
    let built = DistinguishedNameBuilder::new(Some("ou=Users,dc=example,dc=com"))
        .prepend("cn", "Doe, Jane")
        .try_build()?;
    Ok(built.into_string())
}
```

## 5. Multi-directory connections with `LdapManager` and custom CA certificates

**Goal:** Manage separate corporate and contractor LDAP directories in one `LdapManager` while pinning an internal enterprise root CA certificate in PEM format (or by file path).

```rust
use std::path::PathBuf;
use laravel_rust_ldap::{LdapClient, LdapConnectionConfig, LdapError, LdapManager, TlsMode};

fn build_multi_directory_manager(internal_ca_pem: &str) -> Result<LdapManager, LdapError> {
    let corp_cfg = LdapConnectionConfig::new("ldap.corp.internal")
        .with_tls_mode(TlsMode::StartTls)
        .with_base_dn("dc=corp,dc=internal")
        .with_bind_credentials("cn=svc,dc=corp,dc=internal", "corp-secret")
        .with_tls_ca_cert_pem(internal_ca_pem);

    let partner_cfg = LdapConnectionConfig::new("ldaps://dir.partner.example:636")
        .with_tls_mode(TlsMode::Ldaps)
        .with_base_dn("dc=partner,dc=example")
        .with_tls_ca_cert_path(PathBuf::from("/etc/ssl/certs/partner-ca.pem"));

    let manager = LdapManager::with_default("corp", LdapClient::new(corp_cfg)?);
    manager.add_connection("partner", LdapClient::new(partner_cfg)?)?;
    Ok(manager)
}
```

**How it works:**
- Custom CA certificates are added to the `rustls` root store alongside OS roots and Mozilla `webpki-roots`. An unreadable or invalid PEM fails immediately in `LdapClient::new(...)` rather than at first login.

## 6. Deterministic offline tests with `MockTransport` and `LdapServiceProvider`

**Goal:** Test login flows, empty-password rejection, ambiguous-user errors, and attribute mapping without running an LDAP server.

```rust
use std::sync::Arc;
use laravel_rust_ldap::{
    LdapAuthenticator, LdapClient, LdapConnectionConfig, LdapEntry, LdapError, LdapUserMapping,
    MockTransport,
};

async fn test_guards_offline() -> Result<(), LdapError> {
    let dn1 = "cn=Alex One,ou=Users,dc=example,dc=com";
    let dn2 = "cn=Alex Two,ou=Users,dc=example,dc=com";

    let transport = Arc::new(
        MockTransport::new()
            .with_credential("cn=svc,dc=example,dc=com", "svc-pass")
            .with_credential(dn1, "alex-pass")
            .with_search_result(
                "(&(uid=alex))",
                vec![LdapEntry::new(dn1), LdapEntry::new(dn2)],
            ),
    );

    let cfg = LdapConnectionConfig::new("ldap.example.com")
        .with_base_dn("dc=example,dc=com")
        .with_bind_credentials("cn=svc,dc=example,dc=com", "svc-pass");
    let client = LdapClient::with_transport(cfg, transport)?;
    let auth = LdapAuthenticator::new(client, LdapUserMapping::default());

    // Empty password fails before touching the transport.
    assert!(matches!(auth.attempt("alex", "").await, Err(LdapError::PasswordRequired)));

    // Two matching directory entries fail closed with AmbiguousUser.
    assert!(matches!(
        auth.attempt("alex", "alex-pass").await,
        Err(LdapError::AmbiguousUser { count: 2 })
    ));
    Ok(())
}
```

When booting a Laravel for Rust test app, use `LdapServiceProvider::new().with_config(cfg).with_user_mapping(mapping)` to supply test configuration without mutating environment variables.
