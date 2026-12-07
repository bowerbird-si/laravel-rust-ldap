//! Quick start: the README shows this program, and CI builds and runs it offline using
//! `MockTransport` without printing any secrets.

use std::sync::Arc;

use laravel_rust_ldap::{
    DistinguishedName, GroupQueryOptions, LdapAuthenticator, LdapClient, LdapConnectionConfig, LdapEntry,
    LdapError, LdapUserMapping, MockTransport, QueryBuilder, escape_filter_value,
};

#[tokio::main]
async fn main() -> Result<(), LdapError> {
    // 1. Escape untrusted values for RFC 4515 filters and parse RFC 4514 DNs.
    let safe = escape_filter_value("alice)(|(uid=*");
    println!("Escaped filter value: {safe}");

    let dn = DistinguishedName::parse(r"cn=Doe\, Alice,ou=Users,dc=example,dc=com")?;
    println!("First RDN value: {}", dn.first_value().unwrap_or_default());

    // 2. Build a fluent RFC 4515 LDAP query.
    let filter = QueryBuilder::new()
        .where_equals("objectclass", "person")
        .or_group(|q| {
            q.where_equals("uid", "alice")
                .where_equals("mail", "alice@example.com")
        })
        .compile();
    println!("Compiled query: {filter}");

    // 3. Authenticate a user offline with MockTransport and resolve recursive groups.
    let user_dn = "cn=Alice Doe,ou=Users,dc=example,dc=com";
    let group_dn = "cn=Engineering,ou=Groups,dc=example,dc=com";
    let user_entry = LdapEntry::new(user_dn)
        .with_attr("uid", ["alice"])
        .with_attr("cn", ["Alice Doe"])
        .with_attr("mail", ["alice@example.com"])
        .with_attr("memberOf", [group_dn]);

    let transport = Arc::new(
        MockTransport::new()
            .with_credential("cn=svc,dc=example,dc=com", "svc-demo")
            .with_credential(user_dn, "alice-demo")
            .with_search_result("(&(uid=alice))", vec![user_entry])
            .with_entry(LdapEntry::new(group_dn)),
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

    // Empty passwords are always rejected before touching the transport (RFC 4513 section 5.1.2).
    assert!(matches!(
        auth.attempt("alice", "").await,
        Err(LdapError::PasswordRequired)
    ));

    if let Some(result) = auth.attempt("alice", "alice-demo").await? {
        println!(
            "Authenticated {} <{}> in groups {:?}",
            result.display_name,
            result.email.unwrap_or_default(),
            result.groups
        );
    }

    Ok(())
}
