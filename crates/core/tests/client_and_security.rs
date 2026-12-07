//! Unit and integration tests for `LdapClient`, RFC 4513 empty-password bind guard,
//! single-match enforcement, group resolution, TLS/config validation, and secret redaction.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use laravel_rust_ldap_core::{
    DistinguishedName, GroupLookupStrategy, GroupQueryOptions, Ldap3Transport, LdapClient,
    LdapConnectionConfig, LdapEntry, LdapError, MockTransport, QueryBuilder, SearchScope, TlsMode,
    escape_dn_value, escape_filter_value, format_big_endian_uuid, parse_server_url, render_user_filter,
    validate_filter_syntax,
};

fn base_config() -> LdapConnectionConfig {
    LdapConnectionConfig::new("ldap.example.com")
        .with_base_dn("dc=example,dc=com")
        .with_bind_credentials("cn=svc,dc=example,dc=com", "svc-super-secret")
}

#[tokio::test]
async fn empty_password_and_nul_bind_guard_rejects_before_transport() {
    let mock = Arc::new(
        MockTransport::new()
            .with_credential("cn=svc,dc=example,dc=com", "svc-super-secret")
            .with_credential("cn=alice,ou=Users,dc=example,dc=com", ""),
    );
    let client = LdapClient::with_transport(base_config(), mock.clone()).expect("client");

    // Direct bind_user rejections
    assert!(matches!(
        client.bind_user("cn=alice,ou=Users,dc=example,dc=com", "").await,
        Err(LdapError::PasswordRequired)
    ));
    assert!(matches!(
        client
            .bind_user("cn=alice,ou=Users,dc=example,dc=com", "pass\0word")
            .await,
        Err(LdapError::PasswordRequired)
    ));
    assert!(matches!(
        client.bind_user("", "valid-pass").await,
        Err(LdapError::UsernameRequired)
    ));
    assert!(matches!(
        client.bind_user("   ", "valid-pass").await,
        Err(LdapError::UsernameRequired)
    ));
    assert!(matches!(
        client
            .bind_user("cn=alice\0,dc=example,dc=com", "valid-pass")
            .await,
        Err(LdapError::UsernameRequired)
    ));

    // authenticate_user rejections before service bind or search
    assert!(matches!(
        client
            .authenticate_user("(&(uid=${user}))", "alice", "", &["uid"])
            .await,
        Err(LdapError::PasswordRequired)
    ));
    assert!(matches!(
        client
            .authenticate_user("(&(uid=${user}))", "alice", "a\0b", &["uid"])
            .await,
        Err(LdapError::PasswordRequired)
    ));
    assert!(matches!(
        client
            .authenticate_user("(&(uid=${user}))", "", "secret", &["uid"])
            .await,
        Err(LdapError::UsernameRequired)
    ));

    // Zero transport operations were attempted!
    assert!(mock.recorded_binds().is_empty());
    assert!(mock.recorded_searches().is_empty());
}

#[tokio::test]
async fn authenticate_user_succeeds_and_rebinds_service_account() {
    let alice = LdapEntry::new("cn=Alice Smith,ou=Users,dc=example,dc=com")
        .with_attr("uid", ["alice"])
        .with_attr("mail", ["alice@example.com"])
        .with_attr("cn", ["Alice Smith"]);

    let mock = Arc::new(
        MockTransport::new()
            .with_credential("cn=svc,dc=example,dc=com", "svc-super-secret")
            .with_credential("cn=Alice Smith,ou=Users,dc=example,dc=com", "alice-pw")
            .with_search_result("(&(uid=alice))", vec![alice.clone()]),
    );
    let client = LdapClient::with_transport(base_config(), mock.clone()).expect("client");

    let authed = client
        .authenticate_user("(&(uid=${user}))", "alice", "alice-pw", &["uid", "mail", "cn"])
        .await
        .expect("auth call")
        .expect("user authenticated");

    assert_eq!(authed.dn(), alice.dn());
    assert_eq!(authed.get_first("mail"), Some("alice@example.com"));

    // Verify bind sequence: service bind -> user bind -> service re-bind
    let binds = mock.recorded_binds();
    assert_eq!(binds.len(), 3);
    assert_eq!(binds[0].dn.as_deref(), Some("cn=svc,dc=example,dc=com"));
    assert_eq!(
        binds[1].dn.as_deref(),
        Some("cn=Alice Smith,ou=Users,dc=example,dc=com")
    );
    assert!(binds[1].succeeded);
    assert_eq!(binds[2].dn.as_deref(), Some("cn=svc,dc=example,dc=com"));
}

#[tokio::test]
async fn authenticate_user_wrong_password_returns_none_and_rebinds() {
    let alice = LdapEntry::new("cn=Alice,ou=Users,dc=example,dc=com").with_attr("uid", ["alice"]);
    let mock = Arc::new(
        MockTransport::new()
            .with_credential("cn=svc,dc=example,dc=com", "svc-super-secret")
            .with_credential("cn=Alice,ou=Users,dc=example,dc=com", "correct-pw")
            .with_search_result("(&(uid=alice))", vec![alice]),
    );
    let client = LdapClient::with_transport(base_config(), mock.clone()).expect("client");

    let result = client
        .authenticate_user("(&(uid=${user}))", "alice", "wrong-pw", &["uid"])
        .await
        .expect("wrong password returns Ok(None)");
    assert!(result.is_none());

    let binds = mock.recorded_binds();
    assert_eq!(binds.len(), 3);
    assert!(!binds[1].succeeded);
    assert!(binds[2].succeeded);
}

#[tokio::test]
async fn ambiguous_user_lookup_fails_closed() {
    let u1 = LdapEntry::new("cn=Alice 1,ou=Users,dc=example,dc=com").with_attr("uid", ["alice"]);
    let u2 = LdapEntry::new("cn=Alice 2,ou=Users,dc=example,dc=com").with_attr("uid", ["alice"]);
    let mock = Arc::new(
        MockTransport::new()
            .with_credential("cn=svc,dc=example,dc=com", "svc-super-secret")
            .with_search_result("(&(uid=alice))", vec![u1, u2]),
    );
    let client = LdapClient::with_transport(base_config(), mock.clone()).expect("client");

    let err = client
        .authenticate_user("(&(uid=${user}))", "alice", "some-pass", &["uid"])
        .await
        .expect_err("must fail closed on multiple matches");
    assert!(matches!(err, LdapError::AmbiguousUser { count: 2 }));

    // Only the initial service bind happened — never bound as either user!
    assert_eq!(mock.recorded_binds().len(), 1);
}

#[tokio::test]
async fn filter_injection_attempt_is_escaped_on_wire() {
    let mock = Arc::new(MockTransport::new().with_credential("cn=svc,dc=example,dc=com", "svc-super-secret"));
    let client = LdapClient::with_transport(base_config(), mock.clone()).expect("client");

    let res = client
        .authenticate_user("(&(uid=${user}))", "admin)(|(uid=*", "pw", &["uid"])
        .await
        .expect("search completes safely");
    assert!(res.is_none());

    let searches = mock.recorded_searches();
    assert_eq!(searches.len(), 1);
    assert_eq!(searches[0].filter, r"(&(uid=admin\29\28|\28uid=\2a))");
}

#[tokio::test]
async fn explicit_anonymous_bind_and_unbind() {
    let cfg = LdapConnectionConfig::new("ldap.example.com").with_base_dn("dc=example,dc=com");
    let mock = Arc::new(MockTransport::new().with_allow_anonymous(true));
    let client = LdapClient::with_transport(cfg, mock.clone()).expect("client");

    client.bind_service().await.expect("anonymous service bind");
    client.unbind().await.expect("unbind");

    let binds = mock.recorded_binds();
    assert_eq!(binds.len(), 1);
    assert!(binds[0].anonymous);
    assert_eq!(mock.unbind_count(), 1);
}

#[tokio::test]
async fn member_of_recursive_groups_handles_cycles_and_extracts_names() {
    let group_a = "cn=Team\\, Core,ou=Groups,dc=example,dc=com";
    let group_b = "cn=Engineering,ou=Groups,dc=example,dc=com";
    let group_c = "cn=All Staff,ou=Groups,dc=example,dc=com";

    let user = LdapEntry::new("cn=Alice,ou=Users,dc=example,dc=com")
        .with_attr("memberOf", [group_a, "not-a-valid-dn"]);

    let mock = Arc::new(
        MockTransport::new()
            .with_entry(LdapEntry::new(group_a).with_attr("memberOf", [group_b]))
            // Cycle back to group_a plus parent group_c
            .with_entry(LdapEntry::new(group_b).with_attr("memberOf", [group_a, group_c]))
            .with_entry(LdapEntry::new(group_c)),
    );
    let client = LdapClient::with_transport(base_config(), mock).expect("client");

    let groups = client
        .user_groups(&user, &GroupQueryOptions::member_of("memberOf", true))
        .await
        .expect("resolve groups");

    assert_eq!(groups.dns, vec![group_a, group_b, group_c]);
    assert_eq!(groups.names, vec!["Team, Core", "Engineering", "All Staff"]);
}

#[tokio::test]
async fn reverse_search_groups_by_member_dn_and_uid() {
    let user = LdapEntry::new("cn=Alice,ou=Users,dc=example,dc=com").with_attr("uid", ["alice"]);
    let group_entry = LdapEntry::new("cn=Editors,ou=Groups,dc=example,dc=com")
        .with_attr("cn", ["Editors"])
        .with_attr("member", [user.dn()]);

    let mock = Arc::new(MockTransport::new().with_search_result(
        "(&(member=cn=Alice,ou=Users,dc=example,dc=com)(objectClass=groupOfNames))",
        vec![group_entry],
    ));
    let client = LdapClient::with_transport(base_config(), mock).expect("client");

    let opts = GroupQueryOptions::reverse_search("member", Some("groupOfNames".to_owned()));
    let groups = client.user_groups(&user, &opts).await.expect("reverse groups");
    assert_eq!(groups.names, vec!["Editors"]);
    assert_eq!(groups.dns, vec!["cn=Editors,ou=Groups,dc=example,dc=com"]);

    // Also test posixGroup memberUid strategy
    let posix_group = LdapEntry::new("cn=devs,ou=PosixGroups,dc=example,dc=com");
    let mock2 = Arc::new(
        MockTransport::new()
            .with_search_result("(&(memberUid=alice)(objectClass=posixGroup))", vec![posix_group]),
    );
    let client2 = LdapClient::with_transport(base_config(), mock2).expect("client");
    let opts2 = GroupQueryOptions {
        strategy: GroupLookupStrategy::ReverseSearch {
            member_attribute: "memberUid".to_owned(),
            group_object_class: Some("posixGroup".to_owned()),
            user_match_attribute: Some("uid".to_owned()),
            name_attribute: "cn".to_owned(),
            base_dn: Some("ou=PosixGroups,dc=example,dc=com".to_owned()),
        },
        max_groups: 64,
    };
    let groups2 = client2.user_groups(&user, &opts2).await.expect("posix groups");
    assert_eq!(groups2.names, vec!["devs"]);
}

#[test]
fn entry_binary_attributes_and_bookstack_bin_prefix() {
    let guid_bytes = [
        0x27, 0x01, 0x2b, 0x2f, 0x56, 0xb4, 0xc8, 0x45, 0xb8, 0xe3, 0x25, 0xc8, 0x9e, 0x4a, 0x1f, 0x90,
    ];
    let uuid_bytes = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    ];
    let entry = LdapEntry::new("cn=Jane,dc=example,dc=com")
        .with_attr("CN", ["Jane"])
        .with_binary_attr("objectGUID", [guid_bytes.to_vec()])
        .with_binary_attr("entryUUID", [uuid_bytes.to_vec()])
        .with_binary_attr("thumbnailPhoto", [vec![0xff, 0xd8, 0xff, 0xe0]]);

    assert_eq!(entry.get_first("cn"), Some("Jane"));
    assert_eq!(
        entry.object_guid().expect("present").expect("valid").as_str(),
        "2f2b0127-b456-45c8-b8e3-25c89e4a1f90"
    );
    assert_eq!(
        entry.entry_uuid().expect("present").expect("valid"),
        format_big_endian_uuid(&uuid_bytes).expect("uuid")
    );
    assert_eq!(
        entry.get_property("BIN;objectGUID").as_deref(),
        Some("27012b2f56b4c845b8e325c89e4a1f90")
    );
    assert_eq!(
        entry.get_binary_first("THUMBNAILPHOTO"),
        Some(&[0xff, 0xd8, 0xff, 0xe0][..])
    );
}

#[test]
fn config_security_defaults_validation_and_secret_redaction() {
    let cfg = LdapConnectionConfig::with_hosts(["ldap1.example.com", "ldaps://ldap2.example.com"])
        .with_base_dn("dc=example,dc=com")
        .with_bind_credentials("cn=svc,dc=example,dc=com", "ultra-secret-password-999");

    assert_eq!(cfg.tls_mode, TlsMode::StartTls);
    assert!(!cfg.follow_referrals);
    assert!(!cfg.allow_invalid_certs_for_testing);
    assert_eq!(cfg.version, 3);
    assert_eq!(cfg.timeout, Duration::from_secs(5));

    let endpoints = cfg.resolved_endpoints().expect("endpoints");
    assert_eq!(
        endpoints,
        vec![
            ("ldap://ldap1.example.com:389".to_owned(), true),
            ("ldaps://ldap2.example.com:636".to_owned(), false),
        ]
    );

    assert_eq!(
        parse_server_url("ldap.example.com:389"),
        "ldap://ldap.example.com:389"
    );
    assert_eq!(
        parse_server_url("ldaps://ldap.example.com"),
        "ldaps://ldap.example.com"
    );

    // Secret redaction in Debug across Config, Transport, and Client
    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains("ultra-secret-password-999"));
    assert!(cfg_dbg.contains("[REDACTED]"));

    let transport = Ldap3Transport::new(cfg.clone()).expect("ldap3 transport");
    assert!(!format!("{transport:?}").contains("ultra-secret-password-999"));

    let client = LdapClient::new(cfg).expect("client");
    assert!(!format!("{client:?}").contains("ultra-secret-password-999"));

    // Invalid PEM rejected eagerly
    let bad_pem_cfg =
        LdapConnectionConfig::new("ldap.example.com").with_tls_ca_cert_pem("not a valid PEM certificate");
    assert!(matches!(Ldap3Transport::new(bad_pem_cfg), Err(LdapError::Tls(_))));

    // Invalid protocol version rejected
    let mut bad_ver = LdapConnectionConfig::new("ldap.example.com");
    bad_ver.version = 2;
    assert!(matches!(bad_ver.validate(), Err(LdapError::Configuration(_))));
}

#[test]
fn utf8_and_filter_validation_edge_cases() {
    // PHP ldap_escape copies UTF-8 and control bytes unchanged in filter and DN modes.
    assert_eq!(escape_filter_value("Müller"), "Müller");
    assert_eq!(escape_dn_value("Müller, Jürgen"), r"Müller\2c Jürgen");
    assert_eq!(escape_filter_value("\x01\x1f\x7f"), "\x01\x1f\x7f");

    assert!(render_user_filter("(&(uid=${user})", "alice").is_err());
    assert!(render_user_filter("(&(uid=static))", "alice").is_err());
    assert!(validate_filter_syntax("(uid=alice)(mail=a)").is_err());
    assert!(validate_filter_syntax("uid=alice").is_err());
    assert!(validate_filter_syntax("(uid=a\0b)").is_err());

    let query = QueryBuilder::new()
        .in_dn("ou=Users,dc=example,dc=com")
        .scope(SearchScope::OneLevel)
        .select(["uid", "mail"])
        .where_member_of("cn=Admins,dc=example,dc=com", true)
        .limit(10);
    assert_eq!(
        query.compile(),
        "(memberof:1.2.840.113556.1.4.1941:=cn=Admins,dc=example,dc=com)"
    );
    assert_eq!(query.get_scope(), SearchScope::OneLevel);
    assert_eq!(query.get_limit(), Some(10));

    let dn = DistinguishedName::parse(r"cn=\20Leading\20,ou=Test,dc=example,dc=com").expect("dn");
    assert_eq!(dn.first_value(), Some(" Leading "));
}
