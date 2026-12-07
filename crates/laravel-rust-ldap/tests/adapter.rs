//! Integration tests for the Laravel for Rust adapter (`LdapConfig`, `LdapManager`,
//! `LdapAuthenticator`, and `LdapServiceProvider`).
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;

use laravel::config::Env;
use laravel_rust_ldap::{
    LdapAuthenticator, LdapClient, LdapConfig, LdapConnectionConfig, LdapEntry, LdapError, LdapManager,
    LdapServiceProvider, LdapUserMapping, MockTransport, TlsMode,
};

#[test]
fn ldap_config_reads_ldaprecord_env_vars_and_redacts_password() {
    let env = Env::from_iter([
        ("LDAP_CONNECTION", "primary"),
        ("LDAP_HOSTS", "ldap1.example.com, ldap2.example.com"),
        ("LDAP_PORT", "389"),
        ("LDAP_BASE_DN", "dc=example,dc=com"),
        ("LDAP_USERNAME", "cn=svc,dc=example,dc=com"),
        ("LDAP_PASSWORD", "super-secret-env-pass"),
        ("LDAP_TIMEOUT", "10"),
        ("LDAP_STARTTLS", "true"),
        ("LDAP_FOLLOW_REFERRALS", "false"),
    ]);

    let cfg = LdapConfig::from_env(&env);
    assert!(cfg.is_configured());
    assert_eq!(cfg.default_connection, "primary");
    assert_eq!(cfg.hosts, vec!["ldap1.example.com", "ldap2.example.com"]);
    assert!(!format!("{cfg:?}").contains("super-secret-env-pass"));
    assert!(format!("{cfg:?}").contains("[REDACTED]"));

    let conn_cfg = cfg.to_connection_config().expect("valid connection config");
    assert_eq!(conn_cfg.tls_mode, TlsMode::StartTls);
    assert_eq!(conn_cfg.timeout.as_secs(), 10);
    assert!(!conn_cfg.follow_referrals);
    assert!(!conn_cfg.allow_invalid_certs_for_testing);
    assert!(!format!("{conn_cfg:?}").contains("super-secret-env-pass"));
}

#[test]
fn ldap_config_supports_bookstack_env_aliases_and_ldaps() {
    let env = Env::from_iter([
        ("LDAP_SERVER", "ldaps://directory.example.com"),
        ("LDAP_BASE_DN", "ou=People,dc=example,dc=com"),
        ("LDAP_DN", "cn=bookstack,dc=example,dc=com"),
        ("LDAP_PASS", "bookstack-secret"),
        ("LDAP_USER_FILTER", "(&(sAMAccountName=${user}))"),
        ("LDAP_ID_ATTRIBUTE", "BIN;objectGUID"),
        ("LDAP_EMAIL_ATTRIBUTE", "mail"),
        ("LDAP_DISPLAY_NAME_ATTRIBUTE", "givenName|sn"),
        ("LDAP_GROUP_ATTRIBUTE", "memberOf"),
        ("LDAP_THUMBNAIL_ATTRIBUTE", "thumbnailPhoto"),
        ("LDAP_USER_TO_GROUPS", "true"),
    ]);

    let cfg = LdapConfig::from_env(&env);
    assert!(cfg.is_configured());
    assert!(!format!("{cfg:?}").contains("bookstack-secret"));

    let conn = cfg.to_connection_config().expect("connection config");
    assert_eq!(conn.tls_mode, TlsMode::Ldaps);
    assert_eq!(conn.port, 636);

    let mapping = cfg.user_mapping();
    assert_eq!(mapping.user_filter, "(&(sAMAccountName=${user}))");
    assert_eq!(mapping.id_attribute, "BIN;objectGUID");
    assert_eq!(mapping.display_name_attribute, "givenName|sn");
    assert_eq!(mapping.thumbnail_attribute.as_deref(), Some("thumbnailPhoto"));
    assert!(mapping.sync_groups);
}

#[test]
fn ldap_manager_manages_default_and_named_connections() {
    let primary_cfg = LdapConnectionConfig::new("ldap1.example.com").with_base_dn("dc=a,dc=com");
    let secondary_cfg = LdapConnectionConfig::new("ldap2.example.com").with_base_dn("dc=b,dc=com");

    let primary = LdapClient::with_transport(primary_cfg, Arc::new(MockTransport::new())).expect("primary");
    let secondary =
        LdapClient::with_transport(secondary_cfg, Arc::new(MockTransport::new())).expect("secondary");

    let manager = LdapManager::with_default("primary", primary);
    manager
        .add_connection("secondary", secondary)
        .expect("add secondary");

    assert_eq!(manager.default_name(), "primary");
    assert!(manager.has_connection("primary"));
    assert!(manager.has_connection("secondary"));
    assert_eq!(manager.connection_names(), vec!["primary", "secondary"]);
    assert_eq!(
        manager.default_connection().expect("default").config().base_dn,
        "dc=a,dc=com"
    );
    assert_eq!(
        manager
            .connection("secondary")
            .expect("secondary")
            .config()
            .base_dn,
        "dc=b,dc=com"
    );
    assert!(matches!(
        manager.connection("missing"),
        Err(LdapError::Configuration(_))
    ));
}

#[tokio::test]
async fn ldap_authenticator_bookstack_mapping_groups_and_thumbnail() {
    let guid_bytes = [
        0x27, 0x01, 0x2b, 0x2f, 0x56, 0xb4, 0xc8, 0x45, 0xb8, 0xe3, 0x25, 0xc8, 0x9e, 0x4a, 0x1f, 0x90,
    ];
    let thumb = vec![0xff, 0xd8, 0xff, 0xe0];
    let user_dn = "cn=Jane Doe,ou=Users,dc=example,dc=com";
    let group_dn = r"cn=Platform\, Core,ou=Groups,dc=example,dc=com";

    let user_entry = LdapEntry::new(user_dn)
        .with_attr("givenName", ["Jane"])
        .with_attr("sn", ["Doe"])
        .with_attr("mail", ["jane@example.com"])
        .with_attr("memberOf", [group_dn])
        .with_binary_attr("objectGUID", [guid_bytes.to_vec()])
        .with_binary_attr("thumbnailPhoto", [thumb.clone()]);

    let transport = Arc::new(
        MockTransport::new()
            .with_credential("cn=svc,dc=example,dc=com", "svc-pass")
            .with_credential(user_dn, "jane-secret")
            .with_search_result("(&(sAMAccountName=jdoe))", vec![user_entry])
            .with_entry(LdapEntry::new(group_dn)),
    );

    let cfg = LdapConnectionConfig::new("ldap.example.com")
        .with_base_dn("dc=example,dc=com")
        .with_bind_credentials("cn=svc,dc=example,dc=com", "svc-pass");
    let client = LdapClient::with_transport(cfg, transport).expect("client");

    let mapping = LdapUserMapping {
        user_filter: "(&(sAMAccountName=${user}))".to_owned(),
        id_attribute: "BIN;objectGUID".to_owned(),
        email_attribute: "mail".to_owned(),
        display_name_attribute: "givenName|sn".to_owned(),
        thumbnail_attribute: Some("thumbnailPhoto".to_owned()),
        group_attribute: "memberOf".to_owned(),
        sync_groups: true,
        ..LdapUserMapping::default()
    };

    let auth = LdapAuthenticator::new(client, mapping);

    // Empty password guard enforced before transport
    assert!(matches!(
        auth.attempt("jdoe", "").await,
        Err(LdapError::PasswordRequired)
    ));

    let res = auth
        .attempt("jdoe", "jane-secret")
        .await
        .expect("auth ok")
        .expect("user matched");

    assert_eq!(res.dn, user_dn);
    assert_eq!(res.uid, "27012b2f56b4c845b8e325c89e4a1f90");
    assert_eq!(res.display_name, "Jane Doe");
    assert_eq!(res.email.as_deref(), Some("jane@example.com"));
    assert_eq!(res.groups, vec!["Platform, Core"]);
    assert_eq!(res.thumbnail, Some(thumb));

    // Also verify provider builder ergonomics
    let _provider = LdapServiceProvider::new()
        .with_config(LdapConnectionConfig::new("ldap.example.com"))
        .with_user_mapping(LdapUserMapping::default());
}
