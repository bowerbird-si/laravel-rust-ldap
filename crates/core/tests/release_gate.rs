//! Regression tests for the final release-gate review: each test pins one fix.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use laravel_rust_ldap_core::{
    AttributeValue, DistinguishedName, GroupQueryOptions, Ldap3Transport, LdapClient, LdapConnectionConfig,
    LdapEntry, LdapError, LdapTransport, MockTransport, QueryBuilder, SearchRequest, SearchScope,
};

const SVC_DN: &str = "cn=svc,dc=example,dc=com";
const SVC_PW: &str = "svc-placeholder-pw";
const USER_DN: &str = "cn=Alice,ou=Users,dc=example,dc=com";
const USER_PW: &str = "alice-placeholder-pw";
const FILTER: &str = "(uid=alice)";

fn config() -> LdapConnectionConfig {
    LdapConnectionConfig::new("ldap.example.com")
        .with_base_dn("dc=example,dc=com")
        .with_bind_credentials(SVC_DN, SVC_PW)
}

fn alice() -> LdapEntry {
    LdapEntry::new(USER_DN).with_attr("uid", ["alice"])
}

fn directory() -> MockTransport {
    MockTransport::new()
        .with_credential(SVC_DN, SVC_PW)
        .with_credential(USER_DN, USER_PW)
}

fn is_size_limit_error(outcome: &Result<Option<LdapEntry>, LdapError>) -> bool {
    matches!(outcome, Err(LdapError::SearchFailed { code: Some(4), .. }))
}

// Finding 1: one entry followed by sizeLimitExceeded is not a unique match.

#[tokio::test]
async fn one_entry_then_size_limit_exceeded_fails_closed_for_user_lookup_and_login() {
    let mock = Arc::new(directory().with_partial_search_result(FILTER, vec![alice()]));
    let client = LdapClient::with_transport(config(), mock.clone()).expect("client");
    let query = QueryBuilder::new().where_equals("uid", "alice");

    assert!(is_size_limit_error(&client.find_user(&query).await));
    assert!(is_size_limit_error(
        &client.find_user_by_filter("(uid={user})", "alice", &[]).await
    ));
    assert!(is_size_limit_error(
        &client
            .authenticate_user("(uid={user})", "alice", USER_PW, &[])
            .await
    ));
    assert!(is_size_limit_error(
        &client.authenticate_query(&query, USER_PW).await
    ));

    // The user's password was never tried.
    assert!(
        mock.recorded_binds()
            .iter()
            .all(|b| b.dn.as_deref() != Some(USER_DN)),
        "{:?}",
        mock.recorded_binds()
    );

    // An ordinary search keeps the partial result, and says it is partial.
    assert_eq!(client.search(&query).await.expect("search").len(), 1);
    let response = client.search_response(&query).await.expect("search");
    assert!(response.size_limit_exceeded);
    assert_eq!(response.entries.len(), 1);
}

#[tokio::test]
async fn incomplete_lookups_without_a_single_entry_fail_closed_too() {
    let other = LdapEntry::new("cn=Bob,dc=example,dc=com").with_attr("uid", ["alice"]);
    let mock = Arc::new(
        directory()
            .with_partial_search_result("(uid=nobody)", Vec::new())
            .with_partial_search_result(FILTER, vec![alice(), other]),
    );
    let client = LdapClient::with_transport(config(), mock).expect("client");

    assert!(is_size_limit_error(
        &client.find_user_by_filter("(uid={user})", "nobody", &[]).await
    ));
    assert!(matches!(
        client.find_user_by_filter("(uid={user})", "alice", &[]).await,
        Err(LdapError::AmbiguousUser { count: 2 })
    ));
}

#[tokio::test]
async fn a_completed_single_match_still_authenticates() {
    let mock = Arc::new(directory().with_search_result(FILTER, vec![alice()]));
    let client = LdapClient::with_transport(config(), mock.clone()).expect("client");
    let entry = client
        .authenticate_user("(uid={user})", "alice", USER_PW, &[])
        .await
        .expect("auth")
        .expect("match");
    assert_eq!(entry.dn(), USER_DN);
    assert_eq!(mock.bound_as().as_deref(), Some(SVC_DN));
    assert_eq!(mock.unbind_count(), 0);
}

// Finding 2: dropping an authentication future never leaves the shared connection user-bound.

async fn drop_after(client: &LdapClient) {
    let outcome = tokio::time::timeout(
        Duration::from_millis(50),
        client.authenticate_user("(uid={user})", "alice", USER_PW, &[]),
    )
    .await;
    assert!(outcome.is_err(), "the authentication should still be pending");
}

#[tokio::test]
async fn dropping_authentication_mid_user_bind_does_not_leak_the_user_bind() {
    // The server applies the user bind but the response never arrives.
    let mock = Arc::new(
        directory()
            .with_search_result(FILTER, vec![alice()])
            .with_stalled_bind(USER_DN, 1, true),
    );
    let client = LdapClient::with_transport(config(), mock.clone()).expect("client");
    drop_after(&client).await;
    assert_eq!(mock.bound_as().as_deref(), Some(USER_DN), "precondition");

    client
        .search(&QueryBuilder::new().where_equals("cn", "x"))
        .await
        .expect("search");
    let last = mock.recorded_searches().pop().expect("search recorded");
    assert_ne!(last.bound_as.as_deref(), Some(USER_DN), "{last:?}");
    assert_eq!(mock.unbind_count(), 1);
}

#[tokio::test]
async fn dropping_authentication_mid_service_rebind_does_not_leak_the_user_bind() {
    // The user bind succeeds; the service rebind (second service bind) never answers and is not
    // applied, so the connection is still bound as the user.
    let mock = Arc::new(
        directory()
            .with_search_result(FILTER, vec![alice()])
            .with_stalled_bind(SVC_DN, 2, false),
    );
    let client = LdapClient::with_transport(config(), mock.clone()).expect("client");
    drop_after(&client).await;
    assert_eq!(mock.bound_as().as_deref(), Some(USER_DN), "precondition");

    // A second client built on the same transport sees the mark too.
    let other = LdapClient::with_transport(config(), mock.clone()).expect("client");
    other
        .search(&QueryBuilder::new().where_equals("cn", "x"))
        .await
        .expect("search");
    let last = mock.recorded_searches().pop().expect("search recorded");
    assert_ne!(last.bound_as.as_deref(), Some(USER_DN), "{last:?}");

    // The connection is clean again: the next login works and leaves the service bound.
    let mock_ok = mock.clone();
    let client = LdapClient::with_transport(config(), mock_ok).expect("client");
    assert!(
        client
            .authenticate_user("(uid={user})", "alice", USER_PW, &[])
            .await
            .expect("auth")
            .is_some()
    );
    assert_eq!(mock.bound_as().as_deref(), Some(SVC_DN));
}

#[tokio::test]
async fn clients_built_separately_on_one_transport_share_the_session_lock() {
    let mock = Arc::new(
        directory()
            .with_search_result(FILTER, vec![alice()])
            .with_stalled_bind(USER_DN, 1, true),
    );
    let transport: Arc<dyn LdapTransport> = mock.clone();
    let a = LdapClient::with_transport(config(), Arc::clone(&transport)).expect("client");
    let b = LdapClient::with_transport(config(), Arc::clone(&transport)).expect("client");

    // `a` holds the session while its user bind is pending; `b` must wait for it.
    let pending =
        tokio::spawn(async move { a.authenticate_user("(uid={user})", "alice", USER_PW, &[]).await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    let blocked = tokio::time::timeout(
        Duration::from_millis(50),
        b.search(&QueryBuilder::new().where_equals("cn", "x")),
    )
    .await;
    assert!(blocked.is_err(), "b ran while a held the session");
    assert!(
        mock.recorded_searches()
            .iter()
            .all(|s| s.bound_as.as_deref() != Some(USER_DN))
    );

    // Once `a` is cancelled, `b` runs, and not as the user.
    pending.abort();
    let _ = pending.await;
    b.search(&QueryBuilder::new().where_equals("cn", "x"))
        .await
        .expect("search");
    let last = mock.recorded_searches().pop().expect("search");
    assert_ne!(last.bound_as.as_deref(), Some(USER_DN));
}

// Finding 3: `Ldap3Transport::bind` itself refuses empty and NUL-carrying credentials.

#[tokio::test]
async fn ldap3_transport_bind_refuses_empty_dn_password_and_nul_bytes() {
    // `.invalid` never resolves: any network attempt would fail with a connection error instead.
    let transport = Ldap3Transport::new(LdapConnectionConfig::new("ldap.invalid")).expect("transport");
    for (dn, password, expect_user) in [
        ("", "pw", true),
        ("   ", "pw", true),
        ("cn=a\0,dc=example,dc=com", "pw", true),
        ("cn=a,dc=example,dc=com", "", false),
        ("cn=a,dc=example,dc=com", "p\0w", false),
    ] {
        let outcome = transport.bind(dn, password).await;
        if expect_user {
            assert!(
                matches!(outcome, Err(LdapError::UsernameRequired)),
                "{dn:?}: {outcome:?}"
            );
        } else {
            assert!(
                matches!(outcome, Err(LdapError::PasswordRequired)),
                "{password:?}: {outcome:?}"
            );
        }
    }
}

// Finding 4: no secrets, diagnostics or directory data in Debug or error text.

#[test]
fn config_debug_and_errors_never_show_host_credentials_paths_or_queries() {
    let hosts = [
        "ldap://svc:hunter2-placeholder@ldap.example.com",
        "ldaps://ldap.example.com/dc=private-path",
        "ldap://ldap.example.com?private-query",
        "ldap://ldap.example.com#private-fragment",
        "ldap.example.com:389",
    ];
    let cfg = LdapConnectionConfig::with_hosts(hosts).with_base_dn("dc=example,dc=com");
    let debug = format!("{cfg:?}");
    for secret in ["hunter2", "private-path", "private-query", "private-fragment"] {
        assert!(!debug.contains(secret), "{debug}");
    }
    assert!(debug.contains("ldap.example.com:389"), "{debug}");

    for host in hosts.iter().take(4) {
        let err = cfg.resolve_endpoint(host).expect_err("rejected");
        let text = format!("{err} {err:?}");
        for secret in ["hunter2", "private-path", "private-query", "private-fragment"] {
            assert!(!text.contains(secret), "{text}");
        }
    }
    let err = cfg
        .resolve_endpoint("ldap://ldap.example.com:99999private")
        .expect_err("port");
    assert!(!err.to_string().contains("private"), "{err}");
}

#[test]
fn search_request_entry_and_value_debug_show_metadata_only() {
    let request = SearchRequest {
        base_dn: "cn=private-base,dc=example,dc=com".to_owned(),
        scope: SearchScope::Subtree,
        filter: r"(&(uid=alice-private)(userPassword=hunter2-placeholder)(mail=*@x\2a))".to_owned(),
        attributes: vec!["cn".to_owned(), "mail".to_owned()],
        size_limit: Some(2),
    };
    let debug = format!("{request:?}");
    for secret in ["private-base", "alice-private", "hunter2", "@x"] {
        assert!(!debug.contains(secret), "{debug}");
    }
    assert!(
        debug.contains("uid=?") && debug.contains("\"mail\"") && debug.contains("Subtree"),
        "{debug}"
    );

    let entry = LdapEntry::new("cn=Private Person,dc=example,dc=com")
        .with_attr("mail", ["private@example.com"])
        .with_binary_attr("jpegPhoto", [b"private-bytes".to_vec()]);
    let debug = format!("{entry:?}");
    for secret in [
        "Private Person",
        "private@example.com",
        "private-bytes",
        "112, 114",
    ] {
        assert!(!debug.contains(secret), "{debug}");
    }
    assert!(debug.contains("\"jpegphoto\": 1"), "{debug}");

    let value = AttributeValue::Text("private".to_owned());
    assert_eq!(format!("{value:?}"), "Text(<7 bytes>)");
}

// Finding 7: a multi-valued RDN never equals a single value holding `+` and `=`.

#[test]
fn multi_valued_rdns_are_compared_by_their_assertions() {
    let multi = DistinguishedName::new("cn=a+uid=b,dc=example");
    let literal = DistinguishedName::new(r"cn=a\+uid\=b,dc=example");
    // Both keep PHP's view of the first value.
    assert_eq!(multi.first_value(), Some("a+uid=b"));
    assert_eq!(literal.first_value(), Some("a+uid=b"));

    assert!(!multi.eq_dn(&literal));
    assert_ne!(multi.normalized(), literal.normalized());
    assert!(multi.eq_dn(&DistinguishedName::new("UID=b + CN=A,DC=Example")));
    assert!(literal.eq_dn(&DistinguishedName::new(r"cn=A\2buid\3db,dc=example")));

    let under_multi = DistinguishedName::new("cn=x,cn=a+uid=b,dc=example");
    let under_literal = DistinguishedName::new(r"cn=y,cn=a\+uid\=b,dc=example");
    assert!(under_multi.is_child_of(&multi));
    assert!(!under_multi.is_child_of(&literal));
    assert!(under_literal.is_child_of(&literal));
    assert!(!under_literal.is_child_of(&multi));
    assert!(under_multi.is_descendant_of(&multi));
    assert!(!under_multi.is_descendant_of(&literal));
    assert!(!under_literal.is_descendant_of(&multi));
    assert!(!under_multi.is_sibling_of(&under_literal));
    assert!(under_multi.is_sibling_of(&DistinguishedName::new("cn=z,uid=b+cn=a,dc=example")));

    // An AVA that is not `type=value` never matches a literal value either.
    assert!(!DistinguishedName::new("cn=a+b,dc=x").eq_dn(&DistinguishedName::new(r"cn=a\+b,dc=x")));
}

#[tokio::test]
async fn group_deduplication_keeps_multi_valued_and_literal_group_dns_apart() {
    let user = LdapEntry::new(USER_DN).with_attr(
        "memberOf",
        [
            "cn=a+uid=b,dc=example",
            r"cn=a\+uid\=b,dc=example",
            "UID=b+CN=a,dc=example",
        ],
    );
    let client = LdapClient::with_transport(config(), Arc::new(directory())).expect("client");
    let groups = client
        .user_groups(&user, &GroupQueryOptions::member_of("memberOf", false))
        .await
        .expect("groups");
    assert_eq!(
        groups.dns,
        vec!["cn=a+uid=b,dc=example", r"cn=a\+uid\=b,dc=example"]
    );
}

// Finding 8 (core side): a password without a DN is a configuration error.

#[test]
fn a_bind_password_without_a_bind_dn_is_rejected() {
    let mut cfg = LdapConnectionConfig::new("ldap.example.com");
    cfg.bind_password = Some("orphan-placeholder-pw".to_owned().into());
    let err = cfg.validate().expect_err("password without DN");
    assert!(matches!(err, LdapError::Configuration(_)));
    assert!(!err.to_string().contains("orphan-placeholder-pw"));
}
