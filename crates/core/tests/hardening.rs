//! Regression tests for the pre-release security review: each test pins one fix.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use laravel_rust_ldap_core::{
    BoxFuture, DistinguishedName, DistinguishedNameBuilder, EscapeFlags, GroupQueryOptions, LdapClient,
    LdapConnectionConfig, LdapEntry, LdapError, LdapTransport, MockTransport, QueryBuilder, SearchRequest,
    SearchResponse, TlsMode, TransportSession, escape_bytes, escape_dn_value, escape_dn_with_ignore,
    escape_filter_bytes, render_user_filter, render_user_filter_hex, validate_filter_syntax,
};

const SVC_DN: &str = "cn=svc,dc=example,dc=com";
const SVC_PW: &str = "svc-placeholder-pw";
const USER_DN: &str = "cn=Alice,ou=Users,dc=example,dc=com";
const USER_PW: &str = "alice-placeholder-pw";

fn config() -> LdapConnectionConfig {
    LdapConnectionConfig::new("ldap.example.com")
        .with_base_dn("dc=example,dc=com")
        .with_bind_credentials(SVC_DN, SVC_PW)
}

/// What a scripted transport saw, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    Bind(String),
    Search {
        base: String,
        filter: String,
        size_limit: Option<u32>,
    },
    Unbind,
}

type SearchFn = dyn Fn(&SearchRequest) -> Result<Vec<LdapEntry>, LdapError> + Send + Sync;

/// A transport whose answers are scripted per test and which records every call.
struct Scripted {
    log: Mutex<Vec<Op>>,
    service_binds_allowed: Mutex<usize>,
    bind_delay: Duration,
    on_search: Box<SearchFn>,
    session: TransportSession,
}

impl Scripted {
    fn new(service_binds_allowed: usize, on_search: Box<SearchFn>) -> Self {
        Self {
            log: Mutex::new(Vec::new()),
            service_binds_allowed: Mutex::new(service_binds_allowed),
            bind_delay: Duration::ZERO,
            on_search,
            session: TransportSession::new(),
        }
    }

    fn log(&self) -> Vec<Op> {
        self.log.lock().unwrap().clone()
    }
}

impl LdapTransport for Scripted {
    fn bind<'a>(&'a self, dn: &'a str, password: &'a str) -> BoxFuture<'a, Result<(), LdapError>> {
        Box::pin(async move {
            self.log.lock().unwrap().push(Op::Bind(dn.to_owned()));
            if !self.bind_delay.is_zero() {
                tokio::time::sleep(self.bind_delay).await;
            }
            let ok = if dn == SVC_DN {
                let mut left = self.service_binds_allowed.lock().unwrap();
                let ok = *left > 0 && password == SVC_PW;
                *left = left.saturating_sub(1);
                ok
            } else {
                dn == USER_DN && password == USER_PW
            };
            if ok {
                Ok(())
            } else {
                Err(LdapError::BindFailed {
                    code: Some(49),
                    message: "invalidCredentials",
                })
            }
        })
    }

    fn bind_anonymous<'a>(&'a self) -> BoxFuture<'a, Result<(), LdapError>> {
        Box::pin(async move {
            self.log.lock().unwrap().push(Op::Bind(String::new()));
            Ok(())
        })
    }

    fn search<'a>(&'a self, request: &'a SearchRequest) -> BoxFuture<'a, Result<SearchResponse, LdapError>> {
        Box::pin(async move {
            self.log.lock().unwrap().push(Op::Search {
                base: request.base_dn.clone(),
                filter: request.filter.clone(),
                size_limit: request.size_limit,
            });
            (self.on_search)(request).map(SearchResponse::complete)
        })
    }

    fn unbind<'a>(&'a self) -> BoxFuture<'a, Result<(), LdapError>> {
        Box::pin(async move {
            self.log.lock().unwrap().push(Op::Unbind);
            Ok(())
        })
    }

    fn session(&self) -> &TransportSession {
        &self.session
    }
}

#[test]
fn escaping_matches_php_ext_ldap_and_keeps_rfc4514_nul_rule() {
    // PHP copies UTF-8 and control bytes; DN mode escapes `\r`.
    assert_eq!(escape_dn_value("Zürich\r\n"), "Zürich\\0d\n");
    // PHP escapes a leading/trailing space even when the ignore list has a space.
    assert_eq!(escape_dn_with_ignore(" a b ", " "), r"\20a b\20");
    assert_eq!(escape_dn_value("   "), r"\20 \20");
    // NUL in a DN value is escaped (RFC 4514 section 2.4); PHP copies it raw.
    assert_eq!(escape_dn_value("a\0b"), r"a\00b");
    // Invalid UTF-8 is escaped so the output stays valid and decodes to the same bytes.
    assert_eq!(escape_filter_bytes(b"a\xff\xc3(", b""), r"a\ff\c3\28");
    // A multi-byte character is never split by a partial ignore list.
    assert_eq!(escape_bytes("ü".as_bytes(), &[0xc3], EscapeFlags::ALL), r"\c3\bc");
    assert_eq!(
        escape_bytes("ü".as_bytes(), "ü".as_bytes(), EscapeFlags::ALL),
        "ü"
    );
}

#[test]
fn user_filter_placeholders_are_replaced_in_one_pass() {
    // The inserted username is never scanned for placeholders again (PHP strtr).
    let filter = render_user_filter("(&(uid=${user})(mail={user}))", "a{user}").expect("filter");
    assert_eq!(filter, "(&(uid=a{user})(mail=a{user}))");
    let hex = render_user_filter_hex("(uid={user})", "a)").expect("hex");
    assert_eq!(hex, r"(uid=\61\29)");
    assert!(render_user_filter("(uid=user)", "a").is_err());
}

#[test]
fn filter_validation_rejects_bad_escapes_and_empty_components() {
    for bad in [
        r"(cn=a\)",
        r"(cn=a\4)",
        r"(cn=a\zz)",
        "()",
        "(&()(cn=a))",
        "(cn=a))(",
        ")(",
    ] {
        assert!(validate_filter_syntax(bad).is_err(), "{bad}");
    }
    for good in ["(|)", "(&)", r"(cn=\2a\28)", "(&(cn=a)(!(sn=b)))"] {
        assert!(validate_filter_syntax(good).is_ok(), "{good}");
    }
    // An unchecked raw filter is still refused before it reaches the transport.
    let query = QueryBuilder::new().raw_filter_unchecked(r"(cn=a\)");
    assert!(query.try_compile().is_err());
}

#[test]
fn dn_builder_refuses_attribute_type_injection() {
    let builder = DistinguishedNameBuilder::new(Some("dc=example,dc=com")).prepend("cn=x,ou=Admins,dc", "y");
    assert!(builder.build().is_empty());
    assert_eq!(builder.build().as_str(), "");
    assert!(matches!(builder.try_build(), Err(LdapError::InvalidDn(_))));
    for bad in ["", "c n", "1..2", "1.", "-cn", "cn;binary"] {
        assert!(
            DistinguishedNameBuilder::new(None)
                .prepend(bad, "v")
                .try_build()
                .is_err(),
            "{bad:?}"
        );
    }
    let ok = DistinguishedNameBuilder::new(None)
        .prepend("2.5.4.3", "x")
        .try_build()
        .expect("oid");
    assert_eq!(ok.as_str(), "2.5.4.3=x");
}

#[test]
fn rdn_suffix_comparison_is_per_rdn_not_per_string() {
    let user = DistinguishedName::new("cn=Jane,ou=Users,dc=example,dc=com");
    assert!(!user.is_descendant_of(&DistinguishedName::new("u=Users,dc=example,dc=com")));
    assert!(user.is_descendant_of(&DistinguishedName::new("OU=users, DC=Example,dc=com")));
}

#[tokio::test]
async fn find_user_ambiguity_cannot_be_hidden_by_a_caller_limit() {
    let a = LdapEntry::new("cn=A,dc=example,dc=com").with_attr("uid", ["dup"]);
    let b = LdapEntry::new("cn=B,dc=example,dc=com").with_attr("uid", ["dup"]);
    let mock = Arc::new(
        MockTransport::new()
            .with_credential(SVC_DN, SVC_PW)
            .with_search_result("(uid=dup)", vec![a, b]),
    );
    let client = LdapClient::with_transport(config(), mock).expect("client");
    let query = QueryBuilder::new().where_equals("uid", "dup").limit(1);

    assert!(matches!(
        client.find_user(&query).await,
        Err(LdapError::AmbiguousUser { count: 2 })
    ));
    assert!(matches!(
        client.authenticate_query(&query, "pw").await,
        Err(LdapError::AmbiguousUser { count: 2 })
    ));
}

#[tokio::test]
async fn failed_service_rebind_closes_the_connection_and_fails() {
    let user = LdapEntry::new(USER_DN).with_attr("uid", ["alice"]);
    // The first service bind works; the rebind after the user bind does not.
    let transport = Arc::new(Scripted::new(1, Box::new(move |_| Ok(vec![user.clone()]))));
    let client = LdapClient::with_transport(config(), transport.clone()).expect("client");

    let outcome = client
        .authenticate_user("(uid={user})", "alice", USER_PW, &[])
        .await;
    assert!(
        matches!(outcome, Err(LdapError::BindFailed { .. })),
        "{outcome:?}"
    );
    let log = transport.log();
    assert_eq!(log.last(), Some(&Op::Unbind), "{log:?}");
    assert!(log.contains(&Op::Bind(USER_DN.to_owned())));
}

#[tokio::test]
async fn user_bind_and_service_rebind_are_not_interleaved_with_other_operations() {
    let user = LdapEntry::new(USER_DN).with_attr("uid", ["alice"]);
    let mut scripted = Scripted::new(usize::MAX, Box::new(move |_| Ok(vec![user.clone()])));
    scripted.bind_delay = Duration::from_millis(20);
    let transport = Arc::new(scripted);
    let client = LdapClient::with_transport(config(), transport.clone()).expect("client");

    let auth_client = client.clone();
    let auth = tokio::spawn(async move {
        auth_client
            .authenticate_user("(uid={user})", "alice", USER_PW, &[])
            .await
    });
    let mut searches = Vec::new();
    for _ in 0..5 {
        let c = client.clone();
        searches.push(tokio::spawn(async move {
            c.search(&QueryBuilder::new().where_equals("cn", "x")).await
        }));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(auth.await.expect("join").expect("auth").is_some());
    for s in searches {
        s.await.expect("join").expect("search");
    }

    // After the user bind, the next operation must be the service rebind.
    let log = transport.log();
    let user_bind = log
        .iter()
        .position(|op| *op == Op::Bind(USER_DN.to_owned()))
        .expect("user bind");
    assert_eq!(log[user_bind + 1], Op::Bind(SVC_DN.to_owned()), "{log:?}");
}

#[tokio::test]
async fn searches_without_a_limit_get_the_default_size_limit() {
    let transport = Arc::new(Scripted::new(usize::MAX, Box::new(|_| Ok(Vec::new()))));
    let client = LdapClient::with_transport(config(), transport.clone()).expect("client");
    client
        .search(&QueryBuilder::new().where_has("cn"))
        .await
        .expect("search");
    client
        .search(&QueryBuilder::new().where_has("cn").limit(5))
        .await
        .expect("search");

    let mut unlimited = config();
    unlimited.default_size_limit = 0;
    let client2 = LdapClient::with_transport(unlimited, transport.clone()).expect("client");
    client2
        .search(&QueryBuilder::new().where_has("cn"))
        .await
        .expect("search");

    let limits: Vec<Option<u32>> = transport
        .log()
        .into_iter()
        .filter_map(|op| match op {
            Op::Search { size_limit, .. } => Some(size_limit),
            _ => None,
        })
        .collect();
    assert_eq!(limits, vec![Some(1000), Some(5), None]);
}

#[tokio::test]
async fn group_traversal_skips_dangling_groups_and_respects_caps() {
    let user = LdapEntry::new(USER_DN).with_attr(
        "memberOf",
        [
            "cn=Gone,ou=Groups,dc=example,dc=com",
            "cn=Live,ou=Groups,dc=example,dc=com",
            "cn=Nul\0,ou=Groups,dc=example,dc=com",
        ],
    );
    let transport = Arc::new(Scripted::new(
        usize::MAX,
        Box::new(|req| {
            if req.base_dn.starts_with("cn=Gone") {
                Err(LdapError::SearchFailed {
                    code: Some(32),
                    message: "noSuchObject",
                })
            } else if req.base_dn.starts_with("cn=Live") {
                Ok(vec![LdapEntry::new(req.base_dn.clone()).with_attr(
                    "memberOf",
                    ["cn=Parent,ou=Groups,dc=example,dc=com"],
                )])
            } else {
                Ok(Vec::new())
            }
        }),
    ));
    let client = LdapClient::with_transport(config(), transport.clone()).expect("client");
    let groups = client
        .user_groups(&user, &GroupQueryOptions::member_of("memberOf", true))
        .await
        .expect("groups");
    assert_eq!(groups.names, vec!["Gone", "Live", "Parent"]);

    // Any other directory error still fails the lookup.
    let failing = Arc::new(Scripted::new(
        usize::MAX,
        Box::new(|_| {
            Err(LdapError::SearchFailed {
                code: Some(50),
                message: "insufficientAccessRights",
            })
        }),
    ));
    let client = LdapClient::with_transport(config(), failing).expect("client");
    assert!(
        client
            .user_groups(&user, &GroupQueryOptions::member_of("memberOf", true))
            .await
            .is_err()
    );

    // max_groups caps both the result and the number of reads.
    let many: Vec<String> = (0..20).map(|i| format!("cn=G{i},dc=example,dc=com")).collect();
    let wide = LdapEntry::new(USER_DN).with_attr("memberOf", many);
    let counting = Arc::new(Scripted::new(usize::MAX, Box::new(|_| Ok(Vec::new()))));
    let client = LdapClient::with_transport(config(), counting.clone()).expect("client");
    let mut options = GroupQueryOptions::member_of("memberOf", true);
    options.max_groups = 3;
    let groups = client.user_groups(&wide, &options).await.expect("groups");
    assert_eq!(groups.dns.len(), 3);
    assert!(counting.log().len() <= 3, "{:?}", counting.log());
}

#[test]
fn ldap_urls_never_downgrade_and_never_carry_credentials() {
    let ldaps = LdapConnectionConfig::new("ldap://ldap.example.com").with_tls_mode(TlsMode::Ldaps);
    assert_eq!(
        ldaps.resolve_endpoint("ldap://ldap.example.com").expect("url"),
        ("ldap://ldap.example.com:389".to_owned(), true)
    );
    let plain = LdapConnectionConfig::new("ldap://ldap.example.com").with_tls_mode(TlsMode::Plain);
    assert!(!plain.resolve_endpoint("ldap://ldap.example.com").expect("url").1);

    let err = ldaps
        .resolve_endpoint("ldap://svc:hunter2-placeholder@ldap.example.com")
        .expect_err("userinfo");
    assert!(!err.to_string().contains("hunter2-placeholder"), "{err}");
    let cfg = LdapConnectionConfig::new("ldaps://svc:hunter2-placeholder@ldap.example.com");
    assert!(!format!("{:?}", cfg.validate()).contains("hunter2-placeholder"));

    for bad in [
        "ldap://ldap.example.com/dc=example,dc=com",
        "ldap://ldap.example.com?uid",
        "ldap://ldap.example.com#x",
        "http://ldap.example.com",
    ] {
        assert!(ldaps.resolve_endpoint(bad).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn whitespace_only_username_is_rejected_before_the_transport() {
    let transport = Arc::new(Scripted::new(usize::MAX, Box::new(|_| Ok(Vec::new()))));
    let client = LdapClient::with_transport(config(), transport.clone()).expect("client");
    assert!(matches!(
        client.find_user_by_filter("(uid={user})", "   ", &[]).await,
        Err(LdapError::UsernameRequired)
    ));
    assert!(matches!(
        client.authenticate_user("(uid={user})", "alice", "", &[]).await,
        Err(LdapError::PasswordRequired)
    ));
    assert!(transport.log().is_empty());
}

#[tokio::test]
async fn membership_ranges_require_contiguous_pages() {
    let user = LdapEntry::new(USER_DN).with_attr("memberOf;range=0-0", ["cn=A,dc=example"]);
    for (range, values, max, count, reads, truncated) in [
        ("1-*", vec!["cn=B,dc=example"], 2, 2, 1, false),
        ("1-*", vec!["cn=A,dc=example"], 2, 1, 1, false),
        ("0-0", vec!["cn=B,dc=example"], 3, 1, 1, true),
        ("1-*", vec![], 3, 1, 1, true),
        ("1-1", vec!["cn=B,dc=example"], 3, 2, 2, true),
        ("2-*", vec!["cn=B,dc=example"], 3, 1, 1, true),
        ("1-*", vec!["cn=B,dc=example"], 1, 1, 0, true),
    ] {
        let page = LdapEntry::new(USER_DN).with_attr(format!("memberOf;range={range}"), values);
        let fake = Arc::new(MockTransport::new().with_entry(page));
        let client = LdapClient::with_transport(config(), fake.clone()).expect("client");
        let mut options = GroupQueryOptions::member_of("memberOf", false);
        options.max_groups = max;
        let result = client.user_groups(&user, &options).await.expect("groups");
        assert_eq!(
            (result.dns.len(), fake.recorded_searches().len(), result.truncated),
            (count, reads, truncated),
            "{range}"
        );
    }
}
