//! Active Directory GUIDs, `LdapEntry` attribute lookup, and connection configuration validation.
//!
//! Input layout: `<selector byte><a>\0<b>\0<c>`.
//! Invariants: never panics; a 16-byte GUID round-trips through its string, hex and binary forms
//! and its encoded hex equals PHP's all-bytes `ldap_escape`; attribute lookup is ASCII
//! case-insensitive and `BIN;` returns the binary value's hex; a validated configuration only
//! yields `ldap://` or `ldaps://` endpoints without credentials, never sends `ldap://` without
//! StartTLS unless the mode is `Plain`, and never prints the bind password.

#![no_main]

use laravel::config::Env;
use laravel_rust_ldap::LdapConfig;
use laravel_rust_ldap_core::{
    EscapeFlags, Guid, LdapConnectionConfig, LdapEntry, TlsMode, escape_bytes, format_big_endian_uuid,
};
use libfuzzer_sys::fuzz_target;

const SECRET: &str = "fuzz-secret-7f3a91";

fn split3(data: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let mut parts = data.splitn(3, |&b| b == 0);
    (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 16 * 1024 {
        return;
    }
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    let (a, b, c) = split3(body);
    let a_str = String::from_utf8_lossy(a).into_owned();
    let b_str = String::from_utf8_lossy(b).into_owned();
    let c_str = String::from_utf8_lossy(c).into_owned();

    // GUIDs from binary.
    if body.len() >= 16 {
        let raw = &body[..16];
        let guid = Guid::from_bytes(raw).expect("16 bytes");
        assert!(Guid::is_valid(guid.as_str()));
        assert_eq!(guid.to_bytes(), raw);
        assert_eq!(guid.to_hex(), hex(raw));
        assert_eq!(guid.to_encoded_hex(), escape_bytes(raw, b"", EscapeFlags::ALL));
        assert_eq!(Guid::parse(guid.as_str()).expect("own string parses"), guid);
        let uuid = format_big_endian_uuid(raw).expect("16 bytes");
        assert!(Guid::is_valid(&uuid));
    }
    assert!(Guid::from_bytes(a).is_ok() == (a.len() == 16));
    assert!(format_big_endian_uuid(a).is_ok() == (a.len() == 16));

    // GUIDs from text.
    if let Ok(guid) = Guid::parse(&a_str) {
        let back = Guid::from_bytes(&guid.to_bytes()).expect("16 bytes");
        assert!(back.as_str().eq_ignore_ascii_case(&a_str));
    }

    // Entries: case-insensitive names, binary values, the BIN; prefix.
    let name = if b_str.is_empty() {
        "objectGUID".to_owned()
    } else {
        b_str.clone()
    };
    let entry = LdapEntry::new(c_str.clone())
        .with_attr(&name, [a_str.clone()])
        .with_binary_attr(format!("{name}-bin"), [a.to_vec()]);
    assert_eq!(entry.get_first(&name.to_ascii_uppercase()), Some(a_str.as_str()));
    assert_eq!(entry.get_first(&name.to_ascii_lowercase()), Some(a_str.as_str()));
    assert_eq!(entry.get_binary_first(&format!("{name}-BIN")), Some(a));
    assert_eq!(entry.get_property(&format!("BIN;{name}-bin")), Some(hex(a)));
    assert!(entry.has(&name));
    let _ = (
        entry.object_guid(),
        entry.entry_uuid(),
        entry.distinguished_name(),
    );
    let guid_entry = LdapEntry::new("cn=x").with_binary_attr("objectGUID", [a.to_vec()]);
    assert_eq!(guid_entry.object_guid().map(|g| g.is_ok()), Some(a.len() == 16));

    // Connection configuration.
    let mode = match selector % 3 {
        0 => TlsMode::Plain,
        1 => TlsMode::StartTls,
        _ => TlsMode::Ldaps,
    };
    let hosts: Vec<String> = a_str.split([',', ' ']).map(ToOwned::to_owned).collect();
    let mut cfg = LdapConnectionConfig::with_hosts(hosts)
        .with_tls_mode(mode)
        .with_port(u16::from(selector) << 2)
        .with_base_dn(b_str.clone())
        .with_bind_credentials(c_str.clone(), SECRET);
    cfg.follow_referrals = selector & 0x80 != 0;
    if cfg.validate().is_ok() {
        for (url, starttls) in cfg.resolved_endpoints().expect("validated endpoints resolve") {
            assert!(url.starts_with("ldap://") || url.starts_with("ldaps://"), "{url}");
            assert!(!url.contains('@'), "{url}");
            if url.starts_with("ldap://") && mode != TlsMode::Plain {
                assert!(starttls, "{url} without StartTLS in {mode:?}");
            }
            if url.starts_with("ldaps://") {
                assert!(!starttls);
            }
        }
    }
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains(SECRET), "{dbg}");
    if let Err(err) = cfg.validate() {
        assert!(!err.to_string().contains(SECRET));
    }

    // The Laravel section, from LDAP_* variables (ldaprecord-laravel and BookStack names).
    let vars = [
        (
            if selector & 1 == 0 {
                "LDAP_HOSTS"
            } else {
                "LDAP_SERVER"
            },
            a_str.clone(),
        ),
        ("LDAP_BASE_DN", b_str.clone()),
        (
            if selector & 2 == 0 {
                "LDAP_USERNAME"
            } else {
                "LDAP_DN"
            },
            c_str.clone(),
        ),
        (
            if selector & 4 == 0 {
                "LDAP_PASSWORD"
            } else {
                "LDAP_PASS"
            },
            SECRET.to_owned(),
        ),
        (
            "LDAP_STARTTLS",
            if selector & 8 == 0 { "true" } else { "false" }.to_owned(),
        ),
        (
            "LDAP_SSL",
            if selector & 16 == 0 { "false" } else { "true" }.to_owned(),
        ),
        ("LDAP_PORT", (u16::from(selector) * 7).to_string()),
    ];
    let env = Env::from_iter(vars.iter().map(|(k, v)| (*k, v.as_str())));
    let section = LdapConfig::from_env(&env);
    assert!(!format!("{section:?}").contains(SECRET));
    match section.to_connection_config() {
        Ok(conn) => {
            assert!(!format!("{conn:?}").contains(SECRET));
            assert!(conn.validate().is_ok());
            assert!(!conn.allow_invalid_certs_for_testing);
        }
        Err(err) => assert!(!err.to_string().contains(SECRET)),
    }
});
