//! RFC 4514 DN escaping, the DN parser, `DistinguishedNameBuilder` and DN relations.
//!
//! Input layout: `<selector byte><a>\0<b>\0<c>`. `a` is a value or DN, `b` an ignore set, attribute
//! name or second DN, `c` a builder seed DN.
//! Invariants: never panics; escaped DN values contain no raw `,`, `+`, `"`, `\`, `<`, `>`, `;`,
//! `=`, `#`, CR or NUL and no leading or trailing raw space, and decode back to the input; a value
//! escaped into a DN parses back to itself; a parsed DN re-serialized from `components()` parses
//! to the same RDNs; the builder never lets an attribute type inject RDNs; relations are
//! consistent.

#![no_main]

use laravel_rust_ldap_core::{
    DistinguishedName, DistinguishedNameBuilder, escape_dn_and_filter, escape_dn_value,
    escape_dn_with_ignore, unescape_hex, unescape_hex_bytes,
};
use libfuzzer_sys::fuzz_target;

const DN_SPECIALS: &[u8] = b",+\"<>;=#\r\0";
/// PHP `trim()`'s character set, which `DistinguishedNameBuilder` applies like LdapRecord.
const PHP_TRIM: &[char] = &[' ', '\t', '\n', '\r', '\0', '\x0B'];
const ATTRS: [&str; 6] = ["cn", "ou", "dc", "uid", "sn", "2.5.4.3"];

fn assert_dn_escaped(out: &str, ignore: &[u8], filter_too: bool) {
    let bytes = out.as_bytes();
    if let Some(&first) = bytes.first() {
        assert_ne!(first, b' ', "leading raw space in {out:?}");
    }
    if let Some(&last) = bytes.last() {
        // A trailing `\20` ends in `0`, so a raw space here is always unescaped.
        assert_ne!(last, b' ', "trailing raw space in {out:?}");
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && !ignore.contains(&b'\\') {
            assert!(
                i + 2 < bytes.len() && bytes[i + 1].is_ascii_hexdigit() && bytes[i + 2].is_ascii_hexdigit(),
                "lone backslash in {out:?}"
            );
            i += 3;
            continue;
        }
        if DN_SPECIALS.contains(&b) || (filter_too && b"*()".contains(&b)) {
            assert!(ignore.contains(&b), "raw {b:#04x} in {out:?}");
        }
        i += 1;
    }
}

fn split3(data: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let mut parts = data.splitn(3, |&b| b == 0);
    (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    )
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

    // Escaping invariants.
    let escaped = escape_dn_value(&a_str);
    assert_dn_escaped(&escaped, b"", false);
    assert_eq!(unescape_hex_bytes(&escaped), a_str.as_bytes());
    assert_eq!(unescape_hex(&escaped), a_str);

    let both = escape_dn_and_filter(&a_str);
    assert_dn_escaped(&both, b"", true);
    assert_eq!(unescape_hex_bytes(&both), a_str.as_bytes());

    let with_ignore = escape_dn_with_ignore(&a_str, &b_str);
    // Edge spaces are escaped even when the ignore set has a space (PHP ldap_escape).
    let mut ignore_no_space: Vec<u8> = b_str.bytes().collect();
    ignore_no_space.retain(|&x| x != b' ');
    assert_dn_escaped(&with_ignore, &ignore_no_space, false);
    if !b_str.contains('\\') {
        assert_eq!(unescape_hex_bytes(&with_ignore), a_str.as_bytes());
    }
    let _ = unescape_hex_bytes(&b_str);

    // A value escaped into a DN parses back to exactly that value. PHP's ldap_escape (and so
    // escape_dn_value) leaves a leading or trailing TAB or LF raw, and DN parsers (OpenLDAP and
    // this one) ignore those around separators, so such values lose them.
    let attr = ATTRS[usize::from(selector) % ATTRS.len()];
    let built = format!("{attr}={escaped},dc=example,dc=com");
    let parsed = DistinguishedName::parse(&built).expect("escaped DN parses");
    let edge_ws = |c: char| c == '\t' || c == '\n';
    if !a_str.starts_with(edge_ws) && !a_str.ends_with(edge_ws) {
        assert_eq!(parsed.first_value(), Some(a_str.as_str()));
        assert_eq!(parsed.components()[0], format!("{attr}={escaped}"));
    }
    assert_eq!(parsed.first_attribute(), Some(attr));
    assert_eq!(parsed.parent().as_deref(), Some("dc=example,dc=com"));
    assert!(parsed.is_child_of(&DistinguishedName::new("DC=Example, dc=COM")));

    // Arbitrary DNs: parsing never panics, and a parsed DN survives re-serialization.
    for raw in [&a_str, &b_str] {
        let loose = DistinguishedName::new(raw);
        let _ = (
            loose.assoc(),
            loose.first_rdn(),
            loose.normalized(),
            loose.to_string(),
        );
        // Values with an edge TAB or LF lose it on re-serialization (see above), as in PHP, and
        // a value whose escaped bytes are not UTF-8 is shown with U+FFFD, while DN comparison
        // uses the exact bytes.
        let lossless = |dn: &DistinguishedName| {
            dn.values()
                .iter()
                .all(|v| !v.starts_with(edge_ws) && !v.ends_with(edge_ws) && !v.contains('\u{FFFD}'))
        };
        if let Ok(dn) = DistinguishedName::parse(raw)
            && lossless(&dn)
        {
            let again = DistinguishedName::parse(&dn.components().join(",")).expect("components re-parse");
            assert_eq!(again.values(), dn.values());
            assert_eq!(again.attributes(), dn.attributes());
            // Components escape every value, so a multi-valued RDN (`cn=a+sn=b`) comes back as
            // a single value holding `+` (as in PHP), which is a different DN.
            let multi_valued = dn.parsed_rdns().iter().any(|rdn| rdn.is_multi_valued());
            assert_eq!(dn.eq_dn(&again), !multi_valued);
            if !multi_valued
                && let Some(parent) = dn.parent_dn()
                && !parent.is_empty()
            {
                assert!(dn.is_child_of(&parent));
                assert!(dn.is_descendant_of(&parent));
                assert!(parent.is_parent_of(&dn));
                assert!(!parent.is_descendant_of(&dn));
            }
        }
    }

    // Relations between two arbitrary DNs are consistent.
    let x = DistinguishedName::new(&a_str);
    let y = DistinguishedName::new(&b_str);
    if x.is_child_of(&y) {
        assert!(x.is_descendant_of(&y));
        assert!(y.is_parent_of(&x));
    }
    if x.is_descendant_of(&y) {
        assert!(!y.is_descendant_of(&x));
        assert!(y.is_ancestor_of(&x));
    }
    let _ = x.is_sibling_of(&y);

    // The builder: an attribute type can never inject RDNs, and values round-trip (trimmed).
    let attr_input = b_str.as_str();
    let builder = DistinguishedNameBuilder::new(Some(&c_str)).prepend(attr_input, &a_str);
    let seed_len = DistinguishedName::new(&c_str).parsed_rdns().len();
    match builder.try_build() {
        Ok(dn) => {
            assert_eq!(dn.parsed_rdns().len(), seed_len + 1);
            let reparsed = DistinguishedName::new(dn.as_str());
            if !reparsed.is_empty() {
                assert_eq!(reparsed.parsed_rdns().len(), seed_len + 1, "{:?}", dn.as_str());
                assert_eq!(
                    reparsed.first_attribute(),
                    Some(attr_input.trim_matches(PHP_TRIM))
                );
                assert_eq!(reparsed.first_value(), Some(a_str.trim_matches(PHP_TRIM)));
            }
        }
        Err(_) => assert!(builder.build().is_empty()),
    }
    let shifted = DistinguishedNameBuilder::new(Some(&c_str))
        .append(ATTRS[usize::from(selector >> 4) % ATTRS.len()], &b_str)
        .shift(usize::from(selector & 3))
        .pop(usize::from((selector >> 2) & 3));
    let _ = shifted.reverse().build();
});
