//! RFC 4515 filter escaping, `${user}` templates, filter validation and `QueryBuilder` output.
//!
//! Input layout: `<selector byte><a>\0<b>\0<rest>`. `a` is the value (or template), `b` the
//! ignore set (or username), `rest` drives `QueryBuilder` operations.
//! Invariants: never panics; escaped values contain no raw `*`, `(`, `)`, NUL and no `\` that
//! does not start a two-digit hex escape, and decode back to the input; a rendered template keeps
//! the template's structure whatever the username; every compiled query passes
//! `validate_filter_syntax`, and its PHP hex form decodes to the same bytes.

#![no_main]

use laravel_rust_ldap_core::{
    QueryBuilder, escape_filter_bytes, escape_filter_value, escape_filter_with_ignore, render_user_filter,
    render_user_filter_hex, unescape_hex_bytes, validate_filter_syntax,
};
use libfuzzer_sys::fuzz_target;

fn is_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

/// Checks the RFC 4515 escaping invariant for every byte not listed in `ignore`.
fn assert_filter_escaped(out: &str, ignore: &[u8]) {
    let bytes = out.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && !ignore.contains(&b'\\') {
            assert!(
                i + 2 < bytes.len() && is_hex(bytes[i + 1]) && is_hex(bytes[i + 2]),
                "lone backslash in {out:?}"
            );
            i += 3;
            continue;
        }
        for special in [b'*', b'(', b')', 0u8] {
            if b == special {
                assert!(ignore.contains(&special), "raw {special:#04x} in {out:?}");
            }
        }
        i += 1;
    }
}

fn parens(s: &str) -> usize {
    s.bytes().filter(|&b| b == b'(' || b == b')').count()
}

fn split3(data: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let mut parts = data.splitn(3, |&b| b == 0);
    (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    )
}

fn take<'a>(rest: &mut &'a [u8], max: usize) -> &'a [u8] {
    let n = rest.first().map_or(0, |&b| usize::from(b) % (max + 1));
    let body = rest.get(1..).unwrap_or_default();
    let n = n.min(body.len());
    let (head, tail) = body.split_at(n);
    *rest = tail;
    head
}

fn build_query(rest: &mut &[u8], depth: usize) -> QueryBuilder {
    let mut q = QueryBuilder::new();
    let mut steps = 0;
    while let Some((&op, tail)) = rest.split_first() {
        *rest = tail;
        steps += 1;
        if steps > 12 {
            break;
        }
        let attr = String::from_utf8_lossy(take(rest, 12)).into_owned();
        let value = String::from_utf8_lossy(take(rest, 24)).into_owned();
        q = match op % 20 {
            0 => q.where_equals(&attr, &value),
            1 => q.or_where_equals(&attr, &value),
            2 => q.where_not_equals(&attr, &value),
            3 => q.where_approximately_equals(&attr, &value),
            4 => q.where_contains(&attr, &value),
            5 => q.where_not_contains(&attr, &value),
            6 => q.where_starts_with(&attr, &value),
            7 => q.where_ends_with(&attr, &value),
            8 => q.where_has(&attr),
            9 => q.where_not_has(&attr),
            10 => q.or_where_has(&attr),
            11 => q.where_between(&attr, &value, &attr),
            12 => q.where_in(&attr, value.split(',')),
            13 => q.where_in(&attr, Vec::<&str>::new()),
            14 => q.where_anr(&value),
            15 => q.where_member_of(&value, op & 0x20 != 0),
            16 if depth < 4 => q.and_group(|_| build_query(rest, depth + 1)),
            17 if depth < 4 => q.or_group(|_| build_query(rest, depth + 1)),
            18 if depth < 4 => q.not_group(|_| build_query(rest, depth + 1)),
            19 => q
                .raw_filter(value.clone())
                .unwrap_or_else(|_| QueryBuilder::new().where_has("cn")),
            _ => q,
        };
    }
    q
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 16 * 1024 {
        return;
    }
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    let (a, b, mut rest) = split3(body);
    let a_str = String::from_utf8_lossy(a);
    let b_str = String::from_utf8_lossy(b);

    // Plain filter escaping: invariant and lossless.
    let escaped = escape_filter_value(&a_str);
    assert_filter_escaped(&escaped, b"");
    assert_eq!(unescape_hex_bytes(&escaped), a_str.as_bytes());

    // Raw bytes, including invalid UTF-8.
    let escaped_bytes = escape_filter_bytes(a, b"");
    assert_filter_escaped(&escaped_bytes, b"");
    assert_eq!(unescape_hex_bytes(&escaped_bytes), a);

    // With an ignore set: only the ignored characters may appear raw.
    let with_ignore = escape_filter_with_ignore(&a_str, &b_str);
    assert_filter_escaped(&with_ignore, b_str.as_bytes());
    if !b_str.contains('\\') {
        assert_eq!(unescape_hex_bytes(&with_ignore), a_str.as_bytes());
    }

    // Filter validation never panics on arbitrary input.
    let _ = validate_filter_syntax(&a_str);

    // Templates: the username can never change the filter's structure, nor whether it renders.
    let rendered = render_user_filter(&a_str, &b_str);
    if !b_str.is_empty() {
        assert_eq!(
            rendered.is_ok(),
            render_user_filter(&a_str, "x").is_ok(),
            "{a_str:?} / {b_str:?}"
        );
    }
    if let Ok(rendered) = rendered {
        validate_filter_syntax(&rendered).expect("rendered filter validates");
        let skeleton = render_user_filter(&a_str, "x").expect("same template renders");
        assert_eq!(parens(&rendered), parens(&skeleton));
        assert!(!rendered.contains('\0'));
        let hex = render_user_filter_hex(&a_str, &b_str).expect("hex form renders");
        validate_filter_syntax(&hex).expect("hex filter validates");
        assert_eq!(unescape_hex_bytes(&rendered), unescape_hex_bytes(&hex));
    }

    // Query builder: whatever the attributes and values, the compiled filter is well formed.
    if selector & 1 == 1 {
        let query = build_query(&mut rest, 0);
        let compiled = query.compile();
        validate_filter_syntax(&compiled).expect("compiled query validates");
        assert_eq!(query.try_compile().expect("try_compile"), compiled);
        let hex = query.compile_hex();
        assert_eq!(unescape_hex_bytes(&hex), unescape_hex_bytes(&compiled));
        let _ = query.compile_unescaped();
    }
});
