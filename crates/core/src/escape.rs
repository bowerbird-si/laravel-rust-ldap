//! RFC 4515 LDAP search filter escaping and RFC 4514 Distinguished Name escaping.
//!
//! Mirrors PHP's `ldap_escape`, `LdapRecord\EscapesValues`, `LdapRecord\Query\EscapedValue`,
//! and BookStack's `LdapService::buildFilter`.

use crate::error::{LdapError, Result};
use crate::guid::hex_nibble;

/// Bitflags controlling which LDAP characters are hex-escaped, matching PHP's `LDAP_ESCAPE_*`
/// constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EscapeFlags(u8);

impl EscapeFlags {
    /// Escape every byte (unless listed in `ignore`), matching PHP `ldap_escape($val, $ignore, 0)`.
    pub const ALL: Self = Self(0);

    /// Escape RFC 4515 search filter metacharacters (matches PHP `LDAP_ESCAPE_FILTER`).
    pub const FILTER: Self = Self(1);

    /// Escape RFC 4514 Distinguished Name metacharacters (matches PHP `LDAP_ESCAPE_DN`).
    pub const DN: Self = Self(2);

    /// Escape both RFC 4515 filter and RFC 4514 DN metacharacters (matches PHP
    /// `LDAP_ESCAPE_FILTER | LDAP_ESCAPE_DN`).
    pub const DN_AND_FILTER: Self = Self(3);

    /// Returns the raw flag bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }
}

/// Escapes `value` for safe inclusion in an RFC 4515 LDAP search filter.
///
/// Escapes `\`, `*`, `(`, `)` and NUL as lowercase `\xx` hex sequences, exactly like PHP. Other
/// bytes, including control characters and UTF-8 text, are valid RFC 4515 value characters and are
/// copied unchanged.
///
/// Mirrors PHP `ldap_escape($value, '', LDAP_ESCAPE_FILTER)` and
/// `LdapRecord\Query\EscapedValue::forFilter`.
///
/// ```
/// use laravel_rust_ldap_core::escape_filter_value;
///
/// assert_eq!(
///     escape_filter_value("admin)(|(uid=*"),
///     r"admin\29\28|\28uid=\2a"
/// );
/// assert_eq!(escape_filter_value("a\0b"), r"a\00b");
/// assert_eq!(escape_filter_value("Müller"), "Müller");
/// ```
#[must_use]
pub fn escape_filter_value(value: &str) -> String {
    escape_filter_bytes(value.as_bytes(), b"")
}

/// Escapes `value` for safe inclusion in an RFC 4515 LDAP search filter, skipping any byte
/// present in `ignore`.
///
/// Mirrors PHP `ldap_escape($value, $ignore, LDAP_ESCAPE_FILTER)`.
///
/// ```
/// use laravel_rust_ldap_core::escape_filter_with_ignore;
///
/// assert_eq!(
///     escape_filter_with_ignore("admin*(test)", "*"),
///     r"admin*\28test\29"
/// );
/// ```
#[must_use]
pub fn escape_filter_with_ignore(value: &str, ignore: &str) -> String {
    escape_filter_bytes(value.as_bytes(), ignore.as_bytes())
}

/// Escapes raw bytes for an RFC 4515 search filter.
///
/// Bytes that are not part of a valid UTF-8 sequence are always hex-escaped, so the result is a
/// valid `String` that decodes back to the same bytes.
#[must_use]
pub fn escape_filter_bytes(bytes: &[u8], ignore: &[u8]) -> String {
    escape_bytes(bytes, ignore, EscapeFlags::FILTER)
}

/// Escapes `value` for safe inclusion in an RFC 4514 Distinguished Name attribute value.
///
/// Escapes `\`, `,`, `=`, `+`, `<`, `>`, `;`, `"`, `#`, carriage return, and a leading or
/// trailing space as lowercase `\xx`, exactly like PHP. Unlike PHP, NUL is also escaped (`\00`),
/// because RFC 4514 section 2.4 requires it. UTF-8 text is copied unchanged.
///
/// Mirrors PHP `ldap_escape($value, '', LDAP_ESCAPE_DN)` and
/// `LdapRecord\Query\EscapedValue::forDn`.
///
/// ```
/// use laravel_rust_ldap_core::escape_dn_value;
///
/// assert_eq!(escape_dn_value("Doe, Jane"), r"Doe\2c Jane");
/// assert_eq!(escape_dn_value(" #leading "), r"\20\23leading\20");
/// assert_eq!(escape_dn_value("Müller"), "Müller");
/// assert_eq!(escape_dn_value("a\0b"), r"a\00b");
/// ```
#[must_use]
pub fn escape_dn_value(value: &str) -> String {
    escape_dn_bytes(value.as_bytes(), b"")
}

/// Escapes `value` for safe inclusion in an RFC 4514 Distinguished Name attribute value,
/// skipping any byte present in `ignore`.
///
/// Mirrors PHP `ldap_escape($value, $ignore, LDAP_ESCAPE_DN)`: a leading or trailing space is
/// escaped even when `ignore` contains a space.
///
/// ```
/// use laravel_rust_ldap_core::escape_dn_with_ignore;
///
/// assert_eq!(escape_dn_with_ignore("Doe, Jane", ","), "Doe, Jane");
/// assert_eq!(escape_dn_with_ignore(" a b ", " "), r"\20a b\20");
/// ```
#[must_use]
pub fn escape_dn_with_ignore(value: &str, ignore: &str) -> String {
    escape_dn_bytes(value.as_bytes(), ignore.as_bytes())
}

/// Escapes raw bytes for an RFC 4514 Distinguished Name attribute value.
///
/// Bytes that are not part of a valid UTF-8 sequence are always hex-escaped.
#[must_use]
pub fn escape_dn_bytes(bytes: &[u8], ignore: &[u8]) -> String {
    escape_bytes(bytes, ignore, EscapeFlags::DN)
}

/// Escapes `value` with both RFC 4515 filter and RFC 4514 DN rules.
///
/// Mirrors `LdapRecord\Query\EscapedValue::forDnAndFilter`.
///
/// ```
/// use laravel_rust_ldap_core::escape_dn_and_filter;
///
/// assert_eq!(escape_dn_and_filter(" a,b*"), r"\20a\2cb\2a");
/// ```
#[must_use]
pub fn escape_dn_and_filter(value: &str) -> String {
    escape_bytes(value.as_bytes(), b"", EscapeFlags::DN_AND_FILTER)
}

/// Escapes `value` using arbitrary [`EscapeFlags`] and an `ignore` character set.
///
/// Mirrors PHP `ldap_escape($value, $ignore, $flags)`, with the differences listed on
/// [`escape_bytes`].
///
/// ```
/// use laravel_rust_ldap_core::{EscapeFlags, escape_value};
///
/// assert_eq!(escape_value("ab", "a", EscapeFlags::ALL), r"a\62");
/// ```
#[must_use]
pub fn escape_value(value: &str, ignore: &str, flags: EscapeFlags) -> String {
    escape_bytes(value.as_bytes(), ignore.as_bytes(), flags)
}

/// Escapes raw bytes according to [`EscapeFlags`], matching PHP's `ldap_escape` semantics.
///
/// When `flags` is [`EscapeFlags::ALL`] (`0`), every byte not in `ignore` is hex-escaped,
/// matching PHP `ldap_escape($value, $ignore, 0)` and `LdapRecord\Query\EscapedValue::get`.
///
/// The output is byte-for-byte PHP's, except:
///
/// - with [`EscapeFlags::DN`], NUL is escaped as `\00` (RFC 4514 section 2.4; PHP copies it raw);
/// - bytes that are not part of a valid UTF-8 sequence are always escaped, so the result is a valid
///   `String` (PHP copies them raw);
/// - a multi-byte UTF-8 character is escaped whole or copied whole: when `ignore` lists only some
///   of its bytes, all of its bytes are escaped (PHP would split the character).
///
/// ```
/// use laravel_rust_ldap_core::{EscapeFlags, escape_bytes};
///
/// assert_eq!(escape_bytes(b"a*b", b"", EscapeFlags::FILTER), r"a\2ab");
/// assert_eq!(escape_bytes(b"\xffok", b"", EscapeFlags::FILTER), r"\ffok");
/// ```
#[must_use]
pub fn escape_bytes(bytes: &[u8], ignore: &[u8], flags: EscapeFlags) -> String {
    if bytes.is_empty() {
        return String::new();
    }

    let bits = flags.bits();
    let dn_mode = bits & EscapeFlags::DN.bits() != 0;
    let mut map = [false; 256];

    if bits & (EscapeFlags::FILTER.bits() | EscapeFlags::DN.bits()) == 0 {
        // PHP: no character list selected, so every byte is escaped.
        map.fill(true);
    } else {
        if bits & EscapeFlags::FILTER.bits() != 0 {
            for &b in b"\\*()\0" {
                map[usize::from(b)] = true;
            }
        }
        if dn_mode {
            // PHP's LDAP_ESCAPE_DN list, plus NUL (RFC 4514 section 2.4).
            for &b in b"\\,=+<>;\"#\r\0" {
                map[usize::from(b)] = true;
            }
        }
    }

    for &b in ignore {
        map[usize::from(b)] = false;
    }

    let len = bytes.len();
    let mut out: Vec<u8> = Vec::with_capacity(len);
    let mut offset = 0usize;
    for chunk in bytes.utf8_chunks() {
        let valid = chunk.valid();
        for ch in valid.chars() {
            let mut buf = [0u8; 4];
            let encoded = ch.encode_utf8(&mut buf).as_bytes();
            let first = offset;
            let last = offset + encoded.len() - 1;
            // PHP escapes a leading or trailing space in DN mode even when `ignore` has a space.
            let edge_space = dn_mode && ch == ' ' && (first == 0 || last + 1 == len);
            let escape = edge_space || encoded.iter().any(|&b| map[usize::from(b)]);
            if escape {
                for &b in encoded {
                    push_hex_escape(&mut out, b);
                }
            } else {
                out.extend_from_slice(encoded);
            }
            offset += encoded.len();
        }
        for &b in chunk.invalid() {
            push_hex_escape(&mut out, b);
            offset += 1;
        }
    }

    // Every byte pushed is ASCII or part of a complete UTF-8 character copied from valid input.
    String::from_utf8(out).unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
}

fn push_hex_escape(out: &mut Vec<u8>, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'\\');
    out.push(HEX[usize::from(byte >> 4)]);
    out.push(HEX[usize::from(byte & 0x0f)]);
}

/// Decodes `\XX` hexadecimal escape sequences back into raw bytes.
///
/// Mirrors `LdapRecord\Query\EscapedValue::unescape`.
#[must_use]
pub fn unescape_hex_bytes(value: &str) -> Vec<u8> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Decodes `\XX` hexadecimal escape sequences back into a UTF-8 string (lossy for invalid UTF-8).
///
/// Mirrors `LdapRecord\Query\EscapedValue::unescape`.
///
/// ```
/// use laravel_rust_ldap_core::unescape_hex;
///
/// assert_eq!(unescape_hex(r"M\c3\bcller"), "Müller");
/// ```
#[must_use]
pub fn unescape_hex(value: &str) -> String {
    String::from_utf8_lossy(&unescape_hex_bytes(value)).into_owned()
}

/// Safely substitutes `${user}` and `{user}` placeholders in an LDAP user filter template
/// (such as BookStack's `LDAP_USER_FILTER`, e.g. `(&(uid=${user}))`) using RFC 4515 filter
/// escaping, and validates the result with [`validate_filter_syntax`].
///
/// Placeholders are replaced in one pass, like PHP's `strtr`: text inserted for one placeholder is
/// never scanned again, so a username that itself contains `{user}` stays literal.
///
/// BookStack's `LdapService::buildFilter` hex-escapes every byte of the username
/// (`ldap_escape($user)` with flags `0`); this function escapes only the RFC 4515 special
/// characters so the filter stays readable. Both forms match the same entries; use
/// [`render_user_filter_hex`] for BookStack's exact string. Unlike BookStack, the template must
/// contain a placeholder and the rendered filter must be well formed.
///
/// ```
/// use laravel_rust_ldap_core::render_user_filter;
///
/// let filter = render_user_filter("(&(uid=${user}))", "alice)(|(uid=*")?;
/// assert_eq!(filter, r"(&(uid=alice\29\28|\28uid=\2a))");
/// # Ok::<(), laravel_rust_ldap_core::LdapError>(())
/// ```
pub fn render_user_filter(template: &str, username: &str) -> Result<String> {
    render_template(template, &escape_filter_value(username))
}

/// Renders a `${user}` / `{user}` filter template exactly like BookStack's
/// `LdapService::buildFilter`: every byte of the username is hex-escaped (`ldap_escape($user)`
/// with flags `0`) and placeholders are replaced in one pass like PHP's `strtr`.
///
/// The template checks of [`render_user_filter`] apply.
///
/// ```
/// use laravel_rust_ldap_core::render_user_filter_hex;
///
/// let filter = render_user_filter_hex("(&(uid={user}))", "al*")?;
/// assert_eq!(filter, r"(&(uid=\61\6c\2a))");
/// # Ok::<(), laravel_rust_ldap_core::LdapError>(())
/// ```
pub fn render_user_filter_hex(template: &str, username: &str) -> Result<String> {
    render_template(
        template,
        &escape_bytes(username.as_bytes(), b"", EscapeFlags::ALL),
    )
}

fn render_template(template: &str, escaped: &str) -> Result<String> {
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return Err(LdapError::InvalidFilter(
            "user filter template must not be empty".to_owned(),
        ));
    }
    if trimmed.contains('\0') {
        return Err(LdapError::InvalidFilter(
            "user filter template must not contain NUL bytes".to_owned(),
        ));
    }
    if !trimmed.contains("{user}") {
        return Err(LdapError::InvalidFilter(
            "user filter template must contain a `${user}` or `{user}` placeholder".to_owned(),
        ));
    }

    // The template must be well formed on its own, so the username can never complete a
    // dangling escape such as `\{user}` (which would let it pick hex digits) or fix a broken one.
    validate_filter_syntax(&substitute_placeholders(trimmed, "x"))?;

    let rendered = substitute_placeholders(trimmed, escaped);
    validate_filter_syntax(&rendered)?;
    Ok(rendered)
}

/// Replaces `${user}` and `{user}` in one pass, longest placeholder first, like PHP `strtr`.
fn substitute_placeholders(template: &str, escaped: &str) -> String {
    let mut rendered = String::with_capacity(template.len() + escaped.len());
    let mut rest = template;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("${user}") {
            rendered.push_str(escaped);
            rest = after;
        } else if let Some(after) = rest.strip_prefix("{user}") {
            rendered.push_str(escaped);
            rest = after;
        } else {
            let mut chars = rest.chars();
            if let Some(ch) = chars.next() {
                rendered.push(ch);
            }
            rest = chars.as_str();
        }
    }
    rendered
}

/// Checks that an RFC 4515 LDAP filter string is well formed enough to send: non-empty, no raw
/// NUL byte, enclosed in one balanced pair of outer parentheses, no empty `()` component, and every
/// `\` followed by two hexadecimal digits.
///
/// This is a structural check, not a full RFC 4515 parser; the transport parses the filter again
/// before sending it.
///
/// ```
/// use laravel_rust_ldap_core::validate_filter_syntax;
///
/// assert!(validate_filter_syntax(r"(&(cn=a\2a)(|))").is_ok());
/// assert!(validate_filter_syntax("(cn=a)(cn=b)").is_err());
/// assert!(validate_filter_syntax(r"(cn=a\)").is_err());
/// ```
pub fn validate_filter_syntax(filter: &str) -> Result<()> {
    let trimmed = filter.trim();
    if trimmed.is_empty() {
        return Err(LdapError::InvalidFilter(
            "LDAP filter must not be empty".to_owned(),
        ));
    }
    if trimmed.contains('\0') {
        return Err(LdapError::InvalidFilter(
            "LDAP filter must not contain raw NUL bytes".to_owned(),
        ));
    }
    if !trimmed.starts_with('(') || !trimmed.ends_with(')') {
        return Err(LdapError::InvalidFilter(
            "LDAP filter must be enclosed in parentheses".to_owned(),
        ));
    }

    let mut depth: usize = 0;
    let bytes = trimmed.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        match bytes[idx] {
            b'\\' => {
                let valid = matches!(
                    (
                        bytes.get(idx + 1).copied().and_then(hex_nibble),
                        bytes.get(idx + 2).copied().and_then(hex_nibble)
                    ),
                    (Some(_), Some(_))
                );
                if !valid {
                    return Err(LdapError::InvalidFilter(
                        "`\\` in an LDAP filter must be followed by two hexadecimal digits".to_owned(),
                    ));
                }
                idx += 3;
                continue;
            }
            b'(' => {
                if bytes.get(idx + 1) == Some(&b')') {
                    return Err(LdapError::InvalidFilter(
                        "empty `()` component in LDAP filter".to_owned(),
                    ));
                }
                depth += 1;
            }
            b')' => {
                if depth == 0 {
                    return Err(LdapError::InvalidFilter(
                        "unmatched closing parenthesis in LDAP filter".to_owned(),
                    ));
                }
                depth -= 1;
                if depth == 0 && idx + 1 != bytes.len() {
                    return Err(LdapError::InvalidFilter(
                        "trailing characters after closing parenthesis in LDAP filter".to_owned(),
                    ));
                }
            }
            _ => {}
        }
        idx += 1;
    }

    if depth != 0 {
        return Err(LdapError::InvalidFilter(
            "unclosed parenthesis in LDAP filter".to_owned(),
        ));
    }

    Ok(())
}
