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
/// Escapes `\`, `*`, `(`, `)`, NUL (`\00`), ASCII control bytes (`< 0x20`, `0x7f`), and
/// non-ASCII UTF-8 bytes (`>= 0x80`) as lowercase `\xx` hex sequences.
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
/// assert_eq!(escape_filter_value("Müller"), r"M\c3\bcller");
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
#[must_use]
pub fn escape_filter_bytes(bytes: &[u8], ignore: &[u8]) -> String {
    escape_bytes(bytes, ignore, EscapeFlags::FILTER)
}

/// Escapes `value` for safe inclusion in an RFC 4514 Distinguished Name attribute value.
///
/// Escapes `,`, `+`, `"`, `\`, `<`, `>`, `;`, `=`, `#`, leading and trailing spaces, NUL and
/// control bytes (`< 0x20`, `0x7f`), and non-ASCII UTF-8 bytes (`>= 0x80`) as lowercase `\xx`.
///
/// Mirrors PHP `ldap_escape($value, '', LDAP_ESCAPE_DN)` and
/// `LdapRecord\Query\EscapedValue::forDn`.
///
/// ```
/// use laravel_rust_ldap_core::escape_dn_value;
///
/// assert_eq!(escape_dn_value("Doe, Jane"), r"Doe\2c Jane");
/// assert_eq!(escape_dn_value(" #leading "), r"\20\23leading\20");
/// ```
#[must_use]
pub fn escape_dn_value(value: &str) -> String {
    escape_dn_bytes(value.as_bytes(), b"")
}

/// Escapes `value` for safe inclusion in an RFC 4514 Distinguished Name attribute value,
/// skipping any byte present in `ignore`.
///
/// Mirrors PHP `ldap_escape($value, $ignore, LDAP_ESCAPE_DN)`.
#[must_use]
pub fn escape_dn_with_ignore(value: &str, ignore: &str) -> String {
    escape_dn_bytes(value.as_bytes(), ignore.as_bytes())
}

/// Escapes raw bytes for an RFC 4514 Distinguished Name attribute value.
#[must_use]
pub fn escape_dn_bytes(bytes: &[u8], ignore: &[u8]) -> String {
    escape_bytes(bytes, ignore, EscapeFlags::DN)
}

/// Escapes `value` with both RFC 4515 filter and RFC 4514 DN rules.
///
/// Mirrors `LdapRecord\Query\EscapedValue::forDnAndFilter`.
#[must_use]
pub fn escape_dn_and_filter(value: &str) -> String {
    escape_bytes(value.as_bytes(), b"", EscapeFlags::DN_AND_FILTER)
}

/// Escapes `value` using arbitrary [`EscapeFlags`] and an `ignore` character set.
///
/// Mirrors PHP `ldap_escape($value, $ignore, $flags)`.
#[must_use]
pub fn escape_value(value: &str, ignore: &str, flags: EscapeFlags) -> String {
    escape_bytes(value.as_bytes(), ignore.as_bytes(), flags)
}

/// Escapes raw bytes according to [`EscapeFlags`], matching PHP's `ldap_escape` semantics.
///
/// When `flags` is [`EscapeFlags::ALL`] (`0`), every byte not in `ignore` is hex-escaped,
/// matching PHP `ldap_escape($value, $ignore, 0)` and `LdapRecord\Query\EscapedValue::get`.
#[must_use]
pub fn escape_bytes(bytes: &[u8], ignore: &[u8], flags: EscapeFlags) -> String {
    if bytes.is_empty() {
        return String::new();
    }

    let mut map = [false; 256];
    let bits = flags.bits();

    if bits == 0 {
        map.fill(true);
    } else {
        if bits & EscapeFlags::FILTER.bits() != 0 {
            for &b in b"\\*()\0" {
                map[b as usize] = true;
            }
        }

        if bits & EscapeFlags::DN.bits() != 0 {
            for &b in b"\\,=+<>#;\"\r" {
                map[b as usize] = true;
            }
        }

        // Hex-escape control bytes (< 0x20, 0x7f) and non-ASCII UTF-8 bytes (>= 0x80) for
        // RFC 4515 / RFC 4514 safety across legacy and modern directory servers.
        for (idx, slot) in map.iter_mut().enumerate() {
            let b = idx as u8;
            if !(0x20..0x7f).contains(&b) {
                *slot = true;
            }
        }
    }

    for &b in ignore {
        map[b as usize] = false;
    }

    let len = bytes.len();
    let mut out = String::with_capacity(len);
    for (idx, &b) in bytes.iter().enumerate() {
        let is_edge_space = bits & EscapeFlags::DN.bits() != 0
            && b == b' '
            && (idx == 0 || idx + 1 == len)
            && !ignore.contains(&b' ');

        if map[b as usize] || is_edge_space {
            push_hex_escape(&mut out, b);
        } else {
            out.push(b as char);
        }
    }

    out
}

fn push_hex_escape(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('\\');
    out.push(HEX[(byte >> 4) as usize] as char);
    out.push(HEX[(byte & 0x0f) as usize] as char);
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
/// escaping, and validates balanced filter parentheses.
///
/// Mirrors `BookStack\Access\LdapService::buildFilter` while validating that the rendered filter
/// is structurally balanced and free of raw NUL bytes.
///
/// ```
/// use laravel_rust_ldap_core::render_user_filter;
///
/// let filter = render_user_filter("(&(uid=${user}))", "alice)(|(uid=*")?;
/// assert_eq!(filter, r"(&(uid=alice\29\28|\28uid=\2a))");
/// # Ok::<(), laravel_rust_ldap_core::LdapError>(())
/// ```
pub fn render_user_filter(template: &str, username: &str) -> Result<String> {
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
    if !trimmed.contains("${user}") && !trimmed.contains("{user}") {
        return Err(LdapError::InvalidFilter(
            "user filter template must contain a `${user}` or `{user}` placeholder".to_owned(),
        ));
    }

    let escaped = escape_filter_value(username);
    let rendered = trimmed.replace("${user}", &escaped).replace("{user}", &escaped);

    validate_filter_syntax(&rendered)?;
    Ok(rendered)
}

/// Validates that an RFC 4515 LDAP filter string is non-empty, contains no raw NUL bytes,
/// starts with `(`, ends with `)`, and has strictly balanced parentheses.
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

    let mut depth: i32 = 0;
    let bytes = trimmed.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth < 0 {
                    return Err(LdapError::InvalidFilter(
                        "unmatched closing parenthesis in LDAP filter".to_owned(),
                    ));
                }
                if depth == 0 && idx + 1 != bytes.len() {
                    return Err(LdapError::InvalidFilter(
                        "trailing characters after closing parenthesis in LDAP filter".to_owned(),
                    ));
                }
            }
            _ => {}
        }
    }

    if depth != 0 {
        return Err(LdapError::InvalidFilter(
            "unclosed parenthesis in LDAP filter".to_owned(),
        ));
    }

    Ok(())
}
