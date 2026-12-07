//! Active Directory binary `objectGUID` and standard UUID formatting helpers.
//!
//! Mirrors `LdapRecord\Models\Attributes\Guid` in `directorytree/ldaprecord`.

use std::fmt;
use std::str::FromStr;

use crate::error::{LdapError, Result};

/// Active Directory mixed-endian `objectGUID` value.
///
/// Active Directory stores `objectGUID` as 16 raw bytes whose first three components
/// (`time_low`, `time_mid`, `time_hi_and_version`) are little-endian while the last two
/// components are big-endian.
///
/// PHP equivalent: `LdapRecord\Models\Attributes\Guid`.
///
/// ```
/// use laravel_rust_ldap_core::Guid;
///
/// let bytes = [
///     0x27, 0x01, 0x2b, 0x2f, 0x56, 0xb4, 0xc8, 0x45,
///     0xb8, 0xe3, 0x25, 0xc8, 0x9e, 0x4a, 0x1f, 0x90,
/// ];
/// let guid = Guid::from_bytes(&bytes)?;
/// assert_eq!(guid.as_str(), "2f2b0127-b456-45c8-b8e3-25c89e4a1f90");
/// assert_eq!(guid.to_bytes(), bytes);
/// # Ok::<(), laravel_rust_ldap_core::LdapError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Guid {
    value: String,
}

impl Guid {
    /// Returns `true` when `input` matches the canonical `8-4-4-4-12` hexadecimal GUID format.
    ///
    /// PHP equivalent: `Guid::isValid`.
    #[must_use]
    pub fn is_valid(input: &str) -> bool {
        let bytes = input.as_bytes();
        if bytes.len() != 36 {
            return false;
        }
        for (idx, &b) in bytes.iter().enumerate() {
            if matches!(idx, 8 | 13 | 18 | 23) {
                if b != b'-' {
                    return false;
                }
            } else if !b.is_ascii_hexdigit() {
                return false;
            }
        }
        true
    }

    /// Parses a canonical dashed GUID string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
    ///
    /// Preserves the hex casing provided by the caller to match `LdapRecord\Models\Attributes\Guid`.
    pub fn parse(input: &str) -> Result<Self> {
        if !Self::is_valid(input) {
            return Err(LdapError::InvalidGuid(
                "GUID must match 8-4-4-4-12 hexadecimal format".to_owned(),
            ));
        }
        Ok(Self {
            value: input.to_owned(),
        })
    }

    /// Converts a 16-byte Active Directory binary `objectGUID` into a [`Guid`].
    ///
    /// PHP equivalent: `new Guid($binary)`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 16 {
            return Err(LdapError::InvalidGuid(format!(
                "binary GUID must be exactly 16 bytes, got {}",
                bytes.len()
            )));
        }

        // Mixed-endian byte order for AD objectGUID:
        // [3, 2, 1, 0]-[5, 4]-[7, 6]-[8, 9]-[10, 11, 12, 13, 14, 15]
        let value = format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            bytes[3],
            bytes[2],
            bytes[1],
            bytes[0],
            bytes[5],
            bytes[4],
            bytes[7],
            bytes[6],
            bytes[8],
            bytes[9],
            bytes[10],
            bytes[11],
            bytes[12],
            bytes[13],
            bytes[14],
            bytes[15],
        );

        Ok(Self { value })
    }

    /// Returns the dashed string form of the GUID.
    ///
    /// PHP equivalent: `Guid::getValue`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }

    /// Returns the 32-character hexadecimal octet string in AD binary order.
    ///
    /// PHP equivalent: `Guid::getHex`.
    #[must_use]
    pub fn to_hex(&self) -> String {
        let stripped: String = self.value.chars().filter(|&c| c != '-').collect();
        let b = stripped.as_bytes();
        // Positions in stripped 32-char hex string matching LdapRecord's $octetSections:
        // [6, 4, 2, 0], [10, 8], [14, 12], [16, 18, 20, 22, 24, 26, 28, 30]
        const OFFSETS: [usize; 16] = [6, 4, 2, 0, 10, 8, 14, 12, 16, 18, 20, 22, 24, 26, 28, 30];
        let mut out = String::with_capacity(32);
        for offset in OFFSETS {
            if let (Some(&hi), Some(&lo)) = (b.get(offset), b.get(offset + 1)) {
                out.push(hi as char);
                out.push(lo as char);
            }
        }
        out
    }

    /// Returns the RFC 4515 hex-escaped representation (`\xx\yy...`) for LDAP filter searches.
    ///
    /// PHP equivalent: `Guid::getEncodedHex`.
    #[must_use]
    pub fn to_encoded_hex(&self) -> String {
        let hex = self.to_hex();
        let bytes = hex.as_bytes();
        let mut out = String::with_capacity(48);
        for chunk in bytes.as_chunks::<2>().0 {
            out.push('\\');
            out.push(chunk[0] as char);
            out.push(chunk[1] as char);
        }
        out
    }

    /// Returns the 16-byte Active Directory binary representation of this GUID.
    ///
    /// PHP equivalent: `Guid::getBinary`.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 16] {
        let hex = self.to_hex();
        let mut out = [0u8; 16];
        for (dst, chunk) in out.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
            let hi = hex_nibble(chunk[0]).unwrap_or(0);
            let lo = hex_nibble(chunk[1]).unwrap_or(0);
            *dst = (hi << 4) | lo;
        }
        out
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.value)
    }
}

impl FromStr for Guid {
    type Err = LdapError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Formats a standard 16-byte big-endian UUID (such as OpenLDAP `entryUUID` if stored in binary)
/// as a lowercase dashed UUID string.
///
/// ```
/// use laravel_rust_ldap_core::format_big_endian_uuid;
///
/// let bytes = [
///     0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
///     0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
/// ];
/// assert_eq!(
///     format_big_endian_uuid(&bytes)?,
///     "01020304-0506-0708-090a-0b0c0d0e0f10"
/// );
/// # Ok::<(), laravel_rust_ldap_core::LdapError>(())
/// ```
pub fn format_big_endian_uuid(bytes: &[u8]) -> Result<String> {
    if bytes.len() != 16 {
        return Err(LdapError::InvalidGuid(format!(
            "binary UUID must be exactly 16 bytes, got {}",
            bytes.len()
        )));
    }
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    ))
}

/// Encodes arbitrary bytes as lowercase hexadecimal.
#[must_use]
pub(crate) fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
