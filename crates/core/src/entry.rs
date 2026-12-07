//! LDAP directory entry and case-insensitive attribute model.
//!
//! Supports both UTF-8 text attributes and raw binary attributes such as `objectGUID`,
//! `entryUUID`, `thumbnailPhoto`, and `jpegPhoto`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::dn::DistinguishedName;
use crate::error::Result;
use crate::guid::{Guid, bytes_to_lower_hex, format_big_endian_uuid};

/// A single LDAP attribute value, stored either as UTF-8 text or raw bytes.
///
/// `Debug` shows the variant and the length only, never the value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AttributeValue {
    /// A valid UTF-8 attribute value.
    Text(String),
    /// A raw binary attribute value (for example `objectGUID` or `jpegPhoto`).
    Binary(Vec<u8>),
}

impl fmt::Debug for AttributeValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(s) => write!(f, "Text(<{} bytes>)", s.len()),
            Self::Binary(b) => write!(f, "Binary(<{} bytes>)", b.len()),
        }
    }
}

impl AttributeValue {
    /// Returns this value as a UTF-8 string slice when it is [`AttributeValue::Text`], or
    /// attempts UTF-8 conversion for [`AttributeValue::Binary`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            Self::Binary(b) => std::str::from_utf8(b).ok(),
        }
    }

    /// Returns the raw byte slice of this attribute value regardless of variant.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Text(s) => s.as_bytes(),
            Self::Binary(b) => b.as_slice(),
        }
    }
}

impl From<String> for AttributeValue {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<&str> for AttributeValue {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl From<Vec<u8>> for AttributeValue {
    fn from(value: Vec<u8>) -> Self {
        Self::Binary(value)
    }
}

/// An LDAP search result entry containing a Distinguished Name and case-insensitive attributes.
///
/// Mirrors `LdapRecord\Models\Entry` and PHP `ldap_get_entries` normalized attribute arrays.
///
/// ```
/// use laravel_rust_ldap_core::LdapEntry;
///
/// let entry = LdapEntry::new("cn=Jane Doe,ou=Users,dc=example,dc=com")
///     .with_attr("cn", ["Jane Doe"])
///     .with_attr("mail", ["jane@example.com"])
///     .with_binary_attr("thumbnailPhoto", [vec![0xff, 0xd8, 0xff]]);
///
/// assert_eq!(entry.get_first("CN"), Some("Jane Doe"));
/// assert_eq!(entry.get_first("mail"), Some("jane@example.com"));
/// assert_eq!(entry.get_binary_first("thumbnailphoto"), Some(&[0xff, 0xd8, 0xff][..]));
///
/// // Debug output names the attributes and counts their values; it never shows the DN or values.
/// let debug = format!("{entry:?}");
/// assert!(debug.contains("\"mail\": 1"));
/// assert!(!debug.contains("jane@example.com") && !debug.contains("Jane Doe"));
/// ```
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdapEntry {
    dn: String,
    /// Lowercased attribute name -> ordered list of values.
    attributes: BTreeMap<String, Vec<AttributeValue>>,
}

impl fmt::Debug for LdapEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let counts: BTreeMap<&str, usize> = self
            .attributes
            .iter()
            .map(|(name, values)| (name.as_str(), values.len()))
            .collect();
        f.debug_struct("LdapEntry")
            .field("dn", &"[REDACTED]")
            .field("attributes", &counts)
            .finish()
    }
}

impl LdapEntry {
    /// Creates an empty entry for the given Distinguished Name.
    #[must_use]
    pub fn new(dn: impl Into<String>) -> Self {
        Self {
            dn: dn.into(),
            attributes: BTreeMap::new(),
        }
    }

    /// Adds or replaces a text attribute (attribute name is normalized to ASCII lowercase).
    #[must_use]
    pub fn with_attr<I, S>(mut self, name: impl AsRef<str>, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_attr(name, values);
        self
    }

    /// Adds or replaces a binary attribute (attribute name is normalized to ASCII lowercase).
    #[must_use]
    pub fn with_binary_attr<I, B>(mut self, name: impl AsRef<str>, values: I) -> Self
    where
        I: IntoIterator<Item = B>,
        B: Into<Vec<u8>>,
    {
        self.set_binary_attr(name, values);
        self
    }

    /// Sets a text attribute in place.
    pub fn set_attr<I, S>(&mut self, name: impl AsRef<str>, values: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let key = name.as_ref().to_ascii_lowercase();
        let vals = values
            .into_iter()
            .map(|v| AttributeValue::Text(v.into()))
            .collect();
        self.attributes.insert(key, vals);
    }

    /// Sets a binary attribute in place.
    pub fn set_binary_attr<I, B>(&mut self, name: impl AsRef<str>, values: I)
    where
        I: IntoIterator<Item = B>,
        B: Into<Vec<u8>>,
    {
        let key = name.as_ref().to_ascii_lowercase();
        let vals = values
            .into_iter()
            .map(|v| AttributeValue::Binary(v.into()))
            .collect();
        self.attributes.insert(key, vals);
    }

    /// Appends raw [`AttributeValue`] entries under a case-insensitive attribute name.
    pub fn insert_values(&mut self, name: impl AsRef<str>, values: Vec<AttributeValue>) {
        let key = name.as_ref().to_ascii_lowercase();
        self.attributes.entry(key).or_default().extend(values);
    }

    /// Returns the raw Distinguished Name string of this entry.
    #[must_use]
    pub fn dn(&self) -> &str {
        &self.dn
    }

    /// Parses the entry's Distinguished Name as a [`DistinguishedName`].
    #[must_use]
    pub fn distinguished_name(&self) -> DistinguishedName {
        DistinguishedName::new(&self.dn)
    }

    /// Returns `true` if the entry contains an attribute with the given name (case-insensitive).
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        self.attributes
            .get(&name.to_ascii_lowercase())
            .is_some_and(|v| !v.is_empty())
    }

    /// Returns the first UTF-8 string value for `name` (case-insensitive), or `None` if absent
    /// or non-UTF-8.
    ///
    /// PHP equivalent: `Model::getFirstAttribute`.
    #[must_use]
    pub fn get_first(&self, name: &str) -> Option<&str> {
        self.attributes
            .get(&name.to_ascii_lowercase())?
            .iter()
            .find_map(AttributeValue::as_str)
    }

    /// Returns all UTF-8 string values for `name` (case-insensitive).
    ///
    /// PHP equivalent: `Model::getAttribute`.
    #[must_use]
    pub fn get_all(&self, name: &str) -> Vec<&str> {
        self.attributes
            .get(&name.to_ascii_lowercase())
            .map(|vals| vals.iter().filter_map(AttributeValue::as_str).collect())
            .unwrap_or_default()
    }

    /// Returns the first raw binary value for `name` (case-insensitive).
    ///
    /// Works seamlessly even when a binary attribute's bytes happened to be valid UTF-8 and
    /// were delivered as text by the wire decoder.
    #[must_use]
    pub fn get_binary_first(&self, name: &str) -> Option<&[u8]> {
        self.attributes
            .get(&name.to_ascii_lowercase())?
            .first()
            .map(AttributeValue::as_bytes)
    }

    /// Returns all raw binary values for `name` (case-insensitive).
    #[must_use]
    pub fn get_binary_all(&self, name: &str) -> Vec<&[u8]> {
        self.attributes
            .get(&name.to_ascii_lowercase())
            .map(|vals| vals.iter().map(AttributeValue::as_bytes).collect())
            .unwrap_or_default()
    }

    /// Reads an attribute with BookStack's `BIN;` prefix convention: when `name` starts with
    /// `BIN;`, strips the prefix and returns the first binary value encoded as lowercase hex;
    /// otherwise returns the first UTF-8 value.
    #[must_use]
    pub fn get_property(&self, name: &str) -> Option<String> {
        if let Some(attr) = name.strip_prefix("BIN;") {
            self.get_binary_first(attr).map(bytes_to_lower_hex)
        } else {
            self.get_first(name).map(ToOwned::to_owned)
        }
    }

    /// Returns the full attribute map (lowercased attribute names).
    #[must_use]
    pub fn attributes(&self) -> &BTreeMap<String, Vec<AttributeValue>> {
        &self.attributes
    }

    /// Decodes the entry's Active Directory `objectGUID` attribute if present.
    ///
    /// Accepts either a 16-byte binary `objectGUID` or a canonical dashed GUID string.
    ///
    /// PHP equivalent: `Model::getConvertedGuid`.
    pub fn object_guid(&self) -> Option<Result<Guid>> {
        let first = self.attributes.get("objectguid")?.first()?;
        match first {
            AttributeValue::Binary(bytes) => Some(Guid::from_bytes(bytes)),
            AttributeValue::Text(s) => {
                if Guid::is_valid(s) {
                    Some(Guid::parse(s))
                } else if s.len() == 16 {
                    Some(Guid::from_bytes(s.as_bytes()))
                } else {
                    Some(Guid::parse(s))
                }
            }
        }
    }

    /// Reads OpenLDAP / RFC 4530 `entryUUID` (either canonical text or 16-byte big-endian binary).
    pub fn entry_uuid(&self) -> Option<Result<String>> {
        let first = self.attributes.get("entryuuid")?.first()?;
        match first {
            AttributeValue::Text(s) => Some(Ok(s.clone())),
            AttributeValue::Binary(bytes) => Some(format_big_endian_uuid(bytes)),
        }
    }
}
