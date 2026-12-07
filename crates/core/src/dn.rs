//! RFC 4514 Distinguished Name parsing, normalization, inspection, and construction.
//!
//! Mirrors `LdapRecord\Models\Attributes\DistinguishedName` and
//! `LdapRecord\Models\Attributes\DistinguishedNameBuilder`.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use crate::error::{LdapError, Result};
use crate::escape::{escape_dn_bytes, escape_dn_value};
use crate::guid::hex_nibble;

/// Characters PHP's `trim()` removes, used where LdapRecord trims (`DistinguishedName` and
/// `DistinguishedNameBuilder`).
const PHP_TRIM: &[char] = &[' ', '\t', '\n', '\r', '\0', '\x0B'];

/// Characters OpenLDAP's DN parser (`ldap_explode_dn`) ignores around `,`, `=` and at the edges
/// of an unquoted value. Form feed, vertical tab and Unicode spaces are significant.
const DN_SPACE: &[char] = &[' ', '\t', '\n', '\r'];

fn is_dn_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// One attribute value assertion of an RDN, as a comparison key: the lowercased attribute type
/// and the ASCII-lowercased unescaped value bytes. An AVA that does not parse as `type=value`
/// has an empty type.
type AvaKey = (String, Vec<u8>);

/// A single Relative Distinguished Name component (`attribute=value`).
///
/// A multi-valued RDN such as `cn=Jane+sn=Doe` keeps PHP's view for [`Self::attribute`] and
/// [`Self::value`] (`cn` and `Jane+sn=Doe`, as `ldap_explode_dn` gives), but compares by its
/// attribute value assertions (`cn=Jane` and `sn=Doe`, in any order). So it never equals the
/// single-valued `cn=Jane\+sn\=Doe`, whose value merely contains `+` and `=`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Rdn {
    attribute: String,
    /// Unescaped attribute value.
    value: String,
    /// Sorted comparison keys of the RDN's attribute value assertions.
    avas: Vec<AvaKey>,
}

impl Rdn {
    /// Creates a new single-valued RDN from an attribute name and an unescaped value.
    #[must_use]
    pub fn new(attribute: impl Into<String>, value: impl Into<String>) -> Self {
        let attribute = attribute.into();
        let value = value.into();
        let avas = vec![ava_key(&attribute, value.as_bytes())];
        Self {
            attribute,
            value,
            avas,
        }
    }

    /// Returns `true` when this RDN has more than one attribute value assertion
    /// (`cn=Jane+sn=Doe`).
    #[must_use]
    pub fn is_multi_valued(&self) -> bool {
        self.avas.len() > 1
    }

    /// Returns the attribute type (e.g. `cn`, `ou`, `dc`).
    #[must_use]
    pub fn attribute(&self) -> &str {
        &self.attribute
    }

    /// Returns the unescaped attribute value.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Formats this RDN as `attribute=<escaped-value>` using RFC 4514 DN escaping.
    #[must_use]
    pub fn to_escaped_string(&self) -> String {
        format!("{}={}", self.attribute, escape_dn_value(&self.value))
    }

    /// Returns a canonical lowercase form for comparison: each attribute value assertion as
    /// `attr=<escaped value>`, sorted, joined by an unescaped `+`. Escaped values never contain
    /// a raw `+`, so a multi-valued RDN and a single value holding `+` never normalize alike.
    #[must_use]
    pub fn normalized(&self) -> String {
        self.avas
            .iter()
            .map(|(attr, value)| format!("{attr}={}", escape_dn_bytes(value, b"").to_ascii_lowercase()))
            .collect::<Vec<_>>()
            .join("+")
    }

    /// Whether two RDNs are the same RDN: the same attribute value assertions, compared with
    /// case-insensitive attribute types and ASCII case-insensitive values, in any order.
    #[must_use]
    pub fn same_rdn(&self, other: &Self) -> bool {
        self.avas == other.avas
    }
}

fn ava_key(attribute: &str, value: &[u8]) -> AvaKey {
    (attribute.to_ascii_lowercase(), value.to_ascii_lowercase())
}

fn rdns_empty(rdns: &[Rdn]) -> bool {
    rdns.is_empty() || rdns.iter().all(|r| r.value.trim_matches(PHP_TRIM).is_empty())
}

fn rdns_same(a: &[Rdn], b: &[Rdn]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.same_rdn(y))
}

impl fmt::Display for Rdn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_escaped_string())
    }
}

/// Parsed RFC 4514 Distinguished Name (DN).
///
/// Mirrors `LdapRecord\Models\Attributes\DistinguishedName`.
///
/// ```
/// use laravel_rust_ldap_core::DistinguishedName;
///
/// let dn = DistinguishedName::parse(r"cn=Doe\, Jane,ou=Users,dc=example,dc=com")?;
/// assert_eq!(dn.first_value(), Some("Doe, Jane"));
/// assert_eq!(dn.first_attribute(), Some("cn"));
/// assert_eq!(dn.parent().as_deref(), Some("ou=Users,dc=example,dc=com"));
/// assert!(dn.is_descendant_of(&DistinguishedName::new("dc=example,dc=com")));
/// # Ok::<(), laravel_rust_ldap_core::LdapError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DistinguishedName {
    raw: String,
    rdns: Vec<Rdn>,
}

impl DistinguishedName {
    /// Creates a [`DistinguishedName`] from a string, trimming outer whitespace like PHP's
    /// `trim()`.
    ///
    /// Invalid or empty strings yield an empty DN (`is_empty() == true`), matching
    /// `LdapRecord\Models\Attributes\DistinguishedName::make`.
    #[must_use]
    pub fn new(value: impl AsRef<str>) -> Self {
        let raw = value.as_ref().trim_matches(PHP_TRIM).to_owned();
        let rdns = parse_rdns(&raw).unwrap_or_default();
        Self { raw, rdns }
    }

    /// Parses a Distinguished Name strictly, returning [`LdapError::InvalidDn`] when empty or
    /// syntactically invalid.
    pub fn parse(value: &str) -> Result<Self> {
        if value.contains('\0') {
            return Err(LdapError::InvalidDn(
                "Distinguished Name must not contain NUL bytes".to_owned(),
            ));
        }
        let raw = value.trim_matches(PHP_TRIM).to_owned();
        if raw.is_empty() {
            return Err(LdapError::InvalidDn(
                "Distinguished Name must not be empty".to_owned(),
            ));
        }
        let rdns = parse_rdns(&raw)?;
        if rdns.is_empty() || rdns.iter().all(|r| r.value.trim_matches(PHP_TRIM).is_empty()) {
            return Err(LdapError::InvalidDn(
                "Distinguished Name contains no non-empty RDN values".to_owned(),
            ));
        }
        Ok(Self { raw, rdns })
    }

    /// Starts a [`DistinguishedNameBuilder`] optionally seeded with `initial`.
    ///
    /// PHP equivalent: `DistinguishedName::build` / `DistinguishedName::of`.
    #[must_use]
    pub fn builder(initial: Option<&str>) -> DistinguishedNameBuilder {
        DistinguishedNameBuilder::new(initial)
    }

    /// Returns `true` when `value` parses as a non-empty Distinguished Name.
    ///
    /// PHP equivalent: `DistinguishedName::isValid`.
    #[must_use]
    pub fn is_valid(value: &str) -> bool {
        !Self::new(value).is_empty()
    }

    /// Returns the raw trimmed Distinguished Name string.
    ///
    /// PHP equivalent: `DistinguishedName::get`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns `true` when the DN has no non-empty RDN values.
    ///
    /// PHP equivalent: `DistinguishedName::isEmpty`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        rdns_empty(&self.rdns)
    }

    /// Returns the parsed [`Rdn`] slice from most specific (leftmost) to root (rightmost).
    #[must_use]
    pub fn parsed_rdns(&self) -> &[Rdn] {
        &self.rdns
    }

    /// Returns the escaped RDN components (`["cn=Jane Doe", "ou=Users", ...]`).
    ///
    /// PHP equivalent: `DistinguishedName::components`.
    #[must_use]
    pub fn components(&self) -> Vec<String> {
        self.rdns.iter().map(Rdn::to_escaped_string).collect()
    }

    /// Returns the RDN strings in RFC 4514 escaped form (`["cn=Jane Doe", "ou=Users", ...]`).
    ///
    /// PHP equivalent: `DistinguishedName::rdns`.
    #[must_use]
    pub fn rdns(&self) -> Vec<String> {
        self.components()
    }

    /// Returns the attribute type names of each RDN in order (`["cn", "ou", "dc", "dc"]`).
    ///
    /// PHP equivalent: `DistinguishedName::attributes`.
    #[must_use]
    pub fn attributes(&self) -> Vec<&str> {
        self.rdns.iter().map(Rdn::attribute).collect()
    }

    /// Returns the unescaped attribute values of each RDN in order.
    ///
    /// PHP equivalent: `DistinguishedName::values`.
    #[must_use]
    pub fn values(&self) -> Vec<&str> {
        self.rdns.iter().map(Rdn::value).collect()
    }

    /// Returns an associative map of lowercased attribute type -> list of unescaped values.
    ///
    /// PHP equivalent: `DistinguishedName::assoc`.
    #[must_use]
    pub fn assoc(&self) -> BTreeMap<String, Vec<String>> {
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for rdn in &self.rdns {
            map.entry(rdn.attribute.to_ascii_lowercase())
                .or_default()
                .push(rdn.value.clone());
        }
        map
    }

    /// Returns the first (leftmost) escaped RDN string (e.g. `cn=Jane Doe`).
    ///
    /// PHP equivalent: `DistinguishedName::relative` / `DistinguishedName::first`.
    #[must_use]
    pub fn first_rdn(&self) -> Option<String> {
        self.rdns.first().map(Rdn::to_escaped_string)
    }

    /// Alias for [`Self::first_rdn`], matching `DistinguishedName::relative`.
    #[must_use]
    pub fn relative(&self) -> Option<String> {
        self.first_rdn()
    }

    /// Returns the first (leftmost) RDN's attribute type (e.g. `cn`).
    ///
    /// PHP equivalent: `DistinguishedName::head`.
    #[must_use]
    pub fn first_attribute(&self) -> Option<&str> {
        self.rdns.first().map(Rdn::attribute)
    }

    /// Returns the first (leftmost) RDN's unescaped value (e.g. extracting a group's CN).
    ///
    /// PHP equivalent: `DistinguishedName::name`.
    #[must_use]
    pub fn first_value(&self) -> Option<&str> {
        self.rdns.first().map(Rdn::value)
    }

    /// Alias for [`Self::first_value`], matching `DistinguishedName::name`.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.first_value()
    }

    /// Returns the parent Distinguished Name string, or `None` for single-RDN or empty DNs.
    ///
    /// PHP equivalent: `DistinguishedName::parent`.
    #[must_use]
    pub fn parent(&self) -> Option<String> {
        if self.rdns.len() <= 1 {
            return None;
        }
        let parent = self.rdns[1..]
            .iter()
            .map(Rdn::to_escaped_string)
            .collect::<Vec<_>>()
            .join(",");
        if parent.is_empty() { None } else { Some(parent) }
    }

    /// Returns the parent as a parsed [`DistinguishedName`], or `None` if no parent exists.
    ///
    /// Keeps the parsed RDN suffix (including any multi-valued RDNs) instead of reparsing the
    /// PHP-formatted [`Self::parent`] string, so `child.is_child_of(&child.parent_dn().unwrap())`
    /// remains true even when the parent contains a multi-valued RDN.
    #[must_use]
    pub fn parent_dn(&self) -> Option<Self> {
        if self.rdns.len() <= 1 {
            return None;
        }
        let rdns = self.rdns[1..].to_vec();
        let raw = first_unescaped_comma(&self.raw)
            .map(|idx| self.raw[idx + 1..].trim_start_matches(DN_SPACE).to_owned())
            .unwrap_or_else(|| {
                rdns.iter()
                    .map(Rdn::to_escaped_string)
                    .collect::<Vec<_>>()
                    .join(",")
            });
        if raw.is_empty() {
            None
        } else {
            Some(Self { raw, rdns })
        }
    }

    /// Returns a canonicalized lowercase DN string for case-insensitive DN comparison (see
    /// [`Rdn::normalized`]; multi-valued RDNs keep their structure).
    #[must_use]
    pub fn normalized(&self) -> String {
        self.rdns
            .iter()
            .map(Rdn::normalized)
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Returns `true` if `self` and `other` represent the same DN (case-insensitive attribute
    /// types and values, normalized whitespace/escaping), comparing RDN by RDN and each
    /// multi-valued RDN by its attribute value assertions (see [`Rdn`]).
    #[must_use]
    pub fn eq_dn(&self, other: &Self) -> bool {
        !self.is_empty() && !other.is_empty() && rdns_same(&self.rdns, &other.rdns)
    }

    /// Returns `true` if `self` is a direct child of `parent`.
    ///
    /// PHP equivalent: `DistinguishedName::isChildOf`.
    #[must_use]
    pub fn is_child_of(&self, parent: &Self) -> bool {
        if self.rdns.len() <= 1 {
            return false;
        }
        let mine = &self.rdns[1..];
        !rdns_empty(mine) && !parent.is_empty() && rdns_same(mine, &parent.rdns)
    }

    /// Returns `true` if `self` is the direct parent of `child`.
    ///
    /// PHP equivalent: `DistinguishedName::isParentOf`.
    #[must_use]
    pub fn is_parent_of(&self, child: &Self) -> bool {
        child.is_child_of(self)
    }

    /// Returns `true` if `self` is a strict descendant inside `ancestor` (at any depth).
    ///
    /// PHP equivalent: `DistinguishedName::isDescendantOf`.
    #[must_use]
    pub fn is_descendant_of(&self, ancestor: &Self) -> bool {
        if self.is_empty() || ancestor.is_empty() || self.rdns.len() <= ancestor.rdns.len() {
            return false;
        }
        let suffix = &self.rdns[self.rdns.len() - ancestor.rdns.len()..];
        rdns_same(suffix, &ancestor.rdns)
    }

    /// Alias for [`Self::is_descendant_of`].
    #[must_use]
    pub fn in_dn(&self, ancestor: &Self) -> bool {
        self.is_descendant_of(ancestor)
    }

    /// Returns `true` if `self` is a strict ancestor of `descendant`.
    ///
    /// PHP equivalent: `DistinguishedName::isAncestorOf`.
    #[must_use]
    pub fn is_ancestor_of(&self, descendant: &Self) -> bool {
        descendant.is_descendant_of(self)
    }

    /// Returns `true` if `self` and `other` share the same direct parent DN.
    ///
    /// PHP equivalent: `DistinguishedName::isSiblingOf`.
    #[must_use]
    pub fn is_sibling_of(&self, other: &Self) -> bool {
        if self.rdns.len() <= 1 || other.rdns.len() <= 1 {
            return false;
        }
        let (a, b) = (&self.rdns[1..], &other.rdns[1..]);
        !rdns_empty(a) && !rdns_empty(b) && rdns_same(a, b)
    }
}

impl fmt::Display for DistinguishedName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl FromStr for DistinguishedName {
    type Err = LdapError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Fluent builder for constructing escaped RFC 4514 Distinguished Names.
///
/// Mirrors `LdapRecord\Models\Attributes\DistinguishedNameBuilder`.
///
/// ```
/// use laravel_rust_ldap_core::DistinguishedNameBuilder;
///
/// let dn = DistinguishedNameBuilder::new(Some("ou=Users,dc=example,dc=com"))
///     .prepend("cn", "Doe, Jane")
///     .build();
/// assert_eq!(dn.as_str(), r"cn=Doe\2c Jane,ou=Users,dc=example,dc=com");
/// ```
#[derive(Clone, Debug, Default)]
pub struct DistinguishedNameBuilder {
    rdns: Vec<Rdn>,
    reverse: bool,
}

impl DistinguishedNameBuilder {
    /// Creates a builder optionally initialized from an existing DN string.
    #[must_use]
    pub fn new(initial: Option<&str>) -> Self {
        let rdns = initial
            .map(|s| DistinguishedName::new(s).rdns)
            .unwrap_or_default();
        Self { rdns, reverse: false }
    }

    /// Prepends a new RDN (`attribute=value`) to the start (left) of the DN.
    ///
    /// PHP equivalent: `DistinguishedNameBuilder::prepend`.
    #[must_use]
    pub fn prepend(mut self, attribute: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        self.rdns.insert(
            0,
            Rdn::new(
                attribute.as_ref().trim_matches(PHP_TRIM),
                value.as_ref().trim_matches(PHP_TRIM),
            ),
        );
        self
    }

    /// Appends a new RDN (`attribute=value`) to the end (right) of the DN.
    ///
    /// PHP equivalent: `DistinguishedNameBuilder::append`.
    #[must_use]
    pub fn append(mut self, attribute: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        self.rdns.push(Rdn::new(
            attribute.as_ref().trim_matches(PHP_TRIM),
            value.as_ref().trim_matches(PHP_TRIM),
        ));
        self
    }

    /// Removes `amount` RDNs from the end (right) of the DN.
    ///
    /// PHP equivalent: `DistinguishedNameBuilder::pop`.
    #[must_use]
    pub fn pop(mut self, amount: usize) -> Self {
        let new_len = self.rdns.len().saturating_sub(amount);
        self.rdns.truncate(new_len);
        self
    }

    /// Removes `amount` RDNs from the beginning (left) of the DN.
    ///
    /// PHP equivalent: `DistinguishedNameBuilder::shift`.
    #[must_use]
    pub fn shift(mut self, amount: usize) -> Self {
        let drop = amount.min(self.rdns.len());
        self.rdns.drain(0..drop);
        self
    }

    /// Reverses RDN ordering when building the final Distinguished Name.
    ///
    /// PHP equivalent: `DistinguishedNameBuilder::reverse`.
    #[must_use]
    pub fn reverse(mut self) -> Self {
        self.reverse = true;
        self
    }

    /// Builds the escaped [`DistinguishedName`].
    ///
    /// Values are escaped with [`escape_dn_value`]. Attribute types are not escaped (RFC 4514 has no
    /// escaping for them), so when any attribute type is not a valid RFC 4514 `descr` or numeric
    /// OID (for example `"cn=x,ou=admins,dc"`), the result is an **empty** DN instead of a DN with
    /// injected components. Use [`Self::try_build`] to get the error instead.
    ///
    /// PHP equivalent: `DistinguishedNameBuilder::get` (PHP does not check attribute types).
    ///
    /// ```
    /// use laravel_rust_ldap_core::DistinguishedNameBuilder;
    ///
    /// let injected = DistinguishedNameBuilder::new(Some("dc=example,dc=com"))
    ///     .prepend("cn=x,ou=admins,dc", "y")
    ///     .build();
    /// assert!(injected.is_empty());
    /// assert_eq!(injected.as_str(), "");
    /// ```
    #[must_use]
    pub fn build(&self) -> DistinguishedName {
        self.try_build().unwrap_or_else(|_| DistinguishedName::new(""))
    }

    /// Builds the escaped [`DistinguishedName`], returning [`LdapError::InvalidDn`] when an
    /// attribute type is not a valid RFC 4514 `descr` or numeric OID.
    ///
    /// ```
    /// use laravel_rust_ldap_core::DistinguishedNameBuilder;
    ///
    /// let dn = DistinguishedNameBuilder::new(Some("dc=example,dc=com"))
    ///     .prepend("cn", "Doe, Jane")
    ///     .try_build()?;
    /// assert_eq!(dn.as_str(), r"cn=Doe\2c Jane,dc=example,dc=com");
    /// assert!(DistinguishedNameBuilder::new(None).prepend("c n", "x").try_build().is_err());
    /// # Ok::<(), laravel_rust_ldap_core::LdapError>(())
    /// ```
    pub fn try_build(&self) -> Result<DistinguishedName> {
        if let Some(bad) = self.rdns.iter().find(|rdn| !is_valid_attr_type(&rdn.attribute)) {
            return Err(LdapError::InvalidDn(format!(
                "invalid RDN attribute type `{}`",
                escape_dn_value(&bad.attribute)
            )));
        }
        // The built string escapes every value, so a multi-valued RDN from the seed becomes a
        // single value holding `+` (as in PHP); rebuild the RDNs to match that string.
        let literal = |rdn: &Rdn| Rdn::new(rdn.attribute.clone(), rdn.value.clone());
        let ordered: Vec<Rdn> = if self.reverse {
            self.rdns.iter().rev().map(literal).collect()
        } else {
            self.rdns.iter().map(literal).collect()
        };
        let raw = ordered
            .iter()
            .map(Rdn::to_escaped_string)
            .collect::<Vec<_>>()
            .join(",");
        Ok(DistinguishedName { raw, rdns: ordered })
    }
}

/// Parses an RFC 4514 Distinguished Name into its constituent [`Rdn`] list.
fn parse_rdns(input: &str) -> Result<Vec<Rdn>> {
    // Only leading space is trimmed here: trailing unescaped space belongs to the last value and
    // is dropped by `unescape_dn_value`, which keeps an escaped one (`cn=a\ `).
    let trimmed = input.trim_start_matches(DN_SPACE);
    if trimmed.trim_end_matches(DN_SPACE).is_empty() {
        return Ok(Vec::new());
    }

    let raw_segments = split_unescaped_commas(trimmed)?;
    let mut rdns = Vec::with_capacity(raw_segments.len());

    for seg in raw_segments {
        let seg = seg.trim_start_matches(DN_SPACE);
        if seg.trim_end_matches(DN_SPACE).is_empty() {
            return Err(LdapError::InvalidDn("empty RDN component in DN".to_owned()));
        }
        let (attr, raw_val) = split_rdn_attr_value(seg)?;
        let attr = attr.trim_matches(DN_SPACE);
        if attr.is_empty() || !is_valid_attr_type(attr) {
            return Err(LdapError::InvalidDn(format!(
                "invalid RDN attribute type `{attr}`"
            )));
        }
        let value = unescape_dn_value(raw_val)?;
        let avas = parse_avas(attr, raw_val)?;
        rdns.push(Rdn {
            attribute: attr.to_owned(),
            value,
            avas,
        });
    }

    Ok(rdns)
}

/// Splits an RDN value on unescaped `+` (outside quotes) into attribute value assertion keys,
/// sorted. The first AVA belongs to `attr`; each further one must be `type=value`, and one that
/// is not gets an empty type, so it can never equal a valid AVA or a literal value.
fn parse_avas(attr: &str, raw_val: &str) -> Result<Vec<AvaKey>> {
    let pieces = split_unescaped(raw_val, b'+')?;
    let mut avas = Vec::with_capacity(pieces.len());
    let mut pieces = pieces.into_iter();
    let first = pieces.next().unwrap_or_default();
    avas.push(ava_key(attr, &unescape_dn_value_bytes(first)?));
    for piece in pieces {
        let piece = piece.trim_start_matches(DN_SPACE);
        let key = match split_rdn_attr_value(piece) {
            Ok((ava_attr, ava_val)) if is_valid_attr_type(ava_attr.trim_matches(DN_SPACE)) => ava_key(
                ava_attr.trim_matches(DN_SPACE),
                &unescape_dn_value_bytes(ava_val)?,
            ),
            _ => (
                String::new(),
                unescape_dn_value_bytes(piece)?.to_ascii_lowercase(),
            ),
        };
        avas.push(key);
    }
    avas.sort();
    Ok(avas)
}

fn is_valid_attr_type(attr: &str) -> bool {
    let bytes = attr.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    // RFC 4514 descr = keychar *(keychar) or numericoid
    if bytes[0].is_ascii_alphabetic() {
        bytes.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-')
    } else if bytes[0].is_ascii_digit() {
        // numericoid = number 1*( DOT number )
        attr.split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    } else {
        false
    }
}

fn split_unescaped_commas(input: &str) -> Result<Vec<&str>> {
    split_unescaped(input, b',')
}

fn first_unescaped_comma(input: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut in_quotes = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => {
                in_quotes = !in_quotes;
                i += 1;
            }
            b',' if !in_quotes => return Some(i),
            _ => i += 1,
        }
    }
    None
}

/// Splits `input` on `separator` where it is neither escaped nor inside a quoted value.
fn split_unescaped(input: &str, separator: u8) -> Result<Vec<&str>> {
    let mut parts = Vec::new();
    let bytes = input.as_bytes();
    let mut start = 0;
    let mut i = 0;
    let mut in_quotes = false;

    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if i + 1 >= bytes.len() {
                    return Err(LdapError::InvalidDn("dangling backslash escape in DN".to_owned()));
                }
                i += 2;
            }
            b'"' => {
                in_quotes = !in_quotes;
                i += 1;
            }
            b if b == separator && !in_quotes => {
                parts.push(&input[start..i]);
                start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }

    if in_quotes {
        return Err(LdapError::InvalidDn("unterminated quote in DN".to_owned()));
    }

    parts.push(&input[start..]);
    Ok(parts)
}

fn split_rdn_attr_value(segment: &str) -> Result<(&str, &str)> {
    let bytes = segment.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'=' {
            return Ok((&segment[..i], &segment[i + 1..]));
        }
        i += 1;
    }
    Err(LdapError::InvalidDn(format!("RDN `{segment}` is missing `=`")))
}

/// Unescapes an RFC 4514 RDN attribute value (handling `\XX`, `\<special>`, and unescaped
/// leading/trailing whitespace trimming).
fn unescape_dn_value(raw: &str) -> Result<String> {
    Ok(String::from_utf8_lossy(&unescape_dn_value_bytes(raw)?).into_owned())
}

/// [`unescape_dn_value`] without the lossy UTF-8 conversion.
fn unescape_dn_value_bytes(raw: &str) -> Result<Vec<u8>> {
    // Trim leading unescaped spaces.
    let bytes = raw.as_bytes();
    let mut start = 0;
    while start < bytes.len() && is_dn_space(bytes[start]) {
        start += 1;
    }

    // Parse remaining bytes, tracking whether the last emitted character was an escaped space
    // so we only trim trailing *unescaped* spaces.
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() - start);
    let mut last_non_trim_len = 0usize;
    let mut i = start;

    // Optional legacy RFC 2253 quoted value ("...")
    if i < bytes.len() && bytes[i] == b'"' {
        let trimmed_end = raw[i..].trim_end_matches(DN_SPACE);
        if trimmed_end.len() >= 2 && trimmed_end.ends_with('"') {
            let inner = &trimmed_end.as_bytes()[1..trimmed_end.len() - 1];
            let mut j = 0;
            while j < inner.len() {
                if inner[j] == b'\\' && j + 1 < inner.len() {
                    if j + 2 < inner.len()
                        && let (Some(hi), Some(lo)) = (hex_nibble(inner[j + 1]), hex_nibble(inner[j + 2]))
                    {
                        out.push((hi << 4) | lo);
                        j += 3;
                        continue;
                    }
                    out.push(inner[j + 1]);
                    j += 2;
                } else {
                    out.push(inner[j]);
                    j += 1;
                }
            }
            return Ok(out);
        }
    }

    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() {
                return Err(LdapError::InvalidDn("dangling backslash in RDN value".to_owned()));
            }
            if i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
            {
                out.push((hi << 4) | lo);
                last_non_trim_len = out.len();
                i += 3;
                continue;
            }
            out.push(bytes[i + 1]);
            last_non_trim_len = out.len();
            i += 2;
            continue;
        }
        out.push(bytes[i]);
        if !is_dn_space(bytes[i]) {
            last_non_trim_len = out.len();
        }
        i += 1;
    }

    out.truncate(last_non_trim_len);
    Ok(out)
}
