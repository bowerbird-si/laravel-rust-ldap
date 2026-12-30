//! Laravel LDAP authentication helper (`LdapAuthenticator` and `LdapAuthResult`).
//!
//! Mirrors `LdapRecord\Laravel\LdapUserAuthenticator` and BookStack's
//! `BookStack\Access\LdapService` user login and attribute mapping flow.

use std::fmt;

use laravel_rust_ldap_core::{GroupQueryOptions, LdapClient, LdapEntry, Result};

/// Attribute mapping and group synchronization rules for [`LdapAuthenticator`].
///
/// Supports BookStack conventions including `|`-separated composite display names
/// (e.g. `"givenName|sn"`) and `BIN;`-prefixed binary identifier attributes
/// (e.g. `"BIN;objectGUID"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LdapUserMapping {
    /// Filter template containing `${user}` or `{user}` (default `"(&(uid={user}))"`).
    pub user_filter: String,
    /// Unique identifier attribute name (default `"uid"`). Supports `BIN;` prefix.
    pub id_attribute: String,
    /// Email attribute name (default `"mail"`).
    pub email_attribute: String,
    /// Display name attribute(s), separated by `|` for concatenation (default `"cn"`).
    pub display_name_attribute: String,
    /// Optional binary avatar/thumbnail attribute (e.g. `Some("thumbnailPhoto".into())`).
    pub thumbnail_attribute: Option<String>,
    /// Group membership attribute name (default `"memberOf"`).
    pub group_attribute: String,
    /// Whether to resolve groups during [`LdapAuthenticator::attempt`].
    pub sync_groups: bool,
    /// Options passed to [`LdapClient::user_groups`] when `sync_groups` is `true`.
    pub group_options: GroupQueryOptions,
}

impl Default for LdapUserMapping {
    fn default() -> Self {
        Self {
            user_filter: "(&(uid={user}))".to_owned(),
            id_attribute: "uid".to_owned(),
            email_attribute: "mail".to_owned(),
            display_name_attribute: "cn".to_owned(),
            thumbnail_attribute: None,
            group_attribute: "memberOf".to_owned(),
            sync_groups: false,
            group_options: GroupQueryOptions::member_of("memberOf", true),
        }
    }
}

/// Authenticated LDAP user profile returned by [`LdapAuthenticator::attempt`].
///
/// `Debug` shows metadata only (which fields are set and how many groups), never the user's DN,
/// identifier, name, email, groups or photo.
#[derive(Clone, PartialEq, Eq)]
pub struct LdapAuthResult {
    /// Raw directory entry returned by the LDAP server.
    pub entry: LdapEntry,
    /// User's Distinguished Name.
    pub dn: String,
    /// Mapped unique identifier (falls back to `dn` if `id_attribute` is absent).
    pub uid: String,
    /// Mapped display name (falls back to `cn`, then the DN's first RDN value, then `dn`).
    pub display_name: String,
    /// Mapped email address, if present on the directory entry.
    pub email: Option<String>,
    /// Resolved group names (CNs / first RDN values) when `sync_groups` is enabled.
    pub groups: Vec<String>,
    /// Resolved group Distinguished Names when `sync_groups` is enabled.
    pub group_dns: Vec<String>,
    /// True when synchronized group membership is incomplete.
    pub groups_truncated: bool,
    /// Raw avatar / thumbnail bytes when `thumbnail_attribute` is configured and present.
    pub thumbnail: Option<Vec<u8>>,
}

impl fmt::Debug for LdapAuthResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapAuthResult")
            .field("entry", &self.entry)
            .field("dn", &"[REDACTED]")
            .field("uid", &"[REDACTED]")
            .field("display_name", &"[REDACTED]")
            .field("email", &self.email.as_ref().map(|_| "[REDACTED]"))
            .field("groups", &self.groups.len())
            .field("group_dns", &self.group_dns.len())
            .field("thumbnail", &self.thumbnail.as_ref().map(Vec::len))
            .finish()
    }
}

/// High-level authenticator combining [`LdapClient`] with [`LdapUserMapping`] for Laravel login
/// controllers and guards.
///
/// PHP equivalent: `LdapRecord\Laravel\LdapUserAuthenticator`.
#[derive(Clone, Debug)]
pub struct LdapAuthenticator {
    client: LdapClient,
    mapping: LdapUserMapping,
}

impl LdapAuthenticator {
    /// Creates an authenticator using `client` and `mapping`.
    #[must_use]
    pub fn new(client: LdapClient, mapping: LdapUserMapping) -> Self {
        Self { client, mapping }
    }

    /// Returns a reference to the underlying [`LdapClient`].
    #[must_use]
    pub fn client(&self) -> &LdapClient {
        &self.client
    }

    /// Returns the active [`LdapUserMapping`].
    #[must_use]
    pub fn mapping(&self) -> &LdapUserMapping {
        &self.mapping
    }

    /// Authenticates `username` with `password` against LDAP, enforcing the RFC 4513 empty-password
    /// guard and single-match lookup, then maps attributes and (optionally) groups into an
    /// [`LdapAuthResult`].
    ///
    /// Returns:
    /// - `Ok(Some(result))` on successful authentication;
    /// - `Ok(None)` when the user does not exist or credentials are invalid;
    /// - `Err(...)` on empty/NUL credentials, ambiguous multi-match user filters, or transport errors.
    ///
    /// PHP equivalent: `LdapUserAuthenticator::attempt`.
    pub async fn attempt(&self, username: &str, password: &str) -> Result<Option<LdapAuthResult>> {
        let attrs = self.requested_attributes();
        let attr_refs: Vec<&str> = attrs.iter().map(String::as_str).collect();

        let Some(entry) = self
            .client
            .authenticate_user(&self.mapping.user_filter, username, password, &attr_refs)
            .await?
        else {
            return Ok(None);
        };

        self.build_result(entry).await.map(Some)
    }

    /// Looks up a user without binding as that user (for directory sync or previewing user
    /// attributes after service bind).
    pub async fn find_user(&self, username: &str) -> Result<Option<LdapAuthResult>> {
        self.client.bind_service().await?;
        let attrs = self.requested_attributes();
        let attr_refs: Vec<&str> = attrs.iter().map(String::as_str).collect();

        let Some(entry) = self
            .client
            .find_user_by_filter(&self.mapping.user_filter, username, &attr_refs)
            .await?
        else {
            return Ok(None);
        };

        self.build_result(entry).await.map(Some)
    }

    fn requested_attributes(&self) -> Vec<String> {
        let mut attrs = vec![
            "cn".to_owned(),
            "dn".to_owned(),
            self.mapping.id_attribute.clone(),
            self.mapping.email_attribute.clone(),
        ];
        for part in self.mapping.display_name_attribute.split('|') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                attrs.push(trimmed.to_owned());
            }
        }
        if let Some(ref thumb) = self.mapping.thumbnail_attribute {
            attrs.push(thumb.clone());
        }
        if self.mapping.sync_groups {
            attrs.push(self.mapping.group_attribute.clone());
        }
        attrs
    }

    async fn build_result(&self, entry: LdapEntry) -> Result<LdapAuthResult> {
        let dn = entry.dn().to_owned();
        let uid = entry
            .get_property(&self.mapping.id_attribute)
            .unwrap_or_else(|| dn.clone());

        let email = entry.get_property(&self.mapping.email_attribute);

        let display_name = resolve_display_name(&entry, &self.mapping.display_name_attribute);

        let thumbnail = self.mapping.thumbnail_attribute.as_deref().and_then(|attr| {
            let clean = attr.strip_prefix("BIN;").unwrap_or(attr);
            entry.get_binary_first(clean).map(ToOwned::to_owned)
        });

        let (groups, group_dns, groups_truncated) = if self.mapping.sync_groups {
            let resolved = self
                .client
                .user_groups(&entry, &self.mapping.group_options)
                .await?;
            (resolved.names, resolved.dns, resolved.truncated)
        } else {
            (Vec::new(), Vec::new(), false)
        };

        Ok(LdapAuthResult {
            entry,
            dn,
            uid,
            display_name,
            email,
            groups,
            group_dns,
            groups_truncated,
            thumbnail,
        })
    }
}

fn resolve_display_name(entry: &LdapEntry, display_name_attribute: &str) -> String {
    let mut parts = Vec::new();
    for attr in display_name_attribute.split('|') {
        let trimmed = attr.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(val) = entry.get_property(trimmed)
            && !val.trim().is_empty()
        {
            parts.push(val);
        }
    }

    if !parts.is_empty() {
        return parts.join(" ");
    }

    if let Some(cn) = entry.get_first("cn")
        && !cn.trim().is_empty()
    {
        return cn.to_owned();
    }

    entry
        .distinguished_name()
        .first_value()
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| entry.dn().to_owned())
}
