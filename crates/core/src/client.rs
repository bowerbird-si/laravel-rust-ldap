//! High-level async LDAP client with RFC 4513 empty-password guard, single-match user
//! authentication, and group resolution.
//!
//! Mirrors `LdapRecord\Connection`, `LdapRecord\Auth\Guard`, and BookStack's
//! `BookStack\Access\LdapService`.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use crate::config::LdapConnectionConfig;
use crate::dn::DistinguishedName;
use crate::entry::LdapEntry;
use crate::error::{LdapError, Result};
use crate::escape::{render_user_filter, validate_filter_syntax};
use crate::filter::{QueryBuilder, SearchScope};
use crate::transport::{Ldap3Transport, LdapTransport, SearchRequest};

/// Strategy used by [`LdapClient::user_groups`] to resolve a user's LDAP groups.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GroupLookupStrategy {
    /// Reads group DNs directly from a user entry attribute (such as `memberOf`), optionally
    /// recursively inspecting parent groups up to `max_depth`.
    MemberOf {
        /// User/group attribute storing group DNs (default `"memberOf"`).
        attribute: String,
        /// Whether to traverse parent groups recursively (matching BookStack `getGroupsRecursive`).
        recursive: bool,
        /// Maximum recursion depth when `recursive` is `true` (default `8`).
        max_depth: usize,
    },
    /// Searches the directory for group entries referencing the user (e.g. `(member=<user_dn>)`
    /// or `(memberUid=<uid>)`).
    ReverseSearch {
        /// Group membership attribute on group entries (e.g. `"member"` or `"uniqueMember"`).
        member_attribute: String,
        /// Optional `objectClass` filter on group entries (e.g. `Some("groupOfNames")`).
        group_object_class: Option<String>,
        /// Optional attribute on the user entry whose value is matched instead of the user's DN
        /// (for example `Some("uid")` when `member_attribute` is `"memberUid"`).
        user_match_attribute: Option<String>,
        /// Attribute on matched group entries to extract as the group name (default `"cn"`,
        /// falling back to the group DN's first RDN value).
        name_attribute: String,
        /// Optional base DN override for the group search (defaults to connection `base_dn`).
        base_dn: Option<String>,
    },
}

impl Default for GroupLookupStrategy {
    fn default() -> Self {
        Self::MemberOf {
            attribute: "memberOf".to_owned(),
            recursive: true,
            max_depth: 8,
        }
    }
}

/// Options controlling [`LdapClient::user_groups`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupQueryOptions {
    /// Lookup strategy (`MemberOf` or `ReverseSearch`).
    pub strategy: GroupLookupStrategy,
    /// Maximum number of group entries to visit during recursive traversal (default `256`).
    pub max_groups: usize,
}

impl GroupQueryOptions {
    /// Creates `memberOf` lookup options (recursive up to depth 8, max 256 groups), matching
    /// BookStack's default LDAP group sync behavior.
    #[must_use]
    pub fn member_of(attribute: impl Into<String>, recursive: bool) -> Self {
        Self {
            strategy: GroupLookupStrategy::MemberOf {
                attribute: attribute.into(),
                recursive,
                max_depth: 8,
            },
            max_groups: 256,
        }
    }

    /// Creates reverse group-entry search options (e.g. `(&(objectClass=groupOfNames)(member=<dn>))`).
    #[must_use]
    pub fn reverse_search(member_attribute: impl Into<String>, group_object_class: Option<String>) -> Self {
        Self {
            strategy: GroupLookupStrategy::ReverseSearch {
                member_attribute: member_attribute.into(),
                group_object_class,
                user_match_attribute: None,
                name_attribute: "cn".to_owned(),
                base_dn: None,
            },
            max_groups: 256,
        }
    }
}

/// Resolved group memberships returned by [`LdapClient::user_groups`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedGroups {
    /// Unique group Distinguished Names discovered.
    pub dns: Vec<String>,
    /// Unique human-readable group names (first RDN value / `cn`) in discovery order.
    pub names: Vec<String>,
}

/// High-level async LDAP client combining configuration, transport, safe query building,
/// RFC 4513 empty-password bind protection, and group resolution.
///
/// Mirrors `LdapRecord\Connection` + `LdapRecord\Auth\Guard` + BookStack `LdapService`.
#[derive(Clone)]
pub struct LdapClient {
    config: LdapConnectionConfig,
    transport: Arc<dyn LdapTransport>,
}

impl fmt::Debug for LdapClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapClient")
            .field("config", &self.config)
            .finish()
    }
}

impl LdapClient {
    /// Creates a live [`LdapClient`] backed by the pure-Rust [`Ldap3Transport`].
    pub fn new(config: LdapConnectionConfig) -> Result<Self> {
        let transport = Ldap3Transport::new(config.clone())?;
        Ok(Self {
            config,
            transport: Arc::new(transport),
        })
    }

    /// Creates an [`LdapClient`] with a custom [`LdapTransport`] (for example [`crate::MockTransport`]).
    pub fn with_transport(config: LdapConnectionConfig, transport: Arc<dyn LdapTransport>) -> Result<Self> {
        config.validate()?;
        Ok(Self { config, transport })
    }

    /// Returns the client's connection configuration.
    #[must_use]
    pub fn config(&self) -> &LdapConnectionConfig {
        &self.config
    }

    /// Binds using the configured service account (`bind_dn` and `bind_password`), or performs
    /// an explicit anonymous bind when both `bind_dn` and `bind_password` are unset.
    ///
    /// If `bind_dn` is set with an empty or missing password, fails closed with
    /// [`LdapError::PasswordRequired`].
    ///
    /// PHP equivalent: `Guard::bindAsConfiguredUser` / `BookStack\Access\LdapService::bindSystemUser`.
    pub async fn bind_service(&self) -> Result<()> {
        match (&self.config.bind_dn, &self.config.bind_password) {
            (Some(dn), Some(pwd)) => {
                validate_non_empty_bind_inputs(dn, pwd.as_str())?;
                self.transport.bind(dn, pwd.as_str()).await
            }
            (Some(_), None) => Err(LdapError::PasswordRequired),
            (None, Some(_)) => Err(LdapError::UsernameRequired),
            (None, None) => self.bind_anonymous().await,
        }
    }

    /// Performs an explicit anonymous bind (`dn = ""`, `password = ""`).
    ///
    /// Use this only for unauthenticated directory searches; never use it to verify user
    /// credentials.
    pub async fn bind_anonymous(&self) -> Result<()> {
        self.transport.bind_anonymous().await
    }

    /// Authenticates a user by binding directly with `user_dn` and `password`.
    ///
    /// **RFC 4513 section 5.1.2 empty-password guard:** unconditionally rejects empty or
    /// whitespace-only DNs, empty passwords, and inputs containing NUL bytes *before* contacting
    /// the transport, preventing LDAP servers from accepting an unauthenticated bind as valid.
    ///
    /// PHP equivalent: `Guard::attempt`.
    pub async fn bind_user(&self, user_dn: &str, password: &str) -> Result<()> {
        validate_non_empty_bind_inputs(user_dn, password)?;
        self.transport.bind(user_dn, password).await
    }

    /// Executes a [`QueryBuilder`] search against the directory.
    ///
    /// PHP equivalent: `Builder::get`.
    pub async fn search(&self, query: &QueryBuilder) -> Result<Vec<LdapEntry>> {
        let base_dn = query.get_base_dn().unwrap_or(&self.config.base_dn).to_owned();
        let filter = query.try_compile()?;
        let attributes = if query.get_selects().is_empty() {
            vec!["*".to_owned()]
        } else {
            query.get_selects().to_vec()
        };

        let request = SearchRequest {
            base_dn,
            scope: query.get_scope(),
            filter,
            attributes,
            size_limit: query.get_limit(),
        };
        self.search_raw(&request).await
    }

    /// Executes a pre-built [`SearchRequest`] after validating filter syntax.
    pub async fn search_raw(&self, request: &SearchRequest) -> Result<Vec<LdapEntry>> {
        validate_filter_syntax(&request.filter)?;
        if request.base_dn.contains('\0') {
            return Err(LdapError::InvalidDn(
                "search base_dn must not contain NUL bytes".to_owned(),
            ));
        }
        self.transport.search(request).await
    }

    /// Reads a single directory entry by its exact Distinguished Name (Base-scope `(objectClass=*)`).
    ///
    /// PHP equivalent: `BookStack\Access\Ldap::read` / `Builder::find`.
    pub async fn read(&self, dn: &str, attributes: &[&str]) -> Result<Option<LdapEntry>> {
        if dn.trim().is_empty() || dn.contains('\0') {
            return Err(LdapError::InvalidDn(
                "read DN must be non-empty and contain no NUL bytes".to_owned(),
            ));
        }
        let attrs = if attributes.is_empty() {
            vec!["*".to_owned()]
        } else {
            attributes.iter().map(|s| (*s).to_owned()).collect()
        };
        let req = SearchRequest {
            base_dn: dn.to_owned(),
            scope: SearchScope::Base,
            filter: "(objectClass=*)".to_owned(),
            attributes: attrs,
            size_limit: Some(1),
        };
        let mut entries = self.search_raw(&req).await?;
        Ok(entries.pop())
    }

    /// Finds a single user entry matching `query`, enforcing single-match semantics.
    ///
    /// - Returns `Ok(None)` when no entries match.
    /// - Returns `Ok(Some(entry))` when exactly one entry matches.
    /// - Returns `Err(LdapError::AmbiguousUser { count })` when more than one entry matches
    ///   (fail closed).
    pub async fn find_user(&self, query: &QueryBuilder) -> Result<Option<LdapEntry>> {
        // Request at most 2 entries so we detect ambiguity without fetching the whole directory.
        let mut bounded = query.clone();
        if bounded.get_limit().is_none() {
            bounded = bounded.limit(2);
        }
        let mut entries = self.search(&bounded).await?;
        match entries.len() {
            0 => Ok(None),
            1 => Ok(entries.pop()),
            count => Err(LdapError::AmbiguousUser { count }),
        }
    }

    /// Finds a single user entry using a `${user}` / `{user}` template filter (matching BookStack's
    /// `LDAP_USER_FILTER`).
    ///
    /// Strips any BookStack `BIN;` attribute prefix before sending attribute names on the wire.
    pub async fn find_user_by_filter(
        &self,
        filter_template: &str,
        username: &str,
        attributes: &[&str],
    ) -> Result<Option<LdapEntry>> {
        if username.is_empty() || username.contains('\0') {
            return Err(LdapError::UsernameRequired);
        }
        let filter = render_user_filter(filter_template, username)?;
        let clean_attrs: Vec<String> = if attributes.is_empty() {
            vec!["*".to_owned()]
        } else {
            attributes
                .iter()
                .map(|a| a.strip_prefix("BIN;").unwrap_or(a).to_owned())
                .collect()
        };

        let request = SearchRequest {
            base_dn: self.config.base_dn.clone(),
            scope: SearchScope::Subtree,
            filter,
            attributes: clean_attrs,
            size_limit: Some(2),
        };

        let mut entries = self.search_raw(&request).await?;
        match entries.len() {
            0 => Ok(None),
            1 => Ok(entries.pop()),
            count => Err(LdapError::AmbiguousUser { count }),
        }
    }

    /// Authenticates a user using a `${user}` / `{user}` filter template:
    ///
    /// 1. Rejects empty or NUL-containing `username` or `password` before any network call
    ///    (RFC 4513 section 5.1.2 guard).
    /// 2. Binds as the configured service account (`bind_service`).
    /// 3. Searches for the user with single-match enforcement (`Err(AmbiguousUser)` on >1 matches).
    /// 4. Binds as the located user's DN with `password`.
    /// 5. Re-binds as the service account (`stayBound = false` semantics) so subsequent directory
    ///    operations do not run under the end user's privileges.
    ///
    /// Returns `Ok(Some(entry))` when authentication succeeds, `Ok(None)` when the user is not
    /// found or credentials are invalid (`BindFailed`), and `Err(...)` on configuration,
    /// ambiguity, empty-credential, or transport errors.
    pub async fn authenticate_user(
        &self,
        filter_template: &str,
        username: &str,
        password: &str,
        attributes: &[&str],
    ) -> Result<Option<LdapEntry>> {
        validate_non_empty_bind_inputs(username, password)?;

        self.bind_service().await?;
        let Some(entry) = self
            .find_user_by_filter(filter_template, username, attributes)
            .await?
        else {
            return Ok(None);
        };

        self.authenticate_entry(entry, password).await
    }

    /// Authenticates a user located by a [`QueryBuilder`] instead of a template filter.
    pub async fn authenticate_query(
        &self,
        query: &QueryBuilder,
        password: &str,
    ) -> Result<Option<LdapEntry>> {
        if password.is_empty() || password.contains('\0') {
            return Err(LdapError::PasswordRequired);
        }

        self.bind_service().await?;
        let Some(entry) = self.find_user(query).await? else {
            return Ok(None);
        };

        self.authenticate_entry(entry, password).await
    }

    async fn authenticate_entry(&self, entry: LdapEntry, password: &str) -> Result<Option<LdapEntry>> {
        let user_dn = entry.dn().to_owned();
        let bind_outcome = self.bind_user(&user_dn, password).await;

        // Restore service-account bind state regardless of user bind outcome.
        let _ = self.bind_service().await;

        match bind_outcome {
            Ok(()) => Ok(Some(entry)),
            Err(LdapError::BindFailed { .. }) => Ok(None),
            Err(other) => Err(other),
        }
    }

    /// Resolves the groups a user belongs to using either `memberOf` attribute traversal
    /// (with bounded recursion and cycle detection) or a reverse directory group search.
    ///
    /// Mirrors BookStack's `LdapService::getUserGroups` and `LdapRecord`'s `groups()` relation.
    pub async fn user_groups(&self, user: &LdapEntry, options: &GroupQueryOptions) -> Result<ResolvedGroups> {
        let max_groups = if options.max_groups == 0 {
            256
        } else {
            options.max_groups
        };

        match &options.strategy {
            GroupLookupStrategy::MemberOf {
                attribute,
                recursive,
                max_depth,
            } => {
                let mut seen_normalized = BTreeSet::new();
                let mut discovered_dns = Vec::new();
                let mut queue: VecDeque<(String, usize)> = VecDeque::new();

                for raw_dn in user.get_all(attribute) {
                    let parsed = DistinguishedName::new(raw_dn);
                    if parsed.is_empty() {
                        continue;
                    }
                    let norm = parsed.normalized();
                    if seen_normalized.insert(norm) && discovered_dns.len() < max_groups {
                        discovered_dns.push(raw_dn.to_owned());
                        if *recursive {
                            queue.push_back((raw_dn.to_owned(), 0));
                        }
                    }
                }

                if *recursive {
                    while let Some((group_dn, depth)) = queue.pop_front() {
                        if depth >= *max_depth || discovered_dns.len() >= max_groups {
                            continue;
                        }
                        if let Some(group_entry) = self.read(&group_dn, &[attribute]).await? {
                            for parent_dn in group_entry.get_all(attribute) {
                                let parsed = DistinguishedName::new(parent_dn);
                                if parsed.is_empty() {
                                    continue;
                                }
                                let norm = parsed.normalized();
                                if seen_normalized.insert(norm) && discovered_dns.len() < max_groups {
                                    discovered_dns.push(parent_dn.to_owned());
                                    queue.push_back((parent_dn.to_owned(), depth + 1));
                                }
                            }
                        }
                    }
                }

                let names = extract_group_names(&discovered_dns);
                Ok(ResolvedGroups {
                    dns: discovered_dns,
                    names,
                })
            }

            GroupLookupStrategy::ReverseSearch {
                member_attribute,
                group_object_class,
                user_match_attribute,
                name_attribute,
                base_dn,
            } => {
                let match_value = match user_match_attribute {
                    Some(attr) => match user.get_first(attr) {
                        Some(v) => v.to_owned(),
                        None => return Ok(ResolvedGroups::default()),
                    },
                    None => user.dn().to_owned(),
                };

                let mut query = QueryBuilder::new()
                    .where_equals(member_attribute, &match_value)
                    .select([name_attribute.as_str(), "cn"])
                    .limit(u32::try_from(max_groups).unwrap_or(256));

                if let Some(oc) = group_object_class {
                    query = query.where_equals("objectClass", oc);
                }
                if let Some(base) = base_dn {
                    query = query.base_dn(base.clone());
                }

                let entries = self.search(&query).await?;
                let mut dns = Vec::with_capacity(entries.len());
                let mut names = Vec::with_capacity(entries.len());
                let mut seen_names = BTreeSet::new();

                for entry in entries {
                    dns.push(entry.dn().to_owned());
                    let group_name = entry
                        .get_first(name_attribute)
                        .map(ToOwned::to_owned)
                        .or_else(|| entry.distinguished_name().first_value().map(ToOwned::to_owned));
                    if let Some(name) = group_name
                        && seen_names.insert(name.clone())
                    {
                        names.push(name);
                    }
                }

                Ok(ResolvedGroups { dns, names })
            }
        }
    }

    /// Cleanly closes the underlying LDAP connection.
    pub async fn unbind(&self) -> Result<()> {
        self.transport.unbind().await
    }
}

/// Extracts unique human-readable group names (the first RDN's unescaped value, e.g. `cn`) from
/// a list of group Distinguished Names, skipping invalid DNs while preserving order.
///
/// Mirrors `BookStack\Access\LdapService::extractGroupNamesFromLdapGroupDns`.
///
/// ```
/// use laravel_rust_ldap_core::extract_group_names;
///
/// let names = extract_group_names(&[
///     "cn=Admins,ou=Groups,dc=example,dc=com".to_owned(),
///     r"cn=Engineering\, Core,ou=Groups,dc=example,dc=com".to_owned(),
///     "cn=Admins,ou=Legacy,dc=example,dc=com".to_owned(),
/// ]);
/// assert_eq!(names, vec!["Admins", "Engineering, Core"]);
/// ```
#[must_use]
pub fn extract_group_names(group_dns: &[String]) -> Vec<String> {
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in group_dns {
        let dn = DistinguishedName::new(raw);
        if dn.is_empty() {
            continue;
        }
        if let Some(name) = dn.first_value()
            && seen.insert(name.to_owned())
        {
            names.push(name.to_owned());
        }
    }
    names
}

fn validate_non_empty_bind_inputs(dn_or_user: &str, password: &str) -> Result<()> {
    if dn_or_user.trim().is_empty() || dn_or_user.contains('\0') {
        return Err(LdapError::UsernameRequired);
    }
    if password.is_empty() || password.contains('\0') {
        return Err(LdapError::PasswordRequired);
    }
    Ok(())
}
