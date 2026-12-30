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
use crate::entry::{AttributeValue, LdapEntry};
use crate::error::{LdapError, Result};
use crate::escape::{render_user_filter, validate_filter_syntax};
use crate::filter::{QueryBuilder, SearchScope};
use crate::transport::{
    Ldap3Transport, LdapTransport, SearchRequest, SearchResponse, SessionState, validate_bind_inputs,
};

use tokio::sync::MutexGuard;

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
    /// True if the directory or a traversal limit left memberships unresolved.
    pub truncated: bool,
}

struct Memberships {
    seen: BTreeSet<String>,
    dns: Vec<String>,
    queue: VecDeque<(String, usize)>,
    max: usize,
    pages_left: usize,
    values_left: usize,
    truncated: bool,
}

impl Memberships {
    fn include(&mut self, values: &[AttributeValue], depth: usize) {
        for value in values {
            if self.values_left == 0 {
                self.truncated = true;
                break;
            }
            self.values_left -= 1;
            let Some((dn, key)) = value
                .as_str()
                .and_then(|dn| group_dn_key(dn).map(|key| (dn, key)))
            else {
                self.truncated = true;
                continue;
            };
            if !self.seen.insert(key) {
                continue;
            }
            if self.dns.len() == self.max {
                self.truncated = true;
                break;
            }
            self.dns.push(dn.to_owned());
            self.queue.push_back((dn.to_owned(), depth));
        }
    }

    async fn collect(
        &mut self,
        client: &LdapClient,
        first: &LdapEntry,
        attribute: &str,
        depth: usize,
    ) -> Result<()> {
        if let Some(values) = first.attributes().get(attribute) {
            self.include(values, depth);
        }
        let prefix = format!("{attribute};range=");
        let mut expected = 0;
        let mut page;
        let mut entry = first;
        loop {
            let mut ranges = entry.attributes().iter().filter(|(k, _)| k.starts_with(&prefix));
            let Some((key, values)) = ranges.next() else {
                self.truncated |= expected != 0;
                break;
            };
            let Some(end) = key.strip_prefix(&format!("{prefix}{expected}-")) else {
                self.truncated = true;
                break;
            };
            if values.is_empty() || ranges.next().is_some() {
                self.truncated = true;
                break;
            }
            self.include(values, depth);
            if end == "*" {
                break;
            }
            expected += values.len();
            if end != (expected - 1).to_string()
                || self.dns.len() == self.max
                || self.pages_left == 0
                || self.values_left == 0
            {
                self.truncated = true;
                break;
            }
            self.pages_left -= 1;
            let request = format!("{prefix}{expected}-*");
            let Some(next) = client.group_read(first.dn(), &request).await? else {
                self.truncated = true;
                break;
            };
            page = next;
            entry = &page;
        }
        Ok(())
    }
}

/// High-level async LDAP client combining configuration, transport, safe query building,
/// RFC 4513 empty-password bind protection, and group resolution.
///
/// Mirrors `LdapRecord\Connection` + `LdapRecord\Auth\Guard` + BookStack `LdapService`.
///
/// # Bind state
///
/// An LDAP connection has one bind identity at a time. Every client on one transport (clones,
/// and clients built with [`Self::with_transport`] on the same `Arc`) shares the transport's
/// session lock ([`crate::TransportSession`]): each method holds it for its whole operation, so
/// the user bind inside [`Self::authenticate_user`] and the service-account rebind that follows
/// it never interleave with another task's search.
///
/// Authentication is cancellation-safe: before the user bind the session is marked as possibly
/// bound to the end user, and the mark is cleared only after the service account is bound again.
/// If the future is dropped in between, the next operation on any client closes the connection
/// first, so nothing runs under the end user's bind.
///
/// [`Self::bind_user`] on its own leaves the connection bound as that user until the next bind;
/// use a separate transport for work that must run as an end user.
#[derive(Clone)]
pub struct LdapClient {
    config: LdapConnectionConfig,
    transport: Arc<dyn LdapTransport>,
}

impl fmt::Debug for LdapClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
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
        let _session = self.session().await?;
        self.bind_service_locked().await
    }

    /// Performs an explicit anonymous bind (`dn = ""`, `password = ""`).
    ///
    /// Use this only for unauthenticated directory searches; never use it to verify user
    /// credentials.
    pub async fn bind_anonymous(&self) -> Result<()> {
        let _session = self.session().await?;
        self.transport.bind_anonymous().await
    }

    /// Authenticates a user by binding directly with `user_dn` and `password`.
    ///
    /// **RFC 4513 section 5.1.2 empty-password guard:** unconditionally rejects empty or
    /// whitespace-only DNs, empty passwords, and inputs containing NUL bytes *before* contacting
    /// the transport, preventing LDAP servers from accepting an unauthenticated bind as valid.
    ///
    /// The connection stays bound as this user afterwards (PHP `stayBound = true`).
    ///
    /// PHP equivalent: `Guard::attempt`.
    pub async fn bind_user(&self, user_dn: &str, password: &str) -> Result<()> {
        validate_bind_inputs(user_dn, password)?;
        let _session = self.session().await?;
        self.transport.bind(user_dn, password).await
    }

    /// Executes a [`QueryBuilder`] search against the directory.
    ///
    /// A query without [`QueryBuilder::limit`] is sent with
    /// [`LdapConnectionConfig::default_size_limit`].
    ///
    /// PHP equivalent: `Builder::get`.
    ///
    /// When the server stops at the size limit (code `4`, `sizeLimitExceeded`), the entries it
    /// returned are kept, like PHP's partial results. Use [`Self::search_response`] to tell.
    pub async fn search(&self, query: &QueryBuilder) -> Result<Vec<LdapEntry>> {
        Ok(self.search_response(query).await?.entries)
    }

    /// Like [`Self::search`], and also says whether the search stopped at the size limit.
    pub async fn search_response(&self, query: &QueryBuilder) -> Result<SearchResponse> {
        let request = self.build_search_request(query)?;
        let _session = self.session().await?;
        self.search_raw_locked(&request).await
    }

    /// Executes a pre-built [`SearchRequest`] after validating filter syntax.
    ///
    /// A request without `size_limit` is sent with [`LdapConnectionConfig::default_size_limit`].
    /// Partial results are kept, as in [`Self::search`].
    pub async fn search_raw(&self, request: &SearchRequest) -> Result<Vec<LdapEntry>> {
        let _session = self.session().await?;
        Ok(self.search_raw_locked(request).await?.entries)
    }

    /// Reads a single directory entry by its exact Distinguished Name (Base-scope `(objectClass=*)`).
    ///
    /// PHP equivalent: `BookStack\Access\Ldap::read` / `Builder::find`.
    pub async fn read(&self, dn: &str, attributes: &[&str]) -> Result<Option<LdapEntry>> {
        let _session = self.session().await?;
        self.read_locked(dn, attributes).await
    }

    /// Finds a single user entry matching `query`, enforcing single-match semantics.
    ///
    /// - Returns `Ok(None)` when no entries match.
    /// - Returns `Ok(Some(entry))` when exactly one entry matches.
    /// - Returns `Err(LdapError::AmbiguousUser { count })` when more than one entry matches
    ///   (fail closed).
    /// - Returns `Err(LdapError::SearchFailed { code: Some(4), .. })` when the search did not
    ///   complete (`sizeLimitExceeded`, for example under a server-side limit of 1): a single
    ///   entry from an incomplete search is not a unique match.
    ///
    /// The search is always sent with a size limit of 2, whatever `query` sets, so a limit of 1
    /// cannot hide a second match.
    pub async fn find_user(&self, query: &QueryBuilder) -> Result<Option<LdapEntry>> {
        let request = self.build_search_request(&query.clone().limit(2))?;
        let _session = self.session().await?;
        let response = self.search_raw_locked(&request).await?;
        single_match(response)
    }

    /// Finds a single user entry using a `${user}` / `{user}` template filter (matching BookStack's
    /// `LDAP_USER_FILTER`).
    ///
    /// Strips any BookStack `BIN;` attribute prefix before sending attribute names on the wire.
    /// Fails closed with [`LdapError::AmbiguousUser`] when more than one entry matches.
    pub async fn find_user_by_filter(
        &self,
        filter_template: &str,
        username: &str,
        attributes: &[&str],
    ) -> Result<Option<LdapEntry>> {
        let request = self.user_filter_request(filter_template, username, attributes)?;
        let _session = self.session().await?;
        let response = self.search_raw_locked(&request).await?;
        single_match(response)
    }

    /// Authenticates a user using a `${user}` / `{user}` filter template:
    ///
    /// 1. Rejects empty or NUL-containing `username` or `password` before any network call
    ///    (RFC 4513 section 5.1.2 guard).
    /// 2. Binds as the configured service account (`bind_service`).
    /// 3. Searches for the user with single-match enforcement (`Err(AmbiguousUser)` on >1 matches,
    ///    `Err(SearchFailed { code: Some(4), .. })` when the search did not complete).
    /// 4. Binds as the located user's DN with `password`.
    /// 5. Re-binds as the service account (`stayBound = false` semantics) so subsequent directory
    ///    operations do not run under the end user's privileges. If that rebind fails, the
    ///    connection is closed (so nothing runs as the end user) and the error is returned.
    ///
    /// The whole flow holds the transport's session lock, and is cancellation-safe (see
    /// [`LdapClient`]).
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
        validate_bind_inputs(username, password)?;
        let request = self.user_filter_request(filter_template, username, attributes)?;

        let mut session = self.session().await?;
        self.bind_service_locked().await?;
        let Some(entry) = single_match(self.search_raw_locked(&request).await?)? else {
            return Ok(None);
        };

        self.authenticate_entry_locked(&mut session, entry, password)
            .await
    }

    /// Authenticates a user located by a [`QueryBuilder`] instead of a template filter.
    ///
    /// Same steps and guarantees as [`Self::authenticate_user`].
    pub async fn authenticate_query(
        &self,
        query: &QueryBuilder,
        password: &str,
    ) -> Result<Option<LdapEntry>> {
        if password.is_empty() || password.contains('\0') {
            return Err(LdapError::PasswordRequired);
        }
        let request = self.build_search_request(&query.clone().limit(2))?;

        let mut session = self.session().await?;
        self.bind_service_locked().await?;
        let Some(entry) = single_match(self.search_raw_locked(&request).await?)? else {
            return Ok(None);
        };

        self.authenticate_entry_locked(&mut session, entry, password)
            .await
    }

    /// Resolves the groups a user belongs to using either `memberOf` attribute traversal
    /// (with bounded recursion and cycle detection) or a reverse directory group search.
    ///
    /// `MemberOf` traversal visits each group DN once (compared after RFC 4514 normalization),
    /// stops at `max_depth` levels and at [`GroupQueryOptions::max_groups`] groups, so it sends at
    /// most `max_groups` initial reads plus `max_groups` range continuations. A group that no longer exists, or that the directory answers with
    /// a referral, is kept in the result but not traversed (BookStack does the same); other
    /// errors are returned. Group DNs containing a NUL byte are skipped.
    ///
    /// Mirrors BookStack's `LdapService::getUserGroups` and `LdapRecord`'s `groups()` relation.
    pub async fn user_groups(&self, user: &LdapEntry, options: &GroupQueryOptions) -> Result<ResolvedGroups> {
        tokio::time::timeout(self.config.timeout, self.resolve_groups(user, options))
            .await
            .map_err(|_| LdapError::Timeout)?
    }

    async fn group_read(&self, dn: &str, attribute: &str) -> Result<Option<LdapEntry>> {
        match self
            .read_response_locked(dn, &[attribute])
            .await
            .and_then(single_match)
        {
            Err(LdapError::SearchFailed {
                code: Some(32 | 10 | 4),
                ..
            }) => Ok(None),
            result => result,
        }
    }

    async fn resolve_groups(&self, user: &LdapEntry, options: &GroupQueryOptions) -> Result<ResolvedGroups> {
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
                let _session = self.session().await?;
                let attribute = attribute.to_ascii_lowercase();
                let mut groups = Memberships {
                    seen: BTreeSet::new(),
                    dns: Vec::new(),
                    queue: VecDeque::new(),
                    max: max_groups,
                    pages_left: max_groups,
                    values_left: max_groups.saturating_mul(16).max(4096),
                    truncated: false,
                };
                groups.collect(self, user, &attribute, 0).await?;
                if *recursive {
                    while let Some((dn, depth)) = groups.queue.pop_front() {
                        if depth >= *max_depth {
                            groups.truncated = true;
                            continue;
                        }
                        if let Some(entry) = self.group_read(&dn, &attribute).await? {
                            groups.collect(self, &entry, &attribute, depth + 1).await?;
                        } else {
                            groups.truncated = true;
                        }
                    }
                }
                Ok(ResolvedGroups {
                    names: extract_group_names(&groups.dns),
                    dns: groups.dns,
                    truncated: groups.truncated,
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
                    .limit(u32::try_from(max_groups).unwrap_or(u32::MAX));

                if let Some(oc) = group_object_class {
                    query = query.where_equals("objectClass", oc);
                }
                if let Some(base) = base_dn {
                    query = query.base_dn(base.clone());
                }

                let response = self.search_response(&query).await?;
                let entries = response.entries;
                let truncated = response.size_limit_exceeded || entries.len() > max_groups;
                let mut dns = Vec::with_capacity(entries.len());
                let mut names = Vec::with_capacity(entries.len());
                let mut seen_names = BTreeSet::new();

                for entry in entries.into_iter().take(max_groups) {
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

                Ok(ResolvedGroups {
                    dns,
                    names,
                    truncated,
                })
            }
        }
    }

    /// Cleanly closes the underlying LDAP connection.
    pub async fn unbind(&self) -> Result<()> {
        let mut session = self.transport.session().lock().await;
        self.transport.unbind().await?;
        session.user_bound = false;
        Ok(())
    }

    /// Takes the transport's session lock. When an earlier authentication was dropped between
    /// its user bind and the service rebind, closes the connection first (the next operation
    /// opens a new, unbound one) so nothing runs under the end user's bind.
    async fn session(&self) -> Result<MutexGuard<'_, SessionState>> {
        let mut session = self.transport.session().lock().await;
        if session.user_bound {
            self.transport.unbind().await?;
            session.user_bound = false;
        }
        Ok(session)
    }

    async fn bind_service_locked(&self) -> Result<()> {
        match (&self.config.bind_dn, &self.config.bind_password) {
            (Some(dn), Some(pwd)) => {
                validate_bind_inputs(dn, pwd.as_str())?;
                self.transport.bind(dn, pwd.as_str()).await
            }
            (Some(_), None) => Err(LdapError::PasswordRequired),
            (None, Some(_)) => Err(LdapError::UsernameRequired),
            (None, None) => self.transport.bind_anonymous().await,
        }
    }

    async fn search_raw_locked(&self, request: &SearchRequest) -> Result<SearchResponse> {
        validate_filter_syntax(&request.filter)?;
        if request.base_dn.contains('\0') {
            return Err(LdapError::InvalidDn(
                "search base_dn must not contain NUL bytes".to_owned(),
            ));
        }
        if request.size_limit.is_none() && self.config.default_size_limit > 0 {
            let mut bounded = request.clone();
            bounded.size_limit = Some(self.config.default_size_limit);
            return self.transport.search(&bounded).await;
        }
        self.transport.search(request).await
    }

    async fn read_locked(&self, dn: &str, attributes: &[&str]) -> Result<Option<LdapEntry>> {
        Ok(self.read_response_locked(dn, attributes).await?.entries.pop())
    }

    async fn read_response_locked(&self, dn: &str, attributes: &[&str]) -> Result<SearchResponse> {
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
        self.search_raw_locked(&req).await
    }

    async fn authenticate_entry_locked(
        &self,
        session: &mut SessionState,
        entry: LdapEntry,
        password: &str,
    ) -> Result<Option<LdapEntry>> {
        let user_dn = entry.dn().to_owned();
        validate_bind_inputs(&user_dn, password)?;

        // From here until the service rebind completes, the connection may be bound as the end
        // user. If this future is dropped at any await below, the mark stays and the next
        // operation closes the connection before using it.
        session.user_bound = true;
        let bind_outcome = self.transport.bind(&user_dn, password).await;

        // Restore the service-account bind whatever the user bind did. If that fails, close the
        // connection so no later operation runs as the end user (or anonymously by accident).
        // Keep `user_bound` set unless disconnect actually succeeds, so the next operation retries
        // cleanup before touching the transport.
        if let Err(rebind_err) = self.bind_service_locked().await {
            if self.transport.unbind().await.is_ok() {
                session.user_bound = false;
            }
            return match bind_outcome {
                Ok(()) | Err(LdapError::BindFailed { .. }) => Err(rebind_err),
                Err(other) => Err(other),
            };
        }
        session.user_bound = false;

        match bind_outcome {
            Ok(()) => Ok(Some(entry)),
            Err(LdapError::BindFailed { .. }) => Ok(None),
            Err(other) => Err(other),
        }
    }

    fn build_search_request(&self, query: &QueryBuilder) -> Result<SearchRequest> {
        let base_dn = query.get_base_dn().unwrap_or(&self.config.base_dn).to_owned();
        let filter = query.try_compile()?;
        let attributes = if query.get_selects().is_empty() {
            vec!["*".to_owned()]
        } else {
            query.get_selects().to_vec()
        };
        Ok(SearchRequest {
            base_dn,
            scope: query.get_scope(),
            filter,
            attributes,
            size_limit: query.get_limit(),
        })
    }

    fn user_filter_request(
        &self,
        filter_template: &str,
        username: &str,
        attributes: &[&str],
    ) -> Result<SearchRequest> {
        if username.trim().is_empty() || username.contains('\0') {
            return Err(LdapError::UsernameRequired);
        }
        let filter = render_user_filter(filter_template, username)?;
        let attributes: Vec<String> = if attributes.is_empty() {
            vec!["*".to_owned()]
        } else {
            attributes
                .iter()
                .map(|a| a.strip_prefix("BIN;").unwrap_or(a).to_owned())
                .collect()
        };
        Ok(SearchRequest {
            base_dn: self.config.base_dn.clone(),
            scope: SearchScope::Subtree,
            filter,
            attributes,
            size_limit: Some(2),
        })
    }
}

/// Single-match rule for user lookups: none, exactly one from a completed search, or an error.
/// An incomplete search (`sizeLimitExceeded`) never yields a unique match, since more entries may
/// exist than the server returned.
fn single_match(response: SearchResponse) -> Result<Option<LdapEntry>> {
    let SearchResponse {
        mut entries,
        size_limit_exceeded,
    } = response;
    match entries.len() {
        count @ 2.. => Err(LdapError::AmbiguousUser { count }),
        _ if size_limit_exceeded => Err(LdapError::SearchFailed {
            code: Some(4),
            message: "sizeLimitExceeded: the user lookup did not complete",
        }),
        0 => Ok(None),
        _ => Ok(entries.pop()),
    }
}

/// Normalized comparison key for a group DN, or `None` when the DN is empty, unparsable or holds
/// a raw NUL byte.
fn group_dn_key(raw_dn: &str) -> Option<String> {
    if raw_dn.contains('\0') {
        return None;
    }
    let parsed = DistinguishedName::new(raw_dn);
    if parsed.is_empty() {
        None
    } else {
        Some(parsed.normalized())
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
