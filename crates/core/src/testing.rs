//! In-memory mock LDAP transport for deterministic offline testing and examples.
//!
//! Mirrors `LdapRecord\Laravel\Testing\DirectoryEmulator` for offline unit and integration tests.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use zeroize::Zeroizing;

use crate::entry::LdapEntry;
use crate::error::{LdapError, Result};
use crate::transport::{BoxFuture, LdapTransport, SearchRequest, SearchResponse, TransportSession};

/// Recorded bind operation observed by [`MockTransport`].
///
/// Passwords are never stored in [`RecordedBind`] so test assertions and debug output cannot
/// leak secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedBind {
    /// Bound Distinguished Name (`None` for an anonymous bind).
    pub dn: Option<String>,
    /// Whether the bind was anonymous.
    pub anonymous: bool,
    /// Whether the bind succeeded.
    pub succeeded: bool,
}

/// Recorded search operation observed by [`MockTransport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedSearch {
    /// Base DN passed to the transport.
    pub base_dn: String,
    /// Compiled RFC 4515 filter string.
    pub filter: String,
    /// Requested attributes.
    pub attributes: Vec<String>,
    /// DN the connection was bound as when the search ran (`None` when unbound or anonymous).
    pub bound_as: Option<String>,
}

/// A bind that never answers, set with [`MockTransport::with_stalled_bind`].
#[derive(Clone, Debug)]
struct StalledBind {
    /// Lowercased DN.
    dn: String,
    /// 1-based count of binds to `dn` at which the bind stalls.
    occurrence: usize,
    /// Whether the server applied the bind before the response was lost.
    applied: bool,
}

#[derive(Default)]
struct MockState {
    /// Lowercased DN -> accepted password.
    credentials: BTreeMap<String, Zeroizing<String>>,
    allow_anonymous: bool,
    /// Filter -> entries returned, plus default fallback entries.
    filter_responses: BTreeMap<String, Vec<LdapEntry>>,
    /// Filters whose response ends with `sizeLimitExceeded`.
    partial_filters: std::collections::BTreeSet<String>,
    /// DN the simulated connection is bound as.
    bound_as: Option<String>,
    stalled_binds: Vec<StalledBind>,
    /// Lowercased DN -> binds attempted.
    bind_attempts: BTreeMap<String, usize>,
    /// Base DN (lowercased) -> entry returned for Base-scope `(objectClass=*)` reads.
    entries_by_dn: BTreeMap<String, LdapEntry>,
    default_search_results: Vec<LdapEntry>,
    recorded_binds: Vec<RecordedBind>,
    recorded_searches: Vec<RecordedSearch>,
    unbind_count: usize,
}

/// Offline in-memory [`LdapTransport`] for testing and examples.
///
/// ```
/// use laravel_rust_ldap_core::{
///     LdapClient, LdapConnectionConfig, LdapEntry, MockTransport,
/// };
///
/// # tokio_test_example();
/// # fn tokio_test_example() {
/// let mock = MockTransport::new()
///     .with_credential("cn=svc,dc=example,dc=com", "svc-pass")
///     .with_credential("cn=alice,ou=Users,dc=example,dc=com", "user-pass")
///     .with_search_result(
///         "(&(uid=alice))",
///         vec![LdapEntry::new("cn=alice,ou=Users,dc=example,dc=com").with_attr("uid", ["alice"])],
///     );
/// assert!(mock.recorded_binds().is_empty());
/// # }
/// ```
pub struct MockTransport {
    state: Mutex<MockState>,
    session: TransportSession,
}

impl fmt::Debug for MockTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockTransport")
            .field("credentials", &"[REDACTED]")
            .finish()
    }
}

impl Default for MockTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl MockTransport {
    /// Creates an empty mock transport (anonymous binds disallowed by default unless enabled).
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(MockState::default()),
            session: TransportSession::new(),
        }
    }

    /// Registers a valid `(dn, password)` credential pair for simple binds.
    #[must_use]
    pub fn with_credential(self, dn: impl AsRef<str>, password: impl Into<String>) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard
                .credentials
                .insert(dn.as_ref().to_ascii_lowercase(), Zeroizing::new(password.into()));
        }
        self
    }

    /// Enables or disables anonymous binds on this mock transport.
    #[must_use]
    pub fn with_allow_anonymous(self, allow: bool) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.allow_anonymous = allow;
        }
        self
    }

    /// Registers an exact filter -> entries response for searches.
    #[must_use]
    pub fn with_search_result(self, filter: impl Into<String>, entries: Vec<LdapEntry>) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            for entry in &entries {
                guard
                    .entries_by_dn
                    .insert(entry.dn().to_ascii_lowercase(), entry.clone());
            }
            guard.filter_responses.insert(filter.into(), entries);
        }
        self
    }

    /// Registers a filter whose search returns `entries` and then result code `4`
    /// (`sizeLimitExceeded`), as a server with an administrative size limit does.
    #[must_use]
    pub fn with_partial_search_result(self, filter: impl Into<String>, entries: Vec<LdapEntry>) -> Self {
        let filter = filter.into();
        let this = self.with_search_result(filter.clone(), entries);
        if let Ok(mut guard) = this.state.lock() {
            guard.partial_filters.insert(filter);
        }
        this
    }

    /// Makes the `occurrence`-th bind (1-based) to `dn` never answer, to test cancellation.
    ///
    /// With `applied`, the server is taken to have processed the bind (the connection is now
    /// bound as `dn`) before the response was lost; without it, the bind identity is unchanged.
    #[must_use]
    pub fn with_stalled_bind(self, dn: impl AsRef<str>, occurrence: usize, applied: bool) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.stalled_binds.push(StalledBind {
                dn: dn.as_ref().to_ascii_lowercase(),
                occurrence,
                applied,
            });
        }
        self
    }

    /// Returns the DN the simulated connection is bound as (`None` when unbound or anonymous).
    #[must_use]
    pub fn bound_as(&self) -> Option<String> {
        self.state.lock().ok().and_then(|g| g.bound_as.clone())
    }

    /// Registers an entry retrievable by Base-scope DN reads (e.g. recursive group lookups).
    #[must_use]
    pub fn with_entry(self, entry: LdapEntry) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.entries_by_dn.insert(entry.dn().to_ascii_lowercase(), entry);
        }
        self
    }

    /// Sets fallback entries returned when no specific filter mapping matches.
    #[must_use]
    pub fn with_default_search_results(self, entries: Vec<LdapEntry>) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            for entry in &entries {
                guard
                    .entries_by_dn
                    .insert(entry.dn().to_ascii_lowercase(), entry.clone());
            }
            guard.default_search_results = entries;
        }
        self
    }

    /// Returns all recorded bind operations (without passwords).
    #[must_use]
    pub fn recorded_binds(&self) -> Vec<RecordedBind> {
        self.state
            .lock()
            .map(|g| g.recorded_binds.clone())
            .unwrap_or_default()
    }

    /// Returns all recorded search operations.
    #[must_use]
    pub fn recorded_searches(&self) -> Vec<RecordedSearch> {
        self.state
            .lock()
            .map(|g| g.recorded_searches.clone())
            .unwrap_or_default()
    }

    /// Returns the number of `unbind` calls observed.
    #[must_use]
    pub fn unbind_count(&self) -> usize {
        self.state.lock().map(|g| g.unbind_count).unwrap_or(0)
    }
}

impl LdapTransport for MockTransport {
    fn bind<'a>(&'a self, dn: &'a str, password: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let stalled = {
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|_| LdapError::Transport("mock transport mutex poisoned".to_owned()))?;

                let key = dn.to_ascii_lowercase();
                let attempt = {
                    let count = guard.bind_attempts.entry(key.clone()).or_insert(0);
                    *count += 1;
                    *count
                };
                let ok = guard
                    .credentials
                    .get(&key)
                    .is_some_and(|exp| exp.as_str() == password);
                let stall = guard
                    .stalled_binds
                    .iter()
                    .find(|s| s.dn == key && s.occurrence == attempt)
                    .map(|s| s.applied);
                if stall != Some(false) {
                    // A failed simple bind leaves the connection anonymous (RFC 4511 4.2.2).
                    guard.bound_as = ok.then(|| dn.to_owned());
                }
                guard.recorded_binds.push(RecordedBind {
                    dn: Some(dn.to_owned()),
                    anonymous: false,
                    succeeded: ok,
                });
                if stall.is_none() { Some(ok) } else { None }
            };

            match stalled {
                None => std::future::pending().await,
                Some(true) => Ok(()),
                Some(false) => Err(LdapError::BindFailed {
                    code: Some(49),
                    message: "invalidCredentials",
                }),
            }
        })
    }

    fn bind_anonymous<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| LdapError::Transport("mock transport mutex poisoned".to_owned()))?;
            let ok = guard.allow_anonymous;
            guard.bound_as = None;
            guard.recorded_binds.push(RecordedBind {
                dn: None,
                anonymous: true,
                succeeded: ok,
            });
            if ok {
                Ok(())
            } else {
                Err(LdapError::BindFailed {
                    code: Some(48),
                    message: "inappropriateAuthentication",
                })
            }
        })
    }

    fn search<'a>(&'a self, request: &'a SearchRequest) -> BoxFuture<'a, Result<SearchResponse>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| LdapError::Transport("mock transport mutex poisoned".to_owned()))?;

            let bound_as = guard.bound_as.clone();
            guard.recorded_searches.push(RecordedSearch {
                base_dn: request.base_dn.clone(),
                filter: request.filter.clone(),
                attributes: request.attributes.clone(),
                bound_as,
            });

            let mut results = if let Some(exact) = guard.filter_responses.get(&request.filter) {
                exact.clone()
            } else if request.scope == crate::filter::SearchScope::Base {
                guard
                    .entries_by_dn
                    .get(&request.base_dn.to_ascii_lowercase())
                    .cloned()
                    .into_iter()
                    .collect()
            } else {
                guard.default_search_results.clone()
            };

            let mut size_limit_exceeded = guard.partial_filters.contains(&request.filter);
            if let Some(limit) = request.size_limit
                && limit > 0
                && results.len() > limit as usize
            {
                results.truncate(limit as usize);
                size_limit_exceeded = true;
            }

            Ok(SearchResponse {
                entries: results,
                size_limit_exceeded,
            })
        })
    }

    fn unbind<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| LdapError::Transport("mock transport mutex poisoned".to_owned()))?;
            guard.unbind_count += 1;
            guard.bound_as = None;
            Ok(())
        })
    }

    fn session(&self) -> &TransportSession {
        &self.session
    }
}
