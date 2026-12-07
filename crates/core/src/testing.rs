//! In-memory mock LDAP transport for deterministic offline testing and examples.
//!
//! Mirrors `LdapRecord\Laravel\Testing\DirectoryEmulator` for offline unit and integration tests.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use zeroize::Zeroizing;

use crate::entry::LdapEntry;
use crate::error::{LdapError, Result};
use crate::transport::{BoxFuture, LdapTransport, SearchRequest};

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
}

#[derive(Default)]
struct MockState {
    /// Lowercased DN -> accepted password.
    credentials: BTreeMap<String, Zeroizing<String>>,
    allow_anonymous: bool,
    /// Filter -> entries returned, plus default fallback entries.
    filter_responses: BTreeMap<String, Vec<LdapEntry>>,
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
            let mut guard = self
                .state
                .lock()
                .map_err(|_| LdapError::Transport("mock transport mutex poisoned".to_owned()))?;

            let expected = guard.credentials.get(&dn.to_ascii_lowercase());
            let ok = expected.is_some_and(|exp| exp.as_str() == password);
            guard.recorded_binds.push(RecordedBind {
                dn: Some(dn.to_owned()),
                anonymous: false,
                succeeded: ok,
            });

            if ok {
                Ok(())
            } else {
                Err(LdapError::BindFailed {
                    code: Some(49),
                    message: "Invalid credentials".to_owned(),
                })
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
                    message: "Anonymous bind disabled".to_owned(),
                })
            }
        })
    }

    fn search<'a>(&'a self, request: &'a SearchRequest) -> BoxFuture<'a, Result<Vec<LdapEntry>>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| LdapError::Transport("mock transport mutex poisoned".to_owned()))?;

            guard.recorded_searches.push(RecordedSearch {
                base_dn: request.base_dn.clone(),
                filter: request.filter.clone(),
                attributes: request.attributes.clone(),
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

            if let Some(limit) = request.size_limit
                && limit > 0
            {
                results.truncate(limit as usize);
            }

            Ok(results)
        })
    }

    fn unbind<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| LdapError::Transport("mock transport mutex poisoned".to_owned()))?;
            guard.unbind_count += 1;
            Ok(())
        })
    }
}
