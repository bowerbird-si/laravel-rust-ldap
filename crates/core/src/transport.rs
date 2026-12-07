//! Async LDAP transport abstraction and pure-Rust `ldap3` + `rustls` implementation.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry, SearchOptions, SearchResult};
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use tokio::sync::Mutex;

use crate::config::LdapConnectionConfig;
use crate::entry::{AttributeValue, LdapEntry};
use crate::error::{LdapError, Result};
use crate::filter::SearchScope;

/// Object-safe boxed future alias used by [`LdapTransport`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Parameters for a single LDAP directory search request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchRequest {
    /// Base Distinguished Name for the search.
    pub base_dn: String,
    /// Search scope (`Base`, `OneLevel`, or `Subtree`).
    pub scope: SearchScope,
    /// Compiled RFC 4515 filter string.
    pub filter: String,
    /// Attributes to retrieve (`["*"]` when empty).
    pub attributes: Vec<String>,
    /// Optional entry count limit (`sizelimit`).
    pub size_limit: Option<u32>,
}

/// Abstract async LDAP transport allowing production (`ldap3` + `rustls`) and offline mock
/// implementations.
///
/// Mirrors `LdapRecord\LdapInterface` in `directorytree/ldaprecord`.
pub trait LdapTransport: Send + Sync {
    /// Authenticates on the connection using a simple bind (`dn` and non-empty `password`).
    fn bind<'a>(&'a self, dn: &'a str, password: &'a str) -> BoxFuture<'a, Result<()>>;

    /// Performs an explicit anonymous bind (`dn = ""`, `password = ""`).
    fn bind_anonymous<'a>(&'a self) -> BoxFuture<'a, Result<()>>;

    /// Executes an LDAP search and returns matching [`LdapEntry`] records.
    fn search<'a>(&'a self, request: &'a SearchRequest) -> BoxFuture<'a, Result<Vec<LdapEntry>>>;

    /// Closes the underlying connection cleanly.
    fn unbind<'a>(&'a self) -> BoxFuture<'a, Result<()>>;
}

/// Pure-Rust async LDAP transport backed by [`ldap3`] and `rustls` (`ring` crypto provider).
///
/// Features:
/// - Pure Rust TLS (`rustls` + `ring`), with zero OpenSSL, `native-tls`, or C `libldap` linkage.
/// - Strict TLS verification on by default, with optional custom PEM CA certificate support.
/// - Mandatory RFC 4511 StartTLS before any bind when [`crate::TlsMode::StartTls`] is active.
/// - Host failover across all configured hosts.
/// - Referrals are never followed (`ResultEntry::is_ref()` entries are dropped).
/// - One connection, used by one operation at a time. After an I/O error or a timeout the
///   connection is dropped and the next operation opens a new one (which starts unbound).
pub struct Ldap3Transport {
    config: LdapConnectionConfig,
    connection: Mutex<Option<Ldap>>,
}

impl std::fmt::Debug for Ldap3Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ldap3Transport")
            .field("config", &self.config)
            .finish()
    }
}

impl Ldap3Transport {
    /// Creates a new lazy [`Ldap3Transport`] after validating `config` and any custom PEM CA
    /// certificates.
    pub fn new(config: LdapConnectionConfig) -> Result<Self> {
        config.validate()?;
        // Validate TLS CA configuration eagerly so misconfigured PEMs fail fast.
        let _ = build_tls_client_config(&config)?;
        Ok(Self {
            config,
            connection: Mutex::new(None),
        })
    }

    async fn connect_fresh(&self) -> Result<Ldap> {
        let endpoints = self.config.resolved_endpoints()?;
        let tls_config = build_tls_client_config(&self.config)?;
        let mut last_err: Option<LdapError> = None;

        for (url, use_starttls) in endpoints {
            let mut settings = LdapConnSettings::new()
                .set_conn_timeout(self.config.timeout)
                .set_starttls(use_starttls);

            if self.config.allow_invalid_certs_for_testing {
                settings = settings.set_no_tls_verify(true);
            } else if let Some(ref cfg) = tls_config {
                settings = settings.set_config(Arc::clone(cfg));
            }

            let connect_fut = LdapConnAsync::with_settings(settings, &url);
            match tokio::time::timeout(self.config.timeout, connect_fut).await {
                Ok(Ok((conn, ldap))) => {
                    tokio::spawn(async move {
                        let _ = conn.drive().await;
                    });
                    return Ok(ldap);
                }
                Ok(Err(err)) => {
                    last_err = Some(LdapError::Connection(format!(
                        "failed to connect to {url}: {err}"
                    )));
                }
                Err(_) => {
                    last_err = Some(LdapError::Timeout);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| LdapError::Connection("no LDAP endpoints configured".to_owned())))
    }

    async fn simple_bind(&self, dn: &str, password: &str) -> Result<()> {
        let mut guard = self.connection.lock().await;
        let ldap = self.ensure_connected(&mut guard).await?;
        let outcome = ldap
            .with_timeout(self.config.timeout)
            .simple_bind(dn, password)
            .await;

        let res = match outcome {
            Ok(res) => res,
            Err(err) => {
                // The bind state of a connection that failed mid-bind is unknown: drop it.
                if breaks_connection(&err) {
                    *guard = None;
                }
                return Err(map_ldap3_bind_error(&err));
            }
        };

        if res.rc == 0 {
            Ok(())
        } else {
            Err(LdapError::BindFailed {
                code: Some(res.rc),
                message: sanitize_server_message(&res.text),
            })
        }
    }

    async fn ensure_connected<'a>(&self, guard: &'a mut Option<Ldap>) -> Result<&'a mut Ldap> {
        if guard.is_none() {
            let ldap = self.connect_fresh().await?;
            *guard = Some(ldap);
        }
        guard
            .as_mut()
            .ok_or_else(|| LdapError::Connection("LDAP connection unavailable".to_owned()))
    }
}

impl LdapTransport for Ldap3Transport {
    fn bind<'a>(&'a self, dn: &'a str, password: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { self.simple_bind(dn, password).await })
    }

    fn bind_anonymous<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { self.simple_bind("", "").await })
    }

    fn search<'a>(&'a self, request: &'a SearchRequest) -> BoxFuture<'a, Result<Vec<LdapEntry>>> {
        Box::pin(async move {
            let mut guard = self.connection.lock().await;
            let ldap = self.ensure_connected(&mut guard).await?;

            let scope = match request.scope {
                SearchScope::Base => Scope::Base,
                SearchScope::OneLevel => Scope::OneLevel,
                SearchScope::Subtree => Scope::Subtree,
            };

            let timelimit_secs = i32::try_from(self.config.timeout.as_secs().max(1)).unwrap_or(30);
            let mut opts = SearchOptions::new().timelimit(timelimit_secs);
            if let Some(limit) = request.size_limit {
                opts = opts.sizelimit(i32::try_from(limit).unwrap_or(i32::MAX));
            }

            let attrs: Vec<&str> = if request.attributes.is_empty() {
                vec!["*"]
            } else {
                request.attributes.iter().map(String::as_str).collect()
            };

            let outcome = ldap
                .with_timeout(self.config.timeout)
                .with_search_options(opts)
                .search(&request.base_dn, scope, &request.filter, attrs)
                .await;

            let SearchResult(raw_entries, res) = match outcome {
                Ok(result) => result,
                Err(err) => {
                    if breaks_connection(&err) {
                        *guard = None;
                    }
                    return Err(map_ldap3_search_error(err));
                }
            };

            // 4 = sizeLimitExceeded: keep the entries the server returned, like PHP's partial
            // results. Every other non-zero code (including 10, referral) is an error.
            if res.rc != 0 && res.rc != 4 {
                return Err(LdapError::SearchFailed {
                    code: Some(res.rc),
                    message: sanitize_server_message(&res.text),
                });
            }

            let mut entries = Vec::with_capacity(raw_entries.len());
            for raw in raw_entries {
                // Skip LDAP referrals and intermediate messages (referrals are never followed).
                if raw.is_ref() || raw.is_intermediate() {
                    continue;
                }
                let parsed = SearchEntry::construct(raw);
                entries.push(search_entry_to_ldap_entry(parsed));
            }

            Ok(entries)
        })
    }

    fn unbind<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut guard = self.connection.lock().await;
            if let Some(mut ldap) = guard.take() {
                let _ = ldap.with_timeout(self.config.timeout).unbind().await;
            }
            Ok(())
        })
    }
}

fn search_entry_to_ldap_entry(entry: SearchEntry) -> LdapEntry {
    let mut out = LdapEntry::new(entry.dn);
    for (name, values) in entry.attrs {
        out.insert_values(name, values.into_iter().map(AttributeValue::Text).collect());
    }
    for (name, values) in entry.bin_attrs {
        out.insert_values(name, values.into_iter().map(AttributeValue::Binary).collect());
    }
    out
}

/// Whether an `ldap3` error leaves the connection unusable or in an unknown state. Only a
/// server result (`LdapResult`) or a filter the client refused to send keeps it.
fn breaks_connection(err: &ldap3::LdapError) -> bool {
    !matches!(
        err,
        ldap3::LdapError::LdapResult { .. } | ldap3::LdapError::FilterParsing
    )
}

fn map_ldap3_bind_error(err: &ldap3::LdapError) -> LdapError {
    match err {
        ldap3::LdapError::LdapResult { result } => LdapError::BindFailed {
            code: Some(result.rc),
            message: sanitize_server_message(&result.text),
        },
        other => map_ldap3_common_error(other),
    }
}

fn map_ldap3_search_error(err: ldap3::LdapError) -> LdapError {
    match err {
        ldap3::LdapError::LdapResult { result } => LdapError::SearchFailed {
            code: Some(result.rc),
            message: sanitize_server_message(&result.text),
        },
        ldap3::LdapError::FilterParsing => {
            LdapError::InvalidFilter("the LDAP client could not parse the filter".to_owned())
        }
        other => map_ldap3_common_error(&other),
    }
}

fn map_ldap3_common_error(err: &ldap3::LdapError) -> LdapError {
    match err {
        ldap3::LdapError::Timeout { .. } => LdapError::Timeout,
        ldap3::LdapError::Io { source } if source.kind() == std::io::ErrorKind::TimedOut => {
            LdapError::Timeout
        }
        other => LdapError::Transport(other.to_string()),
    }
}

fn sanitize_server_message(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        "directory server rejected operation".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Builds a verified `rustls::ClientConfig` backed by the `ring` crypto provider when custom CA
/// certificates are configured (or always for verified TLS).
pub(crate) fn build_tls_client_config(
    config: &LdapConnectionConfig,
) -> Result<Option<Arc<rustls::ClientConfig>>> {
    if config.allow_invalid_certs_for_testing {
        return Ok(None);
    }

    let mut root_store = RootCertStore::empty();

    // Load OS trust anchors (best-effort) + Mozilla webpki roots as baseline.
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = root_store.add(cert);
    }
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let mut custom_pems: Vec<String> = Vec::new();
    if let Some(ref pem) = config.tls_ca_cert_pem {
        custom_pems.push(pem.clone());
    }
    if let Some(ref path) = config.tls_ca_cert_path {
        let pem = std::fs::read_to_string(path).map_err(|err| {
            LdapError::Tls(format!(
                "failed to read TLS CA certificate file `{}`: {err}",
                path.display()
            ))
        })?;
        custom_pems.push(pem);
    }

    for pem in &custom_pems {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|err| LdapError::Tls(format!("invalid PEM CA certificate: {err}")))?;
        if certs.is_empty() {
            return Err(LdapError::Tls(
                "PEM CA certificate bundle contained no certificates".to_owned(),
            ));
        }
        let (added, _) = root_store.add_parsable_certificates(certs);
        if added == 0 {
            return Err(LdapError::Tls(
                "no valid X.509 certificates could be added from PEM CA bundle".to_owned(),
            ));
        }
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| LdapError::Tls(format!("failed to configure TLS versions: {err}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(Some(Arc::new(client_config)))
}
