//! LDAP connection configuration and TLS defaults.
//!
//! Mirrors `LdapRecord\Configuration\DomainConfiguration` and BookStack `services.ldap`.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use url::Url;
use zeroize::Zeroizing;

use crate::error::{LdapError, Result};

/// Default plaintext / StartTLS LDAP port (`389`).
pub const DEFAULT_LDAP_PORT: u16 = 389;

/// Default LDAPS (implicit TLS) port (`636`).
pub const DEFAULT_LDAPS_PORT: u16 = 636;

/// Transport security mode for LDAP connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlsMode {
    /// Plaintext `ldap://` connection without TLS upgrade.
    Plain,
    /// `ldap://` connection upgraded via mandatory RFC 4511 StartTLS before any bind.
    #[default]
    StartTls,
    /// Implicit TLS over `ldaps://` (typically port 636).
    Ldaps,
}

/// Configuration for connecting to one or more failover LDAP directory servers.
///
/// Mirrors `LdapRecord\Configuration\DomainConfiguration` with secure defaults:
/// - `tls_mode` defaults to [`TlsMode::StartTls`] (mandatory StartTLS before any bind).
/// - `follow_referrals` defaults to `false` to prevent referral SSRF and credential leakage.
/// - `allow_invalid_certs_for_testing` defaults to `false` (strict TLS verification ON).
/// - `bind_password` is wrapped in [`Zeroizing`] and redacted in [`fmt::Debug`].
/// - `hosts` are shown in [`fmt::Debug`] only when they are a plain host, `host:port` or
///   `ldap(s)://host[:port]` (see [`redact_host`]); anything else, such as a URL carrying
///   `user:password@`, is shown as `[REDACTED]`.
/// - `default_size_limit` caps searches that set no limit at 1000 entries.
///
/// ```
/// use laravel_rust_ldap_core::{LdapConnectionConfig, TlsMode};
///
/// let config = LdapConnectionConfig::new("ldap.example.com")
///     .with_tls_mode(TlsMode::Ldaps)
///     .with_base_dn("dc=example,dc=com")
///     .with_bind_credentials("cn=svc,dc=example,dc=com", "top-secret");
///
/// assert_eq!(config.port, 636);
/// assert!(!config.follow_referrals);
/// assert!(!format!("{config:?}").contains("top-secret"));
///
/// let leaky = LdapConnectionConfig::new("ldaps://svc:hunter2@ldap.example.com");
/// assert!(!format!("{leaky:?}").contains("hunter2"));
/// ```
#[derive(Clone)]
pub struct LdapConnectionConfig {
    /// One or more hostnames, `host:port` pairs, or `ldap://` / `ldaps://` URLs tried in order.
    pub hosts: Vec<String>,
    /// Default TCP port when a host entry does not specify an explicit port.
    pub port: u16,
    /// Base Distinguished Name for searches.
    pub base_dn: String,
    /// Optional service account Distinguished Name for directory searches.
    pub bind_dn: Option<String>,
    /// Optional service account password (zeroized on drop, redacted in `Debug`).
    pub bind_password: Option<Zeroizing<String>>,
    /// Connection and operation timeout (default 5 seconds).
    pub timeout: Duration,
    /// Transport security mode (default [`TlsMode::StartTls`]).
    pub tls_mode: TlsMode,
    /// Optional PEM-encoded CA certificate bundle added to the `rustls` root store.
    pub tls_ca_cert_pem: Option<String>,
    /// Optional filesystem path to a PEM-encoded CA certificate file.
    pub tls_ca_cert_path: Option<PathBuf>,
    /// Explicit test/dev escape hatch to disable TLS certificate verification.
    ///
    /// Always `false` by default. Never enable in production.
    pub allow_invalid_certs_for_testing: bool,
    /// Accepted for compatibility with `LDAP_FOLLOW_REFERRALS`; default `false`.
    ///
    /// Referrals are **never** chased, whatever this says: following one would send the search
    /// (and, with some clients, the bind credentials) to a server named by the directory's
    /// response. Referral entries in search results are dropped.
    pub follow_referrals: bool,
    /// LDAP protocol version. Only version `3` is supported.
    pub version: u8,
    /// Size limit sent with searches that set none (`QueryBuilder::limit`), default `1000`
    /// (Active Directory's own `MaxPageSize`). `0` sends no limit. When the server stops at the
    /// limit, the entries it returned are kept, like PHP's partial results.
    pub default_size_limit: u32,
}

impl fmt::Debug for LdapConnectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapConnectionConfig")
            .field("hosts", &RedactedHosts(&self.hosts))
            .field("port", &self.port)
            .field("base_dn", &self.base_dn)
            .field("bind_dn", &self.bind_dn)
            .field(
                "bind_password",
                &self.bind_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout", &self.timeout)
            .field("tls_mode", &self.tls_mode)
            .field("tls_ca_cert_pem", &self.tls_ca_cert_pem.as_ref().map(|_| "[SET]"))
            .field("tls_ca_cert_path", &self.tls_ca_cert_path)
            .field(
                "allow_invalid_certs_for_testing",
                &self.allow_invalid_certs_for_testing,
            )
            .field("follow_referrals", &self.follow_referrals)
            .field("version", &self.version)
            .field("default_size_limit", &self.default_size_limit)
            .finish()
    }
}

impl Default for LdapConnectionConfig {
    fn default() -> Self {
        Self {
            hosts: Vec::new(),
            port: DEFAULT_LDAP_PORT,
            base_dn: String::new(),
            bind_dn: None,
            bind_password: None,
            timeout: Duration::from_secs(5),
            tls_mode: TlsMode::StartTls,
            tls_ca_cert_pem: None,
            tls_ca_cert_path: None,
            allow_invalid_certs_for_testing: false,
            follow_referrals: false,
            version: 3,
            default_size_limit: 1000,
        }
    }
}

impl LdapConnectionConfig {
    /// Creates a configuration targeting a single LDAP host with secure defaults
    /// (`TlsMode::StartTls`, port `389`, `follow_referrals = false`, strict TLS verification).
    #[must_use]
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            hosts: vec![host.into()],
            ..Self::default()
        }
    }

    /// Creates a configuration with multiple failover hosts tried in order.
    #[must_use]
    pub fn with_hosts<I, S>(hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            hosts: hosts.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// Sets the default port.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Sets the transport security mode. Updates `port` from `389` to `636` when switching to
    /// [`TlsMode::Ldaps`], and from `636` back to `389` when switching away.
    #[must_use]
    pub fn with_tls_mode(mut self, tls_mode: TlsMode) -> Self {
        if tls_mode == TlsMode::Ldaps && self.port == DEFAULT_LDAP_PORT {
            self.port = DEFAULT_LDAPS_PORT;
        } else if tls_mode != TlsMode::Ldaps && self.port == DEFAULT_LDAPS_PORT {
            self.port = DEFAULT_LDAP_PORT;
        }
        self.tls_mode = tls_mode;
        self
    }

    /// Sets the base Distinguished Name used for searches.
    #[must_use]
    pub fn with_base_dn(mut self, base_dn: impl Into<String>) -> Self {
        self.base_dn = base_dn.into();
        self
    }

    /// Sets the service account bind DN and password.
    #[must_use]
    pub fn with_bind_credentials(
        mut self,
        bind_dn: impl Into<String>,
        bind_password: impl Into<String>,
    ) -> Self {
        self.bind_dn = Some(bind_dn.into());
        self.bind_password = Some(Zeroizing::new(bind_password.into()));
        self
    }

    /// Sets the connection and search timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Adds a custom PEM-encoded CA certificate bundle to the TLS trust store.
    #[must_use]
    pub fn with_tls_ca_cert_pem(mut self, pem: impl Into<String>) -> Self {
        self.tls_ca_cert_pem = Some(pem.into());
        self
    }

    /// Adds a custom PEM-encoded CA certificate file path to the TLS trust store.
    #[must_use]
    pub fn with_tls_ca_cert_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.tls_ca_cert_path = Some(path.into());
        self
    }

    /// Validates this configuration before connecting.
    pub fn validate(&self) -> Result<()> {
        if self.hosts.is_empty() {
            return Err(LdapError::Configuration(
                "at least one LDAP host is required".to_owned(),
            ));
        }

        if self.port == 0 {
            return Err(LdapError::Configuration("LDAP port must be non-zero".to_owned()));
        }

        if self.version != 3 {
            return Err(LdapError::Configuration(format!(
                "unsupported LDAP protocol version {}; only LDAPv3 (3) is supported",
                self.version
            )));
        }

        if self.timeout.is_zero() {
            return Err(LdapError::Configuration(
                "LDAP timeout must be greater than zero".to_owned(),
            ));
        }

        if self.base_dn.contains('\0') {
            return Err(LdapError::Configuration(
                "LDAP base_dn must not contain NUL bytes".to_owned(),
            ));
        }

        if let Some(ref dn) = self.bind_dn
            && dn.contains('\0')
        {
            return Err(LdapError::Configuration(
                "LDAP bind_dn must not contain NUL bytes".to_owned(),
            ));
        }

        if let Some(ref pwd) = self.bind_password
            && pwd.contains('\0')
        {
            return Err(LdapError::Configuration(
                "LDAP bind_password must not contain NUL bytes".to_owned(),
            ));
        }

        // A password without a DN would otherwise be dropped and the client would bind
        // anonymously without saying so.
        if self.bind_dn.as_deref().is_none_or(|dn| dn.trim().is_empty())
            && self.bind_password.as_ref().is_some_and(|pwd| !pwd.is_empty())
        {
            return Err(LdapError::Configuration(
                "LDAP bind_password is set but bind_dn is empty".to_owned(),
            ));
        }

        // Validate every host entry can be resolved into an ldap:// or ldaps:// URL.
        for host in &self.hosts {
            let _ = self.resolve_endpoint(host)?;
        }

        Ok(())
    }

    /// Resolves a host entry (bare hostname, `host:port`, or full `ldap(s)://` URL) into a
    /// concrete `(url, use_starttls)` pair.
    ///
    /// An `ldap://` URL uses StartTLS unless `tls_mode` is [`TlsMode::Plain`], so a
    /// [`TlsMode::Ldaps`] configuration never falls back to plaintext. URLs carrying user
    /// information, a path, a query or a fragment are rejected. Errors name the problem but never
    /// repeat the host entry, which could contain a credential.
    ///
    /// ```
    /// use laravel_rust_ldap_core::{LdapConnectionConfig, TlsMode};
    ///
    /// let cfg = LdapConnectionConfig::new("ldap://ldap.example.com").with_tls_mode(TlsMode::Ldaps);
    /// let (url, starttls) = cfg.resolve_endpoint("ldap://ldap.example.com")?;
    /// assert_eq!(url, "ldap://ldap.example.com:389");
    /// assert!(starttls);
    /// assert!(cfg.resolve_endpoint("ldap://svc:secret@ldap.example.com").is_err());
    /// # Ok::<(), laravel_rust_ldap_core::LdapError>(())
    /// ```
    pub fn resolve_endpoint(&self, raw_host: &str) -> Result<(String, bool)> {
        let trimmed = raw_host.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            return Err(LdapError::Configuration(
                "LDAP host must be non-empty and contain no NUL bytes".to_owned(),
            ));
        }

        if trimmed.contains('@') {
            return Err(LdapError::Configuration(
                "LDAP host entries must not contain user information (`user:password@`); configure \
                 the bind DN and password separately"
                    .to_owned(),
            ));
        }

        let (scheme, url_str, use_starttls) = if trimmed.starts_with("ldaps://") {
            ("ldaps", trimmed.to_owned(), false)
        } else if trimmed.starts_with("ldap://") {
            // Only an explicit TlsMode::Plain may send an ldap:// connection without StartTLS.
            ("ldap", trimmed.to_owned(), self.tls_mode != TlsMode::Plain)
        } else {
            let (scheme, starttls) = match self.tls_mode {
                TlsMode::Ldaps => ("ldaps", false),
                TlsMode::StartTls => ("ldap", true),
                TlsMode::Plain => ("ldap", false),
            };
            (scheme, format!("{scheme}://{trimmed}"), starttls)
        };

        // `url::ParseError` messages are fixed strings and never contain the input.
        let mut parsed = Url::parse(&url_str)
            .map_err(|err| LdapError::Configuration(format!("invalid LDAP host entry: {err}")))?;

        if parsed.scheme() != "ldap" && parsed.scheme() != "ldaps" {
            return Err(LdapError::Configuration(
                "unsupported LDAP URL scheme (expected `ldap` or `ldaps`)".to_owned(),
            ));
        }

        if parsed.host_str().is_none_or(str::is_empty) {
            return Err(LdapError::Configuration(
                "LDAP host entry is missing a hostname".to_owned(),
            ));
        }

        if !matches!(parsed.path(), "" | "/") || parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(LdapError::Configuration(
                "LDAP host entry must not contain a path, query or fragment".to_owned(),
            ));
        }

        if parsed.port().is_none() {
            // The configured port follows tls_mode; a URL whose scheme says otherwise gets that
            // scheme's standard port instead of the other one's.
            let default_port = match (scheme, self.port) {
                ("ldaps", DEFAULT_LDAP_PORT) => DEFAULT_LDAPS_PORT,
                ("ldap", DEFAULT_LDAPS_PORT) => DEFAULT_LDAP_PORT,
                _ => self.port,
            };
            parsed
                .set_port(Some(default_port))
                .map_err(|()| LdapError::Configuration(format!("could not apply port {default_port}")))?;
        }

        // Strip trailing slash from authority-only URLs so ldap3 receives `ldap://host:port`.
        let rendered = parsed.as_str().trim_end_matches('/').to_owned();
        Ok((rendered, use_starttls))
    }

    /// Returns all resolved failover `(url, use_starttls)` endpoints in configured order.
    pub fn resolved_endpoints(&self) -> Result<Vec<(String, bool)>> {
        self.hosts.iter().map(|h| self.resolve_endpoint(h)).collect()
    }
}

/// Normalizes a server string (such as BookStack's `LDAP_SERVER`, e.g. `ldap.example.com:389` or
/// `ldaps://ldap.example.com`) into a scheme-prefixed URL.
///
/// Mirrors `BookStack\Access\LdapService::parseServerString`.
///
/// ```
/// use laravel_rust_ldap_core::parse_server_url;
///
/// assert_eq!(parse_server_url("ldap.example.com:389"), "ldap://ldap.example.com:389");
/// assert_eq!(parse_server_url("ldaps://ldap.example.com"), "ldaps://ldap.example.com");
/// ```
#[must_use]
pub fn parse_server_url(server: &str) -> String {
    let trimmed = server.trim();
    if trimmed.starts_with("ldaps://") || trimmed.starts_with("ldap://") {
        trimmed.to_owned()
    } else {
        format!("ldap://{trimmed}")
    }
}

/// Returns `host` unchanged when it is a valid plain host name, `host:port`, IP literal or
/// `ldap(s)://host[:port]` (with a valid numeric port if present), and `"[REDACTED]"` for anything
/// else (user information, invalid ports such as `ldap://svc:secret`, a path, a query, a fragment,
/// whitespace or control characters), so `Debug` output of an unvalidated configuration never shows
/// a credential embedded in a host entry.
///
/// ```
/// use laravel_rust_ldap_core::redact_host;
///
/// assert_eq!(redact_host("ldaps://ldap.example.com:636"), "ldaps://ldap.example.com:636");
/// assert_eq!(redact_host("ldap://svc:secret@ldap.example.com"), "[REDACTED]");
/// assert_eq!(redact_host("ldap://svc:secret"), "[REDACTED]");
/// assert_eq!(redact_host("ldap://ldap.example.com/?secret"), "[REDACTED]");
/// ```
#[must_use]
pub fn redact_host(host: &str) -> &str {
    if host.is_empty()
        || host.contains('@')
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return "[REDACTED]";
    }

    let (without_scheme, candidate) = if let Some(rest) = host.strip_prefix("ldaps://") {
        (rest, std::borrow::Cow::Borrowed(host))
    } else if let Some(rest) = host.strip_prefix("ldap://") {
        (rest, std::borrow::Cow::Borrowed(host))
    } else if host.contains("://") {
        return "[REDACTED]";
    } else {
        (host, std::borrow::Cow::Owned(format!("ldap://{host}")))
    };

    let authority = without_scheme.strip_suffix('/').unwrap_or(without_scheme);
    if authority.is_empty()
        || authority.ends_with(':')
        || !authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']'))
    {
        return "[REDACTED]";
    }

    let Ok(parsed) = Url::parse(&candidate) else {
        return "[REDACTED]";
    };

    if !matches!(parsed.scheme(), "ldap" | "ldaps")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.host_str().is_none_or(str::is_empty)
        || !matches!(parsed.path(), "" | "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.port() == Some(0)
    {
        return "[REDACTED]";
    }

    host
}

/// `Debug` view of a host list through [`redact_host`].
struct RedactedHosts<'a>(&'a [String]);

impl fmt::Debug for RedactedHosts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|h| redact_host(h)))
            .finish()
    }
}
