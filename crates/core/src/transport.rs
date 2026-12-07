//! Async LDAP transport abstraction and pure-Rust `ldap3` + `rustls` implementation.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use ldap3::asn1::{StructureTag, TagClass};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchOptions};
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use tokio::sync::{Mutex, MutexGuard};

use crate::config::LdapConnectionConfig;
use crate::entry::{AttributeValue, LdapEntry};
use crate::error::{LdapError, Result, result_code_name};
use crate::escape::validate_filter_syntax;
use crate::filter::SearchScope;

/// Object-safe boxed future alias used by [`LdapTransport`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Parameters for a single LDAP directory search request.
///
/// `Debug` shows only metadata: the scope, the size limit, the attribute names and the filter's
/// structure with every assertion value replaced by `?`. The base DN is not shown.
#[derive(Clone, PartialEq, Eq)]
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

impl fmt::Debug for SearchRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SearchRequest")
            .field("base_dn", &"[REDACTED]")
            .field("scope", &self.scope)
            .field("filter", &redact_filter(&self.filter))
            .field("attributes", &self.attributes)
            .field("size_limit", &self.size_limit)
            .finish()
    }
}

/// Entries returned by [`LdapTransport::search`], with whether the search stopped early.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchResponse {
    /// Entries in the order the server sent them (referrals are dropped).
    pub entries: Vec<LdapEntry>,
    /// `true` when the search did not complete: the server answered `sizeLimitExceeded` (code
    /// `4`), or sent more entries than the size limit and the client stopped reading. The entries
    /// are then a partial result.
    pub size_limit_exceeded: bool,
}

impl SearchResponse {
    /// A completed search (result code `0`).
    #[must_use]
    pub fn complete(entries: Vec<LdapEntry>) -> Self {
        Self {
            entries,
            size_limit_exceeded: false,
        }
    }

    /// A search that stopped at the size limit (result code `4`, `sizeLimitExceeded`).
    #[must_use]
    pub fn partial(entries: Vec<LdapEntry>) -> Self {
        Self {
            entries,
            size_limit_exceeded: true,
        }
    }
}

/// The session lock of one transport, shared by every [`crate::LdapClient`] built on it.
///
/// An LDAP connection has one bind identity at a time, so clients serialize their operations on
/// this lock. It lives in the transport, not in the client, so two clients built with
/// [`crate::LdapClient::with_transport`] on the same `Arc` share it. A transport implementation
/// owns one and returns it from [`LdapTransport::session`].
///
/// The lock also records whether the connection may be left bound as an end user by an
/// authentication that was cancelled; the next operation then closes the connection first.
#[derive(Debug, Default)]
pub struct TransportSession {
    state: Mutex<SessionState>,
}

/// State guarded by [`TransportSession`].
#[derive(Debug, Default)]
pub(crate) struct SessionState {
    /// Set before a user bind and cleared once the service account is bound again. Still set when
    /// the lock is next taken means the authentication was dropped mid-way.
    pub(crate) user_bound: bool,
}

impl TransportSession {
    /// Creates an unlocked session.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) async fn lock(&self) -> MutexGuard<'_, SessionState> {
        self.state.lock().await
    }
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

    /// Executes an LDAP search and returns the matching [`LdapEntry`] records, with whether the
    /// search completed. A result code other than `0` or `4` (`sizeLimitExceeded`) is an error.
    fn search<'a>(&'a self, request: &'a SearchRequest) -> BoxFuture<'a, Result<SearchResponse>>;

    /// Closes the underlying connection. The next operation opens a new, unbound one.
    fn unbind<'a>(&'a self) -> BoxFuture<'a, Result<()>>;

    /// The session lock shared by every client using this transport.
    fn session(&self) -> &TransportSession;
}

/// Pure-Rust async LDAP transport backed by [`ldap3`] and `rustls` (`ring` crypto provider).
///
/// Features:
/// - Pure Rust TLS (`rustls` + `ring`), with zero OpenSSL, `native-tls`, or C `libldap` linkage.
/// - Strict TLS verification on by default, with optional custom PEM CA certificate support.
/// - Mandatory RFC 4511 StartTLS before any bind when [`crate::TlsMode::StartTls`] is active.
/// - Host failover across all configured hosts.
/// - Referrals are never followed (`ResultEntry::is_ref()` entries are dropped).
/// - [`LdapTransport::bind`] refuses an empty DN, an empty password and NUL bytes before
///   anything is sent (RFC 4513 section 5.1.2); [`LdapTransport::bind_anonymous`] is the only
///   anonymous bind.
/// - A search has one deadline ([`LdapConnectionConfig::timeout`]) for the whole result, and
///   stops reading when the server sends more entries than the size limit.
/// - Entries are decoded without panicking: a malformed entry is [`LdapError::Protocol`].
/// - One connection, used by one operation at a time. After an I/O error, a timeout, a malformed
///   message or an overlong result the connection is dropped and the next operation opens a new
///   one (which starts unbound).
pub struct Ldap3Transport {
    config: LdapConnectionConfig,
    connection: Mutex<Option<Ldap>>,
    session: TransportSession,
}

impl fmt::Debug for Ldap3Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ldap3Transport")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// A failed search, with whether the connection must be dropped.
struct SearchFailure {
    error: LdapError,
    retire: bool,
}

impl SearchFailure {
    fn from_ldap3(err: ldap3::LdapError) -> Self {
        Self {
            retire: breaks_connection(&err),
            error: map_ldap3_search_error(&err),
        }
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
            session: TransportSession::new(),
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
                    // `url` passed validation: scheme, host and port only.
                    last_err = Some(LdapError::Connection(format!(
                        "failed to connect to {url}: {}",
                        describe_ldap3_error(&err)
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
                message: result_code_name(res.rc),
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
        Box::pin(async move {
            // RFC 4513 section 5.1.2: an empty password would be an unauthenticated bind that
            // many servers report as success. Refuse it here too, not only in `LdapClient`.
            validate_bind_inputs(dn, password)?;
            self.simple_bind(dn, password).await
        })
    }

    fn bind_anonymous<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { self.simple_bind("", "").await })
    }

    fn search<'a>(&'a self, request: &'a SearchRequest) -> BoxFuture<'a, Result<SearchResponse>> {
        Box::pin(async move {
            let mut guard = self.connection.lock().await;
            let ldap = self.ensure_connected(&mut guard).await?;

            // One deadline for the whole search, however slowly the server sends entries.
            let outcome = tokio::time::timeout(
                self.config.timeout,
                stream_search(ldap, request, self.config.timeout),
            )
            .await;
            match outcome {
                Ok(Ok((response, retire))) => {
                    if retire {
                        *guard = None;
                    }
                    Ok(response)
                }
                Ok(Err(failure)) => {
                    if failure.retire {
                        *guard = None;
                    }
                    Err(failure.error)
                }
                Err(_) => {
                    // The server is still sending: the connection has a search in flight.
                    *guard = None;
                    Err(LdapError::Timeout)
                }
            }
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

    fn session(&self) -> &TransportSession {
        &self.session
    }
}

/// Runs one streaming search. Returns the response and whether the connection must be dropped
/// (the server ignored the size limit).
async fn stream_search(
    ldap: &mut Ldap,
    request: &SearchRequest,
    op_timeout: Duration,
) -> std::result::Result<(SearchResponse, bool), SearchFailure> {
    let scope = match request.scope {
        SearchScope::Base => Scope::Base,
        SearchScope::OneLevel => Scope::OneLevel,
        SearchScope::Subtree => Scope::Subtree,
    };

    let timelimit_secs = i32::try_from(op_timeout.as_secs().max(1)).unwrap_or(30);
    let limit = request.size_limit.filter(|limit| *limit > 0);
    let mut opts = SearchOptions::new().timelimit(timelimit_secs);
    if let Some(limit) = limit {
        opts = opts.sizelimit(i32::try_from(limit).unwrap_or(i32::MAX));
    }
    let cap = limit.map(|limit| usize::try_from(limit).unwrap_or(usize::MAX));

    let attrs: Vec<String> = if request.attributes.is_empty() {
        vec!["*".to_owned()]
    } else {
        request.attributes.clone()
    };

    let mut stream = ldap
        .with_timeout(op_timeout)
        .with_search_options(opts)
        .streaming_search(&request.base_dn, scope, &request.filter, attrs)
        .await
        .map_err(SearchFailure::from_ldap3)?;

    let mut entries = Vec::new();
    loop {
        let raw = match stream.next().await {
            Ok(Some(raw)) => raw,
            Ok(None) => break,
            Err(err) => {
                let _ = stream.finish().await;
                return Err(SearchFailure::from_ldap3(err));
            }
        };
        // Referrals are never followed; intermediate responses carry no entry.
        if raw.is_ref() || raw.is_intermediate() {
            continue;
        }
        if cap.is_some_and(|cap| entries.len() >= cap) {
            // The server ignored the size limit. Stop reading and drop the connection, which
            // still has the rest of the search in flight.
            let _ = stream.finish().await;
            return Ok((SearchResponse::partial(entries), true));
        }
        match decode_search_entry(raw.0) {
            Ok(entry) => entries.push(entry),
            Err(error) => {
                let _ = stream.finish().await;
                return Err(SearchFailure { error, retire: true });
            }
        }
    }

    let res = stream.finish().await;
    match res.rc {
        0 => Ok((SearchResponse::complete(entries), false)),
        // 4 = sizeLimitExceeded: keep the entries the server returned, like PHP's partial
        // results, and say the search did not complete.
        4 => Ok((SearchResponse::partial(entries), false)),
        // Every other code (including 10, referral) is an error.
        rc => Err(SearchFailure {
            error: LdapError::SearchFailed {
                code: Some(rc),
                message: result_code_name(rc),
            },
            retire: false,
        }),
    }
}

/// Decodes a BER `SearchResultEntry` (`[APPLICATION 4]`) into an [`LdapEntry`].
///
/// Unlike `ldap3::SearchEntry::construct`, which panics on a malformed message, every unexpected
/// shape is [`LdapError::Protocol`]. An attribute whose values are all valid UTF-8 is text;
/// otherwise every value of that attribute is binary, in the order the server sent them.
pub(crate) fn decode_search_entry(tag: StructureTag) -> Result<LdapEntry> {
    fn malformed(what: &str) -> LdapError {
        LdapError::Protocol(format!("malformed search result entry: {what}"))
    }

    fn expect_octet_string(tag: StructureTag, what: &str) -> Result<Vec<u8>> {
        if tag.class != TagClass::Universal || tag.id != 4 {
            return Err(malformed(what));
        }
        tag.expect_primitive().ok_or_else(|| malformed(what))
    }

    fn expect_constructed_tag(
        tag: StructureTag,
        class: TagClass,
        id: u64,
        what: &str,
    ) -> Result<Vec<StructureTag>> {
        if tag.class != class || tag.id != id {
            return Err(malformed(what));
        }
        tag.expect_constructed().ok_or_else(|| malformed(what))
    }

    let mut parts =
        expect_constructed_tag(tag, TagClass::Application, 4, "unexpected message type")?.into_iter();
    let dn = parts
        .next()
        .ok_or_else(|| malformed("missing DN"))
        .and_then(|t| expect_octet_string(t, "DN is not an octet string"))?;
    let dn = String::from_utf8(dn).map_err(|_| malformed("DN is not UTF-8"))?;
    let attributes = parts
        .next()
        .ok_or_else(|| malformed("missing attribute list"))
        .and_then(|t| {
            expect_constructed_tag(t, TagClass::Universal, 16, "attribute list is not a sequence")
        })?;
    if parts.next().is_some() {
        return Err(malformed("trailing elements"));
    }

    let mut entry = LdapEntry::new(dn);
    for attribute in attributes {
        let mut pair =
            expect_constructed_tag(attribute, TagClass::Universal, 16, "attribute is not a sequence")?
                .into_iter();
        let name = pair
            .next()
            .ok_or_else(|| malformed("missing attribute type"))
            .and_then(|t| expect_octet_string(t, "attribute type is not an octet string"))?;
        let name = String::from_utf8(name).map_err(|_| malformed("attribute type is not UTF-8"))?;
        let raw_values = pair
            .next()
            .ok_or_else(|| malformed("missing attribute values"))
            .and_then(|t| {
                expect_constructed_tag(t, TagClass::Universal, 17, "attribute values is not a set")
            })?;
        let values = raw_values
            .into_iter()
            .map(|value| expect_octet_string(value, "attribute value is not an octet string"))
            .collect::<Result<Vec<Vec<u8>>>>()?;
        if pair.next().is_some() {
            return Err(malformed("trailing attribute elements"));
        }

        let values = if values.iter().all(|v| std::str::from_utf8(v).is_ok()) {
            values
                .into_iter()
                .map(|v| AttributeValue::Text(String::from_utf8(v).unwrap_or_default()))
                .collect()
        } else {
            values.into_iter().map(AttributeValue::Binary).collect()
        };
        entry.insert_values(name, values);
    }
    Ok(entry)
}

/// Refuses an empty or whitespace-only DN, an empty password and NUL bytes in either
/// (RFC 4513 section 5.1.2 empty-password guard).
pub(crate) fn validate_bind_inputs(dn_or_user: &str, password: &str) -> Result<()> {
    if dn_or_user.trim().is_empty() || dn_or_user.contains('\0') {
        return Err(LdapError::UsernameRequired);
    }
    if password.is_empty() || password.contains('\0') {
        return Err(LdapError::PasswordRequired);
    }
    Ok(())
}

/// The filter's structure with every assertion value replaced by `?`, for `Debug` output.
/// Anything that is not a well-formed filter is shown as `[REDACTED]`.
pub(crate) fn redact_filter(filter: &str) -> String {
    if validate_filter_syntax(filter).is_err() {
        return "[REDACTED]".to_owned();
    }
    let bytes = filter.trim().as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' if matches!(bytes.get(i + 1), Some(b'&' | b'|' | b'!')) => {
                out.push('(');
                out.push(char::from(bytes[i + 1]));
                i += 2;
            }
            b'(' => {
                // A leaf: assertion values never hold a raw `)` (it is escaped as `\29`).
                let end = bytes[i..]
                    .iter()
                    .position(|&b| b == b')')
                    .map_or(bytes.len(), |p| i + p);
                let leaf = &bytes[i + 1..end];
                let attr = leaf.iter().position(|&b| b == b'=').map(|eq| &leaf[..eq]);
                match attr {
                    Some(attr)
                        if !attr.is_empty()
                            && attr
                                .iter()
                                .all(|b| b.is_ascii_alphanumeric() || b"-.;:~<>".contains(b)) =>
                    {
                        out.push('(');
                        out.push_str(&String::from_utf8_lossy(attr));
                        out.push_str("=?)");
                    }
                    _ => out.push_str("(?)"),
                }
                i = end + 1;
            }
            b')' => {
                out.push(')');
                i += 1;
            }
            _ => i += 1,
        }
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
            message: result_code_name(result.rc),
        },
        other => map_ldap3_common_error(other),
    }
}

fn map_ldap3_search_error(err: &ldap3::LdapError) -> LdapError {
    match err {
        ldap3::LdapError::LdapResult { result } => LdapError::SearchFailed {
            code: Some(result.rc),
            message: result_code_name(result.rc),
        },
        ldap3::LdapError::FilterParsing => {
            LdapError::InvalidFilter("the LDAP client could not parse the filter".to_owned())
        }
        other => map_ldap3_common_error(other),
    }
}

fn map_ldap3_common_error(err: &ldap3::LdapError) -> LdapError {
    match err {
        ldap3::LdapError::Timeout { .. } => LdapError::Timeout,
        ldap3::LdapError::Io { source } if source.kind() == std::io::ErrorKind::TimedOut => {
            LdapError::Timeout
        }
        ldap3::LdapError::DecodingUTF8 => {
            LdapError::Protocol("the server sent a value that is not UTF-8".to_owned())
        }
        ldap3::LdapError::Rustls { .. } | ldap3::LdapError::DNSName { .. } => {
            LdapError::Tls(describe_ldap3_error(err).to_owned())
        }
        other => LdapError::Transport(describe_ldap3_error(other).to_owned()),
    }
}

/// A fixed description of an `ldap3` error. The error's own text is never used: it can carry
/// the server's diagnostic message or request data.
fn describe_ldap3_error(err: &ldap3::LdapError) -> &'static str {
    match err {
        ldap3::LdapError::Io { source } => match source.kind() {
            std::io::ErrorKind::ConnectionRefused => "connection refused",
            std::io::ErrorKind::ConnectionReset => "connection reset",
            std::io::ErrorKind::ConnectionAborted => "connection aborted",
            std::io::ErrorKind::NotConnected => "not connected",
            std::io::ErrorKind::TimedOut => "timed out",
            std::io::ErrorKind::UnexpectedEof => "connection closed by the server",
            std::io::ErrorKind::AddrNotAvailable => "address not available",
            _ => "I/O error",
        },
        ldap3::LdapError::Timeout { .. } => "timed out",
        ldap3::LdapError::EndOfStream => "connection closed by the server",
        ldap3::LdapError::OpSend { .. }
        | ldap3::LdapError::ResultRecv { .. }
        | ldap3::LdapError::IdScrubSend { .. }
        | ldap3::LdapError::MiscSend { .. } => "connection closed",
        ldap3::LdapError::UrlParsing { .. } | ldap3::LdapError::UnknownScheme(_) => "invalid LDAP URL",
        ldap3::LdapError::Rustls { .. } => "TLS handshake or certificate verification failed",
        ldap3::LdapError::DNSName { .. } => "host name is not valid for TLS",
        ldap3::LdapError::LdapResult { .. } => "the directory server rejected the operation",
        ldap3::LdapError::FilterParsing => "invalid filter",
        ldap3::LdapError::DecodingUTF8 => "invalid UTF-8 from the server",
        _ => "LDAP client error",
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
                "failed to read the TLS CA certificate file ({:?})",
                err.kind()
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

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use ldap3::asn1::PL;

    use super::*;

    fn prim(bytes: &[u8]) -> StructureTag {
        StructureTag {
            class: TagClass::Universal,
            id: 4,
            payload: PL::P(bytes.to_vec()),
        }
    }

    fn seq(inner: Vec<StructureTag>) -> StructureTag {
        StructureTag {
            class: TagClass::Universal,
            id: 16,
            payload: PL::C(inner),
        }
    }

    fn set(inner: Vec<StructureTag>) -> StructureTag {
        StructureTag {
            class: TagClass::Universal,
            id: 17,
            payload: PL::C(inner),
        }
    }

    fn entry_tag(inner: Vec<StructureTag>) -> StructureTag {
        StructureTag {
            class: TagClass::Application,
            id: 4,
            payload: PL::C(inner),
        }
    }

    #[test]
    fn decodes_a_well_formed_entry_with_text_and_binary_values() {
        let tag = entry_tag(vec![
            prim(b"cn=Alice,dc=example,dc=com"),
            seq(vec![
                seq(vec![prim(b"cn"), set(vec![prim(b"Alice")])]),
                seq(vec![
                    prim(b"objectGUID"),
                    set(vec![prim(b"ok"), prim(&[0xff, 0x00])]),
                ]),
            ]),
        ]);
        let entry = decode_search_entry(tag).expect("entry");
        assert_eq!(entry.dn(), "cn=Alice,dc=example,dc=com");
        assert_eq!(entry.get_first("cn"), Some("Alice"));
        assert_eq!(
            entry.get_binary_all("objectguid"),
            vec![&b"ok"[..], &[0xff, 0x00][..]]
        );
    }

    #[test]
    fn malformed_entries_are_protocol_errors_not_panics() {
        let int_tag = |bytes: &[u8]| StructureTag {
            class: TagClass::Universal,
            id: 2,
            payload: PL::P(bytes.to_vec()),
        };
        let cases = vec![
            // Wrong message type.
            StructureTag {
                class: TagClass::Application,
                id: 5,
                payload: PL::C(vec![]),
            },
            // Right id, wrong class.
            StructureTag {
                class: TagClass::Universal,
                id: 4,
                payload: PL::C(vec![]),
            },
            // Primitive where a sequence belongs.
            StructureTag {
                class: TagClass::Application,
                id: 4,
                payload: PL::P(b"x".to_vec()),
            },
            // Missing DN and attributes.
            entry_tag(vec![]),
            // DN is constructed.
            entry_tag(vec![seq(vec![]), seq(vec![])]),
            // DN has wrong primitive tag (INTEGER instead of OCTET STRING).
            entry_tag(vec![int_tag(b"cn=a"), seq(vec![])]),
            // DN is not UTF-8.
            entry_tag(vec![prim(&[0xff]), seq(vec![])]),
            // Missing attribute list.
            entry_tag(vec![prim(b"cn=a")]),
            // Attribute list is primitive.
            entry_tag(vec![prim(b"cn=a"), prim(b"x")]),
            // Attribute list is SET instead of SEQUENCE.
            entry_tag(vec![prim(b"cn=a"), set(vec![])]),
            // Attribute is primitive.
            entry_tag(vec![prim(b"cn=a"), seq(vec![prim(b"cn")])]),
            // Attribute is SET instead of SEQUENCE.
            entry_tag(vec![
                prim(b"cn=a"),
                seq(vec![set(vec![prim(b"cn"), set(vec![prim(b"a")])])]),
            ]),
            // Attribute without values.
            entry_tag(vec![prim(b"cn=a"), seq(vec![seq(vec![prim(b"cn")])])]),
            // Attribute type has wrong primitive tag (INTEGER instead of OCTET STRING).
            entry_tag(vec![
                prim(b"cn=a"),
                seq(vec![seq(vec![int_tag(b"cn"), set(vec![prim(b"a")])])]),
            ]),
            // Attribute values encoded as SEQUENCE (16) instead of SET (17).
            entry_tag(vec![
                prim(b"cn=a"),
                seq(vec![seq(vec![prim(b"cn"), seq(vec![prim(b"Alice")])])]),
            ]),
            // Attribute values encoded with Context class instead of Universal SET.
            entry_tag(vec![
                prim(b"cn=a"),
                seq(vec![seq(vec![
                    prim(b"cn"),
                    StructureTag {
                        class: TagClass::Context,
                        id: 17,
                        payload: PL::C(vec![prim(b"Alice")]),
                    },
                ])]),
            ]),
            // Value is constructed.
            entry_tag(vec![
                prim(b"cn=a"),
                seq(vec![seq(vec![prim(b"cn"), set(vec![seq(vec![])])])]),
            ]),
            // Value has wrong primitive tag (INTEGER instead of OCTET STRING).
            entry_tag(vec![
                prim(b"cn=a"),
                seq(vec![seq(vec![prim(b"cn"), set(vec![int_tag(b"a")])])]),
            ]),
            // Attribute type is not UTF-8.
            entry_tag(vec![
                prim(b"cn=a"),
                seq(vec![seq(vec![prim(&[0xfe]), set(vec![])])]),
            ]),
            // Trailing elements.
            entry_tag(vec![prim(b"cn=a"), seq(vec![]), prim(b"extra")]),
        ];
        for tag in cases {
            let outcome = std::panic::catch_unwind(|| decode_search_entry(tag.clone()));
            let outcome = outcome.expect("decoder must not panic");
            assert!(
                matches!(outcome, Err(LdapError::Protocol(_))),
                "{tag:?} -> {outcome:?}"
            );
        }
    }

    #[test]
    fn server_diagnostics_never_reach_error_text() {
        let diagnostic = "80090308: LdapErr: DSID-0C09044E, data 52e, user=alice pw=hunter2-placeholder";
        let result = ldap3::LdapResult {
            rc: 49,
            matched: "cn=secret-match".to_owned(),
            text: diagnostic.to_owned(),
            refs: vec!["ldap://evil.example/".to_owned()],
            ctrls: vec![],
        };
        let bind = map_ldap3_bind_error(&ldap3::LdapError::LdapResult {
            result: result.clone(),
        });
        let search = map_ldap3_search_error(&ldap3::LdapError::LdapResult { result });
        let io = map_ldap3_common_error(&ldap3::LdapError::Io {
            source: std::io::Error::other(diagnostic),
        });
        for err in [bind, search, io] {
            for text in [err.to_string(), format!("{err:?}")] {
                assert!(!text.contains("hunter2-placeholder"), "{text}");
                assert!(!text.contains("DSID"), "{text}");
                assert!(!text.contains("secret-match"), "{text}");
            }
        }
        assert!(matches!(
            map_ldap3_bind_error(&ldap3::LdapError::LdapResult {
                result: ldap3::LdapResult {
                    rc: 49,
                    matched: String::new(),
                    text: diagnostic.to_owned(),
                    refs: vec![],
                    ctrls: vec![],
                }
            }),
            LdapError::BindFailed {
                code: Some(49),
                message: "invalidCredentials"
            }
        ));
    }

    #[test]
    fn filter_redaction_keeps_structure_and_drops_values() {
        assert_eq!(
            redact_filter(r"(&(objectClass=person)(|(uid=alice\2a)(mail~=a@b))(!(cn>=x)))"),
            "(&(objectClass=?)(|(uid=?)(mail~=?))(!(cn>=?)))"
        );
        assert_eq!(redact_filter("(secret-value)"), "(?)");
        assert_eq!(redact_filter("not a filter hunter2"), "[REDACTED]");
    }
}
