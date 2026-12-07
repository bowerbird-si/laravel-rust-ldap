//! Typed errors for `laravel-rust-ldap-core`.
//!
//! Error messages never include bind passwords or other credentials.

use thiserror::Error;

/// Result alias using [`LdapError`].
pub type Result<T> = std::result::Result<T, LdapError>;

/// Errors returned by LDAP escaping, parsing, configuration, transport, and authentication calls.
///
/// Mirrors `LdapRecord\LdapRecordException`, `LdapRecord\Auth\BindException`,
/// `LdapRecord\Auth\UsernameRequiredException`, `LdapRecord\Auth\PasswordRequiredException`,
/// `LdapRecord\Configuration\ConfigurationException`, and
/// `LdapRecord\Query\MultipleObjectsFoundException`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LdapError {
    /// Invalid or incomplete client configuration.
    #[error("LDAP configuration error: {0}")]
    Configuration(String),

    /// An empty or malformed Distinguished Name.
    #[error("invalid Distinguished Name: {0}")]
    InvalidDn(String),

    /// An invalid LDAP filter or template.
    #[error("invalid LDAP filter: {0}")]
    InvalidFilter(String),

    /// An invalid Active Directory GUID or binary UUID.
    #[error("invalid GUID: {0}")]
    InvalidGuid(String),

    /// User authentication rejected because the username or DN was empty or contained NUL bytes.
    #[error("LDAP username/DN is required and must not contain NUL bytes")]
    UsernameRequired,

    /// User authentication rejected because the password was empty or contained NUL bytes
    /// (RFC 4513 section 5.1.2 empty-password bind guard).
    #[error("LDAP password is required and must not be empty or contain NUL bytes")]
    PasswordRequired,

    /// A user lookup matched more than one entry and failed closed.
    #[error("ambiguous LDAP user lookup: matched {count} entries (expected at most 1)")]
    AmbiguousUser {
        /// Number of directory entries matched by the filter.
        count: usize,
    },

    /// TLS configuration or certificate error.
    #[error("LDAP TLS error: {0}")]
    Tls(String),

    /// Network connection or StartTLS negotiation failed.
    #[error("LDAP connection failed: {0}")]
    Connection(String),

    /// LDAP bind operation was rejected by the directory server.
    #[error("LDAP bind failed (code {code:?}): {message}")]
    BindFailed {
        /// LDAP result code when reported by the server.
        code: Option<u32>,
        /// Diagnostic message (never containing credentials).
        message: String,
    },

    /// LDAP search operation failed.
    #[error("LDAP search failed (code {code:?}): {message}")]
    SearchFailed {
        /// LDAP result code when reported by the server.
        code: Option<u32>,
        /// Diagnostic message.
        message: String,
    },

    /// Operation exceeded the configured timeout.
    #[error("LDAP operation timed out")]
    Timeout,

    /// Transport I/O or protocol error.
    #[error("LDAP transport error: {0}")]
    Transport(String),
}
