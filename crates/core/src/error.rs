//! Typed errors for `laravel-rust-ldap-core`.
//!
//! Error messages never include bind passwords, other credentials, raw host entries or the
//! directory server's diagnostic text: server failures carry the LDAP result code and a fixed
//! local description.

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
        /// Fixed local description of the result code (see [`result_code_name`]). Never the
        /// server's diagnostic text, which can echo request data.
        message: &'static str,
    },

    /// LDAP search operation failed, or a user lookup did not complete
    /// (code `4`, `sizeLimitExceeded`).
    #[error("LDAP search failed (code {code:?}): {message}")]
    SearchFailed {
        /// LDAP result code when reported by the server.
        code: Option<u32>,
        /// Fixed local description of the result code (see [`result_code_name`]).
        message: &'static str,
    },

    /// Operation exceeded the configured timeout.
    #[error("LDAP operation timed out")]
    Timeout,

    /// Transport I/O error.
    #[error("LDAP transport error: {0}")]
    Transport(String),

    /// The directory server sent a message the client could not decode. The connection is closed.
    #[error("LDAP protocol error: {0}")]
    Protocol(String),
}

/// Returns the RFC 4511 name of an LDAP result code (`49` gives `"invalidCredentials"`), or
/// `"unknown result code"` for a code this crate does not name.
///
/// ```
/// use laravel_rust_ldap_core::error::result_code_name;
///
/// assert_eq!(result_code_name(49), "invalidCredentials");
/// assert_eq!(result_code_name(4), "sizeLimitExceeded");
/// assert_eq!(result_code_name(9999), "unknown result code");
/// ```
#[must_use]
pub fn result_code_name(code: u32) -> &'static str {
    match code {
        0 => "success",
        1 => "operationsError",
        2 => "protocolError",
        3 => "timeLimitExceeded",
        4 => "sizeLimitExceeded",
        7 => "authMethodNotSupported",
        8 => "strongerAuthRequired",
        10 => "referral",
        11 => "adminLimitExceeded",
        12 => "unavailableCriticalExtension",
        13 => "confidentialityRequired",
        14 => "saslBindInProgress",
        16 => "noSuchAttribute",
        17 => "undefinedAttributeType",
        18 => "inappropriateMatching",
        19 => "constraintViolation",
        21 => "invalidAttributeSyntax",
        32 => "noSuchObject",
        33 => "aliasProblem",
        34 => "invalidDNSyntax",
        36 => "aliasDereferencingProblem",
        48 => "inappropriateAuthentication",
        49 => "invalidCredentials",
        50 => "insufficientAccessRights",
        51 => "busy",
        52 => "unavailable",
        53 => "unwillingToPerform",
        54 => "loopDetect",
        64 => "namingViolation",
        65 => "objectClassViolation",
        80 => "other",
        _ => "unknown result code",
    }
}
