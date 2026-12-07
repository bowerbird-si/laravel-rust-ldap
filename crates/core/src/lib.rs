//! Framework-free pure-Rust LDAP library ported from
//! [`directorytree/ldaprecord`](https://github.com/DirectoryTree/LdapRecord).
//! Community package, not affiliated with Laravel.
//!
//! Provides RFC 4515 search filter escaping, RFC 4514 Distinguished Name parsing and escaping,
//! a fluent LDAP query builder, Active Directory GUID helpers, an async pure-Rust `ldap3` +
//! `rustls` transport, RFC 4513 section 5.1.2 empty-password bind protection, and an offline
//! [`MockTransport`] for tests.
//!
//! ```
//! use laravel_rust_ldap_core::{DistinguishedName, QueryBuilder, escape_filter_value};
//!
//! assert_eq!(escape_filter_value("admin)(|(uid=*"), r"admin\29\28|\28uid=\2a");
//!
//! let dn = DistinguishedName::parse(r"cn=Doe\, Jane,ou=Users,dc=example,dc=com")?;
//! assert_eq!(dn.first_value(), Some("Doe, Jane"));
//!
//! let filter = QueryBuilder::new()
//!     .where_equals("objectclass", "person")
//!     .where_equals("uid", "jdoe")
//!     .compile();
//! assert_eq!(filter, "(&(objectclass=person)(uid=jdoe))");
//! # Ok::<(), laravel_rust_ldap_core::LdapError>(())
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod client;
pub mod config;
pub mod dn;
pub mod entry;
pub mod error;
pub mod escape;
pub mod filter;
pub mod guid;
pub mod testing;
pub mod transport;

pub use client::{GroupLookupStrategy, GroupQueryOptions, LdapClient, ResolvedGroups, extract_group_names};
pub use config::{
    DEFAULT_LDAP_PORT, DEFAULT_LDAPS_PORT, LdapConnectionConfig, TlsMode, parse_server_url, redact_host,
};
pub use dn::{DistinguishedName, DistinguishedNameBuilder, Rdn};
pub use entry::{AttributeValue, LdapEntry};
pub use error::{LdapError, Result, result_code_name};
pub use escape::{
    EscapeFlags, escape_bytes, escape_dn_and_filter, escape_dn_bytes, escape_dn_value, escape_dn_with_ignore,
    escape_filter_bytes, escape_filter_value, escape_filter_with_ignore, escape_value, render_user_filter,
    render_user_filter_hex, unescape_hex, unescape_hex_bytes, validate_filter_syntax,
};
pub use filter::{Filter, OID_MATCHING_RULE_IN_CHAIN, Operator, QueryBuilder, SearchScope};
pub use guid::{Guid, format_big_endian_uuid};
pub use testing::{MockTransport, RecordedBind, RecordedSearch};
pub use transport::{
    BoxFuture, Ldap3Transport, LdapTransport, SearchRequest, SearchResponse, TransportSession,
};
