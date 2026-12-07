//! Rust port of [`directorytree/ldaprecord-laravel`](https://github.com/DirectoryTree/LdapRecord-Laravel):
//! pure-Rust LDAP client, RFC 4515/4514 escaping, Distinguished Name parsing, fluent directory
//! query builder, and Laravel for Rust authentication adapter.
//! Community package, not affiliated with Laravel.
//!
//! Framework-free LDAP logic lives in [`laravel_rust_ldap_core`] and is re-exported here alongside
//! [`LdapConfig`], [`LdapManager`], [`LdapAuthenticator`], and [`LdapServiceProvider`] for
//! Laravel for Rust `0.2`.
//!
//! ```
//! use laravel_rust_ldap::{DistinguishedName, QueryBuilder, escape_filter_value};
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
//! # Ok::<(), laravel_rust_ldap::LdapError>(())
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod auth;
pub mod config;
pub mod manager;
pub mod provider;

pub use auth::{LdapAuthResult, LdapAuthenticator, LdapUserMapping};
pub use config::LdapConfig;
pub use laravel_rust_ldap_core as core;
pub use laravel_rust_ldap_core::*;
pub use manager::LdapManager;
pub use provider::LdapServiceProvider;

/// The version of `laravel-rust-ldap`.
///
/// ```
/// assert!(!laravel_rust_ldap::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
