//! Rust port of directorytree/ldaprecord-laravel: pure-Rust LDAP client, RFC 4515/4514 escaping, directory queries, and Laravel auth adapter.
//!
//! Upstream: <https://github.com/DirectoryTree/LdapRecord-Laravel>
//!
//! ```
//! assert_eq!(laravel_rust_ldap::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_ldap::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
