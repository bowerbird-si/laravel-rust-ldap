//! Multi-connection LDAP manager for Laravel for Rust.
//!
//! Mirrors `LdapRecord\Container` and `LdapRecord\Laravel\LdapRecord` connection management.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use laravel_rust_ldap_core::{LdapClient, LdapError, Result};

/// Registry of named [`LdapClient`] connections with a configured default connection.
///
/// PHP equivalent: `LdapRecord\Container` / `LdapRecord\ConnectionManager`.
///
/// ```
/// use std::sync::Arc;
/// use laravel_rust_ldap::{LdapClient, LdapConnectionConfig, LdapManager, MockTransport};
///
/// let cfg = LdapConnectionConfig::new("ldap.example.com").with_base_dn("dc=example,dc=com");
/// let client = LdapClient::with_transport(cfg, Arc::new(MockTransport::new()))?;
/// let manager = LdapManager::with_default("default", client);
///
/// assert!(manager.default_connection().is_ok());
/// assert_eq!(manager.connection_names(), vec!["default"]);
/// # Ok::<(), laravel_rust_ldap::LdapError>(())
/// ```
#[derive(Clone, Debug)]
pub struct LdapManager {
    default_name: String,
    connections: Arc<RwLock<BTreeMap<String, LdapClient>>>,
}

impl Default for LdapManager {
    fn default() -> Self {
        Self::new("default")
    }
}

impl LdapManager {
    /// Creates an empty [`LdapManager`] with the given default connection name.
    #[must_use]
    pub fn new(default_name: impl Into<String>) -> Self {
        Self {
            default_name: default_name.into(),
            connections: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    /// Creates an [`LdapManager`] seeded with a single default connection.
    #[must_use]
    pub fn with_default(name: impl Into<String>, client: LdapClient) -> Self {
        let name = name.into();
        let mut map = BTreeMap::new();
        map.insert(name.clone(), client);
        Self {
            default_name: name,
            connections: Arc::new(RwLock::new(map)),
        }
    }

    /// Registers or replaces a named connection.
    ///
    /// PHP equivalent: `Container::addConnection`.
    pub fn add_connection(&self, name: impl Into<String>, client: LdapClient) -> Result<()> {
        let mut guard = self
            .connections
            .write()
            .map_err(|_| LdapError::Configuration("LDAP connection registry lock poisoned".to_owned()))?;
        guard.insert(name.into(), client);
        Ok(())
    }

    /// Returns the name of the default connection.
    #[must_use]
    pub fn default_name(&self) -> &str {
        &self.default_name
    }

    /// Returns the default [`LdapClient`] connection.
    ///
    /// PHP equivalent: `Container::getDefaultConnection`.
    pub fn default_connection(&self) -> Result<LdapClient> {
        self.connection(&self.default_name)
    }

    /// Returns a named [`LdapClient`] connection.
    ///
    /// PHP equivalent: `Container::getConnection`.
    pub fn connection(&self, name: &str) -> Result<LdapClient> {
        let guard = self
            .connections
            .read()
            .map_err(|_| LdapError::Configuration("LDAP connection registry lock poisoned".to_owned()))?;
        guard
            .get(name)
            .cloned()
            .ok_or_else(|| LdapError::Configuration(format!("LDAP connection `{name}` is not registered")))
    }

    /// Returns `true` when a connection with `name` is registered.
    #[must_use]
    pub fn has_connection(&self, name: &str) -> bool {
        self.connections
            .read()
            .map(|g| g.contains_key(name))
            .unwrap_or(false)
    }

    /// Lists all registered connection names in sorted order.
    #[must_use]
    pub fn connection_names(&self) -> Vec<String> {
        self.connections
            .read()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default()
    }
}
