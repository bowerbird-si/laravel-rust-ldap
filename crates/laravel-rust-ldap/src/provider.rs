//! Laravel for Rust service provider registering [`LdapConfig`], [`LdapManager`],
//! [`LdapClient`], and [`LdapAuthenticator`].

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel_rust_ldap_core::{LdapClient, LdapConnectionConfig};

use crate::auth::{LdapAuthenticator, LdapUserMapping};
use crate::config::LdapConfig;
use crate::manager::LdapManager;

/// Service provider that discovers [`LdapConfig`] from the environment and registers singleton
/// [`LdapManager`], [`LdapClient`], and [`LdapAuthenticator`] instances in the Laravel container.
///
/// PHP equivalent: `LdapRecord\Laravel\LdapServiceProvider` and
/// `LdapRecord\Laravel\LdapAuthServiceProvider`.
///
/// ```ignore
/// use laravel::foundation::Application;
/// use laravel_rust_ldap::LdapServiceProvider;
///
/// Application::configure().with_providers(|providers| {
///     providers.add(LdapServiceProvider::new());
/// });
/// ```
#[derive(Debug, Default, Clone)]
pub struct LdapServiceProvider {
    config_override: Option<LdapConnectionConfig>,
    mapping_override: Option<LdapUserMapping>,
}

impl LdapServiceProvider {
    /// Creates a service provider that configures LDAP from [`LdapConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the connection configuration explicitly (useful in tests or multi-tenant apps).
    #[must_use]
    pub fn with_config(mut self, config: LdapConnectionConfig) -> Self {
        self.config_override = Some(config);
        self
    }

    /// Overrides the user attribute mapping explicitly.
    #[must_use]
    pub fn with_user_mapping(mut self, mapping: LdapUserMapping) -> Self {
        self.mapping_override = Some(mapping);
        self
    }
}

impl ServiceProvider for LdapServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let override_cfg = self.config_override.clone();
        app.singleton(move |container: Container| {
            let override_cfg = override_cfg.clone();
            async move {
                let (default_name, conn_cfg) = match override_cfg {
                    Some(cfg) => ("default".to_owned(), cfg),
                    None => {
                        let section = container.config().section::<LdapConfig>();
                        let name = section.default_connection.clone();
                        let cfg = section
                            .to_connection_config()
                            .map_err(|err| laravel::Error::msg(err.to_string()))?;
                        (name, cfg)
                    }
                };
                let client = LdapClient::new(conn_cfg).map_err(|err| laravel::Error::msg(err.to_string()))?;
                Ok(LdapManager::with_default(default_name, client))
            }
        });

        app.singleton(|container: Container| async move {
            let manager = container.resolve::<LdapManager>().await?;
            manager
                .default_connection()
                .map_err(|err| laravel::Error::msg(err.to_string()))
        });

        let override_mapping = self.mapping_override.clone();
        app.singleton(move |container: Container| {
            let override_mapping = override_mapping.clone();
            async move {
                let client = (*container.resolve::<LdapClient>().await?).clone();
                let mapping = match override_mapping {
                    Some(m) => m,
                    None => container.config().section::<LdapConfig>().user_mapping(),
                };
                Ok(LdapAuthenticator::new(client, mapping))
            }
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        if let Some(ref cfg) = self.config_override {
            cfg.validate()
                .map_err(|err| laravel::Error::msg(err.to_string()))?;
        } else {
            let section = app.config().section::<LdapConfig>();
            if section.is_configured() {
                section
                    .to_connection_config()
                    .map_err(|err| laravel::Error::msg(err.to_string()))?;
            }
        }
        Ok(())
    }
}
