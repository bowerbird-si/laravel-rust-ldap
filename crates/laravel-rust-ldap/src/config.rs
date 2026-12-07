//! Laravel for Rust configuration section (`LdapConfig`) loaded from `LDAP_*` environment
//! variables.
//!
//! Supports both `directorytree/ldaprecord-laravel` (`config/ldap.php`) and BookStack
//! (`config/services.php` `services.ldap`) environment variable names.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use laravel::config::{Env, Section};
use laravel_rust_ldap_core::{
    DEFAULT_LDAP_PORT, DEFAULT_LDAPS_PORT, GroupQueryOptions, LdapConnectionConfig, LdapError, Result,
    TlsMode, redact_host,
};
use zeroize::Zeroizing;

use crate::auth::LdapUserMapping;

/// LDAP settings loaded from the Laravel environment (`LDAP_*`).
///
/// Mirrors `config/ldap.php` in `directorytree/ldaprecord-laravel` and `config/services.php`
/// (`services.ldap`) in BookStack.
///
/// | Field | Variable(s) | Default |
/// | --- | --- | --- |
/// | `default_connection` | `LDAP_CONNECTION` | `"default"` |
/// | `hosts` | `LDAP_HOSTS`, `LDAP_HOST`, or `LDAP_SERVER` | `[]` |
/// | `port` | `LDAP_PORT` | `389` (`636` with `LDAP_SSL=true`) |
/// | `base_dn` | `LDAP_BASE_DN` | `""` |
/// | `username` | `LDAP_USERNAME` or `LDAP_DN` | `None` |
/// | `password` | `LDAP_PASSWORD` or `LDAP_PASS` | `""` (redacted, zeroized) |
/// | `timeout_seconds` | `LDAP_TIMEOUT` | `5` |
/// | `use_ssl` | `LDAP_SSL` | `false` |
/// | `use_starttls` | `LDAP_STARTTLS`, `LDAP_START_TLS`, or `LDAP_TLS` | `true` |
/// | `tls_ca_cert` | `LDAP_TLS_CA_CERT` | `None` |
/// | `allow_invalid_certs_for_testing` | `LDAP_TLS_INSECURE` | `false` |
/// | `follow_referrals` | `LDAP_FOLLOW_REFERRALS` | `false` |
/// | `version` | `LDAP_VERSION` | `3` |
/// | `user_filter` | `LDAP_USER_FILTER` | `"(&(uid={user}))"` |
/// | `id_attribute` | `LDAP_ID_ATTRIBUTE` | `"uid"` |
/// | `email_attribute` | `LDAP_EMAIL_ATTRIBUTE` | `"mail"` |
/// | `display_name_attribute` | `LDAP_DISPLAY_NAME_ATTRIBUTE` | `"cn"` |
/// | `group_attribute` | `LDAP_GROUP_ATTRIBUTE` | `"memberOf"` |
/// | `thumbnail_attribute` | `LDAP_THUMBNAIL_ATTRIBUTE` | `None` |
/// | `sync_groups` | `LDAP_USER_TO_GROUPS` | `false` |
///
/// `password` is always redacted in [`fmt::Debug`] output and zeroized on drop via [`Zeroizing`].
/// Host entries are shown only when they are a plain host or `ldap(s)://host[:port]`; anything
/// else (such as `ldap://user:password@host`) is shown as `[REDACTED]`.
///
/// A password without a username is a configuration error ([`LdapError::Configuration`] from
/// [`LdapConfig::to_connection_config`]), never a silent anonymous bind.
///
/// ```
/// use laravel::config::Env;
/// use laravel_rust_ldap::LdapConfig;
///
/// let env = Env::from_iter([
///     ("LDAP_HOST", "ldap.example.com"),
///     ("LDAP_BASE_DN", "dc=example,dc=com"),
///     ("LDAP_USERNAME", "cn=svc,dc=example,dc=com"),
///     ("LDAP_PASSWORD", "top-secret-password"),
/// ]);
/// let cfg = LdapConfig::from_env(&env);
/// assert!(cfg.is_configured());
/// assert_eq!(cfg.hosts, vec!["ldap.example.com"]);
/// assert!(!format!("{cfg:?}").contains("top-secret-password"));
/// ```
#[derive(Clone, Section)]
pub struct LdapConfig {
    /// Default connection name (`LDAP_CONNECTION`, default `"default"`).
    #[env("LDAP_CONNECTION", default = "default")]
    pub default_connection: String,
    /// LDAP hosts (`LDAP_HOSTS` comma/space-separated, `LDAP_HOST`, or `LDAP_SERVER`).
    #[env(with = hosts_from_env, default = Vec::new())]
    pub hosts: Vec<String>,
    /// Default TCP port (`LDAP_PORT`, default `389`).
    #[env("LDAP_PORT", default = DEFAULT_LDAP_PORT)]
    pub port: u16,
    /// Base Distinguished Name (`LDAP_BASE_DN`).
    #[env("LDAP_BASE_DN", default = "")]
    pub base_dn: String,
    /// Service account bind DN (`LDAP_USERNAME` or `LDAP_DN`).
    #[env(with = username_from_env)]
    pub username: Option<String>,
    /// Service account password (`LDAP_PASSWORD` or `LDAP_PASS`). Redacted in `Debug` and zeroized
    /// on drop.
    #[env(with = password_from_env, default = Zeroizing::new(String::new()))]
    pub password: Zeroizing<String>,
    /// Connection and operation timeout in seconds (`LDAP_TIMEOUT`, default `5`).
    #[env("LDAP_TIMEOUT", default = 5)]
    pub timeout_seconds: u64,
    /// Use implicit TLS over `ldaps://` (`LDAP_SSL`, default `false`).
    #[env("LDAP_SSL", default = false)]
    pub use_ssl: bool,
    /// Use mandatory RFC 4511 StartTLS over `ldap://` (`LDAP_STARTTLS`, `LDAP_START_TLS`, or
    /// `LDAP_TLS`, default `true`).
    #[env(with = starttls_from_env, default = true)]
    pub use_starttls: bool,
    /// Optional custom CA certificate (inline PEM starting with `-----BEGIN` or file path;
    /// `LDAP_TLS_CA_CERT`).
    #[env("LDAP_TLS_CA_CERT")]
    pub tls_ca_cert: Option<String>,
    /// Test-only escape hatch disabling TLS certificate verification (`LDAP_TLS_INSECURE`,
    /// default `false`). Never enable in production.
    #[env("LDAP_TLS_INSECURE", default = false)]
    pub allow_invalid_certs_for_testing: bool,
    /// Whether referral following is requested (`LDAP_FOLLOW_REFERRALS`, default `false`).
    #[env("LDAP_FOLLOW_REFERRALS", default = false)]
    pub follow_referrals: bool,
    /// LDAP protocol version (`LDAP_VERSION`, default `3`).
    #[env("LDAP_VERSION", default = 3)]
    pub version: u8,
    /// User lookup filter template (`LDAP_USER_FILTER`, default `"(&(uid={user}))"`).
    #[env("LDAP_USER_FILTER", default = "(&(uid={user}))")]
    pub user_filter: String,
    /// User unique identifier attribute (`LDAP_ID_ATTRIBUTE`, default `"uid"`).
    #[env("LDAP_ID_ATTRIBUTE", default = "uid")]
    pub id_attribute: String,
    /// User email attribute (`LDAP_EMAIL_ATTRIBUTE`, default `"mail"`).
    #[env("LDAP_EMAIL_ATTRIBUTE", default = "mail")]
    pub email_attribute: String,
    /// User display name attribute(s), optionally `|`-separated (`LDAP_DISPLAY_NAME_ATTRIBUTE`,
    /// default `"cn"`).
    #[env("LDAP_DISPLAY_NAME_ATTRIBUTE", default = "cn")]
    pub display_name_attribute: String,
    /// User/group membership attribute (`LDAP_GROUP_ATTRIBUTE`, default `"memberOf"`).
    #[env("LDAP_GROUP_ATTRIBUTE", default = "memberOf")]
    pub group_attribute: String,
    /// Optional binary avatar/thumbnail attribute (`LDAP_THUMBNAIL_ATTRIBUTE`).
    #[env("LDAP_THUMBNAIL_ATTRIBUTE")]
    pub thumbnail_attribute: Option<String>,
    /// Whether to resolve user groups during authentication (`LDAP_USER_TO_GROUPS`, default `false`).
    #[env("LDAP_USER_TO_GROUPS", default = false)]
    pub sync_groups: bool,
}

impl fmt::Debug for LdapConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapConfig")
            .field("default_connection", &self.default_connection)
            .field(
                "hosts",
                &self.hosts.iter().map(|h| redact_host(h)).collect::<Vec<_>>(),
            )
            .field("port", &self.port)
            .field("base_dn", &self.base_dn)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("timeout_seconds", &self.timeout_seconds)
            .field("use_ssl", &self.use_ssl)
            .field("use_starttls", &self.use_starttls)
            .field("tls_ca_cert", &self.tls_ca_cert.as_ref().map(|_| "[SET]"))
            .field(
                "allow_invalid_certs_for_testing",
                &self.allow_invalid_certs_for_testing,
            )
            .field("follow_referrals", &self.follow_referrals)
            .field("version", &self.version)
            .field("user_filter", &self.user_filter)
            .field("id_attribute", &self.id_attribute)
            .field("email_attribute", &self.email_attribute)
            .field("display_name_attribute", &self.display_name_attribute)
            .field("group_attribute", &self.group_attribute)
            .field("thumbnail_attribute", &self.thumbnail_attribute)
            .field("sync_groups", &self.sync_groups)
            .finish()
    }
}

impl LdapConfig {
    /// Returns `true` when at least one LDAP host has been configured.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.hosts.iter().any(|h| !h.trim().is_empty())
    }

    /// Converts this Laravel configuration section into a validated [`LdapConnectionConfig`].
    pub fn to_connection_config(&self) -> Result<LdapConnectionConfig> {
        let hosts: Vec<String> = self
            .hosts
            .iter()
            .map(|h| h.trim())
            .filter(|h| !h.is_empty())
            .map(ToOwned::to_owned)
            .collect();

        let tls_mode = if self.use_ssl || hosts.iter().all(|h| h.starts_with("ldaps://")) && !hosts.is_empty()
        {
            TlsMode::Ldaps
        } else if self.use_starttls {
            TlsMode::StartTls
        } else {
            TlsMode::Plain
        };

        let port = if tls_mode == TlsMode::Ldaps && self.port == DEFAULT_LDAP_PORT {
            DEFAULT_LDAPS_PORT
        } else {
            self.port
        };

        let mut cfg = LdapConnectionConfig::with_hosts(hosts)
            .with_port(port)
            .with_tls_mode(tls_mode)
            .with_base_dn(self.base_dn.trim())
            .with_timeout(Duration::from_secs(self.timeout_seconds));

        cfg.follow_referrals = self.follow_referrals;
        cfg.allow_invalid_certs_for_testing = self.allow_invalid_certs_for_testing;
        cfg.version = self.version;

        let username = self
            .username
            .as_deref()
            .map(str::trim)
            .filter(|dn| !dn.is_empty());
        match (username, self.password.is_empty()) {
            (Some(dn), false) => {
                cfg.bind_dn = Some(dn.to_owned());
                cfg.bind_password = Some(self.password.clone());
            }
            // A DN without a password fails at bind time with `PasswordRequired`.
            (Some(dn), true) => cfg.bind_dn = Some(dn.to_owned()),
            (None, false) => {
                return Err(LdapError::Configuration(
                    "LDAP_PASSWORD is set but LDAP_USERNAME (or LDAP_DN) is empty; set both, or \
                     neither for an anonymous bind"
                        .to_owned(),
                ));
            }
            (None, true) => {}
        }

        if let Some(ref ca) = self.tls_ca_cert {
            let trimmed = ca.trim();
            if !trimmed.is_empty() {
                if trimmed.contains("-----BEGIN") {
                    cfg.tls_ca_cert_pem = Some(trimmed.to_owned());
                } else {
                    cfg.tls_ca_cert_path = Some(PathBuf::from(trimmed));
                }
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }

    /// Builds an [`LdapUserMapping`] matching this configuration's attribute and filter settings.
    #[must_use]
    pub fn user_mapping(&self) -> LdapUserMapping {
        LdapUserMapping {
            user_filter: self.user_filter.clone(),
            id_attribute: self.id_attribute.clone(),
            email_attribute: self.email_attribute.clone(),
            display_name_attribute: self.display_name_attribute.clone(),
            thumbnail_attribute: self
                .thumbnail_attribute
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            group_attribute: self.group_attribute.clone(),
            sync_groups: self.sync_groups,
            group_options: GroupQueryOptions::member_of(self.group_attribute.clone(), true),
        }
    }
}

fn hosts_from_env(env: &Env) -> Option<Vec<String>> {
    let raw = env
        .get::<String>("LDAP_HOSTS")
        .or_else(|| env.get::<String>("LDAP_HOST"))
        .or_else(|| env.get::<String>("LDAP_SERVER"))?;
    let list: Vec<String> = raw
        .split([',', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    Some(list)
}

fn username_from_env(env: &Env) -> Option<String> {
    env.get::<String>("LDAP_USERNAME")
        .or_else(|| env.get::<String>("LDAP_DN"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn password_from_env(env: &Env) -> Option<Zeroizing<String>> {
    env.get::<String>("LDAP_PASSWORD")
        .or_else(|| env.get::<String>("LDAP_PASS"))
        .map(Zeroizing::new)
}

fn starttls_from_env(env: &Env) -> Option<bool> {
    env.get::<bool>("LDAP_STARTTLS")
        .or_else(|| env.get::<bool>("LDAP_START_TLS"))
        .or_else(|| env.get::<bool>("LDAP_TLS"))
}
