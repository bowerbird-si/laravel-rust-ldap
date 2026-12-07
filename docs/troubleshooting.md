# Troubleshooting

Diagnose `LdapError` variants, StartTLS and custom CA failures, password-only configs, ambiguous user lookups, and referral suppression.

## `LdapError` reference

| Variant | Trigger | Typical fix |
| --- | --- | --- |
| `LdapError::Configuration(msg)` | Empty hosts, host carrying `user:pass@` or path/query, `LDAP_PASSWORD` without `LDAP_USERNAME`, unknown connection name, or invalid settings. | Fix `LDAP_*` env vars or `LdapConnectionConfig`; use bare `host[:port]` or `ldap(s)://host[:port]`. |
| `LdapError::InvalidDn(msg)` | Empty or malformed Distinguished Name or invalid attribute type in `DistinguishedNameBuilder::try_build`. | Pass a valid RFC 4514 DN and alphanumeric/OID attribute types. |
| `LdapError::InvalidFilter(msg)` | Unbalanced parentheses, empty `()`, invalid `\XX` escape, raw NUL byte, or missing `{user}` / `${user}` placeholder in `LDAP_USER_FILTER`. | Validate filter syntax and include `{user}` or `${user}` in user filter templates. |
| `LdapError::InvalidGuid(msg)` | Malformed UUID string or byte slice length != 16 passed to `Guid`. | Pass a valid 16-byte binary `objectGUID` or canonical UUID string. |
| `LdapError::UsernameRequired` | Empty, whitespace-only, or NUL-containing username/DN passed to bind or auth. | Reject empty login forms before calling `LdapAuthenticator::attempt`. |
| `LdapError::PasswordRequired` | Empty or NUL-containing password passed to user/service bind (RFC 4513 §5.1.2). | Require a non-empty password; call `client.bind_anonymous()` explicitly for anonymous binds. |
| `LdapError::AmbiguousUser { count }` | User lookup filter matched more than one directory entry. | Narrow `LDAP_USER_FILTER` or `LDAP_BASE_DN`, or deduplicate conflicting directory entries. |
| `LdapError::Tls(msg)` | Untrusted server certificate, hostname mismatch, StartTLS unsupported, or unreadable/invalid `LDAP_TLS_CA_CERT` PEM. | Provide your internal CA via `LDAP_TLS_CA_CERT` or match the certificate's SAN hostname. |
| `LdapError::Connection(msg)` | TCP connect failure, DNS error, or StartTLS negotiation failure. | Check host, port (`389` StartTLS vs `636` LDAPS), firewall rules, and server StartTLS support. |
| `LdapError::BindFailed { code, message }` | Directory rejected bind (`49` `invalidCredentials`, `8` `strongerAuthRequired`, `13` `confidentialityRequired`). | Verify service bind DN/password and TLS mode; `attempt` maps user `49` to `Ok(None)`. |
| `LdapError::SearchFailed { code, message }` | Search error (`32` `noSuchObject`, `4` `sizeLimitExceeded`, `10` `referral`, `50` `insufficientAccessRights`). | Check `LDAP_BASE_DN`, service account read permissions, or narrow queries to avoid referrals/limits. |
| `LdapError::Timeout` | Connection, bind, or search exceeded `LDAP_TIMEOUT` (default 5 s). | Raise `LDAP_TIMEOUT` or index the lookup attribute on the LDAP server. |
| `LdapError::Transport(msg)` | Underlying socket I/O error (connection is automatically replaced on next call). | Inspect network stability and directory idle-timeout disconnects. |
| `LdapError::Protocol(msg)` | Malformed LDAP message from server (connection is closed immediately). | Check port/protocol alignment (for example sending plaintext to an LDAPS port). |

## Common symptoms and fixes

### Connection fails immediately against a local plaintext `ldap://` directory

- **Cause:** Unlike PHP LdapRecord (which defaults to plaintext), `laravel-rust-ldap` defaults to `TlsMode::StartTls` (`LDAP_STARTTLS=true`) and never falls back to plaintext if StartTLS fails.
- **Fix:** Enable StartTLS or LDAPS (`LDAP_SSL=true`, port `636`) in staging and production. For an isolated local test container that does not speak TLS, disable StartTLS explicitly:

```dotenv
LDAP_STARTTLS=false
```

### `LdapError::Tls` with a corporate or self-signed CA certificate

- **Cause:** Strict `rustls` certificate verification rejects servers signed by private internal CAs unless that CA is configured.
- **Fix:** Supply the PEM certificate path (or inline PEM block starting with `-----BEGIN CERTIFICATE-----`) via `LDAP_TLS_CA_CERT` (or `with_tls_ca_cert_path` / `with_tls_ca_cert_pem`). Keep `LDAP_TLS_INSECURE=false` in production.

### Application fails to boot with `LdapError::Configuration` about `LDAP_PASSWORD`

- **Cause:** `LDAP_PASSWORD` (or `LDAP_PASS`) is non-empty while `LDAP_USERNAME` (or `LDAP_DN`) is unset or blank. To prevent silent fallback to an anonymous bind when a service DN env var is misspelled, `to_connection_config()` rejects password-only configurations.
- **Fix:** Set both `LDAP_USERNAME` and `LDAP_PASSWORD`, or leave both unset if you intentionally want anonymous binds.

### Login fails with `AmbiguousUser { count }` or `SearchFailed { code: Some(4) }`

- **Cause:** User lookups always request 2 entries and fail closed if more than one entry matches (`AmbiguousUser`) or if the directory truncated the search at `sizeLimitExceeded` (`code: Some(4)`).
- **Fix:** Ensure `LDAP_USER_FILTER` matches a unique attribute (such as `(&(sAMAccountName={user}))` or `(&(uid={user}))`) and scope `LDAP_BASE_DN` to the specific users OU rather than a forest root containing duplicate contacts or service accounts.

### `BindFailed { code: Some(49), message: "invalidCredentials" }` omits Active Directory sub-error codes

- **Cause:** For secret hygiene, `BindFailed` and `SearchFailed` expose only the numeric RFC 4511 result code and fixed local name (`result_code_name`), never the directory server's raw diagnostic string.
- **Fix:** Verify the service bind DN/password and check the directory server's own security/audit logs when diagnosing locked, disabled, or password-expired Active Directory accounts.

### `SearchFailed { code: Some(10), message: "referral" }` or missing entries in Active Directory

- **Cause:** To prevent SSRF and credential leakage across untrusted directory servers, `Ldap3Transport` never follows LDAP referrals even if `LDAP_FOLLOW_REFERRALS=true` is set, and drops referral entries from search results.
- **Fix:** Point `LDAP_BASE_DN` at the specific OU holding your users (for example `ou=Users,dc=corp,dc=example,dc=com`) instead of the domain root, or query an Active Directory Global Catalog port (`3268` with StartTLS or `3269` with LDAPS).

### Subsequent service searches run with the wrong identity after calling `bind_user`

- **Cause:** `client.bind_user(dn, password)` binds the shared transport connection as that user and leaves it bound as that user until the next bind.
- **Fix:** Prefer `LdapAuthenticator::attempt` or `client.authenticate_user`, which run the user bind and automatic service-account rebind atomically under the transport's `TransportSession` lock. If you must call `bind_user` directly, create a dedicated `LdapClient` on its own transport.

## Next steps

- Copy Active Directory, OpenLDAP, query, DN, and test patterns from the [Cookbook](cookbook.md).
- Review TLS, empty-password guard, and secret-hygiene guarantees in [Security](security.md).
- Map PHP `directorytree/ldaprecord-laravel` differences in [Migrating from PHP](migrating-from-php.md).
