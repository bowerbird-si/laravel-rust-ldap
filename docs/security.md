# Security

Review the transport defaults, RFC 4513 empty-password bind guard, filter-injection defenses, and secret handling enforced by `laravel-rust-ldap`, plus application responsibilities.

## Enforced protections

| Boundary | Enforced check |
| --- | --- |
| Pure-Rust TLS | Uses `ldap3` (`tls-rustls-ring`) and `rustls` (`ring` provider) with no OpenSSL, `native-tls`, or C `libldap` linkage. |
| Transport default | `LdapConnectionConfig` defaults to `TlsMode::StartTls` (mandatory RFC 4511 StartTLS before any bind). `TlsMode::Ldaps` (`ldaps://`) is also supported. |
| Certificate verification | Strictly enabled by default using OS roots, Mozilla `webpki-roots`, and optional custom PEM CA bundles (`tls_ca_cert_pem` or `tls_ca_cert_path`). Disabling verification requires setting `allow_invalid_certs_for_testing = true`. |
| Empty-password bind guard (RFC 4513 §5.1.2) | `LdapClient::bind_user`, `authenticate_user`, `authenticate_query`, and `LdapAuthenticator::attempt` unconditionally reject empty or whitespace-only DNs/usernames, empty passwords, and any NUL byte (`\0`) before touching the transport. Explicit anonymous service binds must call `bind_anonymous()`. |
| Filter and DN injection | `QueryBuilder` escapes all predicate values and attribute names automatically. `render_user_filter` always applies `escape_filter_value` to `${user}` / `{user}` and rejects unbalanced parentheses, missing placeholders, and raw NUL bytes. |
| Ambiguous user lookups | `find_user`, `find_user_by_filter`, and `authenticate_user` request up to 2 matches and fail closed with `LdapError::AmbiguousUser { count }` if more than one entry matches. |
| Referral suppression | `follow_referrals` defaults to `false`, and `Ldap3Transport` skips referral entries returned during search rather than chasing external LDAP URLs. |
| Recursive group bounds | `user_groups` (`MemberOf` mode) deduplicates normalized DNs to prevent cycles and caps traversal depth (default `8`) and total visited groups (default `256`). |
| Secret hygiene | Service bind passwords use `Zeroizing<String>`, every config/transport/client `Debug` implementation prints `[REDACTED]`, `MockTransport` does not record passwords, and `LdapError` messages never echo bind passwords. |

## What your application must still do

- **Use `TlsMode::StartTls` or `TlsMode::Ldaps` in production:** Never set `allow_invalid_certs_for_testing = true` (`LDAP_TLS_INSECURE=true`) or `TlsMode::Plain` outside isolated test environments.
- **Rate-limit login endpoints:** Enforce per-IP and per-account rate limiting before calling `LdapAuthenticator::attempt` so attackers cannot trigger Active Directory account lockouts or password spraying.
- **Use a least-privilege service bind account:** Grant the service account (`LDAP_USERNAME`) read-only search permissions on the user and group OUs only.
- **Keep `LDAP_USER_FILTER` operator-controlled:** Treat filter templates as trusted configuration, never as untrusted request input.
- **Bind local accounts on an immutable identifier:** Prefer linking local users by `objectGUID` (`BIN;objectGUID`) or `entryUUID` rather than mutable `mail` or `cn` attributes.

## Reporting vulnerabilities

See the repository [security policy](../SECURITY.md) for how to report a vulnerability privately.
