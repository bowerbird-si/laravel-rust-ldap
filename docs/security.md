# Security

Review the transport defaults, RFC 4513 empty-password bind guard, filter-injection defenses, and secret handling enforced by `laravel-rust-ldap`, plus application responsibilities.

## Enforced protections

| Boundary | Enforced check |
| --- | --- |
| Pure-Rust TLS | Uses `ldap3` (`tls-rustls-ring`) and `rustls` (`ring` provider) with no OpenSSL, `native-tls`, or C `libldap` linkage. |
| Transport default | `LdapConnectionConfig` defaults to `TlsMode::StartTls` (mandatory RFC 4511 StartTLS before any bind); a failed StartTLS fails the connection, never falling back to plaintext. An `ldap://` host uses StartTLS in every mode except `TlsMode::Plain`. `TlsMode::Ldaps` (`ldaps://`) is also supported. |
| Certificate verification | Strictly enabled by default using OS roots, Mozilla `webpki-roots`, and optional custom PEM CA bundles (`tls_ca_cert_pem` or `tls_ca_cert_path`, added to those roots). An unreadable or invalid bundle is an error when the client is created. Disabling verification requires setting `allow_invalid_certs_for_testing = true`. |
| Host entries | Hosts must be `host`, `host:port`, `ldap://host[:port]` or `ldaps://host[:port]`. User information (`user:password@`), paths, queries and fragments are rejected, and the error never repeats an entry that could hold a credential. |
| Empty-password bind guard (RFC 4513 §5.1.2) | `LdapClient::bind_user`, `authenticate_user`, `authenticate_query`, and `LdapAuthenticator::attempt` unconditionally reject empty or whitespace-only DNs/usernames, empty passwords, and any NUL byte (`\0`) before touching the transport. Explicit anonymous service binds must call `bind_anonymous()`. |
| Filter and DN injection | `QueryBuilder` escapes all predicate values and attribute names automatically. `render_user_filter` escapes the username for `${user}` / `{user}` in one pass (a username containing `{user}` is not expanded again), checks the template on its own first, and rejects unbalanced parentheses, empty `()`, bad `\` escapes, missing placeholders, and raw NUL bytes. Every filter is checked the same way before it is sent. `DistinguishedNameBuilder` refuses attribute types that are not RFC 4514 names or OIDs. |
| Ambiguous user lookups | `find_user`, `find_user_by_filter`, `authenticate_user` and `authenticate_query` always request 2 matches (whatever limit a query sets) and fail closed with `LdapError::AmbiguousUser { count }` if more than one entry matches. |
| Bind state | Clones of an `LdapClient` share one connection and one session lock. A login's user bind and the service-account rebind after it run under that lock, so no other operation runs as the end user. If the rebind fails, the connection is closed and the error returned. After an I/O error or timeout, the connection is replaced. |
| Referral suppression | Referrals are never chased, whatever `follow_referrals` (`LDAP_FOLLOW_REFERRALS`) says; referral entries in search results are dropped and a referral result is an error. |
| Recursive group bounds | `user_groups` (`MemberOf` mode) deduplicates normalized DNs to prevent cycles and caps traversal depth (default `8`) and discovered groups (default `256`), so a lookup sends at most `max_groups` reads. Groups that no longer exist are kept but not traversed. |
| Result size | Searches without a limit are sent with `default_size_limit` (default `1000`); every network operation has the configured timeout (default 5 seconds). |
| Secret hygiene | Service bind passwords use `Zeroizing<String>`, every config/transport/client `Debug` implementation prints `[REDACTED]`, `MockTransport` does not record passwords, and `LdapError` messages never echo bind passwords. |

## What your application must still do

- **Use one client per end-user session if you call `bind_user` yourself:** `bind_user` leaves the shared connection bound as that user until the next bind. `LdapAuthenticator::attempt` and `authenticate_user` restore the service account for you.
- **Use `TlsMode::StartTls` or `TlsMode::Ldaps` in production:** Never set `allow_invalid_certs_for_testing = true` (`LDAP_TLS_INSECURE=true`) or `TlsMode::Plain` outside isolated test environments.
- **Rate-limit login endpoints:** Enforce per-IP and per-account rate limiting before calling `LdapAuthenticator::attempt` so attackers cannot trigger Active Directory account lockouts or password spraying.
- **Use a least-privilege service bind account:** Grant the service account (`LDAP_USERNAME`) read-only search permissions on the user and group OUs only.
- **Keep `LDAP_USER_FILTER` operator-controlled:** Treat filter templates as trusted configuration, never as untrusted request input.
- **Bind local accounts on an immutable identifier:** Prefer linking local users by `objectGUID` (`BIN;objectGUID`) or `entryUUID` rather than mutable `mail` or `cn` attributes.

## Reporting vulnerabilities

See the repository [security policy](../SECURITY.md) for how to report a vulnerability privately.
