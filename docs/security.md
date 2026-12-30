# Security

Review transport defaults, RFC 4513 empty-password bind guards, filter-injection defenses, and secret handling in `laravel-rust-ldap`.

## Enforced protections

| Boundary | Enforced check |
| --- | --- |
| Pure-Rust TLS | Uses `ldap3` (`tls-rustls-ring`) and `rustls` (`ring` provider) with no OpenSSL, `native-tls`, or C `libldap` linkage. |
| Transport default | `LdapConnectionConfig` defaults to `TlsMode::StartTls` (mandatory RFC 4511 StartTLS before any bind); a failed StartTLS fails the connection, never falling back to plaintext. An `ldap://` host uses StartTLS in every mode except `TlsMode::Plain`. `TlsMode::Ldaps` (`ldaps://`) is also supported. |
| Certificate verification | Strictly enabled by default using OS roots, Mozilla `webpki-roots`, and optional custom PEM CA bundles (`tls_ca_cert_pem` or `tls_ca_cert_path`, added to those roots). An unreadable or invalid bundle is an error when the client is created. Disabling verification requires setting `allow_invalid_certs_for_testing = true`. |
| Host entries | Hosts must be `host`, `host:port`, `ldap://host[:port]` or `ldaps://host[:port]`. User information (`user:password@`), paths, queries and fragments are rejected, and the error never repeats an entry that could hold a credential. `Debug` output of `LdapConnectionConfig` and `LdapConfig` shows such an entry as `[REDACTED]`, even before validation. A password without a bind DN (`LDAP_PASSWORD` without `LDAP_USERNAME`) is a configuration error, never an anonymous bind. |
| Empty-password bind guard (RFC 4513 §5.1.2) | `LdapClient::bind_user`, `authenticate_user`, `authenticate_query`, and `LdapAuthenticator::attempt` unconditionally reject empty or whitespace-only DNs/usernames, empty passwords, and any NUL byte (`\0`) before touching the transport, and `Ldap3Transport::bind` applies the same check for code that uses the transport directly. Explicit anonymous binds must call `bind_anonymous()`. |
| Filter and DN injection | `QueryBuilder` escapes all predicate values and attribute names automatically. `render_user_filter` escapes the username for `${user}` / `{user}` in one pass (a username containing `{user}` is not expanded again), checks the template on its own first, and rejects unbalanced parentheses, empty `()`, bad `\` escapes, missing placeholders, and raw NUL bytes. Every filter is checked the same way before it is sent. `DistinguishedNameBuilder` refuses attribute types that are not RFC 4514 names or OIDs. |
| Ambiguous user lookups | `find_user`, `find_user_by_filter`, `authenticate_user` and `authenticate_query` always request 2 matches (whatever limit a query sets) and fail closed with `LdapError::AmbiguousUser { count }` if more than one entry matches, and with `LdapError::SearchFailed { code: Some(4), .. }` if the search stopped at `sizeLimitExceeded`: one entry from an incomplete search is never taken as a unique match. |
| Bind state | Every `LdapClient` on one transport (clones, and clients built with `with_transport` on the same `Arc`) shares the transport's connection and session lock (`TransportSession`). A login's user bind and the service-account rebind after it run under that lock, so no other operation runs as the end user. If the rebind fails, the connection is closed and the error returned. If the login future is dropped between the user bind and the completed rebind, the next operation closes the connection before using it. After an I/O error, a timeout, a malformed message or an overlong result, the connection is replaced. |
| Referral suppression | Referrals are never chased, whatever `follow_referrals` (`LDAP_FOLLOW_REFERRALS`) says; referral entries in search results are dropped and a referral result is an error. |
| Recursive group bounds | `user_groups` (`MemberOf` mode) deduplicates normalized DNs to prevent cycles and caps traversal depth (default `8`) and discovered groups (default `256`), with at most `max_groups` group reads and `max_groups` additional Active Directory range reads under one timeout. Missing, empty or repeated pages set `ResolvedGroups.truncated` and `LdapAuthResult.groups_truncated`. Groups that no longer exist are kept but not traversed. |
| Result size and time | Searches without a limit are sent with `default_size_limit` (default `1000`). Every network operation has the configured timeout (default 5 seconds); a search has one deadline for its whole result, and the client stops reading when the server sends more entries than the limit. Entries are decoded without panicking: a malformed entry is `LdapError::Protocol`. |
| Secret hygiene | Service bind passwords use `Zeroizing<String>`, every config/transport/client `Debug` implementation prints `[REDACTED]`, and `MockTransport` does not record passwords. `SearchRequest`, `LdapEntry`, `AttributeValue` and `LdapAuthResult` print metadata only (no DNs, filter values, attribute values or user details). Bind, search and transport errors carry the LDAP result code and a fixed description, never the server's diagnostic text. |

## What your application must still do

- **Use a separate transport if you call `bind_user` yourself:** `bind_user` leaves the shared connection bound as that user until the next bind, for every client on that transport. `LdapAuthenticator::attempt` and `authenticate_user` restore the service account for you.
- **Use `TlsMode::StartTls` or `TlsMode::Ldaps` in production:** Never set `allow_invalid_certs_for_testing = true` (`LDAP_TLS_INSECURE=true`) or `TlsMode::Plain` outside isolated test environments.
- **Rate-limit login endpoints:** Enforce per-IP and per-account rate limiting before calling `LdapAuthenticator::attempt` so attackers cannot trigger Active Directory account lockouts or password spraying.
- **Use a least-privilege service bind account:** Grant the service account (`LDAP_USERNAME`) read-only search permissions on the user and group OUs only.
- **Keep `LDAP_USER_FILTER` operator-controlled:** Treat filter templates as trusted configuration, never as untrusted request input.
- **Bind local accounts on an immutable identifier:** Prefer linking local users by `objectGUID` (`BIN;objectGUID`) or `entryUUID` rather than mutable `mail` or `cn` attributes.

## Reporting vulnerabilities

See the repository [security policy](../SECURITY.md) for how to report a vulnerability privately and [design/threat-model.md](../design/threat-model.md) for the full threat analysis.

## Next steps

- Copy Active Directory, custom CA, and offline test patterns from the [Cookbook](cookbook.md).
- Diagnose TLS, bind, and lookup errors in [Troubleshooting](troubleshooting.md).
