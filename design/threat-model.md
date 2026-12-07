# Threat model: `laravel-rust-ldap`

`laravel-rust-ldap` signs users in against an LDAP directory (Active Directory, OpenLDAP, and
others) and reads their attributes and groups. It escapes untrusted input into RFC 4515 filters and
RFC 4514 Distinguished Names, binds as a service account to find the user, binds as the user to
check the password, and resolves group memberships. A flaw here lets someone sign in as another
user, read directory data they should not see, or take the login endpoint down, so the package is
`security_sensitive = true`.

This document lists what we protect, where untrusted data enters, the attacks we considered, the
code that stops each one, and what remains the application's job. Paths are relative to
`crates/core/src/` unless stated.

## Assets

| Asset | Why it matters |
| --- | --- |
| The authenticated identity (`LdapAuthResult.dn`, `uid`, the returned `LdapEntry`) | Applications create sessions and link accounts from it. A wrong identity is account takeover. |
| Group memberships (`ResolvedGroups`, `LdapAuthResult.groups`) | Applications map them to roles. A forged or swapped group list is privilege escalation. |
| The service account password (`LDAP_PASSWORD` / `LDAP_PASS`) | It can usually read the whole directory. |
| End users' passwords | Sent to the directory once per login; must never be logged, stored or sent anywhere else. |
| The connection's bind identity | Searches run with the rights of whoever the connection is bound as. |
| Process availability | A login handler must not panic or be driven into unbounded memory, CPU or directory queries. |

## Actors

- **Anonymous or authenticated web users** who type a username and password into a login form. They
  fully control both strings.
- **A network attacker** between the application and the directory server.
- **A directory with hostile or careless content**: users who can set their own attributes, a
  delegated administrator who creates groups, a compromised or misconfigured domain controller, or
  a referral to another server. Entries, attribute values, group DNs and result codes are untrusted.
- **The operator**, who writes the configuration (`LDAP_*` variables or `LdapConnectionConfig`).
  Trusted, but mistakes must fail closed.

## Trust boundaries and inputs

| Boundary | Untrusted input | Entry point |
| --- | --- | --- |
| Login form → application | `username`, `password` | `LdapAuthenticator::attempt`, `LdapClient::authenticate_user`, `authenticate_query`, `bind_user`, `find_user_by_filter` |
| Application code → filters and DNs | Any value an application puts in a query or DN | `escape.rs` (`escape_*`, `render_user_filter`), `filter.rs` (`QueryBuilder`), `dn.rs` (`DistinguishedNameBuilder`) |
| Directory → application | Entries, attribute values (text and binary), group DNs, result codes, referrals | `transport.rs` (`Ldap3Transport::search`), `entry.rs`, `guid.rs`, `dn.rs` (`DistinguishedName::new`), `client.rs` (`user_groups`) |
| Network path | Everything between the application and the directory | `transport.rs` (`ldap3`, `rustls`) |
| Operator configuration | Hosts, ports, TLS mode, CA bundle, bind credentials, filter template, attribute names | `config.rs` (`LdapConnectionConfig::validate`, `resolve_endpoint`), `crates/laravel-rust-ldap/src/config.rs` |

## Threats and mitigations

### T1: RFC 4515 filter injection, including the `${user}` template

- **Attack:** a username such as `*`, `admin)(|(uid=*`, `*)(objectClass=*`, a NUL byte to truncate
  the filter in a C-based server, or a lone `\` to start a bogus escape. Each tries to widen the
  search so it matches an account the attacker knows the password of, or to make a filter that
  matches many entries.
- **Mitigation:**
  - `escape.rs::escape_filter_value` hex-escapes `\`, `*`, `(`, `)` and NUL, exactly like PHP
    `ldap_escape(..., LDAP_ESCAPE_FILTER)`. Byte input that is not valid UTF-8 is hex-escaped too,
    so the result is always a valid string that decodes back to the input.
  - `render_user_filter` replaces `${user}` and `{user}` in one pass, like PHP `strtr`, so a username
    containing `{user}` is never expanded a second time. It requires a placeholder, rejects NUL in
    the template, and validates the template on its own first, so a username can never complete a
    dangling escape such as `\{user}` (which would let it choose hex digits) or repair a broken
    template. `render_user_filter_hex` produces BookStack's exact string (every byte hex-escaped).
  - `QueryBuilder` escapes every predicate value with `escape_filter_value` and every attribute name
    with `escape_dn_and_filter`, so neither can add a parenthesis or an operator. `raw_filter`
    validates its input; `raw_filter_unchecked` is checked again by `try_compile`, which
    `LdapClient::search` always calls.
  - `validate_filter_syntax` runs on every filter before the transport sees it (`client.rs`,
    `search_raw_locked`): one balanced outer pair of parentheses, no trailing text, no empty `()`,
    no raw NUL, and every `\` followed by two hex digits. `ldap3` parses the filter again before
    encoding it.
- **Tests:** conformance cases `escape-filter-*`, `bookstack-user-filter-*` (against PHP 8.4 with
  ext-ldap), `tests/client_and_security.rs::filter_injection_attempt_is_escaped_on_wire`,
  `tests/hardening.rs::user_filter_placeholders_are_replaced_in_one_pass`,
  `tests/hardening.rs::filter_validation_rejects_bad_escapes_and_empty_components`, fuzz target
  `rfc4515_filter_escape` (escaped output has no raw special character and decodes to the input; a
  username never changes a template's structure or whether it renders; every compiled query
  validates).

### T2: RFC 4514 DN injection and parser ambiguity

- **Attack:** a value such as `Doe,ou=Admins`, `x+uid=admin`, a leading `#` (read as a BER hex
  string), leading or trailing spaces (silently dropped by servers), NUL, or an attribute type such
  as `cn=x,ou=Admins,dc` passed to the builder. Separately, two parsers disagreeing about where an
  RDN ends lets one DN be read two ways.
- **Mitigation:**
  - `escape_dn_value` escapes `\ , = + < > ; " #` and CR, a leading or trailing space even when
    `ignore` lists a space (this matches real PHP; the port's earlier code and the old fixture
    generator both got it wrong), and NUL as `\00` (RFC 4514 section 2.4; PHP leaves it raw, a
    documented difference).
  - `DistinguishedNameBuilder::build` refuses attribute types that are not an RFC 4514 `descr` or
    numeric OID and returns an empty DN; `try_build` returns the error. PHP does not check them.
  - The parser (`dn.rs::parse_rdns`) follows OpenLDAP's `ldap_explode_dn`: only space, TAB, LF and
    CR are insignificant around separators (form feed, vertical tab and Unicode spaces are kept), an
    escaped trailing space (`cn=a\ `) is kept, quoted values and `\XX` escapes are decoded, and a
    multi-valued RDN keeps its `+` inside the value exactly as LdapRecord does. This was a fuzzing
    find: the parser used `str::trim`, which also strips form feed and Unicode spaces.
  - `is_descendant_of`, `is_child_of` and `is_sibling_of` compare whole normalized RDNs. PHP compares
    lowercased strings with `str_ends_with`, so in PHP `cn=Jane,ou=Users,dc=example,dc=com` is a
    descendant of `u=Users,dc=example,dc=com`. An application that scopes access by OU gets the
    stricter answer here.
- **Residual:** like PHP, a value with a leading or trailing TAB or LF is not escaped, and DN parsers
  (OpenLDAP and this one) drop those characters. Values come from the directory or from the
  application, not from login input.
- **Tests:** conformance cases `escape-dn-*`, `dn-*` (including `dn-escaped-space-before-comma`,
  `dn-form-feed-is-significant`, `dn-relations-partial-rdn-suffix`, `dn-escaped-nul`),
  `tests/hardening.rs::escaping_matches_php_ext_ldap_and_keeps_rfc4514_nul_rule`,
  `dn_builder_refuses_attribute_type_injection`, `rdn_suffix_comparison_is_per_rdn_not_per_string`,
  fuzz target `rfc4514_dn_escape` (escaped values have no raw special character or edge space and
  parse back to themselves; parsed DNs survive re-serialization; relations are consistent; the
  builder never adds more than one RDN per call).

### T3: Unauthenticated and anonymous bind bypass (RFC 4513 section 5.1.2)

- **Attack:** an empty password turns a simple bind into an "unauthenticated" bind, which many
  servers answer with success. A login that trusts that result accepts any username with an empty
  password. A NUL byte can truncate the password in C code; an empty DN is an anonymous bind.
- **Mitigation:** `client.rs::validate_non_empty_bind_inputs` runs before any transport call in
  `bind_user`, `authenticate_user`, `authenticate_query` and the internal user bind: an empty or
  whitespace-only DN or username, an empty password, or a NUL byte in either fails with
  `UsernameRequired` or `PasswordRequired`. The service account gets the same check
  (`bind_service_locked`); a DN with no password is `PasswordRequired`, never an anonymous bind.
  Anonymous binds happen only through `bind_anonymous`, or when no service account is configured at
  all, and never to check a user's password.
- **Tests:** `tests/client_and_security.rs::empty_password_and_nul_bind_guard_rejects_before_transport`,
  `tests/hardening.rs::whitespace_only_username_is_rejected_before_the_transport`.

### T4: StartTLS downgrade, MITM and certificate acceptance

- **Attack:** an attacker on the network strips StartTLS so the client continues in plaintext, or
  presents a certificate for another name or from an untrusted CA, then reads the service password
  and every user's password.
- **Mitigation:**
  - The default is `TlsMode::StartTls`. In `ldap3`, a failed StartTLS fails the connection; there is
    no fallback to plaintext.
  - `config.rs::resolve_endpoint`: an explicit `ldap://` URL uses StartTLS unless the mode is
    `TlsMode::Plain`. Before this review, an `ldap://` host under `TlsMode::Ldaps` connected in
    plaintext. The port follows the URL's scheme (`ldap://` without a port is 389 even in LDAPS mode).
  - `transport.rs::build_tls_client_config` verifies certificates with `rustls` and the `ring`
    provider against OS and Mozilla roots plus an optional CA bundle. A CA bundle that cannot be
    read, is not PEM, or holds no usable certificate is an error when the client is created, never
    ignored. Verification is off only with `allow_invalid_certs_for_testing = true`
    (`LDAP_TLS_INSECURE=true`), which defaults to `false`.
  - Plaintext requires an explicit `TlsMode::Plain` (`LDAP_STARTTLS=false`).
- **Residual:** a custom CA bundle is added to the public roots rather than replacing them.
- **Tests:** `tests/client_and_security.rs::config_security_defaults_validation_and_secret_redaction`,
  `tests/hardening.rs::ldap_urls_never_downgrade_and_never_carry_credentials`, fuzz target
  `entry_and_guid` (no validated configuration yields `ldap://` without StartTLS outside `Plain`).

### T5: Referral chasing, SSRF and credential forwarding

- **Attack:** a directory (or an attacker who can write a referral object) answers with a referral
  to `ldap://attacker.example`. A client that chases it connects to a host of the attacker's choice
  from inside the network and, in some clients, re-binds there with the service credentials.
- **Mitigation:** referrals are never chased, whatever `follow_referrals` says (the field is accepted
  for `LDAP_FOLLOW_REFERRALS` compatibility and documented as inert). Search result references are
  dropped (`transport.rs`, `is_ref`), and a referral result code (10) is an error. During group
  traversal, a group that resolves to a referral or no longer exists is not traversed.
- **Tests:** `tests/hardening.rs::group_traversal_skips_dangling_groups_and_respects_caps`.

### T6: Ambiguous user lookup and account takeover

- **Attack:** a filter that matches several entries (a reused `mail`, `uid` in two OUs, a crafted
  `cn`) lets the attacker choose which account the password is checked against. BookStack takes
  the first result.
- **Mitigation:** `find_user`, `find_user_by_filter`, `authenticate_user` and `authenticate_query`
  ask for at most two entries and fail closed with `AmbiguousUser` when two come back. `find_user`
  and `authenticate_query` now force the limit to 2 whatever the query sets; before this review a
  query with `.limit(1)` hid the second match. A server that stops at the size limit
  (`sizeLimitExceeded`) still returns the entries it found, so the ambiguity is still seen.
- **Tests:** `tests/client_and_security.rs::ambiguous_user_lookup_fails_closed`,
  `tests/hardening.rs::find_user_ambiguity_cannot_be_hidden_by_a_caller_limit`.

### T7: Bind state confusion on a shared connection

- **Attack:** the client keeps one connection. If task A binds as an end user while task B's search
  runs on the same connection, B's search runs with A's rights (or anonymously after A's failed
  bind). If the service-account rebind after a login fails, later searches run as the last user.
- **Mitigation:** every `LdapClient` method holds a session lock (shared by clones) for its whole
  operation, so the user bind and the service rebind in `authenticate_*` are never interleaved with
  another operation. When the rebind fails, the client closes the connection (`unbind`) and returns
  the error, so nothing runs as the end user. `Ldap3Transport` drops a connection after an I/O
  error or timeout, because its bind state is then unknown; the next operation reconnects unbound.
  `bind_user` on its own deliberately leaves the connection bound (PHP `stayBound`); the type
  documentation says to use a separate client for that.
- **Tests:** `tests/hardening.rs::user_bind_and_service_rebind_are_not_interleaved_with_other_operations`
  (fails if the lock is removed from `search`), `failed_service_rebind_closes_the_connection_and_fails`.

### T8: Nested and circular groups

- **Attack:** a group cycle (`A memberOf B memberOf A`), very deep nesting, or a user in thousands of
  groups makes recursive resolution loop forever, recurse without bound, or send one query per
  group per login.
- **Mitigation:** `user_groups` (`MemberOf`) is breadth-first with a visited set of normalized DNs
  (cycle detection), a depth limit (`max_depth`, default 8) and a cap on discovered groups
  (`max_groups`, default 256, also applied to the user's own `memberOf` list). Each discovered group
  is read at most once, so a lookup sends at most `max_groups` queries. Group DNs with a NUL byte
  or that do not parse are skipped. `ReverseSearch` sends one search with a size limit of
  `max_groups`.
- **Tests:** `tests/client_and_security.rs::member_of_recursive_groups_handles_cycles_and_extracts_names`,
  `tests/hardening.rs::group_traversal_skips_dangling_groups_and_respects_caps`.

### T9: Oversized results, slow servers and resource exhaustion

- **Attack:** a broad query or a hostile server returns millions of entries; a slow server holds the
  login handler open.
- **Mitigation:** searches without a limit are sent with `default_size_limit` (1000, the same as
  Active Directory's `MaxPageSize`; `0` removes it). Every connect, bind and search has the
  configured timeout (default 5 s) on the client side, and searches send it as the server time
  limit. A timeout drops the connection. Parsers (`escape.rs`, `dn.rs`, `guid.rs`, `entry.rs`) are
  linear, never recurse on input, and never panic: fuzzed, and the crate denies `unwrap` and
  `expect` and forbids `unsafe`.
- **Residual:** `ldap3` buffers a search result in memory before returning it, so the size limit, not
  a byte limit, bounds memory. Large binary attributes (`jpegPhoto`) are returned as sent.
- **Tests:** `tests/hardening.rs::searches_without_a_limit_get_the_default_size_limit`, all fuzz targets.

### T10: Secret exposure

- **Attack:** the service password or a user password ends up in a log line, a panic message, an
  error shown to the user, a `Debug` dump, or freed memory.
- **Mitigation:** `LdapConnectionConfig.bind_password`, `LdapConfig.password` and `MockTransport`'s
  credentials are `Zeroizing<String>` (wiped on drop). Every `Debug` implementation that can hold a
  secret prints `[REDACTED]` (`LdapConnectionConfig`, `LdapConfig`, `Ldap3Transport`, `LdapClient`,
  `MockTransport`). No `LdapError` message contains a password: bind errors carry the server's
  diagnostic text only, and `RecordedBind` stores no password. Host entries with user information
  (`ldap://user:password@host`) are rejected without repeating the entry. User passwords are
  borrowed (`&str`) and never stored.
- **Residual:** `ldap3` copies passwords into its encode buffers, which are not wiped; the framework's
  environment store keeps the raw `LDAP_PASSWORD`; the directory's own diagnostic text is passed on
  as is.
- **Tests:** `tests/client_and_security.rs::config_security_defaults_validation_and_secret_redaction`,
  `crates/laravel-rust-ldap/tests/adapter.rs::ldap_config_reads_ldaprecord_env_vars_and_redacts_password`,
  `tests/hardening.rs::ldap_urls_never_downgrade_and_never_carry_credentials`, fuzz target
  `entry_and_guid` (no configuration, section or error prints the bind password).

### T11: Untrusted entry and identifier data

- **Attack:** malformed `objectGUID` or `entryUUID` values, non-UTF-8 attributes, or mixed-case
  attribute names make the application link a login to the wrong local account.
- **Mitigation:** `Guid::from_bytes` requires exactly 16 bytes; `Guid::parse` requires the canonical
  form; conversions round-trip and match PHP's `Guid` fixtures. Attribute lookups are ASCII
  case-insensitive; binary values stay binary (`BIN;` gives lowercase hex like BookStack).
- **Tests:** conformance cases `guid-*`,
  `tests/client_and_security.rs::entry_binary_attributes_and_bookstack_bin_prefix`, fuzz target
  `entry_and_guid`.

## Out of scope: the application's job

- **Rate limiting and lockout.** Limit attempts per account and per client before calling
  `LdapAuthenticator::attempt`; the directory's lockout policy applies to every failed bind.
- **Password policy, expiry and "must change password".** The directory decides; a bind failure is
  `Ok(None)` and its diagnostic is in `BindFailed`.
- **Directory ACLs and the service account's rights.** Give the service account read access to the
  user and group subtrees only.
- **Account linking.** Link local accounts on an immutable identifier (`objectGUID`, `entryUUID`),
  not on `mail` or `cn`, which users or administrators can change.
- **The filter template and attribute names** are operator configuration, not request input.
- **Group-to-role mapping**, including what happens when `max_groups` truncates a list.
- **Plaintext and test settings.** Never use `TlsMode::Plain` or `allow_invalid_certs_for_testing`
  outside an isolated test network.

## Review log

- 2026-12-07, pre-release review (`review-port` and security audit, an agent that did not write the
  port): fixed the plaintext fallback for `ldap://` under `TlsMode::Ldaps`, the ambiguity check
  bypass through `QueryBuilder::limit(1)`, bind-state interleaving on a shared connection, silent
  continuation after a failed service rebind, dead connections never being replaced, unbounded
  result sets, DN builder attribute-type injection, credentials echoed from host URLs, double
  placeholder expansion and dangling escapes in user filter templates, the DN parser's whitespace
  handling (fuzzing), and the DN edge-space escape under `ignore`. Fixture generation now requires
  PHP's ext-ldap instead of an emulation, and the BookStack cases call BookStack's code paths.
