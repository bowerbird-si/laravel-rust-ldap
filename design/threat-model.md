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
    multi-valued RDN keeps its `+` inside the value for `first_value`, `values` and `components`
    exactly as LdapRecord does. This was a fuzzing find: the parser used `str::trim`, which also
    strips form feed and Unicode spaces.
  - Comparison is structural. Each RDN also keeps its attribute value assertions (split on
    unescaped `+`, each a lowercased type and the exact unescaped value bytes, sorted), and
    `eq_dn`, `normalized`, `is_descendant_of`, `is_child_of`, `is_sibling_of` and group
    de-duplication compare those. So the multi-valued `cn=a+uid=b,dc=example` never equals the
    single value `cn=a\+uid\=b,dc=example`, although both have the first value `a+uid=b`; before
    the release gate both normalized to the same string. PHP compares lowercased strings with
    `str_ends_with`, so in PHP `cn=Jane,ou=Users,dc=example,dc=com` is a descendant of
    `u=Users,dc=example,dc=com`. An application that scopes access by OU gets the stricter answer
    here.
- **Residual:** like PHP, a value with a leading or trailing TAB or LF is not escaped, and DN parsers
  (OpenLDAP and this one) drop those characters. Values come from the directory or from the
  application, not from login input.
- **Tests:** conformance cases `escape-dn-*`, `dn-*` (including `dn-escaped-space-before-comma`,
  `dn-form-feed-is-significant`, `dn-relations-partial-rdn-suffix`, `dn-escaped-nul`),
  `tests/hardening.rs::escaping_matches_php_ext_ldap_and_keeps_rfc4514_nul_rule`,
  `dn_builder_refuses_attribute_type_injection`, `rdn_suffix_comparison_is_per_rdn_not_per_string`,
  `tests/release_gate.rs::multi_valued_rdns_are_compared_by_their_assertions`,
  `group_deduplication_keeps_multi_valued_and_literal_group_dns_apart`, fuzz target `rfc4514_dn_escape` (escaped values have no raw special character or edge space and
  parse back to themselves; parsed DNs survive re-serialization; relations are consistent; the
  builder never adds more than one RDN per call).

### T3: Unauthenticated and anonymous bind bypass (RFC 4513 section 5.1.2)

- **Attack:** an empty password turns a simple bind into an "unauthenticated" bind, which many
  servers answer with success. A login that trusts that result accepts any username with an empty
  password. A NUL byte can truncate the password in C code; an empty DN is an anonymous bind.
- **Mitigation:** `transport.rs::validate_bind_inputs` runs before any transport call in
  `bind_user`, `authenticate_user`, `authenticate_query` and the internal user bind, and again
  inside the exported `Ldap3Transport::bind` itself, so code that uses the transport directly gets
  the same guard: an empty or whitespace-only DN or username, an empty password, or a NUL byte in
  either fails with `UsernameRequired` or `PasswordRequired` before anything is sent. The service
  account gets the same check (`bind_service_locked`); a DN with no password is
  `PasswordRequired`, never an anonymous bind. A password with no DN is a configuration error
  (`LdapConnectionConfig::validate`, and `LdapConfig::to_connection_config` for `LDAP_PASSWORD`
  without `LDAP_USERNAME`); before the release gate the adapter dropped the password and bound
  anonymously. Anonymous binds happen only through `bind_anonymous`, or when neither a DN nor a
  password is configured, and never to check a user's password.
- **Tests:** `tests/client_and_security.rs::empty_password_and_nul_bind_guard_rejects_before_transport`,
  `tests/hardening.rs::whitespace_only_username_is_rejected_before_the_transport`,
  `tests/release_gate.rs::ldap3_transport_bind_refuses_empty_dn_password_and_nul_bytes`,
  `a_bind_password_without_a_bind_dn_is_rejected`,
  `crates/laravel-rust-ldap/tests/adapter.rs::a_password_without_a_username_is_a_configuration_error_not_an_anonymous_bind`,
  `the_service_provider_refuses_to_boot_with_a_password_only_configuration`.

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
  query with `.limit(1)` hid the second match. The transport reports whether a search completed
  (`SearchResponse::size_limit_exceeded`), and a user lookup accepts one entry only from a
  completed search: one entry followed by `sizeLimitExceeded` (for example under a server-side
  administrative limit of 1) is `SearchFailed { code: Some(4) }`, never a unique match. Before the
  release gate such a partial result authenticated as the user. Ordinary searches keep partial
  results, like PHP.
- **Tests:** `tests/client_and_security.rs::ambiguous_user_lookup_fails_closed`,
  `tests/hardening.rs::find_user_ambiguity_cannot_be_hidden_by_a_caller_limit`,
  `tests/release_gate.rs::one_entry_then_size_limit_exceeded_fails_closed_for_user_lookup_and_login`,
  `incomplete_lookups_without_a_single_entry_fail_closed_too`.

### T7: Bind state confusion on a shared connection

- **Attack:** the client keeps one connection. If task A binds as an end user while task B's search
  runs on the same connection, B's search runs with A's rights (or anonymously after A's failed
  bind). If the service-account rebind after a login fails, later searches run as the last user.
- **Mitigation:** every `LdapClient` method holds the transport's session lock
  (`TransportSession`, returned by `LdapTransport::session`) for its whole operation, so the user
  bind and the service rebind in `authenticate_*` are never interleaved with another operation.
  The lock lives in the transport, so clones and clients built separately with `with_transport` on
  the same `Arc` share it; before the release gate each `with_transport` call made its own lock.
  When the rebind fails, the client closes the connection (`unbind`) and returns the error, so
  nothing runs as the end user. Authentication is cancellation-safe: the session is marked
  `user_bound` before the user bind and cleared only after the service rebind completes, so if the
  future is dropped at any await in between, the next operation on any client closes the
  connection before using it. `Ldap3Transport` drops a connection after an I/O error, a timeout, a
  malformed message or an overlong result, because its state is then unknown; the next operation
  reconnects unbound. `bind_user` on its own deliberately leaves the connection bound (PHP
  `stayBound`); the type documentation says to use a separate transport for that.
- **Tests:** `tests/hardening.rs::user_bind_and_service_rebind_are_not_interleaved_with_other_operations`
  (fails if the lock is removed from `search`), `failed_service_rebind_closes_the_connection_and_fails`,
  `tests/release_gate.rs::dropping_authentication_mid_user_bind_does_not_leak_the_user_bind`,
  `dropping_authentication_mid_service_rebind_does_not_leak_the_user_bind`,
  `clients_built_separately_on_one_transport_share_the_session_lock`.

### T8: Nested and circular groups

- **Attack:** a group cycle (`A memberOf B memberOf A`), very deep nesting, or a user in thousands of
  groups makes recursive resolution loop forever, recurse without bound, or send one query per
  group per login.
- **Mitigation:** `user_groups` (`MemberOf`) is breadth-first with a visited set of normalized DNs
  (cycle detection), a depth limit (`max_depth`, default 8) and a cap on discovered groups
  (`max_groups`, default 256, also applied to the user's own `memberOf` list). Each discovered group
  has one initial read. At most `max_groups` additional range reads share the same deadline. Group DNs with a NUL byte
  or that do not parse are skipped. `ReverseSearch` sends one search with a size limit of
  `max_groups`.
- **Tests:** `tests/client_and_security.rs::member_of_recursive_groups_handles_cycles_and_extracts_names`,
  `tests/hardening.rs::group_traversal_skips_dangling_groups_and_respects_caps`.

### T9: Oversized results, slow servers and resource exhaustion

- **Attack:** a broad query or a hostile server returns millions of entries; a slow server holds the
  login handler open.
- **Mitigation:** searches without a limit are sent with `default_size_limit` (1000, the same as
  Active Directory's `MaxPageSize`; `0` removes it). Every connect and bind has the configured
  timeout (default 5 s) on the client side. A search is streamed (`ldap3::streaming_search`) under
  one overall deadline of that timeout, however slowly the server sends entries, and also sends it
  as the server time limit. The client counts entries itself and stops reading when the server
  sends more than the size limit, whether or not the server honours it. A timeout or an overlong
  result drops the connection, which still has the search in flight. Entries are decoded by
  `transport.rs::decode_search_entry`, which returns `LdapError::Protocol` for any malformed BER
  shape and drops the connection; `ldap3::SearchEntry::construct`, used before the release gate,
  panics on a malformed entry. Parsers (`escape.rs`, `dn.rs`, `guid.rs`, `entry.rs`) are linear,
  never recurse on input, and never panic: fuzzed, and the crate denies `unwrap` and `expect` and
  forbids `unsafe`.
- **Residual:** the size limit, not a byte limit, bounds memory. Large binary attributes
  (`jpegPhoto`) are returned as sent. `ldap3` decodes each message before the client sees it.
- **Tests:** `tests/hardening.rs::searches_without_a_limit_get_the_default_size_limit`, unit tests
  `transport::tests::malformed_entries_are_protocol_errors_not_panics` and
  `decodes_a_well_formed_entry_with_text_and_binary_values`, all fuzz targets.

### T10: Secret exposure

- **Attack:** the service password or a user password ends up in a log line, a panic message, an
  error shown to the user, a `Debug` dump, or freed memory.
- **Mitigation:** `LdapConnectionConfig.bind_password`, `LdapConfig.password` and `MockTransport`'s
  credentials are `Zeroizing<String>` (wiped on drop). Every `Debug` implementation that can hold a
  secret prints `[REDACTED]` (`LdapConnectionConfig`, `LdapConfig`, `Ldap3Transport`, `LdapClient`,
  `MockTransport`). Host entries appear in `Debug` only when they are a plain host or
  `ldap(s)://host[:port]` (`config.rs::redact_host`); a host carrying `user:password@`, a path or a
  query is `[REDACTED]`, also before validation. `SearchRequest`, `LdapEntry`, `AttributeValue`
  and `LdapAuthResult` have metadata-only `Debug`: scope, size limit, attribute names, the filter
  with every assertion value replaced by `?`, attribute value counts and lengths; never the DN,
  filter values, attribute values, email, identifier or groups. Bind, search and transport errors
  carry the LDAP result code and a fixed local description (`error.rs::result_code_name`), never
  the server's diagnostic text or an `ldap3` error message, which can echo request data. URL
  validation errors name the problem without repeating the host entry. `RecordedBind` stores no
  password. User passwords are borrowed (`&str`) and never stored.
- **Residual:** `ldap3` copies passwords into its encode buffers, which are not wiped; the framework's
  environment store keeps the raw `LDAP_PASSWORD`. `DistinguishedName`, `QueryBuilder` and
  `MockTransport`'s recorded searches still show DNs and filters in `Debug`; they hold application
  data, not credentials.
- **Tests:** `tests/client_and_security.rs::config_security_defaults_validation_and_secret_redaction`,
  `crates/laravel-rust-ldap/tests/adapter.rs::ldap_config_reads_ldaprecord_env_vars_and_redacts_password`,
  `ldap_config_debug_redacts_hosts_carrying_credentials_or_paths`, `ldap_auth_result_debug_shows_metadata_only`,
  `tests/hardening.rs::ldap_urls_never_downgrade_and_never_carry_credentials`,
  `tests/release_gate.rs::config_debug_and_errors_never_show_host_credentials_paths_or_queries`,
  `search_request_entry_and_value_debug_show_metadata_only`, unit test
  `transport::tests::server_diagnostics_never_reach_error_text`, fuzz target `entry_and_guid` (no
  configuration, section or error prints the bind password).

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
  `Ok(None)`; the result code is in `BindFailed`. The directory's diagnostic text (such as Active
  Directory's `data 532` for an expired password) is not passed on.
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
  PHP's ext-ldap instead of an emulation. The BookStack cases run small local PHP functions that
  mirror BookStack's `LdapService` logic with native ext-ldap primitives (`ldap_escape`,
  `ldap_explode_dn`, `strtr`); they do not load BookStack's own classes, which need a full
  BookStack application.
- 2026-12-07, final release gate (Codex `xhigh`, an agent that did not write the port): fixed a
  single entry followed by `sizeLimitExceeded` authenticating as a unique match (T6),
  authentication that left the shared connection bound as the end user when its future was
  dropped, and a session lock that was per client instead of per transport (T7), the exported
  `Ldap3Transport::bind` skipping the empty-password guard (T3), server diagnostics, raw host
  entries, filter values and entry data in errors and `Debug` output (T10), searches bounded only
  by server cooperation and a per-message timeout (T9), a panic on a malformed entry (T9), DN
  comparison conflating multi-valued RDNs with single values holding `+` (T2), and a password-only
  Laravel configuration silently binding anonymously (T3). Added a container-level test of
  `LdapServiceProvider`.
