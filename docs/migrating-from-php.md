# Migrating from PHP

Map `directorytree/ldaprecord-laravel`, `directorytree/ldaprecord`, and BookStack LDAP calls and env vars to `laravel-rust-ldap`.

## API mapping

| PHP (`directorytree/ldaprecord` / BookStack) | Rust (`laravel-rust-ldap`) |
| --- | --- |
| `ldap_escape($val, '', LDAP_ESCAPE_FILTER)` / `(new EscapedValue($val))->forFilter()` | `escape_filter_value(val)` |
| `ldap_escape($val, $ignore, LDAP_ESCAPE_FILTER)` | `escape_filter_with_ignore(val, ignore)` |
| `ldap_escape($val, '', LDAP_ESCAPE_DN)` / `(new EscapedValue($val))->forDn()` | `escape_dn_value(val)` (also escapes NUL) |
| `ldap_escape($val, $ignore, LDAP_ESCAPE_DN)` | `escape_dn_with_ignore(val, ignore)` |
| `ldap_escape($val, '', LDAP_ESCAPE_FILTER \| LDAP_ESCAPE_DN)` | `escape_dn_and_filter(val)` |
| `ldap_escape($val, $ignore, 0)` | `escape_value(val, ignore, EscapeFlags::ALL)` |
| `EscapedValue::unescape($val)` | `unescape_hex(val)` / `unescape_hex_bytes(val)` |
| `DistinguishedName::make($dn)` | `DistinguishedName::new(dn)` / `DistinguishedName::parse(dn)` |
| `$dn->components()`, `values()`, `attributes()`, `name()`, `head()`, `relative()`, `parent()` | `dn.components()`, `values()`, `attributes()`, `first_value()`, `first_attribute()`, `first_rdn()`, `parent()` |
| `$dn->isChildOf($p)`, `isParentOf($c)`, `isDescendantOf($a)`, `isAncestorOf($d)`, `isSiblingOf($s)` | `dn.is_child_of(&p)`, `is_parent_of(&c)`, `is_descendant_of(&a)`, `is_ancestor_of(&d)`, `is_sibling_of(&s)` |
| `DistinguishedName::build($dn)->prepend(...)->append(...)->get()` | `DistinguishedNameBuilder::new(Some(dn)).prepend(...).append(...).build()` |
| `Query\Builder` (`where`, `orWhere`, `whereContains`, `whereStartsWith`, `whereEndsWith`, `whereHas`, `whereNotHas`, `whereIn`, `andFilter`, `orFilter`, `notFilter`, `rawFilter`) | `QueryBuilder` (`where_equals`, `or_where`, `where_contains`, `where_starts_with`, `where_ends_with`, `where_has`, `where_not_has`, `where_in`, `and_group`, `or_group`, `not_group`, `raw_filter`) |
| `new Guid($bin)` / `getValue()`, `getHex()`, `getEncodedHex()`, `getBinary()` | `Guid::from_bytes(&bin)` / `as_str()`, `to_hex()`, `to_encoded_hex()`, `to_bytes()` |
| `Guard::attempt($dn, $password)` | `client.bind_user(dn, password)` / `client.authenticate_user(...)` |
| `Container::getConnection($name)` | `manager.connection(name)` / `manager.default_connection()` |
| `LdapService::buildFilter($tpl, ['user' => $u])` | `render_user_filter_hex(tpl, user)` (BookStack's exact string) or `render_user_filter(tpl, user)` (readable) |
| `LdapService::getUserGroups($user)` | `client.user_groups(&entry, &GroupQueryOptions::member_of("memberOf", true))` |
| `DirectoryEmulator` | `MockTransport` |

## Configuration mapping

`LdapConfig` reads both `directorytree/ldaprecord-laravel` and BookStack environment variables:

| Purpose | `ldaprecord-laravel` variable | BookStack alias | Default |
| --- | --- | --- | --- |
| Default connection | `LDAP_CONNECTION` | — | `default` |
| Server host(s) | `LDAP_HOSTS` / `LDAP_HOST` | `LDAP_SERVER` | `[]` |
| Port | `LDAP_PORT` | (parsed from `LDAP_SERVER` if present) | `389` (`636` for `ldaps://`) |
| Base DN | `LDAP_BASE_DN` | `LDAP_BASE_DN` | `""` |
| Service bind DN | `LDAP_USERNAME` | `LDAP_DN` | `None` |
| Service bind password | `LDAP_PASSWORD` | `LDAP_PASS` | `""` |
| StartTLS | `LDAP_STARTTLS` / `LDAP_TLS` | `LDAP_START_TLS` | `true` |
| Implicit LDAPS | `LDAP_SSL` | `ldaps://` scheme in `LDAP_SERVER` | `false` |
| Custom CA PEM or path | `LDAP_TLS_CA_CERT` | `LDAP_TLS_CA_CERT` | `None` |
| Referrals | `LDAP_FOLLOW_REFERRALS` (accepted, never followed) | `LDAP_FOLLOW_REFERRALS` | `false` |
| User lookup filter | `LDAP_USER_FILTER` | `LDAP_USER_FILTER` | `(&(uid={user}))` |
| Display name attribute(s) | `LDAP_DISPLAY_NAME_ATTRIBUTE` | `LDAP_DISPLAY_NAME_ATTRIBUTE` (`givenName\|sn`) | `cn` |
| Binary ID / thumbnail | `LDAP_ID_ATTRIBUTE` (`BIN;objectGUID`) | `LDAP_THUMBNAIL_ATTRIBUTE` | `uid` / `None` |

## Deliberate differences from PHP

- **StartTLS enabled by default:** PHP `DomainConfiguration` defaults both `use_tls` and `use_starttls` to `false` (plaintext `ldap://`). Rust defaults to `TlsMode::StartTls` so credentials are not sent in plaintext unless explicitly configured with `TlsMode::Plain` (`LDAP_STARTTLS=false`).
- **RFC 4515 minimal escaping in `QueryBuilder::compile()`:** PHP `LdapRecord\Query\Builder::getQuery()` calls `ldap_escape($val, '', 0)`, hex-encoding every byte (`(cn=\4a\6f\68\6e)`). Rust `QueryBuilder::compile()` escapes only what `ldap_escape(..., LDAP_ESCAPE_FILTER)` escapes (`(cn=John)`), keeping filters readable in diagnostics. Both match the same entries. Call `QueryBuilder::compile_hex()` when byte-for-byte PHP output is required.
- **BookStack user filters:** BookStack's `buildFilter` hex-escapes every byte of the username. `render_user_filter` escapes only the RFC 4515 special characters; `render_user_filter_hex` gives BookStack's exact string. Both require a `${user}` or `{user}` placeholder and a well-formed filter, which BookStack does not check.
- **NUL in DN values:** `escape_dn_value` escapes NUL as `\00`, as RFC 4514 section 2.4 requires; PHP's `ldap_escape(..., LDAP_ESCAPE_DN)` copies it raw. Everything else matches PHP byte for byte, including UTF-8 and control characters (copied) and leading or trailing spaces (escaped even when listed in `$ignore`). Input bytes that are not valid UTF-8 are hex-escaped, because Rust strings must be valid UTF-8.
- **DN relations compare whole RDNs:** PHP's `isDescendantOf` uses `str_ends_with` on lowercased strings, so `cn=Jane,ou=Users,dc=example,dc=com` counts as a descendant of `u=Users,dc=example,dc=com`. `is_descendant_of` compares RDN by RDN and returns `false`. A multi-valued RDN (`cn=a+uid=b`) is compared by its attribute value assertions, so it never equals `cn=a\+uid\=b`, although `first_value()` is `a+uid=b` for both, as in PHP.
- **`DistinguishedNameBuilder` checks attribute types:** an attribute type that is not an RFC 4514 name or numeric OID makes `build()` return an empty DN (`try_build()` returns the error) instead of a DN with injected components.
- **Group names are unescaped:** BookStack's `extractGroupNamesFromLdapGroupDns` returns `ldap_explode_dn`'s escaped spelling (`Engineering\2C Core`, `M\C3\BCller`). `extract_group_names` and `user_groups` return the decoded first RDN value (`Engineering, Core`, `Müller`), like LdapRecord's `DistinguishedName::name()`.
- **Search size limit:** a search without `limit()` is sent with `LdapConnectionConfig::default_size_limit` (1000). Set it to `0` for no limit.
- **Password without a username:** `LDAP_PASSWORD` set while `LDAP_USERNAME` (or `LDAP_DN`) is empty is a configuration error. It is not silently ignored in favour of an anonymous bind.
- **Directory diagnostics are not passed on:** `LdapError::BindFailed` and `SearchFailed` carry the LDAP result code and its RFC 4511 name (`invalidCredentials`), not the server's diagnostic text (PHP's `ldap_error` / `getDiagnosticMessage`).
- **Fail-closed single-match user lookup:** BookStack's `LdapService::getUserWithAttributes` takes `$users[0]` when a filter matches multiple entries. `LdapClient::find_user`, `find_user_by_filter`, `authenticate_user`, and `authenticate_query` return `Err(LdapError::AmbiguousUser { count })` whenever more than one directory entry matches, and `Err(LdapError::SearchFailed { code: Some(4), .. })` when the search stopped at `sizeLimitExceeded` before completing.
- **No referral following:** `Ldap3Transport` never follows LDAP referrals, even with `LDAP_FOLLOW_REFERRALS=true`; referral entries in search responses are dropped to prevent SSRF and bind credential leakage.
- **No Eloquent model sync, Artisan CLI commands, or Windows SSO middleware:** `laravel-rust-ldap` provides stateless `LdapClient`, `LdapManager`, and `LdapAuthenticator` APIs rather than coupling to a specific database ORM or IIS/Apache `REMOTE_USER` server variables.
- **Read-and-authenticate scope (no directory write ORM):** `0.1.0` focuses on escaping, DN handling, directory searches, user authentication, and group lookup rather than LDAP `add`/`modify`/`delete` ORM mutations or plaintext password changes.

## Next steps

- Copy Active Directory, OpenLDAP, fluent query, and offline test patterns from the [Cookbook](cookbook.md).
- Review StartTLS defaults, empty-password guards, and secret hygiene in [Security](security.md).
- Diagnose `LdapError` variants and directory quirks in [Troubleshooting](troubleshooting.md).
