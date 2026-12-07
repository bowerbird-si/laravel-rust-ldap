# Migrating from PHP

Map `directorytree/ldaprecord-laravel`, `directorytree/ldaprecord`, and BookStack LDAP calls and environment variables to `laravel-rust-ldap`, and review deliberate differences.

## API mapping

| PHP (`directorytree/ldaprecord` / BookStack) | Rust (`laravel-rust-ldap`) |
| --- | --- |
| `ldap_escape($val, '', LDAP_ESCAPE_FILTER)` / `(new EscapedValue($val))->forFilter()` | `escape_filter_value(val)` |
| `ldap_escape($val, $ignore, LDAP_ESCAPE_FILTER)` | `escape_filter_with_ignore(val, ignore)` |
| `ldap_escape($val, '', LDAP_ESCAPE_DN)` / `(new EscapedValue($val))->forDn()` | `escape_dn_value(val)` |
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
| `LdapService::buildFilter($tpl, ['user' => $u])` | `render_user_filter(tpl, user)` |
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
| Referrals | `LDAP_FOLLOW_REFERRALS` | `LDAP_FOLLOW_REFERRALS` | `false` |
| User lookup filter | `LDAP_USER_FILTER` | `LDAP_USER_FILTER` | `(&(uid={user}))` |
| Display name attribute(s) | `LDAP_DISPLAY_NAME_ATTRIBUTE` | `LDAP_DISPLAY_NAME_ATTRIBUTE` (`givenName\|sn`) | `cn` |
| Binary ID / thumbnail | `LDAP_ID_ATTRIBUTE` (`BIN;objectGUID`) | `LDAP_THUMBNAIL_ATTRIBUTE` | `uid` / `None` |

## Deliberate differences from PHP

- **StartTLS enabled by default:** PHP `DomainConfiguration` defaults both `use_tls` and `use_starttls` to `false` (plaintext `ldap://`). Rust defaults to `TlsMode::StartTls` so credentials are not sent in plaintext unless explicitly configured with `TlsMode::Plain` (`LDAP_STARTTLS=false`).
- **RFC 4515 minimal escaping in `QueryBuilder::compile()`:** PHP `LdapRecord\Query\Builder::getQuery()` calls `ldap_escape($val, '', 0)`, hex-encoding every byte (`(cn=\4a\6f\68\6e)`). Rust `QueryBuilder::compile()` escapes RFC 4515 metacharacters, NUL, control bytes, and non-ASCII UTF-8 bytes (`(cn=John)`), keeping filters readable in diagnostics. Call `QueryBuilder::compile_hex()` when byte-for-byte PHP output is required.
- **Control and non-ASCII UTF-8 byte escaping:** `escape_filter_value` and `escape_dn_value` hex-escape ASCII control bytes (`< 0x20`, `0x7f`) and non-ASCII UTF-8 bytes (`>= 0x80`) in addition to the RFC 4515/4514 metacharacters.
- **Fail-closed single-match user lookup:** BookStack's `LdapService::getUserWithAttributes` takes `$users[0]` when a filter matches multiple entries. `LdapClient::find_user`, `find_user_by_filter`, and `authenticate_user` return `Err(LdapError::AmbiguousUser { count })` whenever more than one directory entry matches.
- **No automatic referral following:** `Ldap3Transport` never follows LDAP referrals automatically; referral entries in search responses are skipped to prevent SSRF and bind credential leakage.
- **No Eloquent model sync, Artisan CLI commands, or Windows SSO middleware:** `laravel-rust-ldap` provides stateless `LdapClient`, `LdapManager`, and `LdapAuthenticator` APIs rather than coupling to a specific database ORM or IIS/Apache `REMOTE_USER` server variables.
- **Read-and-authenticate scope (no directory write ORM):** `0.1.0` focuses on escaping, DN handling, directory searches, user authentication, and group lookup rather than LDAP `add`/`modify`/`delete` ORM mutations or plaintext password changes.
