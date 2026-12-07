//! Fluent RFC 4515 LDAP query builder and filter AST.
//!
//! Mirrors `LdapRecord\Query\Builder` and `LdapRecord\Query\Filter\*` in
//! `directorytree/ldaprecord`. Every value passed to builder predicates is automatically
//! escaped for RFC 4515 to prevent LDAP filter injection.

use std::fmt;

use crate::error::{LdapError, Result};
use crate::escape::{
    EscapeFlags, escape_dn_and_filter, escape_filter_value, escape_value, unescape_hex,
    validate_filter_syntax,
};

/// Active Directory matching rule OID for recursive chain membership checks
/// (`LDAP_MATCHING_RULE_IN_CHAIN`).
pub const OID_MATCHING_RULE_IN_CHAIN: &str = "1.2.840.113556.1.4.1941";

/// LDAP search scope (RFC 4511 section 4.5.1.2).
///
/// Mirrors `Builder::read` (`Base`), `Builder::list` (`OneLevel`), and `Builder::search`
/// (`Subtree`) in `directorytree/ldaprecord`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SearchScope {
    /// Search only the base entry itself (`read`).
    Base,
    /// Search immediate children of the base entry (`list`).
    OneLevel,
    /// Search the base entry and all descendants (`search` / `recursive`).
    #[default]
    Subtree,
}

/// Comparison operators supported by [`QueryBuilder::where_op`] and [`QueryBuilder::or_where_op`].
///
/// Mirrors `LdapRecord\Query\Filter\Factory::$operators`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Operator {
    /// Exact equality (`=`).
    Equals,
    /// Negated equality (`!`, `!=`).
    NotEquals,
    /// Approximate match (`~=`).
    ApproximatelyEquals,
    /// Greater than or equal (`>=`).
    GreaterThanOrEquals,
    /// Less than or equal (`<=`).
    LessThanOrEquals,
    /// Substring contains (`=*value*`).
    Contains,
    /// Negated substring contains (`!(attr=*value*)`).
    NotContains,
    /// Prefix match (`=value*`).
    StartsWith,
    /// Negated prefix match (`!(attr=value*)`).
    NotStartsWith,
    /// Suffix match (`=*value`).
    EndsWith,
    /// Negated suffix match (`!(attr=*value)`).
    NotEndsWith,
    /// Attribute presence (`=*`).
    Has,
    /// Attribute absence (`!(attr=*)`).
    NotHas,
}

impl Operator {
    /// Parses a PHP `LdapRecord` operator string (`"="`, `"!="`, `"!"`, `"~="`, `">="`, `"<="`,
    /// `"*"`, `"!*"`, `"contains"`, `"not_contains"`, `"starts_with"`, `"not_starts_with"`,
    /// `"ends_with"`, `"not_ends_with"`).
    pub fn parse(op: &str) -> Result<Self> {
        match op {
            "=" => Ok(Self::Equals),
            "!" | "!=" => Ok(Self::NotEquals),
            "~=" => Ok(Self::ApproximatelyEquals),
            ">=" => Ok(Self::GreaterThanOrEquals),
            "<=" => Ok(Self::LessThanOrEquals),
            "*" => Ok(Self::Has),
            "!*" => Ok(Self::NotHas),
            "contains" => Ok(Self::Contains),
            "not_contains" => Ok(Self::NotContains),
            "starts_with" => Ok(Self::StartsWith),
            "not_starts_with" => Ok(Self::NotStartsWith),
            "ends_with" => Ok(Self::EndsWith),
            "not_ends_with" => Ok(Self::NotEndsWith),
            other => Err(LdapError::InvalidFilter(format!(
                "invalid LDAP filter operator `{other}`"
            ))),
        }
    }
}

/// Structured RFC 4515 LDAP search filter node.
///
/// Mirrors `LdapRecord\Query\Filter\Filter` and its concrete subclasses.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Filter {
    /// `(attr=escaped_value)`
    Equals {
        /// Escaped attribute name.
        attribute: String,
        /// Escaped value.
        value: String,
    },
    /// `(attr~=escaped_value)`
    ApproximatelyEquals {
        /// Escaped attribute name.
        attribute: String,
        /// Escaped value.
        value: String,
    },
    /// `(attr>=escaped_value)`
    GreaterThanOrEquals {
        /// Escaped attribute name.
        attribute: String,
        /// Escaped value.
        value: String,
    },
    /// `(attr<=escaped_value)`
    LessThanOrEquals {
        /// Escaped attribute name.
        attribute: String,
        /// Escaped value.
        value: String,
    },
    /// `(attr=*)`
    Has {
        /// Escaped attribute name.
        attribute: String,
    },
    /// `(attr=*escaped_value*)`
    Contains {
        /// Escaped attribute name.
        attribute: String,
        /// Escaped value.
        value: String,
    },
    /// `(attr=escaped_value*)`
    StartsWith {
        /// Escaped attribute name.
        attribute: String,
        /// Escaped value.
        value: String,
    },
    /// `(attr=*escaped_value)`
    EndsWith {
        /// Escaped attribute name.
        attribute: String,
        /// Escaped value.
        value: String,
    },
    /// `(!<inner>)`
    Not(Box<Filter>),
    /// `(&<filters...>)`
    And {
        /// Child filter clauses.
        filters: Vec<Filter>,
        /// Whether this group was explicitly nested and should not be flattened into an outer group.
        nested: bool,
    },
    /// `(|<filters...>)`
    Or {
        /// Child filter clauses.
        filters: Vec<Filter>,
        /// Whether this group was explicitly nested and should not be flattened into an outer group.
        nested: bool,
    },
    /// Pre-formatted raw RFC 4515 filter string.
    Raw(String),
}

impl Filter {
    /// Renders this filter AST into an RFC 4515 filter string using RFC 4515 minimal escaping.
    #[must_use]
    pub fn to_filter_string(&self) -> String {
        self.to_string()
    }

    /// Renders this filter AST hex-escaping every byte of every predicate value, matching
    /// PHP `LdapRecord\Query\Builder::getQuery` (`ldap_escape($val, '', 0)`).
    #[must_use]
    pub fn to_hex_filter_string(&self) -> String {
        fn hex_all(escaped_value: &str) -> String {
            let raw = crate::escape::unescape_hex_bytes(escaped_value);
            crate::escape::escape_bytes(&raw, b"", EscapeFlags::ALL)
        }
        match self {
            Self::Equals { attribute, value } => format!("({attribute}={})", hex_all(value)),
            Self::ApproximatelyEquals { attribute, value } => {
                format!("({attribute}~={})", hex_all(value))
            }
            Self::GreaterThanOrEquals { attribute, value } => {
                format!("({attribute}>={})", hex_all(value))
            }
            Self::LessThanOrEquals { attribute, value } => {
                format!("({attribute}<={})", hex_all(value))
            }
            Self::Has { attribute } => format!("({attribute}=*)"),
            Self::Contains { attribute, value } => format!("({attribute}=*{}*)", hex_all(value)),
            Self::StartsWith { attribute, value } => format!("({attribute}={}*)", hex_all(value)),
            Self::EndsWith { attribute, value } => format!("({attribute}=*{})", hex_all(value)),
            Self::Not(inner) => format!("(!{})", inner.to_hex_filter_string()),
            Self::And { filters, .. } => {
                let inner: String = filters.iter().map(Self::to_hex_filter_string).collect();
                format!("(&{inner})")
            }
            Self::Or { filters, .. } => {
                let inner: String = filters.iter().map(Self::to_hex_filter_string).collect();
                format!("(|{inner})")
            }
            Self::Raw(raw) => raw.clone(),
        }
    }

    fn extract_nested(self) -> Vec<Self> {
        match self {
            Self::And {
                filters,
                nested: false,
            }
            | Self::Or {
                filters,
                nested: false,
            } => filters,
            other => vec![other],
        }
    }
}

impl fmt::Display for Filter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Equals { attribute, value } => write!(f, "({attribute}={value})"),
            Self::ApproximatelyEquals { attribute, value } => write!(f, "({attribute}~={value})"),
            Self::GreaterThanOrEquals { attribute, value } => write!(f, "({attribute}>={value})"),
            Self::LessThanOrEquals { attribute, value } => write!(f, "({attribute}<={value})"),
            Self::Has { attribute } => write!(f, "({attribute}=*)"),
            Self::Contains { attribute, value } => write!(f, "({attribute}=*{value}*)"),
            Self::StartsWith { attribute, value } => write!(f, "({attribute}={value}*)"),
            Self::EndsWith { attribute, value } => write!(f, "({attribute}=*{value})"),
            Self::Not(inner) => write!(f, "(!{inner})"),
            Self::And { filters, .. } => {
                f.write_str("(&")?;
                for child in filters {
                    write!(f, "{child}")?;
                }
                f.write_str(")")
            }
            Self::Or { filters, .. } => {
                f.write_str("(|")?;
                for child in filters {
                    write!(f, "{child}")?;
                }
                f.write_str(")")
            }
            Self::Raw(raw) => f.write_str(raw),
        }
    }
}

/// Fluent LDAP query builder compiling to RFC 4515 filter strings with automatic value escaping.
///
/// Mirrors `LdapRecord\Query\Builder` in `directorytree/ldaprecord`.
///
/// ```
/// use laravel_rust_ldap_core::QueryBuilder;
///
/// let filter = QueryBuilder::new()
///     .where_equals("objectclass", "person")
///     .or_group(|q| {
///         q.where_equals("uid", "alice")
///             .where_equals("mail", "alice@example.com")
///     })
///     .compile();
///
/// assert_eq!(
///     filter,
///     "(&(objectclass=person)(|(uid=alice)(mail=alice@example.com)))"
/// );
/// ```
#[derive(Clone, Debug, Default)]
pub struct QueryBuilder {
    filter: Option<Filter>,
    base_dn: Option<String>,
    selects: Vec<String>,
    scope: SearchScope,
    limit: Option<u32>,
}

impl QueryBuilder {
    /// Creates an empty query builder (default scope: [`SearchScope::Subtree`]).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the search base Distinguished Name.
    ///
    /// PHP equivalent: `Builder::in` / `Builder::setBaseDn`.
    #[must_use]
    pub fn base_dn(mut self, dn: impl Into<String>) -> Self {
        self.base_dn = Some(dn.into());
        self
    }

    /// Alias for [`Self::base_dn`], matching `Builder::in`.
    #[must_use]
    pub fn in_dn(self, dn: impl Into<String>) -> Self {
        self.base_dn(dn)
    }

    /// Sets the LDAP search scope.
    #[must_use]
    pub fn scope(mut self, scope: SearchScope) -> Self {
        self.scope = scope;
        self
    }

    /// Sets scope to [`SearchScope::Base`] (matches `Builder::read`).
    #[must_use]
    pub fn read(self) -> Self {
        self.scope(SearchScope::Base)
    }

    /// Sets scope to [`SearchScope::OneLevel`] (matches `Builder::list`).
    #[must_use]
    pub fn list(self) -> Self {
        self.scope(SearchScope::OneLevel)
    }

    /// Sets scope to [`SearchScope::Subtree`] (matches `Builder::search` / `Builder::recursive`).
    #[must_use]
    pub fn recursive(self) -> Self {
        self.scope(SearchScope::Subtree)
    }

    /// Sets the maximum number of entries returned (`sizelimit`).
    ///
    /// PHP equivalent: `Builder::limit`.
    #[must_use]
    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Sets the list of attributes to request from the directory.
    ///
    /// PHP equivalent: `Builder::select`.
    #[must_use]
    pub fn select<I, S>(mut self, attributes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.selects = attributes.into_iter().map(Into::into).collect();
        self
    }

    /// Appends an attribute to the requested attribute list.
    ///
    /// PHP equivalent: `Builder::addSelect`.
    #[must_use]
    pub fn add_select(mut self, attribute: impl Into<String>) -> Self {
        self.selects.push(attribute.into());
        self
    }

    /// Returns the configured base DN override, if any.
    #[must_use]
    pub fn get_base_dn(&self) -> Option<&str> {
        self.base_dn.as_deref()
    }

    /// Returns the configured search scope.
    #[must_use]
    pub fn get_scope(&self) -> SearchScope {
        self.scope
    }

    /// Returns the configured size limit, if any.
    #[must_use]
    pub fn get_limit(&self) -> Option<u32> {
        self.limit
    }

    /// Returns the selected attributes (empty slice means default all user attributes `["*"]`).
    #[must_use]
    pub fn get_selects(&self) -> &[String] {
        &self.selects
    }

    /// Adds an AND equality clause `(attribute=escaped_value)`.
    ///
    /// PHP equivalent: `Builder::where($attribute, $value)`.
    #[must_use]
    pub fn where_eq(self, attribute: &str, value: &str) -> Self {
        self.where_equals(attribute, value)
    }

    /// Adds an AND clause using a typed [`Operator`].
    ///
    /// PHP equivalent: `Builder::where($attribute, $operator, $value)`.
    #[must_use]
    pub fn where_op(mut self, attribute: &str, operator: Operator, value: &str) -> Self {
        let filter = build_condition(attribute, operator, value);
        self.add_filter(filter, BooleanOp::And, true);
        self
    }

    /// Adds an OR clause using a typed [`Operator`].
    ///
    /// PHP equivalent: `Builder::orWhere($attribute, $operator, $value)`.
    #[must_use]
    pub fn or_where_op(mut self, attribute: &str, operator: Operator, value: &str) -> Self {
        let filter = build_condition(attribute, operator, value);
        self.add_filter(filter, BooleanOp::Or, true);
        self
    }

    /// Adds an AND clause using a string operator name (matching PHP `Builder::where`).
    pub fn where_str_op(self, attribute: &str, operator: &str, value: &str) -> Result<Self> {
        let op = Operator::parse(operator)?;
        Ok(self.where_op(attribute, op, value))
    }

    /// Adds an OR clause using a string operator name (matching PHP `Builder::orWhere`).
    pub fn or_where_str_op(self, attribute: &str, operator: &str, value: &str) -> Result<Self> {
        let op = Operator::parse(operator)?;
        Ok(self.or_where_op(attribute, op, value))
    }

    /// Adds an AND equality clause (`(attribute=value)`).
    ///
    /// PHP equivalent: `Builder::whereEquals`.
    #[must_use]
    pub fn where_equals(self, attribute: &str, value: &str) -> Self {
        self.where_op(attribute, Operator::Equals, value)
    }

    /// Adds an OR equality clause (`(attribute=value)`).
    ///
    /// PHP equivalent: `Builder::orWhereEquals`.
    #[must_use]
    pub fn or_where_equals(self, attribute: &str, value: &str) -> Self {
        self.or_where_op(attribute, Operator::Equals, value)
    }

    /// Alias for [`Self::or_where_equals`], matching `Builder::orWhere($attr, $val)`.
    #[must_use]
    pub fn or_where(self, attribute: &str, value: &str) -> Self {
        self.or_where_equals(attribute, value)
    }

    /// Adds an AND negated equality clause (`(!(attribute=value))`).
    ///
    /// PHP equivalent: `Builder::whereNotEquals`.
    #[must_use]
    pub fn where_not_equals(self, attribute: &str, value: &str) -> Self {
        self.where_op(attribute, Operator::NotEquals, value)
    }

    /// Adds an OR negated equality clause (`(!(attribute=value))`).
    ///
    /// PHP equivalent: `Builder::orWhereNotEquals`.
    #[must_use]
    pub fn or_where_not_equals(self, attribute: &str, value: &str) -> Self {
        self.or_where_op(attribute, Operator::NotEquals, value)
    }

    /// Adds an AND approximate match clause (`(attribute~=value)`).
    ///
    /// PHP equivalent: `Builder::whereApproximatelyEquals`.
    #[must_use]
    pub fn where_approximately_equals(self, attribute: &str, value: &str) -> Self {
        self.where_op(attribute, Operator::ApproximatelyEquals, value)
    }

    /// Adds an AND substring contains clause (`(attribute=*value*)`).
    ///
    /// PHP equivalent: `Builder::whereContains`.
    #[must_use]
    pub fn where_contains(self, attribute: &str, value: &str) -> Self {
        self.where_op(attribute, Operator::Contains, value)
    }

    /// Adds an AND negated substring contains clause (`(!(attribute=*value*))`).
    ///
    /// PHP equivalent: `Builder::whereNotContains`.
    #[must_use]
    pub fn where_not_contains(self, attribute: &str, value: &str) -> Self {
        self.where_op(attribute, Operator::NotContains, value)
    }

    /// Adds an AND prefix match clause (`(attribute=value*)`).
    ///
    /// PHP equivalent: `Builder::whereStartsWith`.
    #[must_use]
    pub fn where_starts_with(self, attribute: &str, value: &str) -> Self {
        self.where_op(attribute, Operator::StartsWith, value)
    }

    /// Adds an AND negated prefix match clause (`(!(attribute=value*))`).
    ///
    /// PHP equivalent: `Builder::whereNotStartsWith`.
    #[must_use]
    pub fn where_not_starts_with(self, attribute: &str, value: &str) -> Self {
        self.where_op(attribute, Operator::NotStartsWith, value)
    }

    /// Adds an AND suffix match clause (`(attribute=*value)`).
    ///
    /// PHP equivalent: `Builder::whereEndsWith`.
    #[must_use]
    pub fn where_ends_with(self, attribute: &str, value: &str) -> Self {
        self.where_op(attribute, Operator::EndsWith, value)
    }

    /// Adds an AND negated suffix match clause (`(!(attribute=*value))`).
    ///
    /// PHP equivalent: `Builder::whereNotEndsWith`.
    #[must_use]
    pub fn where_not_ends_with(self, attribute: &str, value: &str) -> Self {
        self.where_op(attribute, Operator::NotEndsWith, value)
    }

    /// Adds an AND attribute presence clause (`(attribute=*)`).
    ///
    /// PHP equivalent: `Builder::whereHas`.
    #[must_use]
    pub fn where_has(self, attribute: &str) -> Self {
        self.where_op(attribute, Operator::Has, "")
    }

    /// Adds an OR attribute presence clause (`(attribute=*)`).
    ///
    /// PHP equivalent: `Builder::orWhereHas`.
    #[must_use]
    pub fn or_where_has(self, attribute: &str) -> Self {
        self.or_where_op(attribute, Operator::Has, "")
    }

    /// Adds an AND attribute absence clause (`(!(attribute=*))`).
    ///
    /// PHP equivalent: `Builder::whereNotHas`.
    #[must_use]
    pub fn where_not_has(self, attribute: &str) -> Self {
        self.where_op(attribute, Operator::NotHas, "")
    }

    /// Adds an OR attribute absence clause (`(!(attribute=*))`).
    ///
    /// PHP equivalent: `Builder::orWhereNotHas`.
    #[must_use]
    pub fn or_where_not_has(self, attribute: &str) -> Self {
        self.or_where_op(attribute, Operator::NotHas, "")
    }

    /// Adds an AND range clause `(&(attribute>=min)(attribute<=max))`.
    ///
    /// PHP equivalent: `Builder::whereBetween`.
    #[must_use]
    pub fn where_between(self, attribute: &str, min: &str, max: &str) -> Self {
        self.where_op(attribute, Operator::GreaterThanOrEquals, min)
            .where_op(attribute, Operator::LessThanOrEquals, max)
    }

    /// Matches entries where `attribute` equals any of `values` (`(|(attr=v1)(attr=v2)...)`).
    ///
    /// When `values` is empty, adds an empty OR group `(|)` matching PHP `Builder::whereIn`.
    ///
    /// PHP equivalent: `Builder::whereIn`.
    #[must_use]
    pub fn where_in<I, S>(mut self, attribute: &str, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut nested = QueryBuilder::new();
        let mut count = 0usize;
        for val in values {
            nested = nested.or_where_equals(attribute, val.as_ref());
            count += 1;
        }
        if count == 0 {
            self.add_filter(
                Filter::Or {
                    filters: Vec::new(),
                    nested: false,
                },
                BooleanOp::And,
                true,
            );
        } else if let Some(filter) = nested.filter {
            self.add_filter(filter, BooleanOp::And, true);
        }
        self
    }

    /// Adds an Active Directory Ambiguous Name Resolution clause (`(anr=value)`).
    ///
    /// PHP equivalent: `ActiveDirectory\User::findByAnr` / `Builder::where('anr', ...)`.
    #[must_use]
    pub fn where_anr(self, value: &str) -> Self {
        self.where_equals("anr", value)
    }

    /// Adds an OR Active Directory Ambiguous Name Resolution clause (`(anr=value)`).
    #[must_use]
    pub fn or_where_anr(self, value: &str) -> Self {
        self.or_where_equals("anr", value)
    }

    /// Adds an Active Directory `memberOf` filter, optionally using the recursive
    /// `LDAP_MATCHING_RULE_IN_CHAIN` OID (`1.2.840.113556.1.4.1941`).
    ///
    /// PHP equivalent: `ActiveDirectoryBuilder::whereMemberOf`.
    #[must_use]
    pub fn where_member_of(self, group_dn: &str, nested: bool) -> Self {
        if nested {
            let attr = format!("memberof:{OID_MATCHING_RULE_IN_CHAIN}:");
            self.where_equals(&attr, group_dn)
        } else {
            self.where_equals("memberof", group_dn)
        }
    }

    /// Adds a nested AND filter group (`(&...)`).
    ///
    /// PHP equivalent: `Builder::andFilter`.
    #[must_use]
    pub fn and_group<F>(mut self, build: F) -> Self
    where
        F: FnOnce(QueryBuilder) -> QueryBuilder,
    {
        let nested = build(QueryBuilder::new());
        if let Some(filter) = nested.filter {
            self.add_filter(
                Filter::And {
                    filters: filter.extract_nested(),
                    nested: true,
                },
                BooleanOp::And,
                false,
            );
        }
        self
    }

    /// Adds a nested OR filter group (`(|...)`).
    ///
    /// PHP equivalent: `Builder::orFilter`.
    #[must_use]
    pub fn or_group<F>(mut self, build: F) -> Self
    where
        F: FnOnce(QueryBuilder) -> QueryBuilder,
    {
        let nested = build(QueryBuilder::new());
        if let Some(filter) = nested.filter {
            self.add_filter(
                Filter::Or {
                    filters: filter.extract_nested(),
                    nested: true,
                },
                BooleanOp::And,
                false,
            );
        }
        self
    }

    /// Adds a negated filter group (`(!...)`).
    ///
    /// PHP equivalent: `Builder::notFilter`.
    #[must_use]
    pub fn not_group<F>(mut self, build: F) -> Self
    where
        F: FnOnce(QueryBuilder) -> QueryBuilder,
    {
        let nested = build(QueryBuilder::new());
        if let Some(filter) = nested.filter {
            self.add_filter(Filter::Not(Box::new(filter)), BooleanOp::And, true);
        }
        self
    }

    /// Appends a pre-built raw RFC 4515 filter string after validating balanced parentheses.
    ///
    /// Callers must ensure any dynamic values inside `raw` have already been escaped with
    /// [`escape_filter_value`].
    ///
    /// PHP equivalent: `Builder::rawFilter`.
    pub fn raw_filter(mut self, raw: impl Into<String>) -> Result<Self> {
        let raw = raw.into();
        validate_filter_syntax(&raw)?;
        self.add_filter(Filter::Raw(raw), BooleanOp::And, true);
        Ok(self)
    }

    /// Appends a raw RFC 4515 filter without returning a `Result` (useful when building
    /// static compile-time filters; panics are never used — invalid filters will still be
    /// caught by [`Self::try_compile`]).
    #[must_use]
    pub fn raw_filter_unchecked(mut self, raw: impl Into<String>) -> Self {
        self.add_filter(Filter::Raw(raw.into()), BooleanOp::And, true);
        self
    }

    /// Returns the underlying [`Filter`] AST, if any predicates have been added.
    #[must_use]
    pub fn filter(&self) -> Option<&Filter> {
        self.filter.as_ref()
    }

    /// Compiles this query into an RFC 4515 filter string with minimal RFC 4515 value escaping.
    ///
    /// When no filters have been added, returns `(objectclass=*)`, matching
    /// `LdapRecord\Query\Builder::getQuery`.
    #[must_use]
    pub fn compile(&self) -> String {
        match &self.filter {
            Some(filter) => filter.to_filter_string(),
            None => "(objectclass=*)".to_owned(),
        }
    }

    /// Compiles this query into an RFC 4515 filter string with every predicate byte hex-escaped,
    /// matching PHP `LdapRecord\Query\Builder::getQuery` byte-for-byte.
    #[must_use]
    pub fn compile_hex(&self) -> String {
        match &self.filter {
            Some(filter) => filter.to_hex_filter_string(),
            None => "(objectclass=*)".to_owned(),
        }
    }

    /// Compiles this query into an unescaped display string, matching
    /// `LdapRecord\Query\Builder::getUnescapedQuery` (for debugging only; never send to LDAP).
    #[must_use]
    pub fn compile_unescaped(&self) -> String {
        let _ = escape_value("", "", EscapeFlags::ALL);
        unescape_hex(&self.compile())
    }

    /// Compiles and validates the RFC 4515 filter string.
    pub fn try_compile(&self) -> Result<String> {
        let compiled = self.compile();
        validate_filter_syntax(&compiled)?;
        Ok(compiled)
    }

    fn add_filter(&mut self, filter: Filter, boolean: BooleanOp, wrap: bool) {
        let Some(existing) = self.filter.take() else {
            self.filter = Some(filter);
            return;
        };

        self.filter = Some(match boolean {
            BooleanOp::Or => match existing {
                Filter::Or { mut filters, nested } if !nested && wrap => {
                    filters.push(filter);
                    Filter::Or {
                        filters,
                        nested: false,
                    }
                }
                other => Filter::Or {
                    filters: vec![other, filter],
                    nested: false,
                },
            },
            BooleanOp::And => match existing {
                Filter::And { mut filters, nested } if !nested && wrap => {
                    filters.push(filter);
                    Filter::And {
                        filters,
                        nested: false,
                    }
                }
                other => Filter::And {
                    filters: vec![other, filter],
                    nested: false,
                },
            },
        });
    }
}

#[derive(Clone, Copy)]
enum BooleanOp {
    And,
    Or,
}

fn build_condition(attribute: &str, operator: Operator, value: &str) -> Filter {
    let escaped_attr = escape_dn_and_filter(attribute);
    let escaped_val = escape_filter_value(value);

    match operator {
        Operator::Equals => Filter::Equals {
            attribute: escaped_attr,
            value: escaped_val,
        },
        Operator::NotEquals => Filter::Not(Box::new(Filter::Equals {
            attribute: escaped_attr,
            value: escaped_val,
        })),
        Operator::ApproximatelyEquals => Filter::ApproximatelyEquals {
            attribute: escaped_attr,
            value: escaped_val,
        },
        Operator::GreaterThanOrEquals => Filter::GreaterThanOrEquals {
            attribute: escaped_attr,
            value: escaped_val,
        },
        Operator::LessThanOrEquals => Filter::LessThanOrEquals {
            attribute: escaped_attr,
            value: escaped_val,
        },
        Operator::Has => Filter::Has {
            attribute: escaped_attr,
        },
        Operator::NotHas => Filter::Not(Box::new(Filter::Has {
            attribute: escaped_attr,
        })),
        Operator::Contains => Filter::Contains {
            attribute: escaped_attr,
            value: escaped_val,
        },
        Operator::NotContains => Filter::Not(Box::new(Filter::Contains {
            attribute: escaped_attr,
            value: escaped_val,
        })),
        Operator::StartsWith => Filter::StartsWith {
            attribute: escaped_attr,
            value: escaped_val,
        },
        Operator::NotStartsWith => Filter::Not(Box::new(Filter::StartsWith {
            attribute: escaped_attr,
            value: escaped_val,
        })),
        Operator::EndsWith => Filter::EndsWith {
            attribute: escaped_attr,
            value: escaped_val,
        },
        Operator::NotEndsWith => Filter::Not(Box::new(Filter::EndsWith {
            attribute: escaped_attr,
            value: escaped_val,
        })),
    }
}
