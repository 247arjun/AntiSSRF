//! The single error type emitted by this crate.
//!
//! `URIValidator` functions never return `Result` — they collapse all internal failures
//! to `false` (fail-closed). Every other public API surfaces failures as
//! [`AntiSsrfError`]. Integration layers (reqwest, hyper) wrap blocks in their
//! native transport errors but attach `AntiSsrfError` as the `source()` so callers
//! can downcast to detect AntiSSRF-originated denials.
//!
//! Mapping to the General spec §6 error model:
//!
//! | Trigger                                              | Variant                       |
//! |------------------------------------------------------|-------------------------------|
//! | Resolved/literal IP blocked                          | [`AntiSsrfError::ConnectionBlocked`] |
//! | Scheme / header policy violation                     | [`AntiSsrfError::RequestBlocked`]    |
//! | DNS returned 0 IPs                                   | [`AntiSsrfError::DnsLookupFailed`]   |
//! | Deny-list + `deny_all_unspecified_ips` conflict      | [`AntiSsrfError::DenyConflict`]      |
//! | Bad CIDR / prefix / IP                               | [`AntiSsrfError::InvalidCidr`] / [`AntiSsrfError::InvalidPrefix`] / [`AntiSsrfError::InvalidIpAddress`] |
//! | Empty / whitespace header name                       | [`AntiSsrfError::EmptyHeader`]       |
//! | Null/missing argument                                | [`AntiSsrfError::NullArgument`]      |
//! | Invalid `PolicyConfigOptions` variant                | [`AntiSsrfError::InvalidConfig`]     |
//! | Caller supplied custom DNS resolver/lookup           | [`AntiSsrfError::CustomResolverForbidden`] |

use thiserror::Error;

/// Error type produced by the AntiSSRF crate. See module docs for the mapping.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AntiSsrfError {
    /// A required argument was null / missing. The static string names the argument.
    #[error("null or missing argument: {0}")]
    NullArgument(&'static str),

    /// An invalid [`crate::PolicyConfigOptions`] discriminant was supplied.
    ///
    /// In Rust, the enum's exhaustive match prevents this at compile time — but we
    /// keep the variant for parity with .NET / Node and for forward compatibility
    /// (`#[non_exhaustive]`).
    #[error("argument must be a valid PolicyConfigOptions value")]
    InvalidConfig,

    /// Caller invoked `deny_addresses(...)` while `deny_all_unspecified_ips == true`.
    /// These modes are mutually exclusive — see General spec §3.2.
    #[error("can't add denied networks when deny_all_unspecified_ips is true")]
    DenyConflict,

    /// A CIDR string failed parsing. The inner string is the original input
    /// (so callers can echo it back in their own diagnostics).
    #[error("invalid CIDR block: {0}")]
    InvalidCidr(String),

    /// The prefix portion of a CIDR string was not a valid 1–3 digit integer with no
    /// leading zeros / signs / whitespace, or was out of range (>32 for IPv4, >128 for IPv6).
    #[error("invalid prefix: {0}")]
    InvalidPrefix(String),

    /// An IP address (as a string) failed strict parsing.
    ///
    /// We accept only canonical dotted-quad IPv4 and RFC 4291 IPv6 forms. Hex,
    /// octal, and "decimal-long" formats are rejected to defeat format-confusion bypasses.
    #[error("invalid IP address: {0}")]
    InvalidIpAddress(String),

    /// A header name was empty or whitespace only.
    #[error("header cannot be empty or whitespace")]
    EmptyHeader,

    /// A header element in an array was null/empty.
    #[error("headers cannot be null or undefined")]
    NullHeader,

    /// DNS resolution returned no addresses for the given host.
    #[error("DNS lookup failed for {0}")]
    DnsLookupFailed(String),

    /// At least one resolved or literal IP for the target host was blocked by the policy.
    ///
    /// "Every resolved IP must pass" semantics: a single denied IP fails the whole
    /// connection (anti-rebinding / multi-A-record).
    #[error("the connection to {0} is not allowed per policy")]
    ConnectionBlocked(String),

    /// The outbound HTTP request was blocked at the scheme/header gate — e.g. plaintext
    /// `http://` while `allow_plaintext_http == false`, missing required header, or
    /// presence of a denied header.
    #[error("request headers or protocol disallowed by policy")]
    RequestBlocked,

    /// Caller attempted to combine AntiSSRF with a user-supplied DNS resolver/lookup.
    /// This is forbidden because it would silently bypass IP enforcement.
    #[error("custom DNS resolver/lookup cannot be combined with AntiSSRF")]
    CustomResolverForbidden,
}

/// Convenience `Result` alias.
pub type Result<T> = core::result::Result<T, AntiSsrfError>;
