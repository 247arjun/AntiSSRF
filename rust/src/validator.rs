//! Stateless URL allow-list helpers.
//!
//! These functions are the Rust counterpart of the General spec §3.3 `URIValidator`.
//! They are pure, perform **no DNS or network I/O**, and are **fail-closed** — any
//! invalid input, parse failure, or disallowed scheme returns `false`. They never
//! return [`Result`].
//!
//! Use these when the target URL must live inside a **known trusted domain**. For
//! anything else, use [`crate::AntiSsrfPolicy`] with an HTTP integration.
//!
//! ## Allowed schemes
//!
//! * [`in_domain`] / [`in_domain_one`]: `http`, `https`, `ws`, `wss`.
//! * [`in_azure_storage_domain`] / [`in_azure_key_vault_domain`]: `http`, `https` only.
//!
//! ## Suffix-match rule (the dot-boundary check)
//!
//! A host matches a trusted domain iff (after IDNA normalization, ASCII-case-insensitive):
//!
//! * the host equals the domain, **or**
//! * the trusted domain begins with `"."` (an explicit wildcard like `.azure.com`), **or**
//! * the host ends with the domain AND the character immediately before the matched
//!   suffix is `'.'` (proper subdomain boundary).
//!
//! This guarantees that `evilcontoso.com` does NOT match `contoso.com` while
//! `sub.contoso.com` does. The leading-dot form (`.contoso.com`) explicitly matches
//! both the bare domain and all its subdomains.
//!
//! ## Azure hardening
//!
//! Both Azure helpers additionally reject any host whose punycode form contains
//! `"--"` — a coarse but effective defense against IDN homograph / punycode tricks
//! around Microsoft-controlled resource subdomains.

use url::Url;

use crate::domains::{AZURE_KEY_VAULT_DOMAINS, AZURE_STORAGE_DOMAINS};

/// Schemes accepted by the general `in_domain` helpers.
const DOMAIN_SCHEMES: &[&str] = &["http", "https", "ws", "wss"];
/// Schemes accepted by Azure-specific helpers — websockets are intentionally excluded
/// because Azure data-plane APIs use only HTTP/S.
const AZURE_SDK_SCHEMES: &[&str] = &["http", "https"];

/// Returns `true` iff `untrusted` is a syntactically valid URL whose host is in
/// (or a subdomain of) `trusted_domain`, using HTTP(S) or WS(S).
///
/// Convenience over [`in_domain`] for the single-domain case.
pub fn in_domain_one(untrusted: impl AsUrlInput, trusted_domain: &str) -> bool {
    in_domain(untrusted, &[trusted_domain])
}

/// Returns `true` iff `untrusted` matches **any** of the trusted domains.
///
/// Allowed schemes: `http`, `https`, `ws`, `wss`. Any other scheme → `false`.
/// Null / empty inputs → `false`. Parse error → `false`.
///
/// See the module-level docs for the exact suffix-match rule.
pub fn in_domain(untrusted: impl AsUrlInput, trusted_domains: &[&str]) -> bool {
    if trusted_domains.is_empty() {
        return false;
    }
    let host = match host_with_scheme_check(untrusted, DOMAIN_SCHEMES) {
        Some(h) => h,
        None => return false,
    };
    for d in trusted_domains {
        if hostname_in_single_domain(&host, d) {
            return true;
        }
    }
    false
}

/// Returns `true` iff `untrusted` is an HTTP/S URL whose host belongs to an Azure
/// Key Vault / Managed HSM domain (Public, China, or US Gov cloud — including
/// `privatelink.*` and zone subdomains).
///
/// Additionally rejects hosts whose ASCII form contains `"--"` (homograph hardening).
pub fn in_azure_key_vault_domain(untrusted: impl AsUrlInput) -> bool {
    in_azure_domain(untrusted, AZURE_KEY_VAULT_DOMAINS)
}

/// Returns `true` iff `untrusted` is an HTTP/S URL whose host belongs to an Azure
/// Storage service domain (blob/web/dfs/file/queue/table × Public/China/US Gov,
/// including `privatelink.*`, secondary endpoints, and zone subdomains).
///
/// Additionally rejects hosts whose ASCII form contains `"--"` (homograph hardening).
pub fn in_azure_storage_domain(untrusted: impl AsUrlInput) -> bool {
    in_azure_domain(untrusted, AZURE_STORAGE_DOMAINS)
}

fn in_azure_domain(untrusted: impl AsUrlInput, domain_list: &[&str]) -> bool {
    let host = match host_with_scheme_check(untrusted, AZURE_SDK_SCHEMES) {
        Some(h) => h,
        None => return false,
    };
    if host.contains("--") {
        return false;
    }
    for d in domain_list {
        if hostname_in_single_domain(&host, d) {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

/// Parse `untrusted` into a [`Url`], enforce the scheme allow-list, and return the
/// IDN-normalized host (ASCII / punycode form).
///
/// Returns `None` (fail-closed) for any of:
///
/// * Unparseable input.
/// * Scheme not in `allowed_schemes`.
/// * Empty / IP-literal host (we restrict to named hosts; literal IPs should go
///   through the policy/agent path, not URIValidator).
///
/// Note: `url::Url::host_str` automatically returns the punycode form for IDN
/// (`español.test.net` → `xn--espaol-zwa.test.net`), so all downstream matching
/// is done in ASCII space.
fn host_with_scheme_check(untrusted: impl AsUrlInput, allowed_schemes: &[&str]) -> Option<String> {
    let url = untrusted.into_url()?;
    if !allowed_schemes
        .iter()
        .any(|s| s.eq_ignore_ascii_case(url.scheme()))
    {
        return None;
    }
    let host = url.host_str()?;
    if host.is_empty() {
        return None;
    }
    // Lowercase for case-insensitive suffix matching downstream.
    Some(host.to_ascii_lowercase())
}

/// Dot-boundary suffix match (see module docs). `hostname` is already lowercase
/// ASCII (or punycode-encoded ASCII); `trusted_domain` is normalized here.
///
/// Implementation note: rather than translate the Node `"." + hostname` prefix
/// trick literally, we encode the three cases explicitly for clarity.
fn hostname_in_single_domain(hostname: &str, trusted_domain: &str) -> bool {
    if trusted_domain.is_empty() {
        return false;
    }

    // Normalize the trusted domain: optionally strip a single leading '.', then
    // run through IDNA-to-ASCII via the `url` crate (we construct a throwaway URL
    // to leverage its `Host` parser, which handles IDN exactly the way the
    // `untrusted` host parsing above does).
    let leading_dot = trusted_domain.starts_with('.');
    let bare = if leading_dot {
        &trusted_domain[1..]
    } else {
        trusted_domain
    };
    if bare.is_empty() {
        return false;
    }
    let normalized = match normalize_trusted_domain(bare) {
        Some(s) => s,
        None => return false,
    };

    // Match per the rule in the module docs.
    if hostname.len() < normalized.len() {
        return false;
    }
    // ASCII-case-insensitive suffix check.
    if !ends_with_ascii_ci(hostname, &normalized) {
        return false;
    }
    if hostname.len() == normalized.len() {
        // Exact match.
        return true;
    }
    if leading_dot {
        // Caller signaled "any subdomain (or the bare domain) matches".
        return true;
    }
    // Proper subdomain: character before the matched suffix must be a label boundary.
    let boundary_idx = hostname.len() - normalized.len() - 1;
    hostname.as_bytes().get(boundary_idx) == Some(&b'.')
}

/// IDNA-normalize a bare domain string to its ASCII/punycode form. Returns
/// `None` on any parse error (fail-closed).
fn normalize_trusted_domain(bare: &str) -> Option<String> {
    // Use the URL parser as a convenient IDNA normalizer. Prepend a scheme so the
    // parser treats `bare` as the host.
    let url = Url::parse(&format!("https://{bare}")).ok()?;
    let host = url.host_str()?;
    if host.is_empty() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

fn ends_with_ascii_ci(haystack: &str, suffix: &str) -> bool {
    if haystack.len() < suffix.len() {
        return false;
    }
    let tail = &haystack.as_bytes()[haystack.len() - suffix.len()..];
    tail.iter()
        .zip(suffix.as_bytes())
        .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

// ---------------------------------------------------------------------------
// Input adapter
// ---------------------------------------------------------------------------

/// Sealed trait for inputs accepted by the validator functions.
///
/// Implemented for `&str`, `String`, `&str` references, `Url`, and `&Url` so callers
/// can pass whatever form is most ergonomic. Mirrors the .NET `Uri | string` and
/// Node `URL | string` overloads.
pub trait AsUrlInput: sealed::Sealed {
    /// Parse / consume into a [`Url`], or return `None` on failure.
    fn into_url(self) -> Option<Url>;
}

impl AsUrlInput for &str {
    fn into_url(self) -> Option<Url> {
        Url::parse(self).ok()
    }
}

impl AsUrlInput for String {
    fn into_url(self) -> Option<Url> {
        Url::parse(&self).ok()
    }
}

impl AsUrlInput for &String {
    fn into_url(self) -> Option<Url> {
        Url::parse(self).ok()
    }
}

impl AsUrlInput for Url {
    fn into_url(self) -> Option<Url> {
        Some(self)
    }
}

impl AsUrlInput for &Url {
    fn into_url(self) -> Option<Url> {
        Some(self.clone())
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for &str {}
    impl Sealed for String {}
    impl Sealed for &String {}
    impl Sealed for url::Url {}
    impl Sealed for &url::Url {}
}
