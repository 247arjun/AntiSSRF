//! Policy configuration and decision functions — the enforcement core.
//!
//! The lifecycle is:
//!
//! ```text
//!   AntiSsrfPolicyBuilder::new(config) ─► .allow_addresses(..) ─► .build() ──► AntiSsrfPolicy
//!   (mutable)                                                     (validates)   (Arc, immutable, Send+Sync)
//! ```
//!
//! The General spec's "frozen after `GetHandler()` / `getAgent()`" rule is encoded
//! in the Rust type system: the builder is the only mutable form, and `build()`
//! consumes it. Cloning the resulting `AntiSsrfPolicy` is an `Arc` bump.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use http::header::HeaderName;
use http::HeaderMap;
use ipnet::IpNet;

use crate::cidr::{parse_strict, CidrBlock};
use crate::error::{AntiSsrfError, Result};
use crate::ip_ranges::IpAddressRanges;

/// Pre-canned policy presets. See the General spec §3.1 for the implied defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolicyConfigOptions {
    /// Block ALL outbound IPs unless explicitly allow-listed.
    ///
    /// Sets `deny_all_unspecified_ips = true`, `add_xff_header = false`.
    /// Allow-list and deny-list modes are mutually exclusive — calling
    /// `deny_addresses(...)` afterwards will fail in `build()`.
    InternalOnly,

    /// Block the pinned, recommended-V1 deny-list (private, loopback, link-local,
    /// IMDS, Azure Wireserver, IPv6 ULA, etc.). Auto-adds `X-Forwarded-For: true`.
    ExternalOnlyV1,

    /// Block the "latest" recommended deny-list. Equivalent to
    /// [`ExternalOnlyV1`](Self::ExternalOnlyV1) today, but the underlying list is
    /// intentionally **outside semver** — re-pinning to a more inclusive list is a
    /// security fix and ships as a patch release.
    ExternalOnlyLatest,

    /// No restrictions. Caller takes full responsibility (use only when you
    /// genuinely need to compose every knob by hand).
    None,
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

/// Mutable builder for [`AntiSsrfPolicy`].
///
/// Chain configuration methods, then call [`build`](Self::build) to validate and
/// produce the immutable `AntiSsrfPolicy`. After `build()` no further changes are
/// possible — clone the resulting `AntiSsrfPolicy` to share it.
///
/// All input validation (CIDR parsing, empty-header detection, deny-mode conflict)
/// is deferred to `build()` so the builder chain stays fluent.
#[derive(Debug)]
pub struct AntiSsrfPolicyBuilder {
    config: PolicyConfigOptions,
    allow_plaintext_http: bool,
    add_xff_header: bool,
    deny_all_unspecified_ips: bool,
    allowed_cidrs: Vec<String>,
    denied_cidrs: Vec<String>,
    required_headers: Vec<String>,
    denied_headers: Vec<String>,
}

impl AntiSsrfPolicyBuilder {
    /// Create a new builder pre-loaded with the implied defaults of `config`.
    ///
    /// * `InternalOnly` → `deny_all_unspecified_ips = true`.
    /// * `ExternalOnlyV1` / `ExternalOnlyLatest` → deny the corresponding recommended
    ///   range list and `add_xff_header = true`.
    /// * `None` → all flags off.
    pub fn new(config: PolicyConfigOptions) -> Self {
        let mut me = Self {
            config,
            allow_plaintext_http: false,
            add_xff_header: false,
            deny_all_unspecified_ips: false,
            allowed_cidrs: Vec::new(),
            denied_cidrs: Vec::new(),
            required_headers: Vec::new(),
            denied_headers: Vec::new(),
        };
        match config {
            PolicyConfigOptions::InternalOnly => {
                me.deny_all_unspecified_ips = true;
                me.add_xff_header = false;
            }
            PolicyConfigOptions::ExternalOnlyV1 => {
                me.denied_cidrs.extend(
                    IpAddressRanges::RECOMMENDED_V1
                        .iter()
                        .map(|s| (*s).to_owned()),
                );
                me.add_xff_header = true;
            }
            PolicyConfigOptions::ExternalOnlyLatest => {
                me.denied_cidrs.extend(
                    IpAddressRanges::RECOMMENDED_LATEST
                        .iter()
                        .map(|s| (*s).to_owned()),
                );
                me.add_xff_header = true;
            }
            PolicyConfigOptions::None => {}
        }
        me
    }

    /// Allow plaintext `http://` requests. Default: `false` (HTTPS required).
    pub fn allow_plaintext_http(mut self, yes: bool) -> Self {
        self.allow_plaintext_http = yes;
        self
    }

    /// Auto-inject `X-Forwarded-For: true` when the outgoing request lacks the
    /// header. Default depends on the [`PolicyConfigOptions`] passed to
    /// [`new`](Self::new): `true` for `ExternalOnly*`, `false` otherwise.
    pub fn add_xff_header(mut self, yes: bool) -> Self {
        self.add_xff_header = yes;
        self
    }

    /// Deny ALL IPs unless explicitly allow-listed (whitelist mode).
    ///
    /// Calling this with `true` makes any subsequent `deny_addresses(...)` fail in
    /// `build()` because the two modes are mutually exclusive.
    pub fn deny_all_unspecified_ips(mut self, yes: bool) -> Self {
        self.deny_all_unspecified_ips = yes;
        self
    }

    /// Append the given CIDR strings to the allow-list. Validated in `build()`.
    pub fn allow_addresses<I, S>(mut self, nets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_cidrs.extend(nets.into_iter().map(Into::into));
        self
    }

    /// Append the given CIDR strings to the deny-list. Validated in `build()`.
    pub fn deny_addresses<I, S>(mut self, nets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.denied_cidrs.extend(nets.into_iter().map(Into::into));
        self
    }

    /// Append required header names. Stored lowercase ASCII (case-insensitive
    /// comparison). Empty / whitespace names cause `build()` to fail.
    pub fn required_headers<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.required_headers
            .extend(names.into_iter().map(Into::into));
        self
    }

    /// Append denied header names. Stored lowercase ASCII.
    ///
    /// A header appearing in BOTH the required and denied lists ALWAYS blocks the
    /// request — required-or-not, denied-presence always wins. (See General spec §3.2.)
    pub fn denied_headers<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.denied_headers
            .extend(names.into_iter().map(Into::into));
        self
    }

    /// Validate everything and produce the immutable, cloneable [`AntiSsrfPolicy`].
    ///
    /// Errors:
    ///
    /// * [`AntiSsrfError::DenyConflict`] — `deny_all_unspecified_ips == true` and at
    ///   least one denied CIDR was supplied.
    /// * [`AntiSsrfError::InvalidCidr`] / [`InvalidPrefix`](AntiSsrfError::InvalidPrefix)
    ///   — any CIDR string failed strict parsing.
    /// * [`AntiSsrfError::EmptyHeader`] — any header name was empty or whitespace.
    pub fn build(self) -> Result<AntiSsrfPolicy> {
        // Mutual-exclusion guard: explicit deny list + deny-all-unspecified is nonsense.
        if self.deny_all_unspecified_ips && !self.denied_cidrs.is_empty() {
            return Err(AntiSsrfError::DenyConflict);
        }

        let allowed: Vec<IpNet> = self
            .allowed_cidrs
            .iter()
            .map(|s| parse_strict(s).map(|c| c.0))
            .collect::<Result<_>>()?;
        let denied: Vec<IpNet> = self
            .denied_cidrs
            .iter()
            .map(|s| parse_strict(s).map(|c| c.0))
            .collect::<Result<_>>()?;

        let required_headers = normalize_header_names(&self.required_headers)?;
        let denied_headers = normalize_header_names(&self.denied_headers)?;

        Ok(AntiSsrfPolicy(Arc::new(PolicyInner {
            config: self.config,
            allow_plaintext_http: self.allow_plaintext_http,
            add_xff_header: self.add_xff_header,
            deny_all_unspecified_ips: self.deny_all_unspecified_ips,
            allowed,
            denied,
            required_headers,
            denied_headers,
        })))
    }
}

fn normalize_header_names(input: &[String]) -> Result<Vec<String>> {
    // Use a BTreeSet for stable dedup + sorted output (mostly to make Debug output
    // deterministic and to keep linear-scan membership cheap and predictable).
    let mut set = BTreeSet::<String>::new();
    for name in input {
        if name.trim().is_empty() {
            return Err(AntiSsrfError::EmptyHeader);
        }
        // Verify the name is a syntactically valid HTTP header name via the `http`
        // crate's HeaderName parser. This rejects whitespace / control / non-token
        // characters and ensures the value can later be inserted into a HeaderMap.
        HeaderName::try_from(name.as_str()).map_err(|_| AntiSsrfError::EmptyHeader)?;
        set.insert(name.to_ascii_lowercase());
    }
    Ok(set.into_iter().collect())
}

// ---------------------------------------------------------------------------
// Immutable policy
// ---------------------------------------------------------------------------

/// Immutable, cheaply cloneable, thread-safe policy.
///
/// Backed by `Arc<PolicyInner>` so cloning is a refcount bump — share one policy
/// across an entire client (and across threads / tasks).
#[derive(Clone, Debug)]
pub struct AntiSsrfPolicy(pub(crate) Arc<PolicyInner>);

#[derive(Debug)]
pub(crate) struct PolicyInner {
    #[allow(dead_code)] // Retained for diagnostics / future introspection.
    pub(crate) config: PolicyConfigOptions,
    pub(crate) allow_plaintext_http: bool,
    pub(crate) add_xff_header: bool,
    pub(crate) deny_all_unspecified_ips: bool,
    pub(crate) allowed: Vec<IpNet>,
    pub(crate) denied: Vec<IpNet>,
    pub(crate) required_headers: Vec<String>,
    pub(crate) denied_headers: Vec<String>,
}

impl AntiSsrfPolicy {
    // ----- Inspectors --------------------------------------------------------

    /// Whether plaintext HTTP is permitted.
    pub fn allow_plaintext_http(&self) -> bool {
        self.0.allow_plaintext_http
    }

    /// Whether `X-Forwarded-For: true` is auto-injected when absent.
    pub fn add_xff_header(&self) -> bool {
        self.0.add_xff_header
    }

    /// Whether the policy denies any IP not explicitly allow-listed.
    pub fn deny_all_unspecified_ips(&self) -> bool {
        self.0.deny_all_unspecified_ips
    }

    /// The allowed-IP networks (parsed CIDR).
    pub fn allowed_addresses(&self) -> &[IpNet] {
        &self.0.allowed
    }

    /// The denied-IP networks (parsed CIDR).
    pub fn denied_addresses(&self) -> &[IpNet] {
        &self.0.denied
    }

    /// The required-header names (lowercase ASCII).
    pub fn required_headers(&self) -> &[String] {
        &self.0.required_headers
    }

    /// The denied-header names (lowercase ASCII).
    pub fn denied_headers(&self) -> &[String] {
        &self.0.denied_headers
    }

    /// The original [`PolicyConfigOptions`] this policy was built from.
    pub fn config(&self) -> PolicyConfigOptions {
        self.0.config
    }

    // ----- Decision functions ------------------------------------------------

    /// IP gate (General spec §4.2).
    ///
    /// Returns `true` iff EVERY address in `ips` is permitted. The set being empty
    /// returns `false` (deny) — an empty resolution result is treated as a failure.
    /// Allow-list membership beats deny-list membership. In whitelist mode
    /// (`deny_all_unspecified_ips == true`) every address must be in the allow-list.
    pub fn is_network_connection_allowed(&self, ips: &[IpAddr]) -> bool {
        if ips.is_empty() {
            return false;
        }
        for ip in ips {
            let canonical = ip.to_canonical();
            // Allow-list wins.
            if self.allowed_contains(canonical) {
                continue;
            }
            // Whitelist mode: must be in allow-list.
            if self.0.deny_all_unspecified_ips {
                return false;
            }
            // Deny-list check.
            if self.denied_contains(canonical) {
                return false;
            }
        }
        true
    }

    /// Request gate (General spec §4.3).
    ///
    /// Validates scheme; injects `X-Forwarded-For: true` when configured;
    /// enforces required / denied header rules. Returns `true` on pass.
    ///
    /// `headers` is mutated only for the XFF auto-injection. Scheme comparison is
    /// ASCII-case-insensitive.
    pub fn is_http_request_allowed(&self, scheme: &str, headers: &mut HeaderMap) -> bool {
        // 1. Plaintext-HTTP gate. Only `http` or `https` are ever permitted.
        let scheme_lc = ascii_lower(scheme);
        match scheme_lc.as_str() {
            "https" => { /* always OK */ }
            "http" => {
                if !self.0.allow_plaintext_http {
                    return false;
                }
            }
            _ => return false,
        }

        // 2. XFF auto-injection.
        if self.0.add_xff_header && !headers.contains_key("x-forwarded-for") {
            // Both name and value are static ASCII so construction can't fail.
            headers.insert(
                HeaderName::from_static("x-forwarded-for"),
                http::HeaderValue::from_static("true"),
            );
        }

        // 3. Denied headers (case-insensitive lookup).
        for name in &self.0.denied_headers {
            if header_present(headers, name) {
                return false;
            }
        }

        // 4. Required headers.
        for name in &self.0.required_headers {
            if !header_present(headers, name) {
                return false;
            }
        }

        true
    }

    // ----- Internals ---------------------------------------------------------

    fn allowed_contains(&self, ip: IpAddr) -> bool {
        net_list_contains(&self.0.allowed, ip)
    }

    fn denied_contains(&self, ip: IpAddr) -> bool {
        net_list_contains(&self.0.denied, ip)
    }
}

/// True iff `ip` is contained by any net in `nets`. We canonicalize the address
/// once so the helper works on the value directly without per-call allocation.
fn net_list_contains(nets: &[IpNet], ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    nets.iter().any(|net| match (net, canonical) {
        (IpNet::V4(n), IpAddr::V4(a)) => n.contains(&a),
        (IpNet::V6(n), IpAddr::V6(a)) => n.contains(&a),
        _ => false,
    })
}

/// Wraps [`CidrBlock::contains`] to keep the unused-import lint happy when
/// downstream features that touch it are disabled.
#[allow(dead_code)]
pub(crate) fn cidr_contains(block: &CidrBlock, ip: IpAddr) -> bool {
    block.contains(ip)
}

fn header_present(headers: &HeaderMap, lowercase_name: &str) -> bool {
    // HeaderMap performs case-insensitive lookups already, but we have a lowercase
    // string — convert once to a HeaderName for the contains_key call.
    match HeaderName::try_from(lowercase_name) {
        Ok(h) => headers.contains_key(&h),
        Err(_) => false,
    }
}

fn ascii_lower(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        out.push(b.to_ascii_lowercase() as char);
    }
    out
}
