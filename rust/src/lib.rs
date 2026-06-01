//! # AntiSSRF — Secure-by-default SSRF protection for Rust
//!
//! Rust port of Microsoft's AntiSSRF library. See `rust/spec.md` in this repository
//! for the authoritative behavioral contract.
//!
//! The crate exposes **two independent protection surfaces**:
//!
//! 1. [`AntiSsrfPolicy`] (+ integration adapters under [`integration`]) — runtime
//!    enforcement on outbound HTTP, with DNS-rebinding-safe IP validation and per-hop
//!    redirect re-validation. Use when the target URL can come from untrusted input.
//! 2. [`validator`] — pure, fail-closed allow-list helpers (`in_domain`,
//!    `in_azure_storage_domain`, `in_azure_key_vault_domain`). Use when the target
//!    URL is supposed to live inside a known fixed trusted domain.
//!
//! ## Quick start (reqwest)
//!
//! ```no_run
//! # #[cfg(feature = "reqwest")]
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! use antissrf::{AntiSsrfPolicyBuilder, PolicyConfigOptions};
//!
//! let policy = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::ExternalOnlyLatest)
//!     .build()?;
//! let client = antissrf::integration::reqwest::client(&policy)?;
//! let resp = antissrf::integration::reqwest::send(
//!     &client,
//!     client.get("https://example.com").build()?,
//!     &policy,
//! ).await?;
//! # let _ = resp;
//! # Ok(())
//! # }
//! ```
//!
//! ## Security defaults
//!
//! - HTTPS-only unless `allow_plaintext_http(true)` is explicitly set.
//! - `ExternalOnly*` configurations block IMDS, link-local, loopback, RFC1918,
//!   CGNAT, IPv6 ULA/link-local, etc. and auto-inject `X-Forwarded-For: true`.
//! - `InternalOnly` denies everything until you `allow_addresses(...)`.
//! - All IP comparisons use the canonical address (`IpAddr::to_canonical`) so
//!   IPv4-mapped IPv6 forms (`::ffff:169.254.169.254`) are matched by IPv4 ranges.
//! - Policy is **immutable after `build()`** — encoded in the type system via the
//!   builder pattern.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(rust_2018_idioms)]
#![warn(clippy::all)]

mod cidr;
mod domains;
pub mod error;
pub mod integration;
mod ip_ranges;
mod policy;
pub mod validator;

pub use error::{AntiSsrfError, Result};
pub use ip_ranges::IpAddressRanges;
pub use policy::{AntiSsrfPolicy, AntiSsrfPolicyBuilder, PolicyConfigOptions};
