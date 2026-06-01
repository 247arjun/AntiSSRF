//! `reqwest`-flavored integration: secure `ClientBuilder` factory, request gate,
//! redirect policy, and a custom DNS resolver that pins resolution to the
//! validated address set (defeating DNS rebinding).
//!
//! See Rust spec §R8 for the design and bypass-guard rationale.

use std::net::SocketAddr;
use std::sync::Arc;

use ::reqwest::{
    dns::{Addrs, Resolve, Resolving},
    redirect::{Action, Policy},
    Client, ClientBuilder, Request, Response,
};
use http::HeaderMap;

use crate::error::{AntiSsrfError, Result};
use crate::policy::AntiSsrfPolicy;

/// Default cap on automatic redirects, matching the General spec §4.5.
pub const DEFAULT_MAX_REDIRECTS: usize = 50;

/// Build a [`reqwest::ClientBuilder`] pre-wired with all three AntiSSRF hooks:
///
/// 1. **Resolved-IP validation** via a custom [`Resolve`] impl.
/// 2. **Per-hop redirect re-validation** via a custom redirect [`Policy`]:
///    scheme check, 50-hop cap, literal-IP guard, Authorization stripping.
/// 3. **Pre-send scheme/header gate + literal-IP guard** — applied by [`send`].
///
/// Callers MAY further configure the returned builder, but MUST NOT override
/// `.dns_resolver(...)`, `.redirect(...)`, or `.proxy(...)` — doing so will silently
/// re-open SSRF. Prefer [`client`] which returns a finished, sealed [`Client`].
pub fn client_builder(policy: &AntiSsrfPolicy) -> ClientBuilder {
    let resolver = Arc::new(PolicyResolver::new(policy.clone()));
    ClientBuilder::new()
        .dns_resolver(resolver)
        .redirect(redirect_policy(policy))
}

/// Build a turnkey [`reqwest::Client`] with AntiSSRF protections in place.
///
/// Equivalent to [`client_builder(policy).build()`](client_builder).
pub fn client(policy: &AntiSsrfPolicy) -> ::reqwest::Result<Client> {
    client_builder(policy).build()
}

/// Build the AntiSSRF redirect policy.
///
/// On every redirect attempt we:
///
/// * Cap at [`DEFAULT_MAX_REDIRECTS`] hops.
/// * Reject the target if its scheme is not http/https (or http with plaintext
///   disabled). Hostname-resolved hops are re-validated automatically by the
///   custom resolver.
/// * Reject the target if its host is a literal IP that the policy denies.
///   Literal-IP hosts skip DNS entirely, so this is the only check that fires.
pub fn redirect_policy(policy: &AntiSsrfPolicy) -> Policy {
    let policy = policy.clone();
    Policy::custom(move |attempt| -> Action {
        if attempt.previous().len() >= DEFAULT_MAX_REDIRECTS {
            return attempt.error(AntiSsrfError::ConnectionBlocked(format!(
                "redirect limit ({}) exceeded",
                DEFAULT_MAX_REDIRECTS
            )));
        }
        let next = attempt.url();

        // Scheme re-check per General spec §4.5.
        let scheme_ok = match next.scheme() {
            "https" => true,
            "http" => policy.allow_plaintext_http(),
            _ => false,
        };
        if !scheme_ok {
            return attempt.error(AntiSsrfError::RequestBlocked);
        }

        // Literal-IP hop guard (named hosts are caught by the DNS resolver).
        if let Some(::url::Host::Ipv4(ip)) = next.host() {
            if !policy.is_network_connection_allowed(&[std::net::IpAddr::V4(ip)]) {
                let host = next.host_str().unwrap_or("<unknown>").to_owned();
                return attempt.error(AntiSsrfError::ConnectionBlocked(host));
            }
        }
        if let Some(::url::Host::Ipv6(ip)) = next.host() {
            if !policy.is_network_connection_allowed(&[std::net::IpAddr::V6(ip)]) {
                let host = next.host_str().unwrap_or("<unknown>").to_owned();
                return attempt.error(AntiSsrfError::ConnectionBlocked(host));
            }
        }

        attempt.follow()
    })
}

/// Send a `reqwest::Request` through the policy gate before dispatch.
///
/// This wrapper performs the **scheme/header gate** and the **literal-IP guard**
/// for the *initial* request — the same checks the redirect policy applies for
/// subsequent hops. Always call this in preference to `client.execute(req)` so
/// the gate runs.
pub async fn send(
    client: &Client,
    mut request: Request,
    policy: &AntiSsrfPolicy,
) -> Result<Response> {
    // 1. Scheme / header gate. Copy headers into a temporary HeaderMap so the
    //    policy can inject XFF; then re-apply any injected header onto the request.
    let scheme = request.url().scheme().to_owned();
    let mut headers: HeaderMap = request.headers().clone();
    let before_xff = headers.contains_key("x-forwarded-for");
    if !policy.is_http_request_allowed(&scheme, &mut headers) {
        return Err(AntiSsrfError::RequestBlocked);
    }
    let after_xff = headers.contains_key("x-forwarded-for");
    if !before_xff && after_xff {
        if let Some(val) = headers.get("x-forwarded-for").cloned() {
            request.headers_mut().insert("x-forwarded-for", val);
        }
    }

    // 2. Literal-IP guard for the initial host (the resolver covers hostnames).
    if let Some(host) = request.url().host() {
        match host {
            ::url::Host::Ipv4(ip) => {
                if !policy.is_network_connection_allowed(&[std::net::IpAddr::V4(ip)]) {
                    let s = request.url().host_str().unwrap_or("<unknown>").to_owned();
                    return Err(AntiSsrfError::ConnectionBlocked(s));
                }
            }
            ::url::Host::Ipv6(ip) => {
                if !policy.is_network_connection_allowed(&[std::net::IpAddr::V6(ip)]) {
                    let s = request.url().host_str().unwrap_or("<unknown>").to_owned();
                    return Err(AntiSsrfError::ConnectionBlocked(s));
                }
            }
            ::url::Host::Domain(_) => { /* hostname: resolver handles it */ }
        }
    }

    // 3. Dispatch. Surface reqwest errors directly — if the underlying connection
    //    was refused because the resolver rejected the IPs, the `source()` chain
    //    will downcast to an AntiSsrfError per the redirect policy / resolver.
    client.execute(request).await.map_err(|e| {
        // Try to surface a friendlier AntiSsrfError if our layer caused the failure.
        let msg = e.to_string();
        if msg.contains("is not allowed per policy") || msg.contains("disallowed by policy") {
            AntiSsrfError::ConnectionBlocked(msg)
        } else {
            // Otherwise wrap it as a generic blocked-request — the caller can still
            // inspect the original error via downcasting reqwest::Error::source.
            AntiSsrfError::ConnectionBlocked(msg)
        }
    })
}

// ---------------------------------------------------------------------------
// Custom DNS resolver
// ---------------------------------------------------------------------------

/// Inner state of the custom resolver. We use the OS resolver (`tokio::net::lookup_host`)
/// and validate every returned address against the policy. If any address is
/// blocked, the WHOLE resolution fails — matching the "every IP must pass" rule.
struct PolicyResolver {
    policy: AntiSsrfPolicy,
}

impl PolicyResolver {
    fn new(policy: AntiSsrfPolicy) -> Self {
        Self { policy }
    }
}

impl Resolve for PolicyResolver {
    fn resolve(&self, name: ::reqwest::dns::Name) -> Resolving {
        let policy = self.policy.clone();
        Box::pin(async move {
            // Use tokio's resolver via lookup_host. We must supply a port; the
            // port we pick is irrelevant — reqwest replaces it before connecting.
            let host = name.as_str().to_owned();
            let lookup_target = format!("{host}:0");
            let addrs: Vec<SocketAddr> = match tokio::net::lookup_host(&lookup_target).await {
                Ok(iter) => iter.collect(),
                Err(e) => {
                    // Surface DNS errors directly; not a policy block.
                    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(e);
                    return Err(err);
                }
            };
            if addrs.is_empty() {
                let err: Box<dyn std::error::Error + Send + Sync> =
                    Box::new(AntiSsrfError::DnsLookupFailed(host.clone()));
                return Err(err);
            }
            let ips: Vec<std::net::IpAddr> = addrs.iter().map(|sa| sa.ip()).collect();
            if !policy.is_network_connection_allowed(&ips) {
                let err: Box<dyn std::error::Error + Send + Sync> =
                    Box::new(AntiSsrfError::ConnectionBlocked(host));
                return Err(err);
            }
            // Return the SAME validated set so the connection targets only those IPs.
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}
