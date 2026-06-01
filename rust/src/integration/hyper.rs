//! Low-level `hyper` / `tower` integration: a request-gate `tower::Service` layer.
//!
//! Status: **partial parity**. This v0.1 ships the request-gate layer
//! ([`AntiSsrfLayer`] / [`AntiSsrfService`]) which enforces the scheme/header rule
//! and XFF auto-injection before each request reaches the underlying client. The
//! full DNS-validating connector (`AntiSsrfConnector`) is planned for a future
//! release; for now hyper users who need IP-level enforcement should either:
//!
//! * Use the [`reqwest`](crate::integration::reqwest) integration (which wraps
//!   hyper and is the recommended path), or
//! * Compose this layer with their own connector built on
//!   [`hyper_util::client::legacy::connect::HttpConnector::new_with_resolver`]
//!   passing a closure that calls [`crate::AntiSsrfPolicy::is_network_connection_allowed`].
//!
//! See Rust spec §R9 for the full design.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use http::Request;
use tower_service::Service;

use crate::error::AntiSsrfError;
use crate::policy::AntiSsrfPolicy;

/// A `tower::Layer`-equivalent factory that wraps an inner service with the
/// AntiSSRF scheme/header gate.
///
/// (We implement `tower_service::Service` directly rather than `tower::Layer` so
/// the optional dep tree stays small — `tower-service` alone is enough.)
#[derive(Clone, Debug)]
pub struct AntiSsrfLayer {
    policy: AntiSsrfPolicy,
}

impl AntiSsrfLayer {
    /// Create a layer bound to `policy`.
    pub fn new(policy: AntiSsrfPolicy) -> Self {
        Self { policy }
    }

    /// Wrap `inner` with the AntiSSRF request gate.
    pub fn wrap<S>(&self, inner: S) -> AntiSsrfService<S> {
        AntiSsrfService {
            policy: self.policy.clone(),
            inner,
        }
    }
}

/// Service wrapper that gates each request through [`AntiSsrfPolicy::is_http_request_allowed`].
#[derive(Clone, Debug)]
pub struct AntiSsrfService<S> {
    policy: AntiSsrfPolicy,
    inner: S,
}

impl<S, B> Service<Request<B>> for AntiSsrfService<S>
where
    S: Service<Request<B>>,
    S::Error: From<AntiSsrfError> + Send + 'static,
    S::Future: Send + 'static,
    S::Response: 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<B>) -> Self::Future {
        // Pull the scheme off the URI; default to https for relative/path-only URIs
        // (which the underlying client will likely reject anyway, but our gate
        // should not be the one to silently allow a missing scheme through).
        let scheme = req.uri().scheme_str().unwrap_or("https").to_owned();

        let allowed = self
            .policy
            .is_http_request_allowed(&scheme, req.headers_mut());

        if !allowed {
            // Return the policy error wrapped in the inner service's error type.
            let err: S::Error = AntiSsrfError::RequestBlocked.into();
            // Wrap in a ready future so callers don't have to special-case.
            return Box::pin(async move { Err(err) });
        }

        // Delegate to the inner service. Boxing keeps the associated `Future`
        // type uniform regardless of the inner service's concrete future type.
        Box::pin(self.inner.call(req))
    }
}

// Note: a full DNS-validating `AntiSsrfConnector` is the next deliverable. It
// will own a `hyper_util::client::legacy::connect::HttpConnector` configured with
// a custom resolver that mirrors the reqwest path. Keeping it out of v0.1 lets us
// ship a tested, well-documented layer for the common case (services that already
// build their own connector and just need the request gate) without owning a
// full hyper client surface.
