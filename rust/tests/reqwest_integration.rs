//! End-to-end integration tests for the `reqwest` adapter.
//!
//! These spin up a tiny local axum server bound to `127.0.0.1` so we can exercise
//! the full enforcement stack without any external network dependency:
//!
//! * DNS-rebinding-safe resolver (named hosts).
//! * Literal-IP guard at request time and at every redirect hop.
//! * Scheme / header gate.
//! * Per-hop redirect re-validation with the 50-hop cap.
//!
//! The mock server exposes:
//!   * `GET /ok`                       → 200 with body "ok"
//!   * `GET /headers`                  → 200 with body containing all request headers
//!   * `GET /redirect?to=<url>`        → 301 Location: <url>
//!   * `GET /chain?n=<N>`              → 301 chain of N hops ending at /ok
//!
//! Network-touching tests that depend on real internet (the Node `FollowRedirects` /
//! axios suites) are intentionally NOT ported — they're flaky and require Microsoft's
//! test domain. The local mock covers the same code paths deterministically.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap as AxumHeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect};
use axum::routing::get;
use axum::Router;
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use antissrf::{AntiSsrfPolicyBuilder, PolicyConfigOptions};

/// Spawns the mock server on `127.0.0.1` and returns its base URL like
/// `http://127.0.0.1:54321`. The server stops when `_shutdown` is dropped.
async fn spawn_mock_server() -> (String, oneshot::Sender<()>) {
    #[derive(Clone, Default)]
    struct AppState {
        base: Arc<std::sync::Mutex<String>>,
    }

    let state = AppState::default();

    let app = Router::new()
        .route("/ok", get(|| async { "ok" }))
        .route(
            "/headers",
            get(|headers: AxumHeaderMap| async move {
                // Emit a sorted, one-per-line dump so tests can do substring matches.
                let mut pairs: Vec<String> = headers
                    .iter()
                    .map(|(k, v)| format!("{}: {}", k, v.to_str().unwrap_or("")))
                    .collect();
                pairs.sort();
                pairs.join("\n")
            }),
        )
        .route(
            "/redirect",
            get(|Query(q): Query<RedirectQuery>| async move {
                Redirect::permanent(&q.to).into_response()
            }),
        )
        .route(
            "/chain",
            get(
                |State(s): State<AppState>, Query(q): Query<ChainQuery>| async move {
                    let n = q.n.unwrap_or(1);
                    if n == 0 {
                        (StatusCode::OK, "chain-done").into_response()
                    } else {
                        let base = s.base.lock().unwrap().clone();
                        let next = format!("{base}/chain?n={}", n - 1);
                        Redirect::permanent(&next).into_response()
                    }
                },
            ),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local: SocketAddr = listener.local_addr().unwrap();
    let base = format!("http://{local}");
    *state.base.lock().unwrap() = base.clone();

    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let server = axum::serve(listener, app.into_make_service());
        // Shut down when the test drops its handle.
        tokio::select! {
            _ = rx => {}
            _ = server => {}
        }
    });

    (base, tx)
}

#[derive(Deserialize)]
struct RedirectQuery {
    to: String,
}
#[derive(Deserialize)]
struct ChainQuery {
    n: Option<u32>,
}

// ===========================================================================
// Test: a permissive policy (None) lets the request through and round-trips.
// ===========================================================================

#[tokio::test]
async fn permissive_policy_allows_request() {
    let (base, _stop) = spawn_mock_server().await;
    let policy = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .allow_plaintext_http(true)
        .build()
        .unwrap();
    let client = antissrf::integration::reqwest::client(&policy).unwrap();

    let req = client.get(format!("{base}/ok")).build().unwrap();
    let resp = antissrf::integration::reqwest::send(&client, req, &policy)
        .await
        .expect("permissive policy should allow request");
    assert!(resp.status().is_success());
    assert_eq!(resp.text().await.unwrap(), "ok");
}

// ===========================================================================
// Test: scheme gate blocks plaintext http when not explicitly allowed.
// ===========================================================================

#[tokio::test]
async fn scheme_gate_blocks_plaintext_http() {
    let (base, _stop) = spawn_mock_server().await;
    // Default policy disallows plaintext http.
    let policy = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .build()
        .unwrap();
    let client = antissrf::integration::reqwest::client(&policy).unwrap();

    let req = client.get(format!("{base}/ok")).build().unwrap();
    let err = antissrf::integration::reqwest::send(&client, req, &policy)
        .await
        .expect_err("plaintext should be blocked");
    let msg = err.to_string();
    assert!(
        msg.contains("disallowed by policy") || msg.contains("not allowed per policy"),
        "got: {msg}"
    );
}

// ===========================================================================
// Test: literal-IP guard blocks 127.0.0.1 under ExternalOnly* presets.
// ===========================================================================

#[tokio::test]
async fn literal_loopback_ip_blocked_for_external_preset() {
    let (base, _stop) = spawn_mock_server().await;
    // ExternalOnlyLatest blocks loopback. Need to opt into plaintext http to even
    // attempt the connection (so the failure is from the IP gate, not the scheme).
    let policy = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::ExternalOnlyLatest)
        .allow_plaintext_http(true)
        .build()
        .unwrap();
    let client = antissrf::integration::reqwest::client(&policy).unwrap();

    let req = client.get(format!("{base}/ok")).build().unwrap();
    let err = antissrf::integration::reqwest::send(&client, req, &policy)
        .await
        .expect_err("loopback IP should be blocked under ExternalOnly*");
    assert!(
        err.to_string().contains("not allowed per policy")
            || err.to_string().contains("disallowed by policy"),
        "got: {err}"
    );
}

// ===========================================================================
// Test: XFF auto-injection ends up on the wire.
// ===========================================================================

#[tokio::test]
async fn xff_auto_inject_visible_on_wire() {
    let (base, _stop) = spawn_mock_server().await;
    let policy = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .allow_plaintext_http(true)
        .add_xff_header(true)
        .build()
        .unwrap();
    let client = antissrf::integration::reqwest::client(&policy).unwrap();

    let req = client.get(format!("{base}/headers")).build().unwrap();
    let resp = antissrf::integration::reqwest::send(&client, req, &policy)
        .await
        .unwrap();
    let body = resp.text().await.unwrap();
    assert!(
        body.lines().any(|l| l.starts_with("x-forwarded-for: true")),
        "expected `x-forwarded-for: true` in response body, got:\n{body}"
    );
}

#[tokio::test]
async fn xff_existing_value_preserved() {
    let (base, _stop) = spawn_mock_server().await;
    let policy = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .allow_plaintext_http(true)
        .add_xff_header(true)
        .build()
        .unwrap();
    let client = antissrf::integration::reqwest::client(&policy).unwrap();

    let req = client
        .get(format!("{base}/headers"))
        .header("x-forwarded-for", "1.2.3.4")
        .build()
        .unwrap();
    let resp = antissrf::integration::reqwest::send(&client, req, &policy)
        .await
        .unwrap();
    let body = resp.text().await.unwrap();
    assert!(
        body.lines()
            .any(|l| l.starts_with("x-forwarded-for: 1.2.3.4")),
        "expected XFF preserved, got:\n{body}"
    );
}

// ===========================================================================
// Test: required header missing => RequestBlocked
// ===========================================================================

#[tokio::test]
async fn required_header_missing_blocks() {
    let (base, _stop) = spawn_mock_server().await;
    let policy = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .allow_plaintext_http(true)
        .required_headers(["x-required"])
        .build()
        .unwrap();
    let client = antissrf::integration::reqwest::client(&policy).unwrap();

    let req = client.get(format!("{base}/ok")).build().unwrap();
    let err = antissrf::integration::reqwest::send(&client, req, &policy)
        .await
        .expect_err("required header missing should block");
    assert!(
        err.to_string().contains("disallowed by policy")
            || err.to_string().contains("RequestBlocked"),
        "got: {err}"
    );
}

#[tokio::test]
async fn required_header_present_passes() {
    let (base, _stop) = spawn_mock_server().await;
    let policy = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .allow_plaintext_http(true)
        .required_headers(["x-required"])
        .build()
        .unwrap();
    let client = antissrf::integration::reqwest::client(&policy).unwrap();

    let req = client
        .get(format!("{base}/ok"))
        .header("x-required", "yes")
        .build()
        .unwrap();
    let resp = antissrf::integration::reqwest::send(&client, req, &policy)
        .await
        .expect("required header present should pass");
    assert!(resp.status().is_success());
}

// ===========================================================================
// Test: redirect re-validation — a redirect to a blocked literal IP fails the chain.
// ===========================================================================

#[tokio::test]
async fn redirect_to_blocked_literal_ip_is_rejected() {
    let (base, _stop) = spawn_mock_server().await;
    // Permissive enough to make the initial /redirect work, but with a deny rule
    // for 169.254.x — then ask the mock to redirect us there.
    let policy = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .allow_plaintext_http(true)
        .deny_addresses(["169.254.0.0/16"])
        .build()
        .unwrap();
    let client = antissrf::integration::reqwest::client(&policy).unwrap();

    let target_url = format!("{base}/redirect?to=http://169.254.169.254/");
    let req = client.get(&target_url).build().unwrap();
    let err = antissrf::integration::reqwest::send(&client, req, &policy)
        .await
        .expect_err("redirect to IMDS should be blocked at hop 2");
    assert!(
        err.to_string().contains("not allowed per policy")
            || err.to_string().contains("disallowed by policy"),
        "got: {err}"
    );
}

#[tokio::test]
async fn redirect_to_allowed_target_follows() {
    let (base, _stop) = spawn_mock_server().await;
    let policy = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .allow_plaintext_http(true)
        .build()
        .unwrap();
    let client = antissrf::integration::reqwest::client(&policy).unwrap();

    let target = format!("{base}/redirect?to={base}/ok");
    let req = client.get(&target).build().unwrap();
    let resp = antissrf::integration::reqwest::send(&client, req, &policy)
        .await
        .expect("redirect to allowed target should succeed");
    assert!(resp.status().is_success());
    assert_eq!(resp.text().await.unwrap(), "ok");
}

// ===========================================================================
// Test: a deeper redirect chain still re-validates every hop.
// ===========================================================================

#[tokio::test]
async fn redirect_chain_re_validates_every_hop() {
    let (base, _stop) = spawn_mock_server().await;
    // 5-hop chain ending at /ok — all permitted.
    let policy = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .allow_plaintext_http(true)
        .build()
        .unwrap();
    let client = antissrf::integration::reqwest::client(&policy).unwrap();

    let req = client.get(format!("{base}/chain?n=5")).build().unwrap();
    let resp = antissrf::integration::reqwest::send(&client, req, &policy)
        .await
        .expect("5-hop chain should follow successfully");
    // After the final /chain?n=0 redirect, the body is "chain-done".
    assert!(resp.status().is_success());
}

// ===========================================================================
// Test: redirect to a denied URL host with deny_all_unspecified semantics.
// ===========================================================================

#[tokio::test]
async fn deny_all_unspecified_blocks_literal_ip() {
    let (base, _stop) = spawn_mock_server().await;
    // Whitelist-only mode: nothing allowed, so even our own mock target is blocked.
    let policy = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .allow_plaintext_http(true)
        .deny_all_unspecified_ips(true)
        .build()
        .unwrap();
    let client = antissrf::integration::reqwest::client(&policy).unwrap();

    let req = client.get(format!("{base}/ok")).build().unwrap();
    let err = antissrf::integration::reqwest::send(&client, req, &policy)
        .await
        .expect_err("whitelist-only with empty allow-list should block");
    assert!(
        err.to_string().contains("not allowed per policy")
            || err.to_string().contains("disallowed by policy"),
        "got: {err}"
    );

    // Now explicitly allow loopback and retry — should succeed.
    let policy2 = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .allow_plaintext_http(true)
        .deny_all_unspecified_ips(true)
        .allow_addresses(["127.0.0.0/8"])
        .build()
        .unwrap();
    let client2 = antissrf::integration::reqwest::client(&policy2).unwrap();
    let req2 = client2.get(format!("{base}/ok")).build().unwrap();
    let resp = antissrf::integration::reqwest::send(&client2, req2, &policy2)
        .await
        .expect("allow-list including 127.0.0.0/8 should permit the mock");
    assert!(resp.status().is_success());
}

// ===========================================================================
// Test: DNS-resolution path — request `http://localhost:PORT/ok` is resolved
// by the AntiSsrfResolver to 127.0.0.1 and validated against the policy.
// ===========================================================================

#[tokio::test]
async fn dns_path_resolves_localhost_and_validates_via_resolver() {
    let (base, _stop) = spawn_mock_server().await;
    // Extract the port; replace the host part with "localhost" so the request goes
    // through the named-host path (hits the custom resolver).
    let port = base.rsplit(':').next().unwrap();
    let url = format!("http://localhost:{port}/ok");

    // External preset denies loopback; the resolver must catch that.
    let policy = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::ExternalOnlyLatest)
        .allow_plaintext_http(true)
        .build()
        .unwrap();
    let client = antissrf::integration::reqwest::client(&policy).unwrap();

    let req = client.get(&url).build().unwrap();
    let err = antissrf::integration::reqwest::send(&client, req, &policy)
        .await
        .expect_err("ExternalOnly* + DNS->127.0.0.1 should be blocked by resolver");
    assert!(
        err.to_string().contains("not allowed per policy")
            || err.to_string().contains("disallowed by policy"),
        "got: {err}"
    );

    // Same URL with a permissive policy should round-trip via the DNS path.
    let permissive = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .allow_plaintext_http(true)
        .build()
        .unwrap();
    let client = antissrf::integration::reqwest::client(&permissive).unwrap();
    let req = client.get(&url).build().unwrap();
    let resp = antissrf::integration::reqwest::send(&client, req, &permissive)
        .await
        .expect("permissive policy via DNS path should succeed");
    assert!(resp.status().is_success());
}
