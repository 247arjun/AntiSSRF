# antissrf

> Secure-by-default Server-Side Request Forgery (SSRF) protection for Rust services.
> Rust port of Microsoft's [AntiSSRF](https://github.com/microsoft/AntiSSRF)
> library, with idiomatic integrations for the dominant Rust async HTTP stack
> (`reqwest`, `hyper`/`tower`, `tokio`).

This crate gives you two independent SSRF defenses that you can use separately or
together:

1. **`AntiSsrfPolicy` + `reqwest` (or `hyper`/`tower`) integration** — runtime
   enforcement on outbound HTTP. DNS-rebinding-safe (validates the exact IP the
   connection is opened to), re-validates every redirect hop, and strips the
   `Authorization` header on redirect.
2. **`validator::in_domain` / `in_azure_storage_domain` / `in_azure_key_vault_domain`**
   — pure, fail-closed allow-list helpers (`bool` return, never panics) for when
   the target URL must live inside a known trusted domain.

The canonical behavioral spec for the library (across all language ports) lives
in [`spec.md`](./spec.md). This crate is a conformant Rust port of that spec.

## Install

```toml
[dependencies]
antissrf = "0.1"
```

The `reqwest` integration is on by default. To opt into the experimental
`hyper`/`tower` request-gate layer, enable the `hyper` feature.

```toml
[dependencies]
antissrf = { version = "0.1", features = ["hyper"] }
```

## Quick start (reqwest)

```rust,no_run
use antissrf::{AntiSsrfPolicyBuilder, PolicyConfigOptions};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Build a policy. `ExternalOnlyLatest` blocks IMDS (169.254.169.254),
    //    Azure Wireserver (168.63.129.16), loopback, RFC1918, link-local, CGNAT,
    //    IPv6 ULA/link-local, etc. — and auto-adds `X-Forwarded-For: true`.
    let policy = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::ExternalOnlyLatest)
        .build()?;

    // 2. Build a secured reqwest::Client.
    let client = antissrf::integration::reqwest::client(&policy)?;

    // 3. Always dispatch through `send` so the pre-send gate runs.
    let req = client.get("https://example.com").build()?;
    let resp = antissrf::integration::reqwest::send(&client, req, &policy).await?;
    println!("{}", resp.status());
    Ok(())
}
```

## Allow-list validation (pure, no I/O)

```rust
use antissrf::validator::{in_azure_storage_domain, in_domain_one};

assert!(in_azure_storage_domain("https://acct.blob.core.windows.net"));
assert!(!in_azure_storage_domain("https://my--app.blob.core.windows.net")); // homograph

// Dot-boundary suffix match — `evilcontoso.com` does NOT match `contoso.com`:
assert!(in_domain_one("https://sub.contoso.com", "contoso.com"));
assert!(!in_domain_one("https://evilcontoso.com", "contoso.com"));
```

## Policy presets

| `PolicyConfigOptions`  | Behavior                                                                  |
|------------------------|---------------------------------------------------------------------------|
| `InternalOnly`         | Deny ALL IPs until you `allow_addresses(...)`. For internal-only callers. |
| `ExternalOnlyV1`       | Deny the pinned recommended blocklist; auto-inject XFF.                   |
| `ExternalOnlyLatest`   | Deny the rolling "latest" blocklist; auto-inject XFF. Not semver-bound.   |
| `None`                 | No restrictions. Configure everything by hand.                            |

## Secure defaults

- **HTTPS only** unless `allow_plaintext_http(true)` is explicitly set.
- **Only `http` / `https` schemes** are ever permitted. WS/FTP/file/data/etc. blocked.
- **`InternalOnly` denies all IPs** until you allow-list explicitly. Allow-list
  and deny-list modes are mutually exclusive.
- **`ExternalOnly*` blocks IMDS, Wireserver, loopback, RFC1918, link-local, CGNAT,
  IPv6 ULA, link-local, ORCHIDv2, etc.** and auto-injects `X-Forwarded-For: true`.
- **DNS-rebinding-safe**: the resolved IPs validated by the policy are the exact
  IPs the connection is opened to (custom DNS resolver, can't be overridden).
- **Strict IP parsing**: hex (`0xC0.0xA8...`), octal (`0300.0250...`),
  decimal-long (`3232235776`), and leading-zero forms are REJECTED. Defeats
  SSRF format-confusion bypasses.
- **IPv4-mapped IPv6 normalization**: `::ffff:169.254.169.254` is treated as the
  IPv4 form and matches IPv4 deny rules.
- **Redirects re-validate every hop**: scheme, headers, and resolved IPs are
  checked at each hop; `Authorization` is stripped per RFC and per the spec.
- **Policy is frozen after `build()`** — encoded in the type system. Clone the
  resulting `AntiSsrfPolicy` to share it (it's `Arc`-backed, `Send + Sync`).
- **No `unsafe`**: `#![forbid(unsafe_code)]`.

## Bypass risks (read this!)

The reqwest integration **cannot detect** if you do any of the following AFTER
calling `client_builder` — they will silently re-open SSRF:

- Calling `.dns_resolver(...)` on the returned `ClientBuilder`.
- Calling `.redirect(...)` and overriding the redirect policy.
- Calling `.proxy(...)` (the proxy resolves DNS, not us).
- Bypassing the `send` wrapper and calling `client.execute(req)` directly
  (skips the pre-send scheme/header gate and literal-IP guard).

Always use `antissrf::integration::reqwest::client(&policy)` followed by
`antissrf::integration::reqwest::send(&client, req, &policy)`.

## Conformance to the spec

This crate is tested against the canonical .NET and Node.js test suites:

```bash
cargo test --all-features
```

100 tests across CIDR parsing/membership, the policy IP and request gates, the
URL validator (including IDN / punycode / homograph cases), and the reqwest
integration (literal-IP guard, DNS path, redirect re-validation, header gate).

## Generated data

`src/ip_ranges.rs` and `src/domains.rs` are generated at build time from the
shared `../config/IPAddressRanges.json` and `../config/Domains.json` files by
`build.rs`. This guarantees parity with the .NET and Node.js ports — there is a
single source of truth.

## License

MIT (matches the parent repository).
