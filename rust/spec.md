# General spec

> AntiSSRF — Language-Agnostic Developer Specification.
> Derived from the .NET implementation, the Node.js/TypeScript implementation, the
> documentation, and the canonical config JSON. This section is the authoritative
> behavioral contract any new-language port (including Rust) MUST satisfy.

## 1. Purpose & Threat Model

AntiSSRF is a **secure-by-default** library that mitigates Server-Side Request Forgery
(SSRF) by validating outbound HTTP requests before they reach the network. The headline
threat is **cloud credential/token theft** via internal endpoints — Azure **IMDS**
(`169.254.169.254`) and **Wireserver** (`168.63.129.16`) — plus internal-service
exposure, data exfiltration, and remote code execution.

**Core principle:** *all* inbound data is untrusted, including data that does not look
like a URL (resource names, identifiers) that later get concatenated into URLs. Any
untrusted input used to build a URL MUST be validated.

**Design philosophy:**

- Separate clients for **external** vs **internal** traffic — never both on one client.
- Secure defaults (HTTPS required everywhere; XFF auto-injected for external configs).
- TOCTOU / DNS-rebinding resistant (validate the *exact* IP connected to).
- Immutable after use.
- Shared cross-language JSON config, code-generated → guaranteed parity.

## 2. Architecture — Two Independent Surfaces

| Surface | DNS-rebinding safe | Redirect re-validation | When to use |
|---|---|---|---|
| **AntiSSRFPolicy** (+ handler/agent/connector) | ✅ | ✅ | Target may be any/untrusted domain |
| **URIValidator** (static, pure) | ❌ | ❌ | Target MUST be a known fixed trusted domain |

These are decoupled. `URIValidator` is a pure boolean helper callers invoke themselves;
the policy is the runtime network enforcer. Both can be combined for defense-in-depth.

## 3. Public API Contract

### 3.1 `PolicyConfigOptions` (enum)

| Option | Effect | Implied defaults |
|---|---|---|
| `InternalOnly` | Block ALL IPs unless explicitly allow-listed | `DenyAllUnspecifiedIPs=true`, `AddXFFHeader=false` |
| `ExternalOnlyV1` | Deny `recommendedV1` blocklist | `AddXFFHeader=true` |
| `ExternalOnlyLatest` | Deny `recommendedLatest` (==V1 today); **not semver-bound** | `AddXFFHeader=true` |
| `None` | No restrictions (manual) | all off |
| invalid | error | — |

### 3.2 `AntiSSRFPolicy`

**Constructor:** `AntiSSRFPolicy(config: PolicyConfigOptions)` — null/invalid → error.

**Properties** (all bool setters reject null; all mutation throws once frozen):

| Property | Type | Default |
|---|---|---|
| `AllowPlainTextHttp` | bool get/set | `false` (every config) |
| `AddXFFHeader` | bool get/set | `false` (`true` for ExternalOnly*) |
| `DenyAllUnspecifiedIPs` | bool get/set | `false` (`true` for InternalOnly) |
| `AllowedAddresses` / `DeniedAddresses` | read-only CIDR list | empty |
| `RequiredHeaders` / `DeniedHeaders` | read-only list | empty |

**Mutation methods:**

- `AddAllowedAddresses(string[])` — parse each as CIDR; null→ArgNull, bad CIDR→Format error, frozen→library error.
- `AddDeniedAddresses(string[])` — same, **plus** errors if `DenyAllUnspecifiedIPs==true` (mutually exclusive modes).
- `AddRequiredHeaders(string[])` / `AddDeniedHeaders(string[])` — null array→ArgNull, null element→ArgNull, empty/whitespace element→Arg error. Store **lowercased** for case-insensitive compare.

**"Use" methods (freeze the policy permanently):**

- Produce the enforcing object: .NET `GetHandler()`; Node `getHttpAgent(opts?)` + `getHttpsAgent(opts?)`. A new language picks its idiomatic equivalent.

**Precedence rules (critical):**

1. Allow-list **beats** deny-list (IP in both → allowed).
2. `DenyAllUnspecifiedIPs=true` overrides deny-list (only allow-list matters).
3. Header in both required & denied → request always blocked.

### 3.3 `URIValidator` (static; returns bool; never throws — fail-closed to `false`)

- `InDomain(uri|string, trustedDomain: string)` / `InDomain(uri|string, trustedDomains: string[])`
- `InAzureStorageDomain(uri|string)`
- `InAzureKeyVaultDomain(uri|string)`

Allowed schemes: `InDomain` → http/https/ws/wss; Azure validators → http/https only.

## 4. Core Algorithms (must replicate exactly)

### 4.1 IP normalization & CIDR

- **Everything normalized to IPv4-mapped IPv6** (16 bytes). IPv4 prefix length **+96**. Single comparison path handles both families. (Equivalently: canonicalize incoming IPs by unmapping IPv4-mapped IPv6 so `::ffff:169.254.169.254` is treated as `169.254.169.254`.)
- Parse `"ip/prefix"`: bare IP → host route (`/128` after mapping; IPv4 `/32`→`/128`). Prefix must be digits-only, **no leading zeros** (except literal `"0"`), no sign/whitespace. IPv4 prefix ≤32, IPv6 ≤128.
- Strict IP parsing: reject leading-zero octets (blocks octal/decimal confusion bypass), strip `[ ]` for IPv6 literals, canonicalize.
- `Contains(ip)`: compare `(ipByte[i] & maskByte[i]) == netByte[i]` for all 16 bytes.

### 4.2 `IsNetworkConnectionAllowed(resolvedIPs)` — IP gate

1. Null list → **deny**.
2. For each IP (normalized):
   - If `DenyAllUnspecifiedIPs`: pass only if in allow-list.
   - Else if deny-list non-empty: deny if in deny-list **and not** in allow-list.
   - Unparseable IP → deny.
3. **Every** IP must pass; one bad IP blocks the whole connection (anti-rebinding / multi-A-record).

### 4.3 `IsHttpRequestAllowed(scheme, headers)` — request gate (pre-send and per redirect hop)

1. If not `AllowPlainTextHttp` and scheme ≠ `https` → deny. Only `http`/`https` ever allowed (others rejected).
2. If `AddXFFHeader` and no `X-Forwarded-For` → inject literal value `"true"`.
3. Any denied header present → deny. Any required header absent → deny.
4. Else allow.

### 4.4 DNS-rebinding / connection pinning (per platform idiom)

The validated IP set MUST be the set actually connected to:

- **.NET Core (SocketsHttpHandler):** custom `ConnectCallback` resolves DNS once, validates, connects to those exact IPs.
- **.NET netstandard:** rewrites URI host to first resolved IP + preserves original `Host` header. (Pins to first IP only — a documented asymmetry; new ports should connect to the **full** validated set.)
- **Node:** injects a policy-checking `lookup` into the agent; **forbids custom `lookup`** (errors); literal-IP hosts checked directly in `createConnection`.
- DNS returns 0 IPs → error "DNS lookup failed".

### 4.5 Redirect handling

- Auto-redirect default **on**, max **50** (configurable; ≤0 → error).
- Disable the underlying client's auto-redirect; follow manually so each hop is re-checked: re-run scheme/header gate, re-resolve & re-check IPs.
- **Strip `Authorization` header on every redirect** (credential-leak prevention).
- Method downgrade to GET (drop body/chunked) on POST+301/302/300 and non-GET/HEAD+303 (RFC 7231).
- Redirect status codes: 300, 301, 302, 303, 307, 308. Relative `Location` resolved against current URI; inherit original fragment if new has none.
- Node achieves this **structurally** — the same enforcing agent is reused for every hop.
- Surface the inner library error directly (unwrap transport exceptions).

### 4.6 URIValidator matching

- Extract host via URL parser; reject if scheme not allowed or host empty → `false`. Use IDN/punycode-normalized host (`IdnHost` / `domainToASCII`).
- Normalize trusted domain (strip single leading `.`, IDNA-normalize).
- **Dot-boundary suffix match:** host matches domain iff host ends with domain (case-insensitive) AND (exact equality OR char before the matched suffix is `.` OR domain begins with `.`). So `sub.contoso.com` matches `contoso.com` but `evilcontoso.com` does not.
- Azure validators additionally reject any host containing `"--"` (homograph/punycode hardening), allow only http/https, and suffix-match the relevant Azure domain list.
- Any internal error → `false` (fail-closed).

## 5. Config Data (canonical JSON → generated code)

### 5.1 `recommendedV1` blocklist (authored, flattened, de-duplicated)

**IPv4 (19):** `0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 168.63.129.16/32, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.31.196.0/24, 192.52.193.0/24, 192.88.99.0/24, 192.168.0.0/16, 192.175.48.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4`

**IPv6 (16):** `::1/128, ::/128, 64:ff9b::/96, 64:ff9b:1::/48, 100::/64, 100:0:0:1::/64, 2001::/23, 2001:db8::/32, 2002::/16, 2620:4f:8000::/48, 3fff::/20, 5f00::/16, fc00::/7, fe80::/10, fec0::/10, ff00::/8`

`recommendedLatest` aliases `recommendedV1`.

### 5.2 Individually-exposed named ranges

`amt, as112, benchmarking, broadcast, deprecated, detsPrefix, discardOnly, documentation, dummy, ietfProtocol, imds (169.254.169.254/32), ipv4Ipv6Translat, ipv4ServiceContinuity, linkLocal, loopback, multicast, orchidv2, privateUse, reserved, sharedAddressSpace, siteLocal, sixto4, srv6Sid, teredo, uniqueLocal, unspecified, wireserver (168.63.129.16/32)`. (Entries with `standaloneVariable:false` are intentionally not exposed.)

### 5.3 Azure domains

- **Key Vault (6):** `vault.azure.net, managedhsm.azure.net, vault.azure.cn, managedhsm.azure.cn, vault.usgovcloudapi.net, managedhsm.usgovcloudapi.net`
- **Storage (24):** `{blob, web, dfs, file, queue, table}` × `{core.windows.net, storage.azure.net, core.usgovcloudapi.net, core.chinacloudapi.cn}`

### 5.4 Generation rule

JSON is the single source of truth. Generators (jq scripts) emit named arrays for
`standaloneVariable:true` entries only; `_sources`/`_notes` are metadata. A new language
should add an analogous generator so its data file stays mechanically derived from the
same JSON.

## 6. Error Model

Single dedicated library error type (`AntiSSRFException` / `AntiSSRFError`) whose
**identity** signals a block; constructors internal (callers catch but don't throw it).
Canonical messages:

| Trigger | Message |
|---|---|
| Request scheme/header violation (pre-send & per hop) | "This request is not allowed per policy." / "Request headers or protocol disallowed by policy" |
| DNS returned 0 IPs | "DNS lookup failed for {host}." |
| Resolved/literal IP blocked | "The connection to {host} is not allowed per policy." / "IP address disallowed by policy" |
| Deny-list + DenyAllUnspecifiedIPs conflict | "Can't add denied networks when DenyAllUnspecifiedIPs is true" |
| Edit after freeze | per-property / "Cannot edit properties after a request has been sent." |
| Bad CIDR | "Invalid CIDR notation" / "Invalid CIDR block: …" |
| Custom lookup on agent (Node) | "Cannot use AntiSSRF…Agent with custom lookup function" |
| URIValidator failure | (no throw) → returns `false` |

## 7. Secure-by-Default Checklist (port must satisfy all)

1. HTTPS-only default; only http/https schemes pass the agent.
2. `InternalOnly` = deny-all until explicitly allow-listed; allow/deny modes mutually exclusive.
3. `ExternalOnly*` blocks full private/special-use set incl. IMDS & Wireserver, auto-adds `X-Forwarded-For: true`.
4. Validate the exact resolved IPs that are connected to; forbid custom DNS override; check literal-IP hosts directly.
5. Allow-list beats deny-list; every resolved IP must pass; unparseable IP → deny.
6. Redirects re-validated every hop; strip Authorization on redirect.
7. IPv4 unified into IPv4-mapped IPv6; strict IP parsing (reject leading-zero octets).
8. Policy frozen after handler/agent creation; handler props frozen after first send.
9. URIValidator fail-closed with dot-boundary suffix match and `--` rejection for Azure.

## 8. Per-Language Adaptation Guidance

- Choose an HTTP-stack interception point giving you three hooks: **(a)** scheme/header gate before send, **(b)** resolved-IP validation at connect time (must connect to the validated IPs), **(c)** redirect re-validation (manual follow, or a reused enforcing connector).
- Mirror naming idiomatically.
- Reuse the shared JSON config + a generator; never hand-copy CIDR lists.
- Provide both surfaces (policy + URIValidator) with the exact boolean/throw semantics above.

**Known caveats to carry into any port:**

- `recommendedLatest` currently equals `recommendedV1` (versioning hook).
- The .NET netstandard path pins to the first resolved IP only — new ports should connect to the **full** validated set.
- Redirect handling strips only `Authorization`, not cookies/other custom auth.
- Bypass risks (custom DNS resolver, proxies, low-level connector replacement) must be surfaced as documented warnings.

---

# Rust spec

> Concrete specification for a Rust implementation of AntiSSRF (`antissrf` crate),
> targeting the dominant Rust async HTTP ecosystem: **`tokio`** runtime, **`reqwest`**
> (high-level client), and **`hyper` + `hyper-util` + `tower`** (low-level/service
> stack). This section refines the General spec into idiomatic Rust types, traits, and
> integration points. Where the General spec and this section differ in *mechanism*, the
> **observable security behavior must remain identical**.

## R1. Crate Layout, Toolchain & Dependencies

### R1.1 Package

- **Crate name:** `antissrf` (publish as `microsoft-antissrf` if the Microsoft crate
  namespace is preferred; keep `lib.rs` crate identifier `antissrf`).
- **Edition:** 2021. **MSRV:** 1.75+ (required for `IpAddr::to_canonical`, stable
  `async fn` in inherent impls; `impl Trait` in return position where needed).
- **Async runtime:** `tokio` (multi-thread aware; all public futures `Send`).
- **License/headers:** mirror existing repo files.

### R1.2 Module tree

```
antissrf
├── lib.rs            // re-exports public API; crate-level docs
├── error.rs          // AntiSsrfError (thiserror)
├── policy.rs         // PolicyConfigOptions, AntiSsrfPolicyBuilder, AntiSsrfPolicy
├── validator.rs      // UriValidator free functions (in_domain, in_azure_*)
├── cidr.rs           // CidrBlock parse/normalize/contains (wraps ipnet)
├── ip_ranges.rs      // GENERATED from config/IPAddressRanges.json (build.rs)
├── domains.rs        // GENERATED from config/Domains.json (build.rs) — pub(crate)
└── integration/
    ├── mod.rs
    ├── resolver.rs   // AntiSsrfResolver: DNS-rebinding-safe resolution
    ├── reqwest.rs    // feature = "reqwest": ClientBuilder helpers + redirect policy
    └── hyper.rs      // feature = "hyper": AntiSsrfConnector / AntiSsrfLayer (tower)
```

### R1.3 Cargo features

| Feature | Default | Pulls in | Purpose |
|---|---|---|---|
| `reqwest` | ✅ on | `reqwest` (no default-features; `rustls-tls`), `reqwest`'s `Resolve` | High-level client integration |
| `hyper` | off | `hyper`, `hyper-util`, `tower`, `tower-service`, `http` | Low-level connector/service integration |
| `hickory-dns` | off | `hickory-resolver` | Pluggable async resolver alternative to `getaddrinfo` |

Core (always on) dependencies: `ipnet`, `url`, `idna` (transitively via `url`),
`thiserror`, `cfg-if`. Build-dependency: `serde_json` (codegen in `build.rs`).

### R1.4 Thread-safety contract

- `AntiSsrfPolicy` is **immutable after build**, cheaply cloneable, and `Send + Sync`.
  It is held as `Arc<PolicyInner>` internally so integrations clone the `Arc`, not the
  data. This is the Rust realization of the General spec's "frozen after use" rule — the
  builder is the only mutable form; `build()` consumes it into the immutable `Arc`.

## R2. Error Type

```rust
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AntiSsrfError {
    #[error("null or missing argument: {0}")]
    NullArgument(&'static str),
    #[error("argument must be a valid PolicyConfigOptions value")]
    InvalidConfig,
    #[error("can't add denied networks when deny_all_unspecified_ips is true")]
    DenyConflict,
    #[error("invalid CIDR block: {0}")]
    InvalidCidr(String),
    #[error("invalid prefix: {0}")]
    InvalidPrefix(String),
    #[error("invalid IP address: {0}")]
    InvalidIpAddress(String),
    #[error("header cannot be empty or whitespace")]
    EmptyHeader,
    #[error("DNS lookup failed for {0}")]
    DnsLookupFailed(String),
    #[error("the connection to {0} is not allowed per policy")]
    ConnectionBlocked(String),
    #[error("request headers or protocol disallowed by policy")]
    RequestBlocked,
    #[error("custom DNS resolver/lookup cannot be combined with AntiSSRF")]
    CustomResolverForbidden,
}

pub type Result<T> = core::result::Result<T, AntiSsrfError>;
```

- **Single identity** for all blocks: integration layers convert a policy denial into
  `AntiSsrfError::ConnectionBlocked` / `RequestBlocked` and surface it through the
  client's normal error channel (e.g. `reqwest::Error` whose source downcasts to
  `AntiSsrfError`). The crate MUST attach `AntiSsrfError` as the `source()` so callers
  can `err.source().and_then(|e| e.downcast_ref::<AntiSsrfError>())`.
- `UriValidator` functions **never** return `Result` — they return `bool` and are
  fail-closed (any internal error path ⇒ `false`).

## R3. CIDR & IP Normalization (`cidr.rs`)

Back the implementation with the `ipnet` crate, but preserve the General spec's
normalization and strict-parsing rules.

```rust
#[derive(Clone, Copy, Debug)]
pub(crate) struct CidrBlock(ipnet::IpNet);

impl CidrBlock {
    /// Parse "a.b.c.d/n", "ip" (host route), or IPv6 forms (brackets allowed for literals).
    pub(crate) fn parse(s: &str) -> Result<Self>;
    /// Test membership; `ip` is canonicalized (IPv4-mapped IPv6 unmapped) before compare.
    pub(crate) fn contains(&self, ip: IpAddr) -> bool;
}
```

**Normalization rule (mandatory):** Before any membership test, canonicalize the
candidate `IpAddr` via `ip.to_canonical()` so that an IPv4-mapped IPv6 literal such as
`::ffff:169.254.169.254` collapses to its IPv4 form and is matched by IPv4 ranges. Store
each configured range as an `ipnet::IpNet` (keep IPv4 and IPv6 nets in their native
family; do **not** widen v4 ranges to v6). Matching algorithm:

1. `let c = ip.to_canonical();`
2. For an IPv4 `c`, test only IPv4 nets; for IPv6 `c`, test only IPv6 nets.
3. This is observationally equivalent to the .NET/Node "everything to IPv4-mapped IPv6"
   approach while remaining idiomatic with `ipnet`.

**Strict parsing requirements (carry over the bypass protections):**

- Reject prefixes with leading zeros (except literal `"0"`), signs, or whitespace —
  validate with the regex equivalent `^(0|[1-9][0-9]{0,2})$` before handing to `ipnet`,
  because `ipnet`/`str::parse` may be more lenient.
- Reject IPv4 octets with leading zeros. `std::net::Ipv4Addr::from_str` already rejects
  these; do **not** route IPv4 parsing through anything more permissive.
- Strip a single surrounding `[`/`]` pair only for IPv6 literals.
- Bare address ⇒ host route (`/32` v4, `/128` v6). IPv4 prefix ≤ 32; IPv6 ≤ 128.
- Any failure ⇒ `AntiSsrfError::InvalidCidr` / `InvalidPrefix` / `InvalidIpAddress`.

## R4. Generated Data (`build.rs` → `ip_ranges.rs`, `domains.rs`)

Replace the shell+jq generators with a Rust `build.rs` that parses
`../config/IPAddressRanges.json` and `../config/Domains.json` with `serde_json` and emits
two source files into `OUT_DIR` (included via `include!`). Output must be byte-stable
(sorted deterministically) so the build is reproducible.

- `IpAddressRanges`: a struct/namespace exposing `pub const` slices of `&'static str`
  **and** lazily-parsed `&'static [ipnet::IpNet]` for each `standaloneVariable: true`
  entry, plus `recommended_v1` and `recommended_latest` (the latter aliases the former).
  Skip `_sources`/`_notes`. Example shape:

```rust
pub struct IpAddressRanges;
impl IpAddressRanges {
    pub const IMDS: &'static [&'static str] = &["169.254.169.254/32"];
    pub const RECOMMENDED_V1: &'static [&'static str] = &[ /* 19 v4 + 16 v6, verbatim */ ];
    pub const RECOMMENDED_LATEST: &'static [&'static str] = Self::RECOMMENDED_V1;
    // …one const per standalone range, screaming-snake-case of the JSON key…
}
```

- `domains.rs` (`pub(crate)`): `AZURE_KEY_VAULT_DOMAINS: &[&str]` (6) and
  `AZURE_STORAGE_DOMAINS: &[&str]` (24), verbatim from JSON.
- The build script MUST emit `cargo:rerun-if-changed` for both JSON files.
- A unit test MUST assert parity: every published const parses as valid CIDR and the
  `recommended_v1` content equals the General spec §5.1 list exactly (length + members).

## R5. Policy API (`policy.rs`)

### R5.1 Config enum

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyConfigOptions {
    InternalOnly,
    ExternalOnlyV1,
    ExternalOnlyLatest,
    None,
}
```

### R5.2 Builder → immutable policy (encodes the freeze rule in the type system)

```rust
pub struct AntiSsrfPolicyBuilder { /* private */ }

impl AntiSsrfPolicyBuilder {
    pub fn new(config: PolicyConfigOptions) -> Self;       // applies implied defaults

    pub fn allow_plaintext_http(self, yes: bool) -> Self;  // default false
    pub fn add_xff_header(self, yes: bool) -> Self;        // default per config
    pub fn deny_all_unspecified_ips(self, yes: bool) -> Self;

    pub fn allow_addresses<I, S>(self, nets: I) -> Self     // CIDR strings; validated at build()
        where I: IntoIterator<Item = S>, S: AsRef<str>;
    pub fn deny_addresses<I, S>(self, nets: I) -> Self
        where I: IntoIterator<Item = S>, S: AsRef<str>;

    pub fn required_headers<I, S>(self, names: I) -> Self    // stored lowercase
        where I: IntoIterator<Item = S>, S: AsRef<str>;
    pub fn denied_headers<I, S>(self, names: I) -> Self
        where I: IntoIterator<Item = S>, S: AsRef<str>;

    /// Validates everything (CIDR parse, header non-empty, deny/deny-all conflict),
    /// then freezes into an immutable, cloneable policy. This is the Rust analogue of
    /// the General spec's "GetHandler/getAgent freezes the policy".
    pub fn build(self) -> Result<AntiSsrfPolicy>;
}

#[derive(Clone)]
pub struct AntiSsrfPolicy(std::sync::Arc<PolicyInner>);
```

**Builder semantics (must match General spec §3.2 and precedence §3.3):**

- `new(config)` sets implied defaults:
  - `InternalOnly` ⇒ `deny_all_unspecified_ips = true`, `add_xff_header = false`.
  - `ExternalOnlyV1` ⇒ deny `RECOMMENDED_V1`, `add_xff_header = true`.
  - `ExternalOnlyLatest` ⇒ deny `RECOMMENDED_LATEST`, `add_xff_header = true`.
  - `None` ⇒ all off.
- `build()` returns `Err(DenyConflict)` if any denied addresses were supplied while
  `deny_all_unspecified_ips == true` (mutually exclusive modes).
- `build()` returns `Err(EmptyHeader)` for empty/whitespace header names; header names
  are normalized to lowercase ASCII.
- Validation is deferred to `build()` so the builder chain stays fluent; document this
  clearly (CIDR errors surface at `build()`, not at `allow_addresses`).

### R5.3 Inspectors (read-only)

```rust
impl AntiSsrfPolicy {
    pub fn allow_plaintext_http(&self) -> bool;
    pub fn add_xff_header(&self) -> bool;
    pub fn deny_all_unspecified_ips(&self) -> bool;
    pub fn allowed_addresses(&self) -> &[ipnet::IpNet];
    pub fn denied_addresses(&self) -> &[ipnet::IpNet];
    pub fn required_headers(&self) -> &[String];
    pub fn denied_headers(&self) -> &[String];
}
```

### R5.4 Decision functions (the enforcement core — `pub` so custom integrations can reuse)

```rust
impl AntiSsrfPolicy {
    /// IP gate. Empty slice => false (deny). EVERY ip must pass. Allow-list beats deny.
    pub fn is_network_connection_allowed(&self, ips: &[IpAddr]) -> bool;

    /// Request gate. Validates scheme, mutates `headers` to inject XFF when configured,
    /// enforces denied/required headers. `scheme` compared ASCII-case-insensitively.
    pub fn is_http_request_allowed(
        &self,
        scheme: &str,
        headers: &mut http::HeaderMap,
    ) -> bool;
}
```

`is_network_connection_allowed` algorithm (General spec §4.2, verbatim semantics):

1. `if ips.is_empty() { return false; }`
2. For each `ip`: `let c = ip.to_canonical();`
   - if in allowed list ⇒ continue (allow wins);
   - else if `deny_all_unspecified_ips` **or** in denied list ⇒ `return false`;
3. `true`.

`is_http_request_allowed` algorithm (General spec §4.3):

1. If `!allow_plaintext_http` and `scheme != "https"` (ascii-ci) ⇒ `false`.
2. Only `http`/`https` accepted; anything else ⇒ `false`.
3. If `add_xff_header` and no `x-forwarded-for` present ⇒ insert
   `HeaderName::from_static("x-forwarded-for")` with `HeaderValue::from_static("true")`.
4. Any denied header present ⇒ `false`; any required header absent ⇒ `false`.
5. Else `true`.

## R6. URIValidator (`validator.rs`)

Free functions in module `antissrf::validator` (re-exported at crate root). Parse with the
`url` crate, which performs IDNA → punycode on the host (so `Url::host_str` already yields
the ASCII/`xn--` form, satisfying the "IdnHost" requirement). All functions are pure and
**fail-closed**.

```rust
pub fn in_domain(untrusted: impl AsUrlInput, trusted: &[&str]) -> bool;
pub fn in_domain_one(untrusted: impl AsUrlInput, trusted: &str) -> bool; // convenience
pub fn in_azure_storage_domain(untrusted: impl AsUrlInput) -> bool;
pub fn in_azure_key_vault_domain(untrusted: impl AsUrlInput) -> bool;
```

- `AsUrlInput` is a sealed trait implemented for `&str`, `String`, `&url::Url`, `url::Url`
  (mirrors .NET's `string`/`Uri` and Node's `string | URL` overloads).
- Allowed schemes: `in_domain` ⇒ `{http, https, ws, wss}`; Azure validators ⇒ `{http, https}`.
- **Dot-boundary suffix match** (General spec §4.6): normalize each trusted domain via the
  `url`/`idna` ASCII mapping and strip a single leading `.`; then match host iff host ends
  with domain (ascii-ci) AND (exact length OR the char before the suffix is `.` OR the
  trusted value began with `.`). `evilcontoso.com` must NOT match `contoso.com`.
- Azure validators additionally reject any host containing `"--"` before matching.
- Empty host, disallowed scheme, parse error, empty trusted entry ⇒ `false`.

## R7. Integration — DNS-rebinding-safe Resolver (`integration/resolver.rs`)

The resolver is the shared mechanism that makes the validated IP set the set actually
connected to. It is generic over an inner resolver so it works for both reqwest and
hyper.

```rust
/// Resolves a hostname, then validates EVERY resolved address against the policy.
/// On any disallowed address, fails the whole resolution (=> connection blocked).
pub struct AntiSsrfResolver<R> {
    policy: AntiSsrfPolicy,
    inner: R, // default: GaiResolver (getaddrinfo) or hickory when feature enabled
}
```

Behavior:

- Resolve via `inner`. If the result is empty ⇒ `AntiSsrfError::DnsLookupFailed(host)`.
- Collect the candidate `IpAddr`s; call `policy.is_network_connection_allowed(&ips)`.
  - If `false` ⇒ return `AntiSsrfError::ConnectionBlocked(host)` (empty address set).
  - If `true` ⇒ return **the same** resolved `SocketAddr`s. The HTTP stack then connects
    only to these, giving TOCTOU/DNS-rebinding safety (no second lookup).
- The resolver MUST NOT be bypassable: integrations forbid a user-supplied resolver
  (`AntiSsrfError::CustomResolverForbidden`) — see R8/R9.

## R8. Integration — `reqwest` (feature `reqwest`, the primary target)

reqwest is the most popular high-level client; provide a one-call secure builder plus the
three enforcement hooks.

### R8.1 Public helpers

```rust
/// Returns a reqwest::ClientBuilder pre-wired with all three AntiSSRF hooks.
/// Callers may further customize, but MUST NOT override dns_resolver or redirect policy.
pub fn client_builder(policy: &AntiSsrfPolicy) -> reqwest::ClientBuilder;

/// Convenience: fully-built Client.
pub fn client(policy: &AntiSsrfPolicy) -> reqwest::Result<reqwest::Client>;

/// The redirect policy used internally (exposed for advanced composition).
pub fn redirect_policy(policy: &AntiSsrfPolicy) -> reqwest::redirect::Policy;
```

### R8.2 The three hooks wired into the builder

1. **Resolved-IP validation (hostnames):** `ClientBuilder::dns_resolver(Arc<AntiSsrfResolver<…>>)`.
   reqwest's `Resolve` trait returns the addresses reqwest then connects to — implement
   `reqwest::dns::Resolve for AntiSsrfResolver` so the validated set is the connect set.
2. **Scheme/header gate + literal-IP guard:** reqwest does **not** route literal-IP hosts
   through the resolver, and does not expose a custom connector. Cover this with a
   pre-send check that runs for every request and every redirect hop:
   - Implement it inside the **redirect policy closure** (which fires for the initial
     target too via a wrapping send helper) **and** provide a thin request wrapper
     `pub async fn send(client, request, policy)` that, before dispatch:
     a. extracts `scheme` + builds a temporary `HeaderMap`, runs
        `policy.is_http_request_allowed(scheme, &mut headers)` (also performs XFF
        injection — copy the injected XFF back onto the outgoing `reqwest::Request`);
     b. if `url.host()` is an `IpAddr` literal, run
        `policy.is_network_connection_allowed(&[ip])` and reject on failure.
   - Recommended ergonomic form: also offer a `reqwest_middleware::Middleware`
     implementation (behind an optional `reqwest-middleware` sub-feature) so users of the
     `reqwest_middleware::ClientWithMiddleware` stack get the gate transparently on every
     request and redirect.
3. **Redirect re-validation:** `reqwest::redirect::Policy::custom(move |attempt| { … })`:
   - Cap at 50 hops (`attempt.previous().len() >= 50 ⇒ attempt.error(...)`); honor a
     configurable max.
   - Validate `attempt.url().scheme()` (https-only unless `allow_plaintext_http`); reject
     non-http(s) schemes.
   - If `attempt.url()` host is a literal IP, run the IP gate and
     `attempt.error(AntiSsrfError::ConnectionBlocked)` on failure. Hostname hops are
     re-validated automatically because the same `AntiSsrfResolver` runs on each hop's
     connect.
   - **Authorization stripping:** reqwest already removes `Authorization` (and `Cookie`,
     `Proxy-Authorization`) on cross-origin redirects; the spec additionally requires
     stripping `Authorization` on **every** hop. Document that callers relying on
     same-host auth across redirects must re-add it; the secure default is strip-always.

### R8.3 Bypass guards (must error, not silently pass)

- If a caller passes their own `dns_resolver`, the helper cannot detect it post-hoc;
  therefore the **only** supported construction path is `client_builder(policy)`. Document
  loudly that calling `.dns_resolver(...)`, `.redirect(...)`, or `.proxy(...)` afterward
  re-opens SSRF and is unsupported. Provide a `#[must_use]` newtype
  `AntiSsrfClient(reqwest::Client)` whose constructor is the only public way to obtain the
  secured client, discouraging tampering.
- Proxies: warn that configuring a proxy delegates name resolution to the proxy and
  bypasses AntiSSRF (same caveat as Node).

### R8.4 Example (informative)

```rust
let policy = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::ExternalOnlyLatest).build()?;
let client = antissrf::reqwest::client(&policy)?;       // all hooks wired
let resp = antissrf::reqwest::send(&client, req, &policy).await?; // pre-send gate
```

## R9. Integration — `hyper` / `tower` (feature `hyper`)

For services built directly on hyper / tower-http (e.g. proxies, gateways, axum-issued
outbound calls), provide a connector + layer.

### R9.1 Connector

```rust
/// Wraps a hyper_util HttpConnector configured with AntiSsrfResolver, and adds a
/// literal-IP guard + scheme check in `call`. Connects only to validated IPs.
pub struct AntiSsrfConnector<C = hyper_util::client::legacy::connect::HttpConnector<AntiSsrfResolver>> {
    policy: AntiSsrfPolicy,
    inner: C,
}

impl<C> tower_service::Service<http::Uri> for AntiSsrfConnector<C> { /* … */ }
```

- Build the inner `HttpConnector` via `HttpConnector::new_with_resolver(AntiSsrfResolver)`
  so hostname resolution is validated and pinned (TOCTOU-safe).
- In `Service::call(uri)`: reject disallowed scheme; if `uri.host()` is a literal IP, run
  `is_network_connection_allowed(&[ip])` and fail before delegating; else delegate to the
  inner connector (which uses the validating resolver).
- Reject construction if the user supplies a custom resolver/lookup ⇒
  `AntiSsrfError::CustomResolverForbidden`.

### R9.2 Request-gate layer

```rust
/// tower::Layer that runs is_http_request_allowed (scheme/header gate + XFF injection)
/// on each request before it reaches the connector. Compose ahead of the client service.
pub struct AntiSsrfLayer { policy: AntiSsrfPolicy }
pub struct AntiSsrfService<S> { policy: AntiSsrfPolicy, inner: S }

impl<S, B> tower_service::Service<http::Request<B>> for AntiSsrfService<S> { /* … */ }
```

- On each `http::Request`, derive scheme from `req.uri()`, run the request gate against
  `req.headers_mut()` (injecting XFF), and short-circuit with `AntiSsrfError::RequestBlocked`
  on failure.

### R9.3 Redirects in hyper

- hyper's low-level `Client` does **not** follow redirects. Services that follow redirects
  manually MUST re-issue each hop through the same `AntiSsrfService` + `AntiSsrfConnector`
  stack (re-running both gates), and MUST strip `Authorization` before following. Provide
  a helper `follow_redirects(svc, req, max=50, policy)` that implements the General spec
  §4.5 loop (status set {300,301,302,303,307,308}, relative `Location` resolution via
  `url`, fragment inheritance, method downgrade to GET on POST+301/302/300 and
  non-GET/HEAD+303, `Authorization` removal each hop).

## R10. Async, Cancellation & Performance Notes

- All resolver/connector futures are `Send + 'static` to satisfy `tokio` multi-threaded
  executors and `reqwest`/`hyper` bounds.
- Policy decision functions are **synchronous and allocation-free** on the hot path
  (slice scans over pre-parsed `IpNet`); only DNS is async. Keep range lists as
  `&'static [IpNet]` (from generated data) or `Arc<[IpNet]>` (user-supplied) to avoid
  per-request allocation.
- `AntiSsrfPolicy` clone == `Arc` bump; share one policy across the whole client.
- No `unsafe`. Enforce with `#![forbid(unsafe_code)]` and pass `cargo clippy -D warnings`,
  satisfying the SDL "no high-severity static-analysis findings" requirement.

## R11. Testing Requirements (parity + Rust-specific)

A Rust port is conformant only if it passes, at minimum:

1. **Data parity:** generated `RECOMMENDED_V1` equals General spec §5.1 (exact set);
   all 6 Key Vault + 24 Storage domains present; every const parses as valid CIDR.
2. **IP gate:** empty slice ⇒ deny; allow-beats-deny; deny-all whitelist mode; one bad IP
   among many ⇒ deny; `::ffff:169.254.169.254` ⇒ blocked by IPv4 IMDS/link-local range
   (canonicalization test); unparseable ⇒ deny.
3. **Request gate:** http blocked unless `allow_plaintext_http`; ws/wss/ftp/file/data
   blocked; XFF injected as literal `"true"` only when absent; denied/required header
   logic; header in both lists ⇒ blocked.
4. **CIDR strictness:** leading-zero prefix/octet rejected; bracketed IPv6 literal
   accepted; IPv4 `/24` membership; bare IP ⇒ host route.
5. **URIValidator:** dot-boundary (`evilcontoso.com` vs `contoso.com`); subdomain match;
   scheme allow-lists per function; `--` rejection for Azure; IDN/punycode host;
   fail-closed on garbage input.
6. **DNS-rebinding:** resolver returns only validated addresses; a hostname resolving to a
   blocked IP fails the connection; literal-IP request to a blocked IP fails (reqwest +
   hyper paths).
7. **Redirects:** redirect to a blocked IP fails mid-chain; `Authorization` stripped each
   hop; 50-hop cap; scheme re-checked per hop. Use a localhost test server (e.g. `axum`/
   `hyper` + `tokio`) that issues redirects to private/loopback targets.
8. **Bypass guards:** custom resolver/lookup ⇒ `CustomResolverForbidden`; documented
   proxy caveat covered by a test asserting the warning path / unsupported config.

## R12. Public Re-exports (`lib.rs`)

```rust
pub use error::{AntiSsrfError, Result};
pub use policy::{AntiSsrfPolicy, AntiSsrfPolicyBuilder, PolicyConfigOptions};
pub use ip_ranges::IpAddressRanges;
pub use validator; // module: in_domain, in_domain_one, in_azure_storage_domain, in_azure_key_vault_domain

#[cfg(feature = "reqwest")]
pub mod reqwest; // client, client_builder, send, redirect_policy, AntiSsrfClient

#[cfg(feature = "hyper")]
pub mod hyper;   // AntiSsrfConnector, AntiSsrfLayer, AntiSsrfService, follow_redirects

pub mod resolver; // AntiSsrfResolver
```

`Domains` stays `pub(crate)` (only surfaced via the Azure `validator` functions), matching
the .NET/Node decision to keep the Azure domain lists internal.
