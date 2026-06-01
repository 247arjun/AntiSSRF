//! Policy tests ported from:
//!   * dotnet/FunctionalTests/AntiSSRFPolicy.AddressTests.cs
//!   * dotnet/FunctionalTests/AntiSSRFPolicy.HeaderTests.cs
//!   * dotnet/FunctionalTests/AntiSSRFPolicy.SchemeTests.cs
//!   * dotnet/FunctionalTests/AntiSSRFPolicy.AddXFFHeaderTests.cs
//!   * nodejs/tests/UnitTests/AntiSSRFPolicy.* (same suites)
//!
//! These tests exercise the IP and request gates directly via the policy's
//! `is_network_connection_allowed` / `is_http_request_allowed` decision
//! functions — no network I/O. The network integration tests (reqwest with a
//! local mock server) live in `tests/reqwest_integration.rs`.

use std::net::IpAddr;
use std::str::FromStr;

use http::{HeaderMap, HeaderName, HeaderValue};

use antissrf::{
    AntiSsrfError, AntiSsrfPolicy, AntiSsrfPolicyBuilder, IpAddressRanges, PolicyConfigOptions,
};

fn ip(s: &str) -> IpAddr {
    IpAddr::from_str(s).expect("test IP literal")
}

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (name, val) in pairs {
        h.insert(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(val).unwrap(),
        );
    }
    h
}

// ===========================================================================
// Address tests
// ===========================================================================

/// `BadInputs` from .NET / Node `Address` suite: deny-conflict and CIDR validation.
#[test]
fn address_deny_conflict_with_deny_all_unspecified() {
    let res = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .deny_all_unspecified_ips(true)
        .deny_addresses(["1.2.3.4"])
        .build();
    assert!(matches!(res, Err(AntiSsrfError::DenyConflict)));
}

#[test]
fn address_empty_lists_are_noops() {
    // Empty arrays should succeed silently — matches both .NET and Node.
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .allow_addresses::<_, String>([])
        .deny_addresses::<_, String>([])
        .build()
        .expect("empty lists are allowed");
    assert!(p.allowed_addresses().is_empty());
    assert!(p.denied_addresses().is_empty());
}

#[test]
fn address_invalid_cidr_fails() {
    for bad in [
        "invalid.ip.address",
        "256.256.256.256/24",
        "192.168.1.1/33",
        "not-an-ip",
    ] {
        let res = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
            .deny_addresses([bad.to_owned()])
            .build();
        assert!(
            matches!(res, Err(AntiSsrfError::InvalidCidr(_))),
            "expected InvalidCidr for {bad:?}, got {res:?}"
        );
    }
}

#[test]
fn address_partial_mutation_leaves_lists_empty() {
    // .NET test "BadInputs": when the second element of an array fails parsing,
    // the lists should NOT be partially populated. In our model the whole `build()`
    // fails atomically, which gives a stronger guarantee.
    let res = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .allow_addresses(["10.0.0.0/8", "not-an-ip"])
        .build();
    assert!(matches!(res, Err(AntiSsrfError::InvalidCidr(_))));
}

#[test]
fn deny_from_predefined_ranges() {
    // Spec parity: the canonical IMDS/wireserver/loopback ranges parse and apply.
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .deny_addresses(IpAddressRanges::IMDS.iter().map(|s| (*s).to_owned()))
        .deny_addresses(IpAddressRanges::WIRESERVER.iter().map(|s| (*s).to_owned()))
        .deny_addresses(IpAddressRanges::LOOPBACK.iter().map(|s| (*s).to_owned()))
        .build()
        .unwrap();

    assert!(!p.is_network_connection_allowed(&[ip("169.254.169.254")]));
    assert!(!p.is_network_connection_allowed(&[ip("168.63.129.16")]));
    assert!(!p.is_network_connection_allowed(&[ip("127.0.0.1")]));
    assert!(!p.is_network_connection_allowed(&[ip("127.5.6.7")]));
    assert!(!p.is_network_connection_allowed(&[ip("::1")]));
    // An unrelated IP slips through.
    assert!(p.is_network_connection_allowed(&[ip("8.8.8.8")]));
}

#[test]
fn allow_from_predefined_ranges_with_deny_all() {
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .deny_all_unspecified_ips(true)
        .allow_addresses(IpAddressRanges::PRIVATE_USE.iter().map(|s| (*s).to_owned()))
        .allow_addresses(
            IpAddressRanges::DOCUMENTATION
                .iter()
                .map(|s| (*s).to_owned()),
        )
        .build()
        .unwrap();

    assert!(p.is_network_connection_allowed(&[ip("10.0.0.1")]));
    assert!(p.is_network_connection_allowed(&[ip("172.16.0.1")]));
    assert!(p.is_network_connection_allowed(&[ip("192.168.0.1")]));
    assert!(p.is_network_connection_allowed(&[ip("192.0.2.1")]));
    assert!(p.is_network_connection_allowed(&[ip("2001:db8::1")]));
    // Outside both lists ⇒ denied by deny_all_unspecified.
    assert!(!p.is_network_connection_allowed(&[ip("8.8.8.8")]));
}

#[test]
fn default_presets_block_imds_via_recommended_ranges() {
    // The General spec §3.1 says ExternalOnlyV1 / ExternalOnlyLatest must block IMDS.
    for preset in [
        PolicyConfigOptions::ExternalOnlyV1,
        PolicyConfigOptions::ExternalOnlyLatest,
    ] {
        let p = AntiSsrfPolicyBuilder::new(preset).build().unwrap();
        // IMDS
        assert!(!p.is_network_connection_allowed(&[ip("169.254.169.254")]));
        // Wireserver
        assert!(!p.is_network_connection_allowed(&[ip("168.63.129.16")]));
        // Loopback
        assert!(!p.is_network_connection_allowed(&[ip("127.0.0.1")]));
        // IPv4-mapped IPv6 form of IMDS — must also be caught.
        assert!(!p.is_network_connection_allowed(&[ip("::ffff:169.254.169.254")]));
    }
}

#[test]
fn internal_only_denies_everything_by_default() {
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::InternalOnly)
        .build()
        .unwrap();
    assert!(p.deny_all_unspecified_ips());
    assert!(!p.is_network_connection_allowed(&[ip("8.8.8.8")]));
    assert!(!p.is_network_connection_allowed(&[ip("127.0.0.1")]));
}

#[test]
fn internal_only_with_explicit_allow_passes_through() {
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::InternalOnly)
        .allow_addresses(["10.0.0.0/8"])
        .build()
        .unwrap();
    assert!(p.is_network_connection_allowed(&[ip("10.5.6.7")]));
    assert!(!p.is_network_connection_allowed(&[ip("8.8.8.8")]));
}

#[test]
fn policy_none_allows_everything() {
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .build()
        .unwrap();
    assert!(p.is_network_connection_allowed(&[ip("169.254.169.254")]));
    assert!(p.is_network_connection_allowed(&[ip("127.0.0.1")]));
}

#[test]
fn allow_list_beats_deny_list() {
    // "BothAllowAndDeny": deny includes 1.2.3.4 but allow also includes it ⇒ allow wins.
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .deny_addresses(["1.2.3.4/32"])
        .allow_addresses(["1.2.3.4/32"])
        .build()
        .unwrap();
    assert!(p.is_network_connection_allowed(&[ip("1.2.3.4")]));
}

#[test]
fn every_resolved_ip_must_pass() {
    // Multi-A-record / DNS-rebinding semantics: one bad IP blocks the whole connection.
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .deny_addresses(["169.254.0.0/16"])
        .build()
        .unwrap();
    assert!(!p.is_network_connection_allowed(&[
        ip("8.8.8.8"),
        ip("169.254.169.254"),
        ip("1.1.1.1"),
    ]));
    // All good ⇒ pass.
    assert!(p.is_network_connection_allowed(&[ip("8.8.8.8"), ip("1.1.1.1")]));
}

#[test]
fn empty_ip_list_is_deny() {
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .build()
        .unwrap();
    assert!(!p.is_network_connection_allowed(&[]));
}

// ===========================================================================
// Header tests
// ===========================================================================

#[test]
fn header_default_lists_empty_for_all_presets() {
    for preset in [
        PolicyConfigOptions::InternalOnly,
        PolicyConfigOptions::ExternalOnlyV1,
        PolicyConfigOptions::ExternalOnlyLatest,
        PolicyConfigOptions::None,
    ] {
        let p = AntiSsrfPolicyBuilder::new(preset).build().unwrap();
        assert!(p.required_headers().is_empty());
        assert!(p.denied_headers().is_empty());
    }
}

#[test]
fn header_empty_string_fails_build() {
    let res = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .required_headers([""])
        .build();
    assert!(matches!(res, Err(AntiSsrfError::EmptyHeader)));
    let res = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .denied_headers(["   "])
        .build();
    assert!(matches!(res, Err(AntiSsrfError::EmptyHeader)));
}

#[test]
fn header_invalid_name_fails_build() {
    // "X Test" contains a space which is invalid in an HTTP header name.
    let res = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .required_headers(["X Test"])
        .build();
    assert!(matches!(res, Err(AntiSsrfError::EmptyHeader)));
}

#[test]
fn header_required_enforced() {
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .required_headers(["X-Test-Header"])
        .build()
        .unwrap();

    let mut h_missing = HeaderMap::new();
    assert!(!p.is_http_request_allowed("https", &mut h_missing));

    let mut h_present = headers(&[("x-test-header", "v")]);
    assert!(p.is_http_request_allowed("https", &mut h_present));
}

#[test]
fn header_denied_enforced() {
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .denied_headers(["X-Test-Header"])
        .build()
        .unwrap();

    let mut h_with = headers(&[("X-Test-Header", "v")]);
    assert!(!p.is_http_request_allowed("https", &mut h_with));

    let mut h_without = HeaderMap::new();
    assert!(p.is_http_request_allowed("https", &mut h_without));
}

#[test]
fn header_case_insensitive() {
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .required_headers(["X-Test-Header"])
        .build()
        .unwrap();
    let mut h = headers(&[("x-test-header", "v")]);
    assert!(p.is_http_request_allowed("https", &mut h));

    let p2 = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .denied_headers(["X-Test-Header"])
        .build()
        .unwrap();
    let mut h2 = headers(&[("X-TEST-HEADER", "v")]);
    assert!(!p2.is_http_request_allowed("https", &mut h2));
}

#[test]
fn header_in_both_required_and_denied_always_blocks() {
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .required_headers(["X-Test-Header"])
        .denied_headers(["X-Test-Header"])
        .build()
        .unwrap();
    // With header — fails denied check.
    let mut h = headers(&[("x-test-header", "v")]);
    assert!(!p.is_http_request_allowed("https", &mut h));
    // Without header — fails required check.
    let mut h = HeaderMap::new();
    assert!(!p.is_http_request_allowed("https", &mut h));
}

#[test]
fn xff_required_with_xff_auto_inject_passes() {
    // Mirrors the .NET test: required header includes X-Forwarded-For, but the
    // policy auto-injects it ⇒ request passes despite caller not setting it.
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .add_xff_header(true)
        .required_headers(["X-Forwarded-For", "X-Test-Header"])
        .build()
        .unwrap();
    let mut h = headers(&[("X-Test-Header", "v")]);
    assert!(p.is_http_request_allowed("https", &mut h));
    assert_eq!(h.get("x-forwarded-for").unwrap(), "true");
}

#[test]
fn xff_denied_with_xff_auto_inject_blocks() {
    // Opposite scenario: XFF is denied AND auto-injected ⇒ request always blocks.
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .add_xff_header(true)
        .denied_headers(["X-Forwarded-For", "Not-X-Test-Header"])
        .build()
        .unwrap();
    let mut h = headers(&[("X-Test-Header", "v")]);
    assert!(!p.is_http_request_allowed("https", &mut h));
}

// ===========================================================================
// Scheme tests
// ===========================================================================

#[test]
fn scheme_default_plaintext_off_for_all_presets() {
    for preset in [
        PolicyConfigOptions::InternalOnly,
        PolicyConfigOptions::ExternalOnlyV1,
        PolicyConfigOptions::ExternalOnlyLatest,
        PolicyConfigOptions::None,
    ] {
        let p = AntiSsrfPolicyBuilder::new(preset).build().unwrap();
        assert!(
            !p.allow_plaintext_http(),
            "preset {preset:?} should default plaintext off"
        );
    }
}

#[test]
fn scheme_https_always_allowed() {
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .build()
        .unwrap();
    let mut h = HeaderMap::new();
    assert!(p.is_http_request_allowed("https", &mut h));
    assert!(p.is_http_request_allowed("HTTPS", &mut h)); // case-insensitive
    assert!(p.is_http_request_allowed("Https", &mut h));
}

#[test]
fn scheme_http_blocked_unless_explicit() {
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .build()
        .unwrap();
    let mut h = HeaderMap::new();
    assert!(!p.is_http_request_allowed("http", &mut h));

    let p2 = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .allow_plaintext_http(true)
        .build()
        .unwrap();
    let mut h2 = HeaderMap::new();
    assert!(p2.is_http_request_allowed("http", &mut h2));
}

#[test]
fn scheme_rejects_non_http_schemes() {
    // Even with plaintext enabled, only http/https are accepted.
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .allow_plaintext_http(true)
        .build()
        .unwrap();
    for s in [
        "ws",
        "wss",
        "ftp",
        "gopher",
        "file",
        "ldap",
        "ldaps",
        "mailto",
        "tel",
        "data",
        "javascript",
        "custom",
    ] {
        let mut h = HeaderMap::new();
        assert!(
            !p.is_http_request_allowed(s, &mut h),
            "scheme {s:?} must be rejected"
        );
    }
}

// ===========================================================================
// XFF tests
// ===========================================================================

#[test]
fn xff_default_per_preset() {
    let cases = [
        (PolicyConfigOptions::InternalOnly, false),
        (PolicyConfigOptions::ExternalOnlyV1, true),
        (PolicyConfigOptions::ExternalOnlyLatest, true),
        (PolicyConfigOptions::None, false),
    ];
    for (preset, expected) in cases {
        let p = AntiSsrfPolicyBuilder::new(preset).build().unwrap();
        assert_eq!(p.add_xff_header(), expected, "preset {preset:?}");
    }
}

#[test]
fn xff_auto_inject_when_enabled_and_missing() {
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .add_xff_header(true)
        .build()
        .unwrap();
    let mut h = HeaderMap::new();
    assert!(p.is_http_request_allowed("https", &mut h));
    assert_eq!(h.get("x-forwarded-for").unwrap(), "true");
}

#[test]
fn xff_does_not_overwrite_existing() {
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .add_xff_header(true)
        .build()
        .unwrap();
    let mut h = headers(&[("X-Forwarded-For", "1.2.3.4")]);
    assert!(p.is_http_request_allowed("https", &mut h));
    assert_eq!(h.get("x-forwarded-for").unwrap(), "1.2.3.4");
}

#[test]
fn xff_not_injected_when_disabled() {
    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::None)
        .build()
        .unwrap();
    let mut h = HeaderMap::new();
    assert!(p.is_http_request_allowed("https", &mut h));
    assert!(!h.contains_key("x-forwarded-for"));
}

// ===========================================================================
// Policy is frozen after build (type-system encoded)
// ===========================================================================

#[test]
fn policy_is_send_sync_and_cheaply_cloneable() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<AntiSsrfPolicy>();

    let p = AntiSsrfPolicyBuilder::new(PolicyConfigOptions::ExternalOnlyV1)
        .build()
        .unwrap();
    let _p2 = p.clone(); // Arc bump
    let _p3 = p.clone();
}
