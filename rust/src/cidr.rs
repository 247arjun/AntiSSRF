//! Strict CIDR parsing and IP-range membership testing.
//!
//! Design notes (see General spec §4.1 + Rust spec §R3):
//!
//! * Backing store is [`ipnet::IpNet`]. We keep IPv4 and IPv6 nets in their native
//!   families and unify match-time by canonicalizing the candidate via
//!   [`std::net::IpAddr::to_canonical`] — which unmaps `::ffff:1.2.3.4` to plain
//!   `1.2.3.4`. This is observationally equivalent to the .NET / Node "everything to
//!   IPv4-mapped IPv6" normalization while being idiomatic with `ipnet`.
//! * Parsing is **strict**. We reject the format-confusion forms (`0xC0.0xA8...`,
//!   `0300.0250...`, decimal-long `3232235776`) that .NET's permissive
//!   `IPAddress.Parse` would accept. This is the same policy as the Node.js port and
//!   directly defeats octal/hex/decimal IPv4 SSRF bypasses.
//! * Brackets are stripped only for IPv6 literals (`[::1]` is fine; `[127.0.0.1]` is
//!   rejected) — matching the Node.js parser and the WHATWG URL host grammar.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::error::{AntiSsrfError, Result};

/// A parsed CIDR block (network + prefix length).
///
/// This type intentionally has a thin API surface; the heavy lifting is in
/// [`parse_strict`] (free function) and [`contains`](Self::contains).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CidrBlock(pub(crate) IpNet);

impl CidrBlock {
    /// Returns `true` iff `ip` falls within this CIDR block.
    ///
    /// `ip` is first canonicalized (`to_canonical`) so an IPv4-mapped IPv6
    /// address like `::ffff:127.0.0.1` is tested as `127.0.0.1` against IPv4 nets,
    /// matching the General spec normalization rule.
    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        match (self.0, canonical) {
            (IpNet::V4(net), IpAddr::V4(addr)) => net.contains(&addr),
            (IpNet::V6(net), IpAddr::V6(addr)) => net.contains(&addr),
            // Different families after canonicalization → no match.
            _ => false,
        }
    }

    /// Re-render as a canonical CIDR string (mostly for diagnostics / debug formatting).
    #[allow(dead_code)] // Reserved for future Debug / Display integration.
    pub(crate) fn to_cidr_string(self) -> String {
        self.0.to_string()
    }
}

/// Parse a CIDR string with strict validation rules.
///
/// Accepts:
///
/// * `"a.b.c.d"` — bare IPv4 literal, treated as `/32`.
/// * `"a.b.c.d/N"` — IPv4 with prefix `0..=32`.
/// * `"::1"` — bare IPv6 literal, treated as `/128`.
/// * `"2001:db8::/N"` — IPv6 with prefix `0..=128`.
/// * `"[::1]"`, `"[::1]/N"` — bracketed IPv6 (single pair stripped).
/// * `"::ffff:1.2.3.4"` / `"::ffff:1.2.3.0/120"` — IPv4-mapped IPv6 (handled by ipnet).
///
/// Rejects (returns [`AntiSsrfError::InvalidCidr`] / [`InvalidPrefix`] /
/// [`InvalidIpAddress`](AntiSsrfError::InvalidIpAddress)):
///
/// * Leading zero IPv4 octets (`01.2.3.4`, `127.0.0.01`).
/// * Hex / octal / decimal-long IPv4 forms (`0xC0.0xA8.0x1.0x0`, `3232235776`).
/// * Brackets around IPv4 (`[127.0.0.1]`).
/// * Multiple `/` separators (`192.168.0.0/24/16`), trailing `/`, missing IP.
/// * Prefix with leading zeros (`/024`), signs (`/+24`, `/-1`), or whitespace.
/// * Prefix out of range (`/33` for IPv4, `/129` for IPv6).
/// * Empty string, whitespace, or any other malformed input.
pub(crate) fn parse_strict(input: &str) -> Result<CidrBlock> {
    let trimmed = input;
    if trimmed.is_empty() {
        return Err(AntiSsrfError::InvalidCidr(input.to_owned()));
    }

    // Split on '/' — at most one separator allowed.
    let mut parts = trimmed.splitn(3, '/');
    let ip_part = parts
        .next()
        .expect("splitn always yields at least one item");
    let prefix_part = parts.next();
    let extra = parts.next();

    if extra.is_some() {
        // Too many '/' characters (or trailing slash with extra content).
        return Err(AntiSsrfError::InvalidCidr(input.to_owned()));
    }

    // A bare trailing slash (`10.0.0.0/`) gives an empty prefix_part → reject.
    if matches!(prefix_part, Some(p) if p.is_empty()) {
        return Err(AntiSsrfError::InvalidCidr(input.to_owned()));
    }

    // Parse IP first to know the family (drives default prefix and prefix max).
    let (ip, family) = parse_ip_strict(ip_part).map_err(|e| match e {
        // Translate to InvalidCidr at the CIDR layer so users get one consistent
        // error type when they passed a CIDR string. The bare-IP path uses the
        // raw InvalidIpAddress error directly (see `parse_ip_for_membership`).
        AntiSsrfError::InvalidIpAddress(_) => AntiSsrfError::InvalidCidr(input.to_owned()),
        other => other,
    })?;

    let prefix = match prefix_part {
        Some(p) => parse_prefix_strict(p, family)
            .map_err(|_| AntiSsrfError::InvalidCidr(input.to_owned()))?,
        None => match family {
            IpFamily::V4 => 32,
            IpFamily::V6 => 128,
        },
    };

    let net = match ip {
        IpAddr::V4(v4) => IpNet::V4(
            Ipv4Net::new(v4, prefix).map_err(|_| AntiSsrfError::InvalidCidr(input.to_owned()))?,
        ),
        IpAddr::V6(v6) => IpNet::V6(
            Ipv6Net::new(v6, prefix).map_err(|_| AntiSsrfError::InvalidCidr(input.to_owned()))?,
        ),
    };

    // Normalize to the network address (mask out host bits) so equality works as expected
    // and downstream membership checks operate against the right base.
    let truncated = net.trunc();

    // CANONICALIZATION: if the user wrote the range in IPv4-mapped IPv6 form
    // (`::ffff:192.168.1.0/120`), collapse it to the equivalent native IPv4 net
    // (`192.168.1.0/24`). This ensures membership tests work no matter which form
    // the candidate IP comes in as — General spec §4.1 "everything normalized".
    //
    // We only do this for IPv6 nets whose prefix ≥ 96 and whose network address is
    // a v4-mapped IPv6 literal (`::ffff:a.b.c.d`). Anything else stays in v6 form.
    Ok(CidrBlock(canonicalize_v4_mapped(truncated)))
}

/// If `net` is an IPv6 v4-mapped form with prefix ≥ 96, return the equivalent IPv4
/// net; otherwise return `net` unchanged.
fn canonicalize_v4_mapped(net: IpNet) -> IpNet {
    match net {
        IpNet::V6(v6net) if v6net.prefix_len() >= 96 => {
            let canonical = IpAddr::V6(v6net.network()).to_canonical();
            if let IpAddr::V4(v4) = canonical {
                // Safe: prefix_len() - 96 is in 0..=32 because v6 prefix is 96..=128.
                let v4_prefix = v6net.prefix_len() - 96;
                if let Ok(v4_net) = Ipv4Net::new(v4, v4_prefix) {
                    return IpNet::V4(v4_net);
                }
            }
            IpNet::V6(v6net)
        }
        other => other,
    }
}

/// Parse a stand-alone IP literal for membership testing (e.g. when the caller
/// passes a literal-IP host to the resolver).
///
/// Same strictness as the IP component of [`parse_strict`]: no hex/octal/decimal,
/// no leading-zero octets, no brackets for IPv4, single bracket-pair for IPv6.
#[allow(dead_code)] // Used by future hyper integration; the reqwest path uses url::Host.
pub(crate) fn parse_ip_for_membership(input: &str) -> Result<IpAddr> {
    let (ip, _) = parse_ip_strict(input)?;
    Ok(ip)
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum IpFamily {
    V4,
    V6,
}

/// Strict IP parser used by both CIDR parsing and standalone IP parsing.
///
/// Strategy:
///
/// 1. Strip a single surrounding `[ ]` pair iff the inner contains `:` (IPv6 literal).
/// 2. If the (possibly stripped) string contains `:`, parse as IPv6 via std.
///    `Ipv6Addr::from_str` follows RFC 4291 (and accepts IPv4-mapped forms).
/// 3. Otherwise parse as IPv4 strictly: exactly 4 dot-separated decimal octets, no
///    leading zeros, each in `0..=255`. We deliberately do NOT use
///    `Ipv4Addr::from_str` only — modern Rust's parser is strict enough but we keep
///    a manual pre-check so the rejection reason is clearly enumerated for
///    diagnostics, and to be robust against any future stdlib leniency.
fn parse_ip_strict(input: &str) -> Result<(IpAddr, IpFamily)> {
    if input.is_empty() {
        return Err(AntiSsrfError::InvalidIpAddress(input.to_owned()));
    }

    // Reject leading/trailing whitespace explicitly — neither IPv4 nor IPv6 forms
    // tolerate it and our overall posture is fail-closed.
    if input
        .bytes()
        .next()
        .map_or(true, |b| b.is_ascii_whitespace())
        || input
            .bytes()
            .next_back()
            .map_or(true, |b| b.is_ascii_whitespace())
    {
        return Err(AntiSsrfError::InvalidIpAddress(input.to_owned()));
    }

    // Handle a single surrounding bracket pair (IPv6 literal form).
    let (candidate, bracketed) =
        if let Some(inner) = input.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            (inner, true)
        } else {
            (input, false)
        };

    if bracketed {
        // Brackets are only valid around IPv6 — reject when stripped content has no ':'.
        if !candidate.contains(':') {
            return Err(AntiSsrfError::InvalidIpAddress(input.to_owned()));
        }
    }

    if candidate.contains(':') {
        let v6 = Ipv6Addr::from_str(candidate)
            .map_err(|_| AntiSsrfError::InvalidIpAddress(input.to_owned()))?;
        Ok((IpAddr::V6(v6), IpFamily::V6))
    } else {
        // Strict IPv4: exactly four decimal octets, each 1-3 digits, no leading
        // zeros (except literal "0"), each in 0..=255.
        if !is_strict_ipv4(candidate) {
            return Err(AntiSsrfError::InvalidIpAddress(input.to_owned()));
        }
        let v4 = Ipv4Addr::from_str(candidate)
            .map_err(|_| AntiSsrfError::InvalidIpAddress(input.to_owned()))?;
        Ok((IpAddr::V4(v4), IpFamily::V4))
    }
}

/// Returns `true` iff `s` is a strict dotted-quad IPv4 address with no leading
/// zeros and no exotic radixes.
///
/// This rejects:
///
/// * `01.2.3.4` (leading zero on octet)
/// * `127.0.0.01` (leading zero on last octet)
/// * `0xC0.0xA8.0x1.0x0` (hex)
/// * `0300.0250.001.000` (octal — note `0` alone is allowed but `00` / `01` are not)
/// * `192.168.256` (three octets)
/// * `3232235776` (decimal-long form)
/// * `192.168.1.1.5` (too many octets)
/// * `192.168.1.` / `.168.1.1` (trailing/leading dot)
fn is_strict_ipv4(s: &str) -> bool {
    let mut octet_count = 0;
    for octet in s.split('.') {
        octet_count += 1;
        if octet_count > 4 {
            return false;
        }
        if octet.is_empty() || octet.len() > 3 {
            return false;
        }
        // Reject leading zero: "0" alone is OK, "01" / "00" / "012" are not.
        if octet.len() > 1 && octet.starts_with('0') {
            return false;
        }
        // All chars must be ASCII digits (no '+', '-', 'x', 'X', etc.).
        if !octet.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        // u8 range check — `parse::<u8>` would already do this but doing it
        // explicitly keeps the validation self-contained.
        if octet.parse::<u8>().is_err() {
            return false;
        }
    }
    octet_count == 4
}

/// Strict prefix parser: 1–3 ASCII digits, no leading zero (except literal "0"),
/// in range `0..=max` for the given family.
fn parse_prefix_strict(s: &str, family: IpFamily) -> Result<u8> {
    if s.is_empty() || s.len() > 3 {
        return Err(AntiSsrfError::InvalidPrefix(s.to_owned()));
    }
    // Disallow signs / whitespace / non-digits.
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AntiSsrfError::InvalidPrefix(s.to_owned()));
    }
    // Disallow leading zero (except literal "0").
    if s.len() > 1 && s.starts_with('0') {
        return Err(AntiSsrfError::InvalidPrefix(s.to_owned()));
    }
    let n: u16 = s
        .parse()
        .map_err(|_| AntiSsrfError::InvalidPrefix(s.to_owned()))?;
    let max: u16 = match family {
        IpFamily::V4 => 32,
        IpFamily::V6 => 128,
    };
    if n > max {
        return Err(AntiSsrfError::InvalidPrefix(s.to_owned()));
    }
    Ok(n as u8)
}
