//! HTTP-stack integration adapters.
//!
//! * [`resolver`] — DNS-rebinding-safe resolver (shared by reqwest/hyper).
//! * [`reqwest`] — high-level client integration (feature `reqwest`, on by default).
//! * `hyper` — low-level connector/service stack (feature `hyper`, opt-in).
//!
//! See the Rust spec §R7–R9 in `rust/spec.md` for the design.

#[cfg(any(feature = "reqwest", feature = "hyper"))]
pub mod resolver;

#[cfg(feature = "reqwest")]
pub mod reqwest;

#[cfg(feature = "hyper")]
pub mod hyper;
