//! Generated Azure domain lists (crate-private).
//!
//! Surfaced only via [`crate::validator::in_azure_key_vault_domain`] and
//! [`crate::validator::in_azure_storage_domain`] — matching the .NET / Node decision
//! to keep the raw domain lists internal.

include!(concat!(env!("OUT_DIR"), "/domains_generated.rs"));
