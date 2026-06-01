//! Placeholder resolver module. The real implementation lives alongside the
//! integration that uses it: for reqwest, [`crate::integration::reqwest`]
//! implements [`::reqwest::dns::Resolve`] directly so we don't need a separate
//! generic resolver type. This file exists so the public module path is reserved
//! and so future hyper integration can drop a `tower_service::Service` here.
