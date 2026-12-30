#![forbid(unsafe_code)]
//! Xmip's identity: who is claimed, whether the claim is true, and what a true
//! identity may do.
//!
//! ADR-0019 clause 2 orders three gates, and the order does not vary by
//! transport:
//!
//! ```text
//! identify          ->  authenticate         ->  authorize
//! who is claimed        is the claim true        may this true identity do this
//! ```
//!
//! Identity is the module and each gate is a feature of it (ADR-0011,
//! amendment 2026-12-30). What the gates share is here; each technology is a
//! repository of its own, `xmip-core-identity-<technology>`, doing the gates
//! that technology has (ADR-0050, amendment 2026-12-30).

// A Party's bytes and text are read in these two: every offset, length and
// index is checked and refused when it does not fit, never wrapped or a panic.
// The tests index what they wrote themselves.
#[cfg_attr(
    not(test),
    warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)
)]
pub mod authenticate;
pub mod authorize;
#[cfg_attr(
    not(test),
    warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)
)]
pub mod identify;
