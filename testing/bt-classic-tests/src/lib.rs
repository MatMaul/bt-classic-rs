//! Shared harness support for the simulated and live integration suites.
//!
//! The integration tests in `tests/` drive two sans-IO stacks over a simulated
//! ACL link. The live interoperability tests in `bt-classic-interop-tests`
//! drive the same facades over an H4 transport to an independent peer. The
//! transport loops differ, but both harnesses normalize core events and apply
//! profile actions in the same way. This library target holds that shared
//! adapter code so the two suites cannot drift.

pub mod support;
pub mod trace;
