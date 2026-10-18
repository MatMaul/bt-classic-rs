//! Generic Access Profile (BR/EDR).
//!
//! M0/M1 provide the local configuration types needed by the initialization
//! sequence. Discovery, connection management, device caching, and security
//! procedures are added in later milestones.

pub mod config;

pub use crate::hci::ScanEnable;
pub use config::SecurityConfig;
