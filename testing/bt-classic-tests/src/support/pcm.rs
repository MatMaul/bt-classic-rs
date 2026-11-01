//! Leaked PCM storage for harnesses that own a facade.
//!
//! The facades borrow their PCM rings, so a harness cannot store a facade and
//! its buffers in the same struct without becoming self-referential. Tests opt
//! out by leaking the buffers once, which gives the facade `'static` storage
//! and keeps the harness layout unchanged.

use bt_classic_core::pcm::PcmRing;
use bt_classic_hfp::{DEFAULT_PCM_SAMPLES, PcmBuffers};

/// Leaks a transmit and receive pair of HFP PCM rings.
#[must_use]
pub fn pcm_i16() -> PcmBuffers<'static, i16> {
    PcmBuffers::new(
        std::boxed::Box::leak(std::boxed::Box::new([0i16; DEFAULT_PCM_SAMPLES])),
        std::boxed::Box::leak(std::boxed::Box::new([0i16; DEFAULT_PCM_SAMPLES])),
    )
}

/// Leaks a transmit and receive pair of HSP PCM rings.
#[must_use]
pub fn pcm_u8() -> PcmBuffers<'static, u8> {
    PcmBuffers::new(
        std::boxed::Box::leak(std::boxed::Box::new([0u8; DEFAULT_PCM_SAMPLES])),
        std::boxed::Box::leak(std::boxed::Box::new([0u8; DEFAULT_PCM_SAMPLES])),
    )
}

/// Leaks an A2DP PCM ring with `samples` capacity.
#[must_use]
pub fn pcm_ring_i16(samples: usize) -> PcmRing<'static, i16> {
    PcmRing::new(std::boxed::Box::leak(
        std::vec![0i16; samples].into_boxed_slice(),
    ))
}

/// Leaks an HFP PCM ring pair with `samples` capacity each, for overrun tests.
#[must_use]
pub fn pcm_i16_sized(samples: usize) -> PcmBuffers<'static, i16> {
    PcmBuffers::new(
        std::boxed::Box::leak(std::vec![0i16; samples].into_boxed_slice()),
        std::boxed::Box::leak(std::vec![0i16; samples].into_boxed_slice()),
    )
}

/// Leaks an HSP PCM ring pair with `samples` capacity each, for overrun tests.
#[must_use]
pub fn pcm_u8_sized(samples: usize) -> PcmBuffers<'static, u8> {
    PcmBuffers::new(
        std::boxed::Box::leak(std::vec![0u8; samples].into_boxed_slice()),
        std::boxed::Box::leak(std::vec![0u8; samples].into_boxed_slice()),
    )
}
