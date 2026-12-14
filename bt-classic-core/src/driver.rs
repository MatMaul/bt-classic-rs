//! A lightweight driver for the uniform profile lifecycle.
//!
//! [`Driver`] bundles the deferred-action queue and exposes the lifecycle every
//! facade implements: register the facade's PSMs with an owner, service its
//! action queue, expire its timers, and read its next deadline. A multi-profile
//! application calls these methods for each facade; no profile-specific glue is
//! required for the core action family.
//!
//! OBEX facades emit their own action type, so their service pass uses
//! `bt_classic_obex::drive_obex_for` with [`Driver::pending`]. Registration and
//! timers still go through [`Driver`] because every OBEX facade implements the
//! same [`crate::Profile`] lifecycle.

use crate::action::drive_for;
use crate::{ActionProfile, HostOps, OwnerId, PendingActions, Registrar, Timeline};
use bt_core::{Error, Instant};

/// A reusable driver for the uniform profile lifecycle.
#[derive(Debug, Default)]
pub struct Driver {
    pending: PendingActions,
}

impl Driver {
    /// Creates an empty driver.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending: PendingActions::new(),
        }
    }

    /// Registers `facade`'s PSM policies and assigns their owner.
    pub fn register<F: Registrar, S: HostOps>(
        &self,
        facade: &F,
        stack: &mut S,
        owner: OwnerId,
    ) -> Result<(), F::Error> {
        facade.register(stack, owner)
    }

    /// Applies every action `facade` queued on behalf of `owner`, then retries
    /// deferred operations.
    pub fn service<F: ActionProfile, S: HostOps>(
        &mut self,
        facade: &mut F,
        stack: &mut S,
        owner: OwnerId,
        now: Instant,
    ) -> Result<(), Error> {
        drive_for(facade, owner, stack, now, &mut self.pending)
    }

    /// Expires `facade`'s timers.
    pub fn timeout<F: Timeline>(&self, facade: &mut F, now: Instant) {
        facade.handle_timeout(now);
    }

    /// Returns `facade`'s next deadline.
    pub fn next_deadline<F: Timeline>(&self, facade: &F) -> Option<Instant> {
        facade.next_deadline()
    }

    /// Returns the retry queue for OBEX or advanced use.
    #[must_use]
    pub fn pending(&mut self) -> &mut PendingActions {
        &mut self.pending
    }
}
