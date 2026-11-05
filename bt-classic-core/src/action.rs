//! Shared profile actions for the core stack.
//!
//! Profiles emit one action at a time and rely on the caller to apply it. The
//! SDP and L2CAP operations are identical across profiles, so they live here
//! instead of being repeated in every profile crate. Profile-specific actions
//! (such as SCO setup) wrap [`L2capAction`] or add their own variants.
//!
//! Operations that return [`Error::WouldBlock`] are queued in
//! [`PendingActions`] and must be retried with [`PendingActions::retry`] on a
//! later service pass.

use crate::{
    AttributeRange, ChannelId, ConnHandle, ConnectionResult, Error, Instant, L2capChannelParams,
    PendingActions, StackOps, Uuid,
};

/// An SDP or L2CAP operation an application applies to a [`StackOps`] stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum L2capAction<'a> {
    /// Open an SDP channel to the peer.
    SdpConnect {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// Issue a combined service search and attribute request.
    SdpSearch {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Service search pattern.
        pattern: &'a [Uuid],
        /// Attribute ranges to request.
        attributes: &'a [AttributeRange],
        /// Maximum response size.
        max_bytes: u16,
    },
    /// Continue an SDP transaction after a partial response.
    SdpContinue {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// Close the SDP channel.
    SdpDisconnect {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// Open an outbound L2CAP channel.
    Connect {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Destination PSM.
        psm: u16,
        /// Channel parameters.
        params: L2capChannelParams,
    },
    /// Accept an inbound L2CAP channel.
    Accept {
        /// Local channel identifier.
        cid: ChannelId,
        /// Channel parameters.
        params: L2capChannelParams,
    },
    /// Reject an inbound L2CAP channel.
    Reject {
        /// Local channel identifier.
        cid: ChannelId,
        /// Rejection result.
        result: ConnectionResult,
    },
    /// Send one complete L2CAP SDU on a channel.
    Send {
        /// Local channel identifier.
        cid: ChannelId,
        /// SDU bytes.
        data: &'a [u8],
    },
    /// Close an L2CAP channel.
    Disconnect {
        /// Local channel identifier.
        cid: ChannelId,
    },
}

impl L2capAction<'_> {
    /// Applies this action to the core stack.
    ///
    /// Operations that return [`Error::WouldBlock`] are queued in `pending` and
    /// must be retried with [`PendingActions::retry`] on a later service pass.
    ///
    /// The connect, disconnect, accept, reject, and send variants treat
    /// [`Error::NotFound`] as a no-op: a peer may close a channel or link
    /// before the action reaches the stack. `SdpSearch` and `SdpContinue`
    /// return the core error because they have no deferred form.
    pub fn apply<S: StackOps>(
        self,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), Error> {
        match self {
            Self::SdpConnect { handle } => pending.sdp.connect(stack, now, handle),
            Self::SdpSearch {
                handle,
                pattern,
                attributes,
                max_bytes,
            } => stack.sdp_search_attributes(handle, pattern, attributes, max_bytes),
            Self::SdpContinue { handle } => stack.sdp_continue(handle),
            Self::SdpDisconnect { handle } => pending.sdp.disconnect(stack, handle),
            Self::Connect {
                handle,
                psm,
                params,
            } => pending.l2cap.connect(stack, now, handle, psm, params),
            Self::Accept { cid, params } => match stack.l2cap_accept_with_params(cid, params) {
                Ok(()) | Err(Error::NotFound) => Ok(()),
                Err(error) => Err(error),
            },
            Self::Reject { cid, result } => match stack.l2cap_reject(cid, result) {
                Ok(()) | Err(Error::NotFound) => Ok(()),
                Err(error) => Err(error),
            },
            Self::Send { cid, data } => pending.l2cap.send(stack, cid, data),
            Self::Disconnect { cid } => pending.l2cap.disconnect(stack, cid),
        }
    }
}

/// A profile action that can be applied to any [`StackOps`] stack.
///
/// [`L2capAction`] implements it, and so do the profile-specific action enums
/// that wrap it (such as the HFP and HSP actions with their SCO operations).
/// Implementing it lets a facade queue its own action type and still be driven
/// by the generic [`drive`] loop.
pub trait ProfileAction {
    /// Applies this action to `stack`.
    ///
    /// Operations that return [`Error::WouldBlock`] are queued in `pending` and
    /// retried with [`PendingActions::retry`] on a later service pass. An
    /// operation whose target has already gone away (`NotFound`) may be treated
    /// as done by the implementation. Any other error is returned to the caller;
    /// [`drive`] stops at that action and leaves the rest of the queue for the
    /// next call.
    fn apply<S: StackOps>(
        self,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), Error>;
}

impl ProfileAction for L2capAction<'_> {
    fn apply<S: StackOps>(
        self,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), Error> {
        L2capAction::apply(self, stack, now, pending)
    }
}

/// A profile facade that queues actions for the caller.
///
/// Profiles emit one action at a time through an inherent `poll_action` method
/// with the same signature. Implementing this trait lets a facade be driven by
/// [`drive`], which applies the queue and retries deferred operations. The
/// action type is a GAT so a facade can yield its own enum (for example, one
/// that carries SCO control) as well as [`L2capAction`].
pub trait ActionSource {
    /// The action yielded by this facade.
    type Action<'a>: ProfileAction
    where
        Self: 'a;

    /// Returns the next queued action.
    fn poll_action(&mut self) -> Option<Self::Action<'_>>;
}

/// Applies every action `facade` queued, then retries deferred operations.
///
/// This is the apply loop every profile wrapper otherwise writes by hand. An
/// [`Error::WouldBlock`] action is stored in `pending` and retried on the next
/// call. Any other error stops the loop immediately, so the remaining actions
/// stay queued for the caller's next service pass.
pub fn drive<F: ActionSource, S: StackOps>(
    facade: &mut F,
    stack: &mut S,
    now: Instant,
    pending: &mut PendingActions,
) -> Result<(), Error> {
    while let Some(action) = facade.poll_action() {
        action.apply(stack, now, pending)?;
    }
    pending.retry(stack, now)
}
