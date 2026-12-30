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

use crate::ops::authorize_l2cap;
use crate::{
    AttributeRange, ChannelId, ConnectionResult, HostOps, L2capChannelParams, OwnerId,
    PendingActions,
};
use bt_core::{ConnHandle, Error, Instant, Uuid};

/// An SDP or L2CAP operation an application applies to a [`HostOps`] stack.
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
    /// Applies this action to the core stack as an unowned caller.
    ///
    /// This is equivalent to [`Self::apply_for`] with [`OwnerId::UNOWNED`]. It
    /// works on channels that have no owner and is rejected with
    /// [`Error::NotOwner`] on a channel owned by a profile facade. Use
    /// [`Self::apply_for`] when the action came from a facade that has an owner.
    ///
    /// Operations that return [`Error::WouldBlock`] are queued in `pending` and
    /// must be retried with [`PendingActions::retry`] on a later service pass.
    ///
    /// The connect, disconnect, accept, reject, and send variants treat
    /// [`Error::NotFound`] as a no-op: a peer may close a channel or link
    /// before the action reaches the stack. `SdpSearch` and `SdpContinue`
    /// return the core error, and all variants queue [`Error::WouldBlock`] in
    /// `pending` for a later retry. `SdpDisconnect` also treats `NotFound` as a
    /// no-op. SDP actions run as an unowned transaction; use [`Self::apply_for`]
    /// when the action belongs to a profile facade.
    pub fn apply<S: HostOps>(
        self,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), Error> {
        self.apply_for(OwnerId::UNOWNED, stack, now, pending)
    }

    /// Applies this action on behalf of `owner`.
    ///
    /// Channel-scoped variants are rejected with [`Error::NotOwner`] when the
    /// channel belongs to another facade. A connect assigns the new channel to
    /// `owner`. Accept and reject may claim a channel that has no owner yet;
    /// send and disconnect require the channel to belong to `owner`. SDP
    /// actions stamp the SDP client and its L2CAP channel with `owner`, and
    /// search, continue, and disconnect require the transaction to belong to
    /// `owner`.
    pub fn apply_for<S: HostOps>(
        self,
        owner: OwnerId,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), Error> {
        match self {
            Self::SdpConnect { handle } => pending.sdp.connect_for(stack, now, handle, owner),
            Self::SdpSearch {
                handle,
                pattern,
                attributes,
                max_bytes,
            } => pending
                .sdp
                .search_attributes_for(stack, now, handle, pattern, attributes, max_bytes, owner),
            Self::SdpContinue { handle } => pending
                .sdp
                .continue_transaction_for(stack, now, handle, owner),
            Self::SdpDisconnect { handle } => pending.sdp.disconnect_for(stack, handle, owner),
            Self::Connect {
                handle,
                psm,
                params,
            } => pending
                .l2cap
                .connect_for(stack, now, handle, psm, params, owner),
            Self::Accept { cid, params } => {
                let claim = match authorize_l2cap(stack, cid, owner, true) {
                    Ok(claim) => claim,
                    Err(Error::NotFound) => return Ok(()),
                    Err(error) => return Err(error),
                };
                match stack.l2cap_accept_with_params(cid, params) {
                    Ok(()) => {
                        if claim {
                            let _ = stack.l2cap_set_owner(cid, owner);
                        }
                        Ok(())
                    }
                    Err(Error::NotFound) => Ok(()),
                    Err(error) => Err(error),
                }
            }
            Self::Reject { cid, result } => {
                match authorize_l2cap(stack, cid, owner, true) {
                    Ok(_) => {}
                    Err(Error::NotFound) => return Ok(()),
                    Err(error) => return Err(error),
                }
                match stack.l2cap_reject(cid, result) {
                    Ok(()) | Err(Error::NotFound) => Ok(()),
                    Err(error) => Err(error),
                }
            }
            Self::Send { cid, data } => pending.l2cap.send_for(stack, cid, data, owner),
            Self::Disconnect { cid } => pending.l2cap.disconnect_for(stack, cid, owner),
        }
    }
}

/// A profile action that can be applied to any [`HostOps`] stack.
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
    fn apply<S: HostOps>(
        self,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), Error>;

    /// Applies this action on behalf of `owner`.
    ///
    /// The default implementation ignores the owner and calls [`Self::apply`].
    /// Action types that wrap an [`L2capAction`] should forward the owner to the
    /// wrapped action so channel ownership is enforced.
    fn apply_for<S: HostOps>(
        self,
        owner: OwnerId,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), Error>
    where
        Self: Sized,
    {
        let _ = owner;
        self.apply(stack, now, pending)
    }
}

impl ProfileAction for L2capAction<'_> {
    fn apply<S: HostOps>(
        self,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), Error> {
        L2capAction::apply(self, stack, now, pending)
    }

    fn apply_for<S: HostOps>(
        self,
        owner: OwnerId,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), Error> {
        L2capAction::apply_for(self, owner, stack, now, pending)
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

    /// Tells the facade that the action it returned last did not fail.
    ///
    /// [`drive_for`] calls this after it applied an action. A facade with
    /// several channels can then keep the next SDU of a channel until
    /// [`Event::L2capTxReady`](crate::Event::L2capTxReady) reports that the
    /// last one has left, so a busy channel does not hold back the others. The
    /// default does nothing. An apply loop that never calls this still sends
    /// everything, but all channels of the facade wait for each other.
    fn action_applied(&mut self) {}
}

/// Applies the actions `facade` queued, then retries deferred operations.
///
/// This is the apply loop every profile wrapper otherwise writes by hand. An
/// [`Error::WouldBlock`] action is stored in `pending` and retried on the next
/// call. The loop stops while `pending` cannot take another send, and any other
/// error stops it immediately, so the remaining actions stay queued for the
/// caller's next service pass.
pub fn drive<F: ActionSource, S: HostOps>(
    facade: &mut F,
    stack: &mut S,
    now: Instant,
    pending: &mut PendingActions,
) -> Result<(), Error> {
    drive_for(facade, OwnerId::UNOWNED, stack, now, pending)
}

/// Applies every action `facade` queued on behalf of `owner`, then retries
/// deferred operations.
///
/// This is [`drive`] with channel ownership enforced for every action the
/// facade emits.
pub fn drive_for<F: ActionSource, S: HostOps>(
    facade: &mut F,
    owner: OwnerId,
    stack: &mut S,
    now: Instant,
    pending: &mut PendingActions,
) -> Result<(), Error> {
    pending.retry(stack, now)?;
    while pending.can_defer(owner) {
        let Some(action) = facade.poll_action() else {
            break;
        };
        action.apply_for(owner, stack, now, pending)?;
        facade.action_applied();
    }
    pending.retry(stack, now)
}
