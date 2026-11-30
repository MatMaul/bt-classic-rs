//! Stack operations and profile lifecycle traits.
//!
//! Profile facades only need a small, well-defined surface of the core stack to
//! apply their actions and register their PSMs. [`StackOps`] exposes exactly
//! that surface, so facades (and the action retry queues in [`crate::pending`])
//! can be generic over any stack that implements it instead of hard-coding
//! [`crate::DefaultStack`].
//!
//! [`Profile`] gives the facades a uniform lifecycle: register the profile's
//! PSMs with the stack, start listening for inbound channels, report whether it
//! is listening, and report the next timer deadline.

use crate::action::ActionSource;
use crate::{
    AttributeRange, ChannelId, ConnHandle, ConnectionResult, Error, Instant, L2capChannelParams,
    PsmPolicy, ScoParams, Stack, Status, Uuid,
};

/// The stack operations profile actions require.
///
/// This is implemented for every [`Stack`] instantiation. A test double or a
/// custom harness can implement it to apply facade actions without owning the
/// full stack.
pub trait StackOps {
    /// Registers or updates a PSM policy.
    fn register_psm(&mut self, psm: u16, policy: PsmPolicy) -> Result<(), Error>;

    /// Opens the SDP channel to `handle`.
    fn sdp_connect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error>;

    /// Closes the SDP channel to `handle`.
    fn sdp_disconnect(&mut self, handle: ConnHandle) -> Result<(), Error>;

    /// Issues an SDP service search and attribute request.
    fn sdp_search_attributes(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        attributes: &[AttributeRange],
        max_bytes: u16,
    ) -> Result<(), Error>;

    /// Continues an SDP transaction after a partial response.
    fn sdp_continue(&mut self, handle: ConnHandle) -> Result<(), Error>;

    /// Opens an outbound L2CAP channel with explicit parameters.
    fn l2cap_connect_with_params(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        psm: u16,
        params: L2capChannelParams,
    ) -> Result<ChannelId, Error>;

    /// Accepts an inbound L2CAP channel with explicit parameters.
    fn l2cap_accept_with_params(
        &mut self,
        cid: ChannelId,
        params: L2capChannelParams,
    ) -> Result<(), Error>;

    /// Rejects an inbound L2CAP channel.
    fn l2cap_reject(&mut self, cid: ChannelId, result: ConnectionResult) -> Result<(), Error>;

    /// Queues one SDU on a channel.
    fn l2cap_send(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error>;

    /// Closes a channel.
    fn l2cap_disconnect(&mut self, cid: ChannelId) -> Result<(), Error>;

    /// Queues one synchronous packet.
    fn sco_send(&mut self, handle: ConnHandle, data: &[u8]) -> Result<(), Error>;

    /// Sets up a synchronous audio link on `handle`.
    fn setup_sco(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        params: ScoParams,
    ) -> Result<(), Error>;

    /// Accepts an inbound synchronous connection request on `handle`.
    fn accept_sco(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        params: ScoParams,
    ) -> Result<(), Error>;

    /// Rejects an inbound synchronous connection request on `handle`.
    fn reject_sco(&mut self, handle: ConnHandle, reason: Status) -> Result<(), Error>;

    /// Disconnects the synchronous audio link on `handle`.
    fn disconnect_sco(&mut self, handle: ConnHandle) -> Result<(), Error>;
}

impl<
    const MAX_CONNECTIONS: usize,
    const MAX_L2CAP_CHANNELS: usize,
    const ACL_MTU: usize,
    const L2CAP_MTU: usize,
    const MAX_EVENTS: usize,
    const SCO_MTU: usize,
    const MAX_DEVICES: usize,
> StackOps
    for Stack<
        MAX_CONNECTIONS,
        MAX_L2CAP_CHANNELS,
        ACL_MTU,
        L2CAP_MTU,
        MAX_EVENTS,
        SCO_MTU,
        MAX_DEVICES,
    >
{
    fn register_psm(&mut self, psm: u16, policy: PsmPolicy) -> Result<(), Error> {
        Stack::register_psm(self, psm, policy)
    }

    fn sdp_connect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        Stack::sdp_connect(self, now, handle)
    }

    fn sdp_disconnect(&mut self, handle: ConnHandle) -> Result<(), Error> {
        Stack::sdp_disconnect(self, handle)
    }

    fn sdp_search_attributes(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        attributes: &[AttributeRange],
        max_bytes: u16,
    ) -> Result<(), Error> {
        Stack::sdp_search_attributes(self, handle, pattern, attributes, max_bytes)
    }

    fn sdp_continue(&mut self, handle: ConnHandle) -> Result<(), Error> {
        Stack::sdp_continue(self, handle)
    }

    fn l2cap_connect_with_params(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        psm: u16,
        params: L2capChannelParams,
    ) -> Result<ChannelId, Error> {
        Stack::l2cap_connect_with_params(self, now, handle, psm, params)
    }

    fn l2cap_accept_with_params(
        &mut self,
        cid: ChannelId,
        params: L2capChannelParams,
    ) -> Result<(), Error> {
        Stack::l2cap_accept_with_params(self, cid, params)
    }

    fn l2cap_reject(&mut self, cid: ChannelId, result: ConnectionResult) -> Result<(), Error> {
        Stack::l2cap_reject(self, cid, result)
    }

    fn l2cap_send(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error> {
        Stack::l2cap_send(self, cid, data)
    }

    fn l2cap_disconnect(&mut self, cid: ChannelId) -> Result<(), Error> {
        Stack::l2cap_disconnect(self, cid)
    }

    fn sco_send(&mut self, handle: ConnHandle, data: &[u8]) -> Result<(), Error> {
        Stack::sco_send(self, handle, data)
    }

    fn setup_sco(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        params: ScoParams,
    ) -> Result<(), Error> {
        Stack::setup_sco(self, now, handle, params)
    }

    fn accept_sco(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        params: ScoParams,
    ) -> Result<(), Error> {
        Stack::accept_sco(self, now, handle, params)
    }

    fn reject_sco(&mut self, handle: ConnHandle, reason: Status) -> Result<(), Error> {
        Stack::reject_sco(self, handle, reason)
    }

    fn disconnect_sco(&mut self, handle: ConnHandle) -> Result<(), Error> {
        Stack::disconnect_sco(self, handle)
    }
}

/// The common lifecycle of a listening profile facade.
///
/// The A2DP sink and AVRCP target implement this so an application can drive
/// their PSM registration, listening state, action queue, and timers without
/// knowing which profile it holds. Initiating facades (the A2DP source and
/// AVRCP controller) implement [`ActionSource`] but not this trait.
pub trait Profile: ActionSource {
    /// The profile-specific error returned by [`Self::listen`].
    type Error;

    /// Registers the profile's PSMs with the stack's policies.
    fn register(&self, stack: &mut impl StackOps) -> Result<(), Error>;

    /// Starts accepting inbound channels.
    fn listen(&mut self, now: Instant) -> Result<(), Self::Error>;

    /// Returns whether the profile is accepting inbound channels.
    fn is_listening(&self) -> bool;

    /// Returns the next profile deadline.
    fn next_deadline(&self) -> Option<Instant>;
}
