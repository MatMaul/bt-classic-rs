//! Routing state for a shared RFCOMM multiplexer.
//!
//! One `RfcommSession` is shared by every RFCOMM profile on an ACL link. An
//! inbound DLC must be routed to the profile that advertised its server
//! channel, and later traffic must be routed by DLCI. [`RfcommRouter`] keeps
//! both mappings in fixed-size arrays so a composed stack, or an application
//! driving the session directly, does not have to duplicate that bookkeeping.

use crate::frame::ServerChannel;

/// Why a server-channel route could not be registered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RouteError<K> {
    /// Another owner already claimed the channel.
    ChannelInUse {
        /// The conflicting channel.
        channel: ServerChannel,
        /// The owner already registered for the channel.
        owner: K,
    },
    /// The bounded route table has no free slot.
    TableFull,
}

/// A bounded map from RFCOMM server channels and DLCIs to profile keys.
///
/// `K` identifies the profile that owns a channel or DLC. The router does not
/// own the session or the profiles; it only records which key should receive an
/// event. `DLCS` bounds the number of simultaneously routed DLCIs and `ROUTES`
/// bounds the number of registered server channels.
///
/// Register every server channel a profile listens on, then use
/// [`Self::key_for_channel`] when an `Incoming` event arrives and
/// [`Self::bind`] to remember the chosen key for that DLCI. Later events look
/// the key up with [`Self::key_for_dlci`], and `Closed` events call
/// [`Self::unbind`].
#[derive(Clone, Copy)]
pub struct RfcommRouter<K, const DLCS: usize = 8, const ROUTES: usize = 8> {
    channels: [Option<(K, ServerChannel)>; ROUTES],
    dlcis: [Option<(u8, K)>; DLCS],
}

impl<K: Copy + Eq, const DLCS: usize, const ROUTES: usize> RfcommRouter<K, DLCS, ROUTES> {
    /// Creates an empty router.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            channels: [None; ROUTES],
            dlcis: [None; DLCS],
        }
    }

    /// Creates a router from a fixed set of routes.
    ///
    /// Registration is validated as a unit: a duplicate channel with a
    /// different owner fails instead of silently replacing the earlier owner.
    pub fn try_new(
        routes: impl IntoIterator<Item = (K, ServerChannel)>,
    ) -> Result<Self, RouteError<K>> {
        let mut router = Self::new();
        for (key, channel) in routes {
            router.register(key, channel)?;
        }
        Ok(router)
    }

    /// Registers `key` as the owner of `server_channel`.
    ///
    /// Re-registering the same key for the same channel is idempotent. A
    /// different key is rejected with [`RouteError::ChannelInUse`] so a
    /// composition bug cannot silently redirect inbound traffic.
    pub fn register(&mut self, key: K, server_channel: ServerChannel) -> Result<(), RouteError<K>> {
        if let Some((owner, _)) = self
            .channels
            .iter()
            .flatten()
            .find(|(_, candidate)| *candidate == server_channel)
        {
            return if *owner == key {
                Ok(())
            } else {
                Err(RouteError::ChannelInUse {
                    channel: server_channel,
                    owner: *owner,
                })
            };
        }
        if let Some(free) = self.channels.iter_mut().find(|entry| entry.is_none()) {
            *free = Some((key, server_channel));
            return Ok(());
        }
        Err(RouteError::TableFull)
    }

    /// Removes the registration for `server_channel`, if any.
    pub fn unregister(&mut self, server_channel: ServerChannel) {
        for entry in self.channels.iter_mut() {
            if matches!(entry, Some((_, candidate)) if *candidate == server_channel) {
                *entry = None;
            }
        }
    }

    /// Returns the key registered for `server_channel`.
    #[must_use]
    pub fn key_for_channel(&self, server_channel: ServerChannel) -> Option<K> {
        self.channels
            .iter()
            .flatten()
            .find(|(_, candidate)| *candidate == server_channel)
            .map(|(key, _)| *key)
    }

    /// Returns the key bound to `dlci`.
    #[must_use]
    pub fn key_for_dlci(&self, dlci: u8) -> Option<K> {
        self.dlcis
            .iter()
            .flatten()
            .find(|(candidate, _)| *candidate == dlci)
            .map(|(_, key)| *key)
    }

    /// Binds `dlci` to `key`.
    ///
    /// Re-binding an existing DLCI replaces its key. Returns `false` when the
    /// DLC table is full and the DLCI was not already present.
    pub fn bind(&mut self, dlci: u8, key: K) -> bool {
        if let Some(entry) = self
            .dlcis
            .iter_mut()
            .flatten()
            .find(|(candidate, _)| *candidate == dlci)
        {
            entry.1 = key;
            return true;
        }
        if let Some(free) = self.dlcis.iter_mut().find(|entry| entry.is_none()) {
            *free = Some((dlci, key));
            return true;
        }
        false
    }

    /// Removes the binding for `dlci`, if any.
    pub fn unbind(&mut self, dlci: u8) {
        for entry in self.dlcis.iter_mut() {
            if matches!(entry, Some((candidate, _)) if *candidate == dlci) {
                *entry = None;
            }
        }
    }

    /// Clears every DLCI binding while keeping the server-channel routes.
    pub fn clear_dlcis(&mut self) {
        self.dlcis = [None; DLCS];
    }

    /// Clears both the server-channel routes and the DLCI bindings.
    pub fn clear(&mut self) {
        self.channels = [None; ROUTES];
        self.dlcis = [None; DLCS];
    }

    /// Returns the number of DLCIs the router can track.
    #[must_use]
    pub const fn dlc_capacity(&self) -> usize {
        DLCS
    }

    /// Returns the number of server channels the router can register.
    #[must_use]
    pub const fn route_capacity(&self) -> usize {
        ROUTES
    }
}

impl<K: Copy + Eq, const DLCS: usize, const ROUTES: usize> Default
    for RfcommRouter<K, DLCS, ROUTES>
{
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{RfcommRouter, RouteError};
    use crate::frame::ServerChannel;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Profile {
        A,
        B,
    }

    fn channel(raw: u8) -> ServerChannel {
        ServerChannel::new(raw).unwrap()
    }

    #[test]
    fn routes_by_channel_and_dlci() {
        let mut router: RfcommRouter<Profile, 4, 2> = RfcommRouter::new();
        assert_eq!(router.register(Profile::A, channel(3)), Ok(()));
        assert_eq!(router.register(Profile::B, channel(4)), Ok(()));

        assert_eq!(router.key_for_channel(channel(3)), Some(Profile::A));
        assert_eq!(router.key_for_channel(channel(4)), Some(Profile::B));
        assert_eq!(router.key_for_channel(channel(5)), None);

        assert!(router.bind(7, Profile::A));
        assert_eq!(router.key_for_dlci(7), Some(Profile::A));

        // Re-binding updates the key instead of consuming another slot.
        assert!(router.bind(7, Profile::B));
        assert_eq!(router.key_for_dlci(7), Some(Profile::B));

        router.unbind(7);
        assert_eq!(router.key_for_dlci(7), None);
    }

    #[test]
    fn capacities_are_bounded() {
        let mut router: RfcommRouter<Profile, 1, 1> = RfcommRouter::new();
        assert_eq!(router.register(Profile::A, channel(1)), Ok(()));
        assert_eq!(
            router.register(Profile::B, channel(2)),
            Err(RouteError::TableFull)
        );
        // Re-registering the same owner is idempotent.
        assert_eq!(router.register(Profile::A, channel(1)), Ok(()));
        // A different owner is a hard conflict.
        assert_eq!(
            router.register(Profile::B, channel(1)),
            Err(RouteError::ChannelInUse {
                channel: channel(1),
                owner: Profile::A,
            })
        );
        assert_eq!(router.key_for_channel(channel(1)), Some(Profile::A));

        assert!(router.bind(1, Profile::A));
        assert!(!router.bind(2, Profile::A));
        // Re-binding an existing DLC still succeeds.
        assert!(router.bind(1, Profile::B));
        assert_eq!(router.key_for_dlci(1), Some(Profile::B));
    }

    #[test]
    fn clearing_keeps_routes_optional() {
        let mut router: RfcommRouter<Profile, 2, 2> = RfcommRouter::new();
        router.register(Profile::A, channel(1)).unwrap();
        router.bind(3, Profile::A);

        router.clear_dlcis();
        assert_eq!(router.key_for_dlci(3), None);
        assert_eq!(router.key_for_channel(channel(1)), Some(Profile::A));

        router.clear();
        assert_eq!(router.key_for_channel(channel(1)), None);
    }
}
