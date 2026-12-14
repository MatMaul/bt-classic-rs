//! A shared RFCOMM multiplexer with profile routing.
//!
//! [`RfcommMux`] owns one [`RfcommSession`] and a [`RfcommRouter`]. It feeds
//! core events into the session, drains the resulting [`RfcommEvent`]s, and
//! tags each event with the profile key registered for its server channel or
//! DLCI. A composed stack still owns the profile facades: it registers a key
//! for each server channel and dispatches the returned [`MuxEvent`]s itself.
//!
//! The mux copies incoming data into an owned [`RoutedRfcommEvent`] so the
//! caller can mutably borrow the session, the router, and the facades while it
//! handles one event.

use bt_classic_core::Event;
use bt_core::{ConnHandle, Instant, Status};

use crate::Error;
use crate::frame::ServerChannel;
use crate::router::{RfcommRouter, RouteError};
use crate::session::{MAX_DATA_EVENT, RfcommConfig, RfcommEvent, RfcommSession};

/// One routed or unrouted RFCOMM event.
pub enum MuxEvent<K> {
    /// The event belongs to the profile registered as `key`.
    Routed {
        /// The profile assigned to the event's server channel or DLCI.
        key: K,
        /// The event.
        event: RoutedRfcommEvent,
    },
    /// No profile was registered for the event.
    ///
    /// This is expected for outbound channels before the owning profile
    /// recognizes the DLCI, for broadcast events such as errors, and for the
    /// multiplexer closing. The caller decides whether to broadcast or ignore
    /// it.
    Unrouted(RoutedRfcommEvent),
}

impl<K> MuxEvent<K> {
    /// Returns the event without its routing decision.
    #[must_use]
    pub fn event(&self) -> &RoutedRfcommEvent {
        match self {
            Self::Routed { event, .. } | Self::Unrouted(event) => event,
        }
    }
}

/// An owned RFCOMM event, detached from the session's receive buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutedRfcommEvent {
    /// An inbound DLC is waiting for acceptance.
    Incoming {
        /// Connection handle.
        handle: ConnHandle,
        /// Incoming DLCI.
        dlci: u8,
        /// Server channel carried by the DLCI.
        server_channel: ServerChannel,
    },
    /// A DLC is open and may carry data.
    Opened {
        /// Connection handle.
        handle: ConnHandle,
        /// DLCI.
        dlci: u8,
    },
    /// Data was received on a DLC.
    Data {
        /// Connection handle.
        handle: ConnHandle,
        /// DLCI.
        dlci: u8,
        /// Payload length.
        len: usize,
        /// Payload bytes.
        buffer: [u8; MAX_DATA_EVENT],
    },
    /// A DLC or the multiplexer closed.
    Closed {
        /// Connection handle.
        handle: ConnHandle,
        /// DLCI.
        dlci: u8,
        /// Close reason.
        reason: Status,
    },
    /// The peer granted credits for a DLC.
    Credit {
        /// Connection handle.
        handle: ConnHandle,
        /// DLCI.
        dlci: u8,
        /// Number of credits granted.
        credits: u8,
    },
    /// A recoverable protocol error was observed.
    Error(Error),
}

impl RoutedRfcommEvent {
    /// Builds a borrowed [`RfcommEvent`] from this owned event.
    #[must_use]
    pub fn as_event(&self) -> RfcommEvent<'_> {
        match *self {
            Self::Incoming {
                handle,
                dlci,
                server_channel,
            } => RfcommEvent::Incoming {
                handle,
                dlci,
                server_channel,
            },
            Self::Opened { handle, dlci } => RfcommEvent::ChannelOpened { handle, dlci },
            Self::Data {
                handle,
                dlci,
                len,
                ref buffer,
            } => RfcommEvent::Data {
                handle,
                dlci,
                data: &buffer[..len],
            },
            Self::Closed {
                handle,
                dlci,
                reason,
            } => RfcommEvent::Closed {
                handle,
                dlci,
                reason,
            },
            Self::Credit {
                handle,
                dlci,
                credits,
            } => RfcommEvent::Credit {
                handle,
                dlci,
                credits,
            },
            Self::Error(error) => RfcommEvent::Error(error),
        }
    }
}

/// One shared RFCOMM session together with its profile routing table.
///
/// `K` identifies the profile that owns a server channel or DLC. `DLCS`,
/// `TX_CAPACITY`, `RX_BACKLOG`, and `MAX_EVENTS` are the session capacities;
/// `ROUTES` bounds the number of registered server channels.
///
/// The mux dereferences to the underlying [`RfcommSession`] for ingress, timers,
/// and actions. Draining through [`RfcommSession::poll_event`] bypasses the
/// routing table; use [`Self::poll_step`] to get routed and unrouted events.
pub struct RfcommMux<
    K,
    const DLCS: usize = 8,
    const TX_CAPACITY: usize = 1024,
    const RX_BACKLOG: usize = 1024,
    const MAX_EVENTS: usize = 16,
    const ROUTES: usize = 8,
> {
    session: RfcommSession<DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>,
    router: RfcommRouter<K, DLCS, ROUTES>,
}

/// A [`RfcommMux`] with the default session capacities.
pub type DefaultRfcommMux<K> = RfcommMux<K, 8, 1024, 1024, 16, 8>;

impl<
    K: Copy + Eq,
    const DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
    const ROUTES: usize,
> RfcommMux<K, DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS, ROUTES>
{
    /// Creates a mux around a new session.
    pub fn new(config: RfcommConfig) -> Result<Self, Error> {
        Ok(Self {
            session: RfcommSession::new(config)?,
            router: RfcommRouter::new(),
        })
    }

    /// Creates a mux around an existing session.
    #[must_use]
    pub fn from_session(session: RfcommSession<DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>) -> Self {
        Self {
            session,
            router: RfcommRouter::new(),
        }
    }

    /// Returns the shared session.
    #[must_use]
    pub const fn session(&self) -> &RfcommSession<DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS> {
        &self.session
    }

    /// Returns the shared session mutably.
    #[must_use]
    pub const fn session_mut(
        &mut self,
    ) -> &mut RfcommSession<DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS> {
        &mut self.session
    }

    /// Returns the routing table.
    #[must_use]
    pub const fn router(&self) -> &RfcommRouter<K, DLCS, ROUTES> {
        &self.router
    }

    /// Returns the routing table mutably.
    #[must_use]
    pub const fn router_mut(&mut self) -> &mut RfcommRouter<K, DLCS, ROUTES> {
        &mut self.router
    }

    /// Registers `key` as the owner of `server_channel`.
    ///
    /// Re-registering the same owner is idempotent; a different owner for the
    /// same channel is rejected instead of replacing the earlier route.
    pub fn register(&mut self, key: K, server_channel: ServerChannel) -> Result<(), RouteError<K>> {
        self.router.register(key, server_channel)
    }

    /// Removes the registration for `server_channel`.
    pub fn unregister(&mut self, server_channel: ServerChannel) {
        self.router.unregister(server_channel);
    }

    /// Binds `dlci` to `key`.
    pub fn bind(&mut self, dlci: u8, key: K) -> bool {
        self.router.bind(dlci, key)
    }

    /// Removes the binding for `dlci`.
    pub fn unbind(&mut self, dlci: u8) {
        self.router.unbind(dlci);
    }

    /// Clears every DLCI binding while keeping the server-channel routes.
    pub fn clear_dlcis(&mut self) {
        self.router.clear_dlcis();
    }

    /// Feeds one core event into the shared session.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.session.handle_core_event(now, event)
    }

    /// Drains the next session event and returns it with its routing decision.
    ///
    /// Inbound DLCs with no registered server channel are rejected and the
    /// drain continues. The multiplexer's own open/close events are returned as
    /// [`MuxEvent::Unrouted`].
    pub fn poll_step(&mut self, now: Instant) -> Option<MuxEvent<K>> {
        loop {
            let step = self.poll_owned()?;
            match step {
                OwnedStep::Ignore => continue,
                OwnedStep::Incoming {
                    key: Some(key),
                    handle,
                    dlci,
                    server_channel,
                } => {
                    self.router.bind(dlci, key);
                    return Some(MuxEvent::Routed {
                        key,
                        event: RoutedRfcommEvent::Incoming {
                            handle,
                            dlci,
                            server_channel,
                        },
                    });
                }
                OwnedStep::Incoming {
                    key: None,
                    dlci,
                    handle: _,
                    server_channel: _,
                } => {
                    let _ = self.session.reject(now, dlci);
                }
                OwnedStep::Opened { key, handle, dlci } => {
                    let event = RoutedRfcommEvent::Opened { handle, dlci };
                    return Some(match key {
                        Some(key) => MuxEvent::Routed { key, event },
                        None => MuxEvent::Unrouted(event),
                    });
                }
                OwnedStep::Data {
                    key,
                    handle,
                    dlci,
                    len,
                    buffer,
                } => {
                    let event = RoutedRfcommEvent::Data {
                        handle,
                        dlci,
                        len,
                        buffer,
                    };
                    return Some(match key {
                        Some(key) => MuxEvent::Routed { key, event },
                        None => MuxEvent::Unrouted(event),
                    });
                }
                OwnedStep::Closed {
                    key,
                    handle,
                    dlci,
                    reason,
                } => {
                    if dlci == 0 {
                        self.router.clear_dlcis();
                    } else {
                        self.router.unbind(dlci);
                    }
                    let event = RoutedRfcommEvent::Closed {
                        handle,
                        dlci,
                        reason,
                    };
                    return Some(match key {
                        Some(key) => MuxEvent::Routed { key, event },
                        None => MuxEvent::Unrouted(event),
                    });
                }
                OwnedStep::Credit {
                    key,
                    handle,
                    dlci,
                    credits,
                } => {
                    let event = RoutedRfcommEvent::Credit {
                        handle,
                        dlci,
                        credits,
                    };
                    return Some(match key {
                        Some(key) => MuxEvent::Routed { key, event },
                        None => MuxEvent::Unrouted(event),
                    });
                }
                OwnedStep::Error(error) => {
                    return Some(MuxEvent::Unrouted(RoutedRfcommEvent::Error(error)));
                }
            }
        }
    }

    fn poll_owned(&mut self) -> Option<OwnedStep<K>> {
        let event = self.session.poll_event()?;
        Some(match event {
            // The link state is already tracked by the session; the composed
            // stack does not need a separate event for it.
            RfcommEvent::Connected { .. } => OwnedStep::Ignore,
            RfcommEvent::Incoming {
                handle,
                dlci,
                server_channel,
            } => OwnedStep::Incoming {
                key: self.router.key_for_channel(server_channel),
                handle,
                dlci,
                server_channel,
            },
            RfcommEvent::ChannelOpened { handle, dlci } => OwnedStep::Opened {
                key: self.router.key_for_dlci(dlci),
                handle,
                dlci,
            },
            RfcommEvent::Data { handle, dlci, data } => {
                let len = data.len().min(MAX_DATA_EVENT);
                let mut buffer = [0u8; MAX_DATA_EVENT];
                buffer[..len].copy_from_slice(&data[..len]);
                OwnedStep::Data {
                    key: self.router.key_for_dlci(dlci),
                    handle,
                    dlci,
                    len,
                    buffer,
                }
            }
            RfcommEvent::Closed {
                handle,
                dlci,
                reason,
            } => OwnedStep::Closed {
                key: self.router.key_for_dlci(dlci),
                handle,
                dlci,
                reason,
            },
            RfcommEvent::Credit {
                handle,
                dlci,
                credits,
            } => OwnedStep::Credit {
                key: self.router.key_for_dlci(dlci),
                handle,
                dlci,
                credits,
            },
            RfcommEvent::Error(error) => OwnedStep::Error(error),
        })
    }
}

impl<
    K,
    const DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
    const ROUTES: usize,
> core::ops::Deref for RfcommMux<K, DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS, ROUTES>
{
    type Target = RfcommSession<DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>;

    fn deref(&self) -> &Self::Target {
        &self.session
    }
}

impl<
    K,
    const DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
    const ROUTES: usize,
> core::ops::DerefMut for RfcommMux<K, DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS, ROUTES>
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.session
    }
}

enum OwnedStep<K> {
    Ignore,
    Incoming {
        key: Option<K>,
        handle: ConnHandle,
        dlci: u8,
        server_channel: ServerChannel,
    },
    Opened {
        key: Option<K>,
        handle: ConnHandle,
        dlci: u8,
    },
    Data {
        key: Option<K>,
        handle: ConnHandle,
        dlci: u8,
        len: usize,
        buffer: [u8; MAX_DATA_EVENT],
    },
    Closed {
        key: Option<K>,
        handle: ConnHandle,
        dlci: u8,
        reason: Status,
    },
    Credit {
        key: Option<K>,
        handle: ConnHandle,
        dlci: u8,
        credits: u8,
    },
    Error(Error),
}
