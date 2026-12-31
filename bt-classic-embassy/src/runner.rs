//! The async runner and the traits that connect it to the core and profiles.
//!
//! The runner owns a sans-IO host, a `bt-hci` transport, and an
//! [`Application`]. Its loop selects between controller input, core/profile
//! timers, and outbound transport writes. Profiles are driven through
//! [`Application::handle_event`], [`Application::handle_timeout`], and
//! [`Application::service`], so profiles stay unchanged.

use core::future::{Future, poll_fn};
use core::pin::{Pin, pin};
use core::task::Poll;

use bt_core::{debug, info, warn};

use bt_classic_core::{
    AclTx, Command, Event, Host, OwnerId, PendingActions, RoutedEvent, ScoHeader, ScoTx,
};
use bt_core::{
    BdAddr, ConnHandle, DisconnectReason, Error as CoreError, Instant,
    IoCapabilityNegativeReplyReason, PbFlag,
};
use bt_hci::ControllerToHostPacket;
use bt_hci::transport::Transport;
use embassy_futures::select::{Either, select};
use embassy_futures::yield_now;
use embassy_time::{Instant as EmbassyInstant, Timer};

use crate::adapter::{RawAcl, RawCommand, RawSync, ingest_controller_packet};

/// The host operations the runners need.
///
/// This trait mirrors the subset of [`bt_classic_core::Host`] used at the HCI
/// boundary. It is implemented for every `Host` instantiation and can also be
/// implemented by a test double.
pub trait HostAccess {
    /// Maximum inbound controller packet, including the type octet.
    const MAX_CONTROLLER_PACKET: usize;

    /// Maximum encoded HCI command packet, including the type octet.
    const MAX_COMMAND_LEN: usize;

    /// Maximum outbound ACL fragment payload.
    const MAX_ACL_FRAGMENT: usize;

    /// Maximum outbound synchronous packet payload.
    const MAX_SCO_PACKET: usize;

    /// Starts initialization.
    fn init(&mut self, now: Instant);

    /// Delivers one HCI event.
    fn handle_hci_event(&mut self, now: Instant, code: u8, params: &[u8]) -> Result<(), CoreError>;

    /// Delivers one ACL fragment.
    fn handle_acl_data(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        pb: PbFlag,
        data: &[u8],
    ) -> Result<(), CoreError>;

    /// Delivers one synchronous packet.
    fn handle_sco_data(
        &mut self,
        now: Instant,
        header: ScoHeader,
        data: &[u8],
    ) -> Result<(), CoreError>;

    /// Expires due timers.
    ///
    /// The runners also call this when no timer is due, to tell the host the time.
    fn handle_timeout(&mut self, now: Instant);

    /// Returns the next core timer deadline.
    fn next_deadline(&self) -> Option<Instant>;

    /// Returns the next outbound command.
    fn poll_command(&mut self) -> Option<Command>;

    /// Returns the next outbound ACL fragment.
    fn poll_acl<'a>(&'a mut self, out: &'a mut [u8]) -> Option<AclTx<'a>>;

    /// Returns the next outbound synchronous packet.
    fn poll_sco<'a>(&'a mut self, out: &'a mut [u8]) -> Option<ScoTx<'a>>;

    /// Returns the next application event.
    fn poll_event(&mut self) -> Option<Event<'_>>;

    /// Returns the next application event with its owning facade.
    fn poll_routed_event(&mut self) -> Option<RoutedEvent<'_>>;

    /// Disconnects an established ACL link.
    fn disconnect(&mut self, handle: ConnHandle, reason: DisconnectReason)
    -> Result<(), CoreError>;

    /// Accepts a pairing request reported as [`Event::PairingRequest`].
    fn accept_pairing(&mut self, addr: BdAddr) -> Result<(), CoreError>;

    /// Rejects a pairing request or an outstanding security prompt.
    fn reject_pairing(
        &mut self,
        addr: BdAddr,
        reason: IoCapabilityNegativeReplyReason,
    ) -> Result<(), CoreError>;
}

impl<
    const MAX_CONNECTIONS: usize,
    const MAX_L2CAP_CHANNELS: usize,
    const ACL_MTU: usize,
    const L2CAP_MTU: usize,
    const MAX_EVENTS: usize,
    const SCO_MTU: usize,
    const MAX_DEVICES: usize,
> HostAccess
    for Host<
        MAX_CONNECTIONS,
        MAX_L2CAP_CHANNELS,
        ACL_MTU,
        L2CAP_MTU,
        MAX_EVENTS,
        SCO_MTU,
        MAX_DEVICES,
    >
{
    const MAX_CONTROLLER_PACKET: usize = Host::<
        MAX_CONNECTIONS,
        MAX_L2CAP_CHANNELS,
        ACL_MTU,
        L2CAP_MTU,
        MAX_EVENTS,
        SCO_MTU,
        MAX_DEVICES,
    >::MAX_CONTROLLER_PACKET;
    const MAX_COMMAND_LEN: usize = Host::<
        MAX_CONNECTIONS,
        MAX_L2CAP_CHANNELS,
        ACL_MTU,
        L2CAP_MTU,
        MAX_EVENTS,
        SCO_MTU,
        MAX_DEVICES,
    >::MAX_COMMAND_LEN;
    const MAX_ACL_FRAGMENT: usize = Host::<
        MAX_CONNECTIONS,
        MAX_L2CAP_CHANNELS,
        ACL_MTU,
        L2CAP_MTU,
        MAX_EVENTS,
        SCO_MTU,
        MAX_DEVICES,
    >::MAX_ACL_FRAGMENT;
    const MAX_SCO_PACKET: usize = Host::<
        MAX_CONNECTIONS,
        MAX_L2CAP_CHANNELS,
        ACL_MTU,
        L2CAP_MTU,
        MAX_EVENTS,
        SCO_MTU,
        MAX_DEVICES,
    >::MAX_SCO_PACKET;

    fn init(&mut self, now: Instant) {
        Host::init(self, now);
    }

    fn handle_hci_event(&mut self, now: Instant, code: u8, params: &[u8]) -> Result<(), CoreError> {
        Host::handle_hci_event(self, now, code, params)
    }

    fn handle_acl_data(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        pb: PbFlag,
        data: &[u8],
    ) -> Result<(), CoreError> {
        Host::handle_acl_data(self, now, handle, pb, data)
    }

    fn handle_sco_data(
        &mut self,
        now: Instant,
        header: ScoHeader,
        data: &[u8],
    ) -> Result<(), CoreError> {
        Host::handle_sco_data(self, now, header, data)
    }

    fn handle_timeout(&mut self, now: Instant) {
        Host::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        Host::next_deadline(self)
    }

    fn poll_command(&mut self) -> Option<Command> {
        Host::poll_command(self)
    }

    fn poll_acl<'a>(&'a mut self, out: &'a mut [u8]) -> Option<AclTx<'a>> {
        Host::poll_acl(self, out)
    }

    fn poll_sco<'a>(&'a mut self, out: &'a mut [u8]) -> Option<ScoTx<'a>> {
        Host::poll_sco(self, out)
    }

    fn poll_event(&mut self) -> Option<Event<'_>> {
        Host::poll_event(self)
    }

    fn poll_routed_event(&mut self) -> Option<RoutedEvent<'_>> {
        Host::poll_routed_event(self)
    }

    fn disconnect(
        &mut self,
        handle: ConnHandle,
        reason: DisconnectReason,
    ) -> Result<(), CoreError> {
        Host::disconnect(self, handle, reason)
    }

    fn accept_pairing(&mut self, addr: BdAddr) -> Result<(), CoreError> {
        Host::accept_pairing(self, addr)
    }

    fn reject_pairing(
        &mut self,
        addr: BdAddr,
        reason: IoCapabilityNegativeReplyReason,
    ) -> Result<(), CoreError> {
        Host::reject_pairing(self, addr, reason)
    }
}

/// Application hooks used by the async and blocking runners.
///
/// An application normally owns one or more profile facades, forwards core
/// events to them, and applies their actions from [`Self::service`].
pub trait Application {
    /// The host type this application drives.
    type Host: HostAccess;

    /// Handles one routed core event.
    ///
    /// The event borrows the host, so queue any profile action and apply it
    /// from [`Self::service`] after the event has been dropped. Channel-scoped
    /// L2CAP events carry their owner in [`RoutedEvent::owner`]; pass the whole
    /// value to [`bt_classic_core::dispatch`] to route it.
    fn handle_event(&mut self, now: Instant, event: RoutedEvent<'_>);

    /// Returns the next profile or media deadline.
    ///
    /// The runner calls [`Self::handle_timeout`] once the deadline is reached.
    /// Return `None` after handling it rather than an already-expired instant.
    /// If a deadline is still due after `handle_timeout`, the runner runs one
    /// more [`Self::service`] pass before ignoring it, because some deadlines are
    /// advanced there rather than in `handle_timeout` (the A2DP media pacing
    /// deadline moves when a packet is sent, and the send happens in `service`).
    /// A deadline that survives that pass does not force polling at a bounded
    /// rate.
    fn next_deadline(&self) -> Option<Instant> {
        None
    }

    /// Expires profile or media timers.
    fn handle_timeout(&mut self, now: Instant) {
        let _ = now;
    }

    /// Returns the next host-level action to apply.
    ///
    /// [`Self::handle_event`] cannot call the host because the event borrows
    /// it, so an application that must react to an event (for example by
    /// refusing a pairing request) queues the action here. The runner applies
    /// every queued action after [`Self::service`].
    fn poll_host_action(&mut self) -> Option<HostAction> {
        None
    }

    /// Applies queued profile actions to the host.
    fn service(&mut self, now: Instant, host: &mut Self::Host) -> Result<(), CoreError> {
        let _ = (now, host);
        Ok(())
    }

    /// Reports a malformed or unexpected controller packet.
    ///
    /// The default implementation ignores it; the runner keeps running either
    /// way because rejecting one packet does not corrupt the host.
    fn handle_core_error(&mut self, error: CoreError) {
        let _ = error;
    }

    /// Returns whether the application has finished.
    fn finished(&self) -> bool {
        false
    }
}

/// A host-level request an [`Application`] cannot make from `handle_event`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostAction {
    /// Disconnect an ACL link.
    Disconnect {
        /// Connection handle.
        handle: ConnHandle,
        /// Disconnect reason.
        reason: DisconnectReason,
    },
    /// Accept a pairing request reported as `Event::PairingRequest`.
    AcceptPairing {
        /// Remote address.
        addr: BdAddr,
    },
    /// Refuse a pairing request or an outstanding security prompt.
    RejectPairing {
        /// Remote address.
        addr: BdAddr,
        /// Rejection status, used by the IO capability negative reply.
        reason: IoCapabilityNegativeReplyReason,
    },
}

/// Applies one [`HostAction`].
pub(crate) fn apply_host_action<S: HostAccess>(
    host: &mut S,
    action: HostAction,
) -> Result<(), CoreError> {
    match action {
        HostAction::Disconnect { handle, reason } => host.disconnect(handle, reason),
        HostAction::AcceptPairing { addr } => host.accept_pairing(addr),
        HostAction::RejectPairing { addr, reason } => host.reject_pairing(addr, reason),
    }
}

/// Re-exported so a facade driven by [`Actions`] can name the lifecycle traits
/// without extra imports.
pub use bt_classic_core::{
    ActionProfile, ActionSource, Driver, Listening, ListeningProfile, Profile, Registrar, Timeline,
};

/// Applies profile actions and retries deferred ones.
///
/// This removes the repeated `poll_action` loop and `PendingActions::retry`
/// call from every profile wrapper:
///
/// ```
/// use bt_core::{Instant};
/// use bt_classic_core::{ActionProfile, DefaultHost};
/// use bt_classic_embassy::Actions;
///
/// fn service<F: ActionProfile>(
///     actions: &mut Actions,
///     facade: &mut F,
///     host: &mut DefaultHost,
///     now: Instant,
/// ) {
///     let _ = actions.drive(facade, now, host);
/// }
/// ```
#[derive(Debug, Default)]
pub struct Actions {
    driver: bt_classic_core::Driver,
}

impl Actions {
    /// Creates an empty action driver.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            driver: bt_classic_core::Driver::new(),
        }
    }

    /// Registers a facade's PSM policies and assigns their owner.
    pub fn register<F, S>(&self, facade: &F, host: &mut S, owner: OwnerId) -> Result<(), F::Error>
    where
        F: Registrar,
        S: bt_classic_core::HostOps,
    {
        self.driver.register(facade, host, owner)
    }

    /// Expires a facade's timers.
    pub fn timeout<F: Timeline>(&self, facade: &mut F, now: Instant) {
        self.driver.timeout(facade, now);
    }

    /// Returns a facade's next deadline.
    #[must_use]
    pub fn next_deadline<F: Timeline>(&self, facade: &F) -> Option<Instant> {
        self.driver.next_deadline(facade)
    }

    /// Applies the facade's queued actions, then retries deferred operations.
    ///
    /// This is equivalent to [`Self::drive_for`] with [`OwnerId::UNOWNED`].
    /// Channel actions against a channel owned by another facade are rejected
    /// with [`CoreError::NotOwner`].
    pub fn drive<F, S>(
        &mut self,
        facade: &mut F,
        now: Instant,
        host: &mut S,
    ) -> Result<(), CoreError>
    where
        F: ActionProfile,
        S: bt_classic_core::HostOps,
    {
        self.drive_for(facade, OwnerId::UNOWNED, now, host)
    }

    /// Applies the facade's queued actions on behalf of `owner`, then retries
    /// deferred operations.
    pub fn drive_for<F, S>(
        &mut self,
        facade: &mut F,
        owner: OwnerId,
        now: Instant,
        host: &mut S,
    ) -> Result<(), CoreError>
    where
        F: ActionProfile,
        S: bt_classic_core::HostOps,
    {
        self.driver.service(facade, host, owner, now)
    }

    /// Drives an OBEX facade that yields [`bt_classic_obex::ObexAction`].
    ///
    /// L2CAP and SDP actions are applied to `host`; RFCOMM actions are applied
    /// to the shared `rfcomm` session. An RFCOMM send that returns `WouldBlock`
    /// stays queued in the facade, and the loop stops so the caller can wait for
    /// credits or transmit space before trying again.
    pub fn drive_obex<
        F,
        S,
        const MAX_DLCS: usize,
        const TX_CAPACITY: usize,
        const RX_BACKLOG: usize,
        const MAX_EVENTS: usize,
    >(
        &mut self,
        facade: &mut F,
        rfcomm: &mut bt_classic_rfcomm::RfcommSession<
            MAX_DLCS,
            TX_CAPACITY,
            RX_BACKLOG,
            MAX_EVENTS,
        >,
        now: Instant,
        host: &mut S,
    ) -> Result<(), bt_classic_obex::Error>
    where
        F: bt_classic_obex::ObexProfile,
        S: bt_classic_core::HostOps,
    {
        self.drive_obex_for(facade, OwnerId::UNOWNED, rfcomm, now, host)
    }

    /// Drives an OBEX facade on behalf of `owner`.
    pub fn drive_obex_for<
        F,
        S,
        const MAX_DLCS: usize,
        const TX_CAPACITY: usize,
        const RX_BACKLOG: usize,
        const MAX_EVENTS: usize,
    >(
        &mut self,
        facade: &mut F,
        owner: OwnerId,
        rfcomm: &mut bt_classic_rfcomm::RfcommSession<
            MAX_DLCS,
            TX_CAPACITY,
            RX_BACKLOG,
            MAX_EVENTS,
        >,
        now: Instant,
        host: &mut S,
    ) -> Result<(), bt_classic_obex::Error>
    where
        F: bt_classic_obex::ObexProfile,
        S: bt_classic_core::HostOps,
    {
        bt_classic_obex::drive_obex_for(facade, owner, rfcomm, now, host, self.driver.pending())
    }

    /// Returns the retry queue for advanced use.
    #[must_use]
    pub fn pending(&mut self) -> &mut PendingActions {
        self.driver.pending()
    }
}

/// Converts an `embassy-time` duration to the core's microsecond duration.
#[must_use]
pub const fn core_duration(duration: embassy_time::Duration) -> bt_core::Duration {
    bt_core::Duration::from_micros(duration.as_micros())
}

/// Converts a core duration to an `embassy-time` duration.
#[must_use]
pub const fn embassy_duration(duration: bt_core::Duration) -> embassy_time::Duration {
    embassy_time::Duration::from_micros(duration.as_micros())
}

/// A runner error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::From)]
pub enum Error<E> {
    /// The transport failed.
    #[display("transport error: {_0}")]
    #[from(skip)]
    Transport(E),
    /// The core rejected a packet or an application action.
    #[display("host error: {_0}")]
    Host(CoreError),
}

impl<E: core::error::Error + 'static> core::error::Error for Error<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Host(error) => Some(error),
        }
    }
}

/// Buffers used by the runners.
///
/// Implement this trait to provide smaller buffers on a constrained target, or
/// keep the defaults.
pub trait BufferSet {
    /// Receive buffer for one complete controller packet.
    fn rx(&mut self) -> &mut [u8];
    /// Scratch buffer for one encoded HCI command.
    fn command(&mut self) -> &mut [u8];
    /// Scratch buffer for one outbound ACL fragment.
    fn acl(&mut self) -> &mut [u8];
    /// Scratch buffer for one outbound synchronous packet.
    fn sco(&mut self) -> &mut [u8];
    /// Borrows all four buffers at once: receive, command, ACL, synchronous.
    ///
    /// The async runner keeps one read in flight while it writes, so it needs
    /// the receive buffer and the outbound buffers at the same time.
    fn split(&mut self) -> [&mut [u8]; 4];
}

/// Fixed runner buffers.
///
/// `RX` must hold one complete inbound ACL fragment (four header octets plus
/// the controller ACL MTU) and `SCO` must be at least the host's
/// `max_sco_packet`, because synchronous packets are never fragmented.
#[derive(Clone, Debug)]
pub struct Buffers<
    const RX: usize = 1029,
    const COMMAND: usize = 259,
    const ACL: usize = 1024,
    const SCO: usize = 64,
> {
    rx: [u8; RX],
    command: [u8; COMMAND],
    acl: [u8; ACL],
    sco: [u8; SCO],
}

/// The buffers sized for [`bt_classic_core::DefaultHost`].
///
/// The sizes come from the host's associated constants, so they track a
/// changed `DefaultHost` instead of drifting from it.
pub type DefaultBuffers = Buffers<
    { bt_classic_core::DefaultHost::MAX_CONTROLLER_PACKET },
    { bt_classic_core::DefaultHost::MAX_COMMAND_LEN },
    { bt_classic_core::DefaultHost::MAX_ACL_FRAGMENT },
    { bt_classic_core::DefaultHost::MAX_SCO_PACKET },
>;

/// Names the [`Buffers`] type sized for a concrete [`HostAccess`] type.
///
/// [`Buffers`] takes its sizes as const generics, which cannot be derived from a
/// type parameter on stable Rust. Use this macro with the concrete host type to
/// avoid sizing a custom host's buffers from [`DefaultHost`](bt_classic_core::DefaultHost):
///
/// ```
/// type Host = bt_classic_core::DefaultHost;
/// type HostBuffers = bt_classic_embassy::buffers_for!(Host);
/// ```
#[macro_export]
macro_rules! buffers_for {
    ($host:ty $(,)?) => {
        $crate::Buffers<
            { <$host as $crate::HostAccess>::MAX_CONTROLLER_PACKET },
            { <$host as $crate::HostAccess>::MAX_COMMAND_LEN },
            { <$host as $crate::HostAccess>::MAX_ACL_FRAGMENT },
            { <$host as $crate::HostAccess>::MAX_SCO_PACKET },
        >
    };
}

impl<const RX: usize, const COMMAND: usize, const ACL: usize, const SCO: usize>
    Buffers<RX, COMMAND, ACL, SCO>
{
    /// Creates zeroed buffers.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rx: [0; RX],
            command: [0; COMMAND],
            acl: [0; ACL],
            sco: [0; SCO],
        }
    }
}

impl<const RX: usize, const COMMAND: usize, const ACL: usize, const SCO: usize> Default
    for Buffers<RX, COMMAND, ACL, SCO>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const RX: usize, const COMMAND: usize, const ACL: usize, const SCO: usize> BufferSet
    for Buffers<RX, COMMAND, ACL, SCO>
{
    fn rx(&mut self) -> &mut [u8] {
        &mut self.rx
    }

    fn command(&mut self) -> &mut [u8] {
        &mut self.command
    }

    fn acl(&mut self) -> &mut [u8] {
        &mut self.acl
    }

    fn sco(&mut self) -> &mut [u8] {
        &mut self.sco
    }

    fn split(&mut self) -> [&mut [u8]; 4] {
        [
            &mut self.rx,
            &mut self.command,
            &mut self.acl,
            &mut self.sco,
        ]
    }
}

/// An async `bt-hci` transport runner.
///
/// The runner initializes the host on the first call to [`Self::run`], then
/// selects between controller input, the earliest core/profile deadline, and
/// outbound writes. It never polls a new outbound packet before the previous
/// one has been written.
///
/// A later call to [`Self::run`] goes on with the same host. Timers that have
/// become due in the meantime expire before its first read, so a command whose
/// deadline has passed times out even if its answer is waiting.
pub struct Runner<S, T, A, B = DefaultBuffers> {
    host: S,
    transport: T,
    app: A,
    buffers: B,
    initialized: bool,
}

impl<S, T, A> Runner<S, T, A, DefaultBuffers> {
    /// Creates a runner with the default buffers.
    #[must_use]
    pub const fn new(host: S, transport: T, app: A) -> Self {
        Self {
            host,
            transport,
            app,
            buffers: Buffers::new(),
            initialized: false,
        }
    }
}

impl<S, T, A, B> Runner<S, T, A, B> {
    /// Creates a runner with custom buffers.
    #[must_use]
    pub const fn with_buffers(host: S, transport: T, app: A, buffers: B) -> Self {
        Self {
            host,
            transport,
            app,
            buffers,
            initialized: false,
        }
    }

    /// Returns the host.
    #[must_use]
    pub const fn host(&self) -> &S {
        &self.host
    }

    /// Returns the host mutably.
    ///
    /// A request made here takes its deadline from the last time the host was
    /// given. After a pause, pass it the time with `handle_timeout` first.
    #[must_use]
    pub fn host_mut(&mut self) -> &mut S {
        &mut self.host
    }

    /// Returns the application.
    #[must_use]
    pub const fn app(&self) -> &A {
        &self.app
    }

    /// Returns the application mutably.
    #[must_use]
    pub fn app_mut(&mut self) -> &mut A {
        &mut self.app
    }

    /// Returns the transport.
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Returns the buffers.
    #[must_use]
    pub const fn buffers(&self) -> &B {
        &self.buffers
    }

    /// Consumes the runner and returns its parts.
    #[must_use]
    pub fn into_parts(self) -> (S, T, A, B) {
        (self.host, self.transport, self.app, self.buffers)
    }
}

impl<S, T, A, B> Runner<S, T, A, B>
where
    S: HostAccess,
    T: Transport,
    A: Application<Host = S>,
    B: BufferSet,
{
    /// Runs until the transport fails, the host rejects an action, or
    /// [`Application::finished`] returns `true`.
    ///
    /// The runner writes while a read waits for the controller, and it polls both.
    /// A transport may lock its bus for one transfer. Its read must not keep a
    /// lock that a write needs while it only waits for data.
    ///
    /// To stop and go on later, let [`Application::finished`] return `true` and call
    /// `run` again. When the future is dropped during a write, or when a write fails,
    /// the packet that is being written can be lost, and so can one that arrived
    /// meanwhile.
    ///
    /// The read in flight is dropped when `run` returns and when its future is
    /// dropped. A transport that takes a packet in several steps, such as H4 over a
    /// UART, can lose part of a packet that way and is out of step afterwards. Keep
    /// `run` going on such a transport.
    pub async fn run(&mut self) -> Result<(), Error<T::Error>> {
        let Self {
            host,
            transport,
            app,
            buffers,
            initialized,
        } = self;

        // `Runner::new` sizes its buffers from `DefaultHost`, which may not
        // match a custom host. Catch a too-small buffer before the transport
        // writes past it; `buffers_for!(Host)` avoids the mismatch entirely.
        debug_assert!(
            buffers.rx().len() >= S::MAX_CONTROLLER_PACKET,
            "runner rx buffer is smaller than the host's controller packet"
        );
        debug_assert!(
            buffers.command().len() >= S::MAX_COMMAND_LEN,
            "runner command buffer is smaller than the host's command packet"
        );
        debug_assert!(
            buffers.acl().len() >= S::MAX_ACL_FRAGMENT,
            "runner acl buffer is smaller than the host's ACL fragment"
        );
        debug_assert!(
            buffers.sco().len() >= S::MAX_SCO_PACKET,
            "runner sco buffer is smaller than the host's SCO packet"
        );

        let mut now = core_now();
        if !*initialized {
            info!("runner", "initializing host");
            host.init(now);
            *initialized = true;
        } else {
            // `run` was called before, and the host's clock has not moved since.
            // Commands requested through `host_mut` in the meantime take their
            // deadlines from it.
            host.handle_timeout(now);
        }

        // The last application deadline the runner serviced, in microseconds.
        // A due deadline that has not changed since is ignored so a facade that
        // never clears it cannot busy-poll or starve controller input.
        let mut serviced_app_deadline: Option<u64> = None;

        let [rx, command_buffer, acl_buffer, sco_buffer] = buffers.split();

        loop {
            // One read per controller packet, kept across every pass of the
            // inner loop. A byte-stream transport (H4) reads a packet in several
            // steps, so dropping its future when a timer fires would lose the
            // bytes already taken from the stream.
            let mut read = pin!(transport.read::<ControllerToHostPacket>(&mut *rx));
            // A packet that arrived during a write waits here for its turn.
            let mut early = None;

            let result = loop {
                now = core_now();
                while let Some(event) = host.poll_routed_event() {
                    app.handle_event(now, event);
                }
                app.service(now, host).map_err(Error::Host)?;
                let mut run_again = false;
                while let Some(action) = app.poll_host_action() {
                    apply_host_action(host, action).map_err(Error::Host)?;
                    run_again = true;
                }

                while let Some(command) = host.poll_command() {
                    let len = command.encode(command_buffer).map_err(Error::Host)?;
                    let packet = RawCommand {
                        data: &command_buffer[..len],
                    };
                    write_while_reading(transport.write(&packet), read.as_mut(), &mut early)
                        .await
                        .map_err(Error::Transport)?;
                }

                while let Some(tx) = host.poll_acl(acl_buffer) {
                    let packet = RawAcl {
                        handle: tx.handle,
                        pb: tx.pb,
                        data: tx.data,
                    };
                    write_while_reading(transport.write(&packet), read.as_mut(), &mut early)
                        .await
                        .map_err(Error::Transport)?;
                }

                while let Some(tx) = host.poll_sco(sco_buffer) {
                    let packet = RawSync {
                        handle: tx.header.handle,
                        packet_status: tx.header.packet_status.to_bits(),
                        data: tx.data,
                    };
                    write_while_reading(transport.write(&packet), read.as_mut(), &mut early)
                        .await
                        .map_err(Error::Transport)?;
                }

                if app.finished() {
                    info!("runner", "application finished");
                    // A packet that arrived during a write has left the transport.
                    // The host gets it now, so that a later call can go on.
                    if let Some(result) = early {
                        let packet = result.map_err(Error::Transport)?;
                        if let Err(error) = ingest_controller_packet(host, core_now(), packet) {
                            app.handle_core_error(error);
                        }
                    }
                    return Ok(());
                }

                // Host actions, `service` and the writes above can all queue an
                // application event without a new controller packet: a pairing
                // prompt, a timeout, or a channel that can send again. Deliver it
                // in another pass instead of waiting on the transport, which would
                // block forever when no deadline is pending. The controller and the
                // other tasks still get their turn, so a busy application cannot
                // starve them.
                now = core_now();
                if let Some(event) = host.poll_routed_event() {
                    app.handle_event(now, event);
                    run_again = true;
                }

                let app_deadline = app.next_deadline();
                let app_already_serviced = app_deadline.is_some_and(|deadline| {
                    Instant::reached(now, deadline)
                        && serviced_app_deadline == Some(deadline.as_micros())
                });
                let pending_app = if app_already_serviced {
                    None
                } else {
                    app_deadline
                };
                let deadline = bt_core::earliest([host.next_deadline(), pending_app]);

                // A timer that is due goes first. A transfer can queue an event in
                // every pass, and then no timer would ever run.
                if run_again && !deadline.is_some_and(|due| Instant::reached(now, due)) {
                    let packet = next_packet(read.as_mut(), &mut early);
                    if let Either::First(result) = select(packet, yield_now()).await {
                        break result;
                    }
                    continue;
                }

                // How long to wait for controller input. `None` waits indefinitely.
                let wait = match deadline {
                    Some(deadline) if Instant::reached(now, deadline) => {
                        debug!(
                            "runner",
                            "timer due",
                            dec("now_us", now.as_micros().min(u64::from(u32::MAX)) as u32)
                        );
                        host.handle_timeout(now);
                        app.handle_timeout(now);
                        // Remember which application deadline this pass serviced so
                        // an unchanged due one is not handled again. One that is
                        // still ahead was not serviced.
                        serviced_app_deadline = app_deadline
                            .filter(|&deadline| Instant::reached(now, deadline))
                            .map(Instant::as_micros);
                        let now = core_now();
                        match wait_after_timeout(now, host.next_deadline(), app.next_deadline()) {
                            NextWait::Pass => {
                                let packet = next_packet(read.as_mut(), &mut early);
                                if let Either::First(result) = select(packet, yield_now()).await {
                                    break result;
                                }
                                continue;
                            }
                            NextWait::BoundedPoll => {
                                warn!(
                                    "runner",
                                    "deadline not cleared",
                                    text("polling input at the bounded rate")
                                );
                                Some(SELF_DEADLINE_WAIT_MICROS)
                            }
                        }
                    }
                    Some(deadline) => Some(deadline.as_micros().wrapping_sub(now.as_micros())),
                    None => None,
                };

                let packet = next_packet(read.as_mut(), &mut early);
                match wait {
                    Some(wait) => match select(packet, Timer::after_micros(wait)).await {
                        Either::First(result) => break result,
                        Either::Second(()) => {
                            let now = core_now();
                            host.handle_timeout(now);
                            app.handle_timeout(now);
                        }
                    },
                    None => break packet.await,
                }
            };

            let packet = result.map_err(Error::Transport)?;
            let now = core_now();
            if let Err(error) = ingest_controller_packet(host, now, packet) {
                app.handle_core_error(error);
            }
        }
    }
}

/// Writes one packet and keeps `read` going meanwhile, so that a transport that
/// locks something for the time of a transfer cannot stop on its own read. A
/// packet that arrives goes to `early`.
async fn write_while_reading<W: Future, R: Future>(
    write: W,
    mut read: Pin<&mut R>,
    early: &mut Option<R::Output>,
) -> W::Output {
    let mut write = pin!(write);
    poll_fn(|cx| {
        if early.is_none()
            && let Poll::Ready(result) = read.as_mut().poll(cx)
        {
            *early = Some(result);
        }
        write.as_mut().poll(cx)
    })
    .await
}

/// Returns the packet that arrived during a write, or waits for `read`.
async fn next_packet<R: Future>(read: Pin<&mut R>, early: &mut Option<R::Output>) -> R::Output {
    match early.take() {
        Some(result) => result,
        None => read.await,
    }
}

/// Upper bound for waiting on controller input while an application keeps
/// returning an already-expired deadline.
const SELF_DEADLINE_WAIT_MICROS: u64 = 1_000;

/// What to wait for after handling a due deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NextWait {
    /// Run another pass before waiting: `service` is where the work of the
    /// deadline is done, also when `handle_timeout` already cleared it.
    Pass,
    /// A host deadline survived its timeout: poll for input at a bounded rate.
    BoundedPoll,
}

/// Decides how the runner waits once [`Host::handle_timeout`] and
/// [`Application::handle_timeout`] have been given the deadline at `now`.
///
/// An application deadline that is still due must not stop the runner: facades
/// advance some deadlines from `service` rather than `handle_timeout`, and
/// `service` has not run since. The A2DP media pacing deadline is the example: it
/// moves when a packet is sent, and `poll_media` reads the instant the last
/// timeout was handled at, so it is only due in a pass that follows
/// `handle_timeout`. Waiting for input there would stop both the media and the
/// PCM drain, with nothing left to wake them.
///
/// A deadline that survives the extra pass is caught by the caller's
/// `serviced_app_deadline`. The transport and the other tasks get a turn before
/// the pass, so an application whose deadline is due every time cannot block them.
fn wait_after_timeout(
    now: Instant,
    next_stack: Option<Instant>,
    next_app: Option<Instant>,
) -> NextWait {
    match bt_core::earliest([next_stack, next_app]) {
        // The timer moved forward or was cleared: run another pass immediately.
        Some(next) if !Instant::reached(now, next) => NextWait::Pass,
        None => NextWait::Pass,
        // Only an application deadline is due: let `service` clear it.
        Some(_) if next_stack.is_none_or(|deadline| !Instant::reached(now, deadline)) => {
            NextWait::Pass
        }
        // A host deadline is still due. Waiting on it again would starve the
        // transport, so poll for input at a bounded rate instead of spinning.
        Some(_) => NextWait::BoundedPoll,
    }
}

fn core_now() -> Instant {
    Instant::from_micros(EmbassyInstant::now().as_micros())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_core::Duration;

    const NOW: Instant = Instant::from_micros(1_000);

    fn after(micros: u64) -> Option<Instant> {
        Some(NOW.wrapping_add(Duration::from_micros(micros)))
    }

    fn before(micros: u64) -> Option<Instant> {
        Some(NOW.wrapping_sub(Duration::from_micros(micros)))
    }

    #[test]
    fn a_pending_deadline_runs_another_pass() {
        assert_eq!(
            wait_after_timeout(NOW, after(10), after(20)),
            NextWait::Pass
        );
        assert_eq!(wait_after_timeout(NOW, None, after(10)), NextWait::Pass);
        assert_eq!(wait_after_timeout(NOW, after(10), None), NextWait::Pass);
    }

    #[test]
    fn a_cleared_deadline_runs_another_pass() {
        assert_eq!(wait_after_timeout(NOW, None, None), NextWait::Pass);
    }

    /// The media pacing deadline is advanced by `service` when a packet is sent,
    /// so a due one has to run the pass that clears it instead of parking the
    /// runner on a transport read that nothing would ever satisfy.
    #[test]
    fn a_due_application_deadline_runs_another_pass() {
        assert_eq!(wait_after_timeout(NOW, None, before(10)), NextWait::Pass);
        assert_eq!(wait_after_timeout(NOW, None, Some(NOW)), NextWait::Pass);
        // A due application deadline is still due even if the host has a
        // later timer of its own.
        assert_eq!(
            wait_after_timeout(NOW, after(10), before(10)),
            NextWait::Pass
        );
    }

    /// A host deadline that its own timeout did not clear is a bug in the
    /// host: waiting on it again would spin without reading the transport.
    #[test]
    fn a_stuck_stack_deadline_is_polled() {
        assert_eq!(
            wait_after_timeout(NOW, before(10), None),
            NextWait::BoundedPoll
        );
        assert_eq!(
            wait_after_timeout(NOW, Some(NOW), before(10)),
            NextWait::BoundedPoll
        );
    }
}
