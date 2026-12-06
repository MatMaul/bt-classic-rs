//! The async runner and the traits that connect it to the core and profiles.
//!
//! The runner owns a sans-IO stack, a `bt-hci` transport, and an
//! [`Application`]. Its loop selects between controller input, core/profile
//! timers, and outbound transport writes. Profiles are driven through
//! [`Application::handle_event`], [`Application::handle_timeout`], and
//! [`Application::service`], so profiles stay unchanged.

use bt_classic_core::{debug, info, warn};

use bt_classic_core::{
    AclTx, BdAddr, Command, ConnHandle, Error as CoreError, Event, Instant, OwnerId, PbFlag,
    PendingActions, RoutedEvent, ScoTx, Stack, Status,
};
use bt_hci::ControllerToHostPacket;
use bt_hci::transport::Transport;
use embassy_futures::select::{Either, select};
use embassy_time::{Instant as EmbassyInstant, Timer};

use crate::adapter::{RawAcl, RawCommand, RawSync, ingest_controller_packet};

/// The stack operations the runners need.
///
/// This trait mirrors the subset of [`bt_classic_core::Stack`] used at the HCI
/// boundary. It is implemented for every `Stack` instantiation and can also be
/// implemented by a test double.
pub trait StackAccess {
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
        handle: ConnHandle,
        packet_status: u8,
        data: &[u8],
    ) -> Result<(), CoreError>;

    /// Expires due timers.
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
    fn disconnect(&mut self, handle: ConnHandle, reason: Status) -> Result<(), CoreError>;

    /// Accepts a pairing request reported as [`Event::PairingRequest`].
    fn accept_pairing(&mut self, addr: BdAddr) -> Result<(), CoreError>;

    /// Rejects a pairing request or an outstanding security prompt.
    fn reject_pairing(&mut self, addr: BdAddr, reason: Status) -> Result<(), CoreError>;
}

impl<
    const MAX_CONNECTIONS: usize,
    const MAX_L2CAP_CHANNELS: usize,
    const ACL_MTU: usize,
    const L2CAP_MTU: usize,
    const MAX_EVENTS: usize,
    const SCO_MTU: usize,
    const MAX_DEVICES: usize,
> StackAccess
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
    const MAX_CONTROLLER_PACKET: usize = Stack::<
        MAX_CONNECTIONS,
        MAX_L2CAP_CHANNELS,
        ACL_MTU,
        L2CAP_MTU,
        MAX_EVENTS,
        SCO_MTU,
        MAX_DEVICES,
    >::MAX_CONTROLLER_PACKET;
    const MAX_COMMAND_LEN: usize = Stack::<
        MAX_CONNECTIONS,
        MAX_L2CAP_CHANNELS,
        ACL_MTU,
        L2CAP_MTU,
        MAX_EVENTS,
        SCO_MTU,
        MAX_DEVICES,
    >::MAX_COMMAND_LEN;
    const MAX_ACL_FRAGMENT: usize = Stack::<
        MAX_CONNECTIONS,
        MAX_L2CAP_CHANNELS,
        ACL_MTU,
        L2CAP_MTU,
        MAX_EVENTS,
        SCO_MTU,
        MAX_DEVICES,
    >::MAX_ACL_FRAGMENT;
    const MAX_SCO_PACKET: usize = Stack::<
        MAX_CONNECTIONS,
        MAX_L2CAP_CHANNELS,
        ACL_MTU,
        L2CAP_MTU,
        MAX_EVENTS,
        SCO_MTU,
        MAX_DEVICES,
    >::MAX_SCO_PACKET;

    fn init(&mut self, now: Instant) {
        Stack::init(self, now);
    }

    fn handle_hci_event(&mut self, now: Instant, code: u8, params: &[u8]) -> Result<(), CoreError> {
        Stack::handle_hci_event(self, now, code, params)
    }

    fn handle_acl_data(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        pb: PbFlag,
        data: &[u8],
    ) -> Result<(), CoreError> {
        Stack::handle_acl_data(self, now, handle, pb, data)
    }

    fn handle_sco_data(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        packet_status: u8,
        data: &[u8],
    ) -> Result<(), CoreError> {
        Stack::handle_sco_data(self, now, handle, packet_status, data)
    }

    fn handle_timeout(&mut self, now: Instant) {
        Stack::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        Stack::next_deadline(self)
    }

    fn poll_command(&mut self) -> Option<Command> {
        Stack::poll_command(self)
    }

    fn poll_acl<'a>(&'a mut self, out: &'a mut [u8]) -> Option<AclTx<'a>> {
        Stack::poll_acl(self, out)
    }

    fn poll_sco<'a>(&'a mut self, out: &'a mut [u8]) -> Option<ScoTx<'a>> {
        Stack::poll_sco(self, out)
    }

    fn poll_event(&mut self) -> Option<Event<'_>> {
        Stack::poll_event(self)
    }

    fn poll_routed_event(&mut self) -> Option<RoutedEvent<'_>> {
        Stack::poll_routed_event(self)
    }

    fn disconnect(&mut self, handle: ConnHandle, reason: Status) -> Result<(), CoreError> {
        Stack::disconnect(self, handle, reason)
    }

    fn accept_pairing(&mut self, addr: BdAddr) -> Result<(), CoreError> {
        Stack::accept_pairing(self, addr)
    }

    fn reject_pairing(&mut self, addr: BdAddr, reason: Status) -> Result<(), CoreError> {
        Stack::reject_pairing(self, addr, reason)
    }
}

/// Application hooks used by the async and blocking runners.
///
/// An application normally owns one or more profile facades, forwards core
/// events to them, and applies their actions from [`Self::service`].
pub trait Application {
    /// The stack type this application drives.
    type Stack: StackAccess;

    /// Handles one routed core event.
    ///
    /// The event borrows the stack, so queue any profile action and apply it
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

    /// Returns the next stack-level action to apply.
    ///
    /// [`Self::handle_event`] cannot call the stack because the event borrows
    /// it, so an application that must react to an event (for example by
    /// refusing a pairing request) queues the action here. The runner applies
    /// every queued action after [`Self::service`].
    fn poll_stack_action(&mut self) -> Option<StackAction> {
        None
    }

    /// Applies queued profile actions to the stack.
    fn service(&mut self, now: Instant, stack: &mut Self::Stack) -> Result<(), CoreError> {
        let _ = (now, stack);
        Ok(())
    }

    /// Reports a malformed or unexpected controller packet.
    ///
    /// The default implementation ignores it; the runner keeps running either
    /// way because rejecting one packet does not corrupt the stack.
    fn handle_core_error(&mut self, error: CoreError) {
        let _ = error;
    }

    /// Returns whether the application has finished.
    fn finished(&self) -> bool {
        false
    }
}

/// A stack-level request an [`Application`] cannot make from `handle_event`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackAction {
    /// Disconnect an ACL link.
    Disconnect {
        /// Connection handle.
        handle: ConnHandle,
        /// Disconnect reason.
        reason: Status,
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
        reason: Status,
    },
}

/// Applies one [`StackAction`].
pub(crate) fn apply_stack_action<S: StackAccess>(
    stack: &mut S,
    action: StackAction,
) -> Result<(), CoreError> {
    match action {
        StackAction::Disconnect { handle, reason } => stack.disconnect(handle, reason),
        StackAction::AcceptPairing { addr } => stack.accept_pairing(addr),
        StackAction::RejectPairing { addr, reason } => stack.reject_pairing(addr, reason),
    }
}

/// Re-exported so a facade driven by [`Actions`] can implement it without an
/// extra import.
pub use bt_classic_core::ActionSource;

/// Applies profile actions and retries deferred ones.
///
/// This removes the repeated `poll_action` loop and `PendingActions::retry`
/// call from every profile wrapper:
///
/// ```
/// use bt_classic_core::{ActionSource, DefaultStack, Instant};
/// use bt_classic_embassy::Actions;
///
/// fn service<F: ActionSource>(
///     actions: &mut Actions,
///     facade: &mut F,
///     stack: &mut DefaultStack,
///     now: Instant,
/// ) {
///     let _ = actions.drive(facade, now, stack);
/// }
/// ```
#[derive(Debug, Default)]
pub struct Actions {
    pending: PendingActions,
}

impl Actions {
    /// Creates an empty action driver.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending: PendingActions::new(),
        }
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
        stack: &mut S,
    ) -> Result<(), CoreError>
    where
        F: ActionSource,
        S: bt_classic_core::StackOps,
    {
        self.drive_for(facade, OwnerId::UNOWNED, now, stack)
    }

    /// Applies the facade's queued actions on behalf of `owner`, then retries
    /// deferred operations.
    pub fn drive_for<F, S>(
        &mut self,
        facade: &mut F,
        owner: OwnerId,
        now: Instant,
        stack: &mut S,
    ) -> Result<(), CoreError>
    where
        F: ActionSource,
        S: bt_classic_core::StackOps,
    {
        bt_classic_core::drive_for(facade, owner, stack, now, &mut self.pending)
    }

    /// Drives an OBEX facade that yields [`bt_classic_obex::ObexAction`].
    ///
    /// L2CAP and SDP actions are applied to `stack`; RFCOMM actions are applied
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
        stack: &mut S,
    ) -> Result<(), bt_classic_obex::Error>
    where
        F: bt_classic_obex::ObexActionSource,
        S: bt_classic_core::StackOps,
    {
        self.drive_obex_for(facade, OwnerId::UNOWNED, rfcomm, now, stack)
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
        stack: &mut S,
    ) -> Result<(), bt_classic_obex::Error>
    where
        F: bt_classic_obex::ObexActionSource,
        S: bt_classic_core::StackOps,
    {
        while let Some(action) = facade.poll_obex_action() {
            match action {
                bt_classic_obex::ObexAction::L2cap(action) => {
                    action
                        .apply_for(owner, stack, now, &mut self.pending)
                        .map_err(bt_classic_obex::Error::Core)?;
                }
                bt_classic_obex::ObexAction::Rfcomm(bt_classic_obex::RfcommObexAction::Send {
                    dlci,
                    data,
                }) => {
                    let result = rfcomm.send(dlci, data);
                    let blocked = result == Err(bt_classic_rfcomm::Error::WouldBlock);
                    facade.obex_send_complete(result);
                    if blocked {
                        break;
                    }
                }
                bt_classic_obex::ObexAction::Rfcomm(action) => {
                    action
                        .apply(rfcomm, now)
                        .map_err(bt_classic_obex::Error::Rfcomm)?;
                }
            }
        }
        self.pending
            .retry(stack, now)
            .map_err(bt_classic_obex::Error::Core)
    }

    /// Returns the retry queue for advanced use.
    #[must_use]
    pub fn pending(&mut self) -> &mut PendingActions {
        &mut self.pending
    }
}

/// Converts an `embassy-time` duration to the core's microsecond duration.
#[must_use]
pub const fn core_duration(duration: embassy_time::Duration) -> bt_classic_core::Duration {
    bt_classic_core::Duration::from_micros(duration.as_micros())
}

/// Converts a core duration to an `embassy-time` duration.
#[must_use]
pub const fn embassy_duration(duration: bt_classic_core::Duration) -> embassy_time::Duration {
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
    #[display("stack error: {_0}")]
    Stack(CoreError),
}

impl<E: core::error::Error + 'static> core::error::Error for Error<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Stack(error) => Some(error),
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
}

/// Fixed runner buffers.
///
/// `RX` must hold one complete inbound ACL fragment (four header octets plus
/// the controller ACL MTU) and `SCO` must be at least the stack's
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

/// The buffers sized for [`bt_classic_core::DefaultStack`].
///
/// The sizes come from the stack's associated constants, so they track a
/// changed `DefaultStack` instead of drifting from it.
pub type DefaultBuffers = Buffers<
    { bt_classic_core::DefaultStack::MAX_CONTROLLER_PACKET },
    { bt_classic_core::DefaultStack::MAX_COMMAND_LEN },
    { bt_classic_core::DefaultStack::MAX_ACL_FRAGMENT },
    { bt_classic_core::DefaultStack::MAX_SCO_PACKET },
>;

/// Names the [`Buffers`] type sized for a concrete [`StackAccess`] type.
///
/// [`Buffers`] takes its sizes as const generics, which cannot be derived from a
/// type parameter on stable Rust. Use this macro with the concrete stack type to
/// avoid sizing a custom stack's buffers from [`DefaultStack`](bt_classic_core::DefaultStack):
///
/// ```
/// type Stack = bt_classic_core::DefaultStack;
/// type StackBuffers = bt_classic_embassy::buffers_for!(Stack);
/// ```
#[macro_export]
macro_rules! buffers_for {
    ($stack:ty $(,)?) => {
        $crate::Buffers<
            { <$stack as $crate::StackAccess>::MAX_CONTROLLER_PACKET },
            { <$stack as $crate::StackAccess>::MAX_COMMAND_LEN },
            { <$stack as $crate::StackAccess>::MAX_ACL_FRAGMENT },
            { <$stack as $crate::StackAccess>::MAX_SCO_PACKET },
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
}

/// An async `bt-hci` transport runner.
///
/// The runner initializes the stack on the first call to [`Self::run`], then
/// selects between controller input, the earliest core/profile deadline, and
/// outbound writes. It never polls a new outbound packet before the previous
/// one has been written.
pub struct Runner<S, T, A, B = DefaultBuffers> {
    stack: S,
    transport: T,
    app: A,
    buffers: B,
    initialized: bool,
}

impl<S, T, A> Runner<S, T, A, DefaultBuffers> {
    /// Creates a runner with the default buffers.
    #[must_use]
    pub const fn new(stack: S, transport: T, app: A) -> Self {
        Self {
            stack,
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
    pub const fn with_buffers(stack: S, transport: T, app: A, buffers: B) -> Self {
        Self {
            stack,
            transport,
            app,
            buffers,
            initialized: false,
        }
    }

    /// Returns the stack.
    #[must_use]
    pub const fn stack(&self) -> &S {
        &self.stack
    }

    /// Returns the stack mutably.
    #[must_use]
    pub fn stack_mut(&mut self) -> &mut S {
        &mut self.stack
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
        (self.stack, self.transport, self.app, self.buffers)
    }
}

impl<S, T, A, B> Runner<S, T, A, B>
where
    S: StackAccess,
    T: Transport,
    A: Application<Stack = S>,
    B: BufferSet,
{
    /// Runs until the transport fails, the stack rejects an action, or
    /// [`Application::finished`] returns `true`.
    pub async fn run(&mut self) -> Result<(), Error<T::Error>> {
        let Self {
            stack,
            transport,
            app,
            buffers,
            initialized,
        } = self;

        // `Runner::new` sizes its buffers from `DefaultStack`, which may not
        // match a custom stack. Catch a too-small buffer before the transport
        // writes past it; `buffers_for!(Stack)` avoids the mismatch entirely.
        debug_assert!(
            buffers.rx().len() >= S::MAX_CONTROLLER_PACKET,
            "runner rx buffer is smaller than the stack's controller packet"
        );
        debug_assert!(
            buffers.command().len() >= S::MAX_COMMAND_LEN,
            "runner command buffer is smaller than the stack's command packet"
        );
        debug_assert!(
            buffers.acl().len() >= S::MAX_ACL_FRAGMENT,
            "runner acl buffer is smaller than the stack's ACL fragment"
        );
        debug_assert!(
            buffers.sco().len() >= S::MAX_SCO_PACKET,
            "runner sco buffer is smaller than the stack's SCO packet"
        );

        let mut now = core_now();
        if !*initialized {
            info!("runner", "initializing stack");
            stack.init(now);
            *initialized = true;
        }

        // The last application deadline the runner serviced, in microseconds.
        // A due deadline that has not changed since is ignored so a facade that
        // never clears it cannot busy-poll or starve controller input.
        let mut serviced_app_deadline: Option<u64> = None;

        loop {
            now = core_now();
            while let Some(event) = stack.poll_routed_event() {
                app.handle_event(now, event);
            }
            app.service(now, stack).map_err(Error::Stack)?;
            let mut applied_action = false;
            while let Some(action) = app.poll_stack_action() {
                apply_stack_action(stack, action).map_err(Error::Stack)?;
                applied_action = true;
            }

            while let Some(command) = stack.poll_command() {
                let len = command.encode(buffers.command()).map_err(Error::Stack)?;
                let packet = RawCommand {
                    data: &buffers.command()[..len],
                };
                transport.write(&packet).await.map_err(Error::Transport)?;
            }

            while let Some(tx) = stack.poll_acl(buffers.acl()) {
                let packet = RawAcl {
                    handle: tx.handle,
                    pb: tx.pb,
                    data: tx.data,
                };
                transport.write(&packet).await.map_err(Error::Transport)?;
            }

            while let Some(tx) = stack.poll_sco(buffers.sco()) {
                let packet = RawSync {
                    handle: tx.handle,
                    packet_status: 0,
                    data: tx.data,
                };
                transport.write(&packet).await.map_err(Error::Transport)?;
            }

            if app.finished() {
                info!("runner", "application finished");
                return Ok(());
            }

            // A stack action can queue an application event without producing
            // an HCI command. Re-run the loop so the event is delivered before
            // waiting on the transport, which would otherwise block forever
            // when no deadline is pending.
            if applied_action {
                continue;
            }

            now = core_now();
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
            let deadline = bt_classic_core::earliest([stack.next_deadline(), pending_app]);

            // How long to wait for controller input. `None` waits indefinitely.
            let wait = match deadline {
                Some(deadline) if Instant::reached(now, deadline) => {
                    debug!(
                        "runner",
                        "timer due",
                        dec("now_us", now.as_micros().min(u64::from(u32::MAX)) as u32)
                    );
                    stack.handle_timeout(now);
                    app.handle_timeout(now);
                    // Remember which application deadline this pass serviced so
                    // an unchanged due one is not handled again.
                    serviced_app_deadline = app_deadline.map(Instant::as_micros);
                    let now = core_now();
                    match wait_after_timeout(now, stack.next_deadline(), app.next_deadline()) {
                        NextWait::Pass => continue,
                        NextWait::Indefinite => None,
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

            match wait {
                Some(wait) => {
                    let read = transport.read::<ControllerToHostPacket>(buffers.rx());
                    match select(read, Timer::after_micros(wait)).await {
                        Either::First(result) => {
                            let packet = result.map_err(Error::Transport)?;
                            let now = core_now();
                            if let Err(error) = ingest_controller_packet(stack, now, packet) {
                                app.handle_core_error(error);
                            }
                        }
                        Either::Second(()) => {
                            let now = core_now();
                            stack.handle_timeout(now);
                            app.handle_timeout(now);
                        }
                    }
                }
                None => {
                    let packet = transport
                        .read::<ControllerToHostPacket>(buffers.rx())
                        .await
                        .map_err(Error::Transport)?;
                    let now = core_now();
                    if let Err(error) = ingest_controller_packet(stack, now, packet) {
                        app.handle_core_error(error);
                    }
                }
            }
        }
    }
}

/// Upper bound for waiting on controller input while an application keeps
/// returning an already-expired deadline.
const SELF_DEADLINE_WAIT_MICROS: u64 = 1_000;

/// What to wait for after handling a due deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NextWait {
    /// Run another pass before waiting: a deadline is pending, and `service` is
    /// where its work is done.
    Pass,
    /// Nothing is pending: wait for controller input.
    Indefinite,
    /// A stack deadline survived its timeout: poll for input at a bounded rate.
    BoundedPoll,
}

/// Decides how the runner waits once [`Stack::handle_timeout`] and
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
/// `serviced_app_deadline`, so this cannot spin the loop.
fn wait_after_timeout(
    now: Instant,
    next_stack: Option<Instant>,
    next_app: Option<Instant>,
) -> NextWait {
    match bt_classic_core::earliest([next_stack, next_app]) {
        // The timer moved forward: run another pass immediately.
        Some(next) if !Instant::reached(now, next) => NextWait::Pass,
        // Nothing is pending: wait for controller input.
        None => NextWait::Indefinite,
        // Only an application deadline is due: let `service` clear it.
        Some(_) if next_stack.is_none_or(|deadline| !Instant::reached(now, deadline)) => {
            NextWait::Pass
        }
        // A stack deadline is still due. Waiting on it again would starve the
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
    use bt_classic_core::Duration;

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
    fn nothing_pending_waits_for_controller_input() {
        assert_eq!(wait_after_timeout(NOW, None, None), NextWait::Indefinite);
    }

    /// The media pacing deadline is advanced by `service` when a packet is sent,
    /// so a due one has to run the pass that clears it instead of parking the
    /// runner on a transport read that nothing would ever satisfy.
    #[test]
    fn a_due_application_deadline_runs_another_pass() {
        assert_eq!(wait_after_timeout(NOW, None, before(10)), NextWait::Pass);
        assert_eq!(wait_after_timeout(NOW, None, Some(NOW)), NextWait::Pass);
        // A due application deadline is still due even if the stack has a
        // later timer of its own.
        assert_eq!(
            wait_after_timeout(NOW, after(10), before(10)),
            NextWait::Pass
        );
    }

    /// A stack deadline that its own timeout did not clear is a bug in the
    /// stack: waiting on it again would spin without reading the transport.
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
