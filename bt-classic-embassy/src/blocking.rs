//! A non-async runner for blocking or polled HCI transports.
//!
//! This mirrors [`crate::Runner`] but never awaits. Each [`BlockingRunner::step`]
//! call attempts one non-blocking read, services events and timers, and
//! flushes outbound packets. A transport that reports
//! [`bt_hci_transport::blocking::TryError::Busy`] keeps the pending packet in
//! the runner so it is retried on the next call; the host is never polled for
//! a second packet while one is still undelivered.

use bt_core::{debug, info};

use bt_classic_core::Command;
use bt_core::{ConnHandle, Instant, PbFlag};
use bt_hci::ControllerToHostPacket;
use bt_hci::transport::blocking::Transport as BlockingTransport;
use bt_hci_transport::blocking::TryError;

use crate::adapter::{RawAcl, RawCommand, RawSync, ingest_controller_packet};
use crate::runner::{Application, BufferSet, DefaultBuffers, Error, HostAccess, apply_host_action};

/// A deferred ACL fragment.
#[derive(Clone, Copy, Debug)]
struct PendingAcl {
    handle: ConnHandle,
    pb: PbFlag,
    len: usize,
}

/// A deferred synchronous packet.
#[derive(Clone, Copy, Debug)]
struct PendingSco {
    handle: ConnHandle,
    len: usize,
}

/// A blocking `bt-hci` transport runner.
pub struct BlockingRunner<S, T, A, B = DefaultBuffers> {
    host: S,
    transport: T,
    app: A,
    buffers: B,
    initialized: bool,
    pending_command: Option<Command>,
    pending_acl: Option<PendingAcl>,
    pending_sco: Option<PendingSco>,
}

impl<S, T, A> BlockingRunner<S, T, A, DefaultBuffers> {
    /// Creates a runner with the default buffers.
    #[must_use]
    pub const fn new(host: S, transport: T, app: A) -> Self {
        Self {
            host,
            transport,
            app,
            buffers: DefaultBuffers::new(),
            initialized: false,
            pending_command: None,
            pending_acl: None,
            pending_sco: None,
        }
    }
}

impl<S, T, A, B> BlockingRunner<S, T, A, B> {
    /// Creates a runner with custom buffers.
    #[must_use]
    pub const fn with_buffers(host: S, transport: T, app: A, buffers: B) -> Self {
        Self {
            host,
            transport,
            app,
            buffers,
            initialized: false,
            pending_command: None,
            pending_acl: None,
            pending_sco: None,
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

    /// Returns the transport.
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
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

    /// Returns whether the application has finished.
    #[must_use]
    pub fn is_finished(&self) -> bool
    where
        A: Application,
    {
        self.app.finished()
    }

    /// Consumes the runner and returns its parts.
    #[must_use]
    pub fn into_parts(self) -> (S, T, A, B) {
        (self.host, self.transport, self.app, self.buffers)
    }
}

impl<S, T, A, B> BlockingRunner<S, T, A, B>
where
    S: HostAccess,
    T: BlockingTransport,
    A: Application<Host = S>,
    B: BufferSet,
{
    /// Performs one non-blocking service pass.
    ///
    /// `now` is supplied by the caller and must be monotonic. Call this
    /// repeatedly from the application loop; it never blocks.
    ///
    /// Each call reads at most one controller packet and then expires the timers
    /// that are due at `now`. If a call comes only after the deadline of a command
    /// ([`HostConfig::command_timeout`], one second by default), an answer that is
    /// already waiting counts if it is the first waiting packet. Behind another
    /// packet it is too late: the command times out, and the host needs
    /// [`Host::retry_init`].
    ///
    /// [`HostConfig::command_timeout`]: bt_classic_core::HostConfig::command_timeout
    /// [`Host::retry_init`]: bt_classic_core::Host::retry_init
    pub fn step(&mut self, now: Instant) -> Result<(), Error<T::Error>> {
        let Self {
            host,
            transport,
            app,
            buffers,
            initialized,
            pending_command,
            pending_acl,
            pending_sco,
        } = self;

        if !*initialized {
            info!("runner", "initializing host");
            host.init(now);
            *initialized = true;
        }

        if let Some(command) = pending_command.as_ref() {
            let len = command.encode(buffers.command()).map_err(Error::Host)?;
            match transport.write(&RawCommand {
                data: &buffers.command()[..len],
            }) {
                Ok(()) => {
                    debug!("runner", "deferred write completed", text("command"));
                    *pending_command = None;
                }
                Err(TryError::Busy) => {
                    debug!("runner", "write busy", text("command retained"));
                }
                Err(TryError::Error(error)) => return Err(Error::Transport(error)),
            }
        }

        if let Some(pending) = *pending_acl {
            match transport.write(&RawAcl {
                handle: pending.handle,
                pb: pending.pb,
                data: &buffers.acl()[..pending.len],
            }) {
                Ok(()) => {
                    debug!("runner", "deferred write completed", text("acl"));
                    *pending_acl = None;
                }
                Err(TryError::Busy) => {
                    debug!("runner", "write busy", text("acl retained"));
                }
                Err(TryError::Error(error)) => return Err(Error::Transport(error)),
            }
        }

        if let Some(pending) = *pending_sco {
            match transport.write(&RawSync {
                handle: pending.handle,
                packet_status: 0,
                data: &buffers.sco()[..pending.len],
            }) {
                Ok(()) => {
                    debug!("runner", "deferred write completed", text("sco"));
                    *pending_sco = None;
                }
                Err(TryError::Busy) => {
                    debug!("runner", "write busy", text("sco retained"));
                }
                Err(TryError::Error(error)) => return Err(Error::Transport(error)),
            }
        }

        match transport.read::<ControllerToHostPacket>(buffers.rx()) {
            Ok(packet) => {
                if let Err(error) = ingest_controller_packet(host, now, packet) {
                    app.handle_core_error(error);
                }
            }
            Err(TryError::Busy) => {}
            Err(TryError::Error(error)) => return Err(Error::Transport(error)),
        }

        let deadline = bt_core::earliest([host.next_deadline(), app.next_deadline()]);
        // Called even when no timer is due, because it also sets the host's
        // clock. Commands, and requests without a `now` parameter that the service
        // pass below makes, take their deadlines from that clock. Nothing else
        // moves it while the controller is silent.
        //
        // It comes after the read, so an answer that is already waiting is not
        // taken for a timeout if it is the first waiting packet. This step reads
        // no other one, so behind another packet the answer is too late.
        host.handle_timeout(now);

        // Before the timers of the application, which may wait for the packet that
        // was just read.
        while let Some(event) = host.poll_routed_event() {
            app.handle_event(now, event);
        }
        if deadline.is_some_and(|deadline| Instant::reached(now, deadline)) {
            debug!("runner", "timer due");
            app.handle_timeout(now);
        }
        app.service(now, host).map_err(Error::Host)?;
        while let Some(action) = app.poll_host_action() {
            apply_host_action(host, action).map_err(Error::Host)?;
        }

        if pending_command.is_none() {
            while let Some(command) = host.poll_command() {
                let len = command.encode(buffers.command()).map_err(Error::Host)?;
                match transport.write(&RawCommand {
                    data: &buffers.command()[..len],
                }) {
                    Ok(()) => {}
                    Err(TryError::Busy) => {
                        debug!("runner", "write busy", text("command retained"));
                        *pending_command = Some(command);
                        break;
                    }
                    Err(TryError::Error(error)) => return Err(Error::Transport(error)),
                }
            }
        }

        if pending_acl.is_none() {
            while let Some(tx) = host.poll_acl(buffers.acl()) {
                let pending = PendingAcl {
                    handle: tx.handle,
                    pb: tx.pb,
                    len: tx.data.len(),
                };
                match transport.write(&RawAcl {
                    handle: tx.handle,
                    pb: tx.pb,
                    data: tx.data,
                }) {
                    Ok(()) => {}
                    Err(TryError::Busy) => {
                        debug!("runner", "write busy", text("acl retained"));
                        *pending_acl = Some(pending);
                        break;
                    }
                    Err(TryError::Error(error)) => return Err(Error::Transport(error)),
                }
            }
        }

        if pending_sco.is_none() {
            while let Some(tx) = host.poll_sco(buffers.sco()) {
                let pending = PendingSco {
                    handle: tx.header.handle,
                    len: tx.data.len(),
                };
                match transport.write(&RawSync {
                    handle: tx.header.handle,
                    packet_status: tx.header.packet_status.to_bits(),
                    data: tx.data,
                }) {
                    Ok(()) => {}
                    Err(TryError::Busy) => {
                        debug!("runner", "write busy", text("sco retained"));
                        *pending_sco = Some(pending);
                        break;
                    }
                    Err(TryError::Error(error)) => return Err(Error::Transport(error)),
                }
            }
        }

        Ok(())
    }
}
