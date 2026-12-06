//! Role (controller/target) commands.

use super::*;

impl<
    const CONTROL_MESSAGE: usize,
    const BROWSING_MESSAGE: usize,
    const PACKET: usize,
    const METADATA: usize,
    const EVENTS: usize,
    const BROWSING_PACKET: usize,
> Engine<CONTROL_MESSAGE, BROWSING_MESSAGE, PACKET, METADATA, EVENTS, BROWSING_PACKET>
{
    pub(crate) fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Controller {
            return Err(Error::UnexpectedState);
        }
        if !matches!(
            self.state,
            AvrcpState::Idle | AvrcpState::WaitingForLink | AvrcpState::WaitingForSecurity
        ) {
            return Err(Error::UnexpectedState);
        }
        self.addr = Some(addr);
        self.connect_requested = true;
        match self.handle {
            Some(handle) => {
                if !self.security_satisfied() {
                    self.require_security();
                    return Ok(());
                }
                self.connect_requested = false;
                self.begin_discovery(handle)
            }
            None => {
                self.state = AvrcpState::WaitingForLink;
                Ok(())
            }
        }
    }

    pub(crate) fn connect_direct(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Controller || self.control.is_open() {
            return Err(Error::UnexpectedState);
        }
        self.handle = Some(handle);
        self.begin_control(handle, CONTROL_PSM, None)
    }

    pub(crate) fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Target {
            return Err(Error::UnexpectedState);
        }
        if !matches!(
            self.state,
            AvrcpState::Idle
                | AvrcpState::WaitingForLink
                | AvrcpState::WaitingForSecurity
                | AvrcpState::Listening
        ) {
            return Err(Error::UnexpectedState);
        }
        self.listening = true;
        if self.handle.is_some() {
            if !self.security_satisfied() {
                self.require_security();
                return Ok(());
            }
            self.link_ready()?;
        } else {
            self.state = AvrcpState::WaitingForLink;
        }
        Ok(())
    }

    pub(crate) fn connect_browsing(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Controller || !self.control.is_open() {
            return Err(Error::UnexpectedState);
        }
        if self.browsing.is_open() {
            return Ok(());
        }
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        self.begin_browsing(handle, BROWSING_PSM)
    }

    pub(crate) fn disconnect_browsing(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        let Some(cid) = self.browsing.cid else {
            return Err(Error::NotFound);
        };
        info!(
            "avrcp",
            "browsing channel down",
            u16("cid", cid.raw()),
            text("requested locally")
        );
        self.browsing.close();
        self.push_action(ControlAction::Disconnect { cid })?;
        if let Some(handle) = self.handle {
            self.emit(QueuedEvent::BrowsingDisconnected { handle });
        }
        if self.state == AvrcpState::Browsing {
            self.state = AvrcpState::Connected;
        }
        Ok(())
    }

    pub(crate) fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
        }
        if let Some(cid) = self.browsing.cid {
            self.browsing.close();
            let _ = self.push_action(ControlAction::Disconnect { cid });
        }
        if let Some(cid) = self.control.cid {
            self.control.close();
            let _ = self.push_action(ControlAction::Disconnect { cid });
        }
        self.clear_transactions();
        if self.session_active {
            self.session_active = false;
            self.state = AvrcpState::Idle;
            if let Some(handle) = self.handle {
                self.emit(QueuedEvent::Disconnected {
                    handle,
                    reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                });
            }
        } else {
            self.state = AvrcpState::Idle;
        }
        Ok(())
    }
}
