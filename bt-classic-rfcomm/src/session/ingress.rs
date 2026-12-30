//! Inbound frame handling: SABM/UA/DM/DISC, MCC, and data.

use super::*;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    pub(super) fn on_sabm(&mut self, frame: Frame<'_>) -> Result<(), Error> {
        if frame.dlci == frame::CONTROL_DLCI {
            match self.mux_state {
                MuxState::Closed | MuxState::WaitL2cap => {
                    warn!(
                        "rfcomm",
                        "multiplexer sabm rejected",
                        text("multiplexer not started")
                    );
                    self.send_control(0, FrameType::Dm, true, self.response_bit())?;
                }
                MuxState::WaitSabm | MuxState::WaitUa | MuxState::Open => {
                    self.send_control(0, FrameType::Ua, true, self.response_bit())?;
                    if !matches!(self.mux_state, MuxState::Open) {
                        self.on_mux_open()?;
                    }
                }
                MuxState::Closing => {
                    warn!(
                        "rfcomm",
                        "multiplexer sabm rejected",
                        text("multiplexer closing")
                    );
                    self.send_control(0, FrameType::Dm, true, self.response_bit())?;
                }
            }
            return Ok(());
        }

        let Some(server_channel) = ServerChannel::new(frame::server_channel(frame.dlci)) else {
            warn!(
                "rfcomm",
                "dlc rejected",
                u8("dlci", frame.dlci),
                text("invalid server channel")
            );
            self.send_control(frame.dlci, FrameType::Dm, true, self.response_bit())?;
            return Ok(());
        };
        let Some(index) = self.dlc_index(frame.dlci) else {
            if !self.is_listening(server_channel) {
                warn!(
                    "rfcomm",
                    "dlc rejected",
                    u8("dlci", frame.dlci),
                    u8("server_channel", server_channel.get()),
                    text("server channel not listened on")
                );
                self.send_control(frame.dlci, FrameType::Dm, true, self.response_bit())?;
                return Ok(());
            }
            if self.dlcs_taken() {
                warn!(
                    "rfcomm",
                    "dlc rejected",
                    u8("dlci", frame.dlci),
                    text("no free dlc slot")
                );
                self.send_control(frame.dlci, FrameType::Dm, true, self.response_bit())?;
                return Ok(());
            }
            let mut dlc = Dlc::new(frame.dlci, self.config);
            dlc.sabm_received = true;
            dlc.accepted = self.config.auto_accept;
            self.dlcs.push(dlc).map_err(|_| Error::NoResources)?;
            let index = self.dlcs.len() - 1;
            if self.config.auto_accept {
                self.accept_dlc(index)?;
            } else if let Some(handle) = self.handle {
                self.emit(EventMeta::Incoming {
                    handle,
                    dlci: frame.dlci,
                    server_channel,
                });
            }
            return Ok(());
        };

        self.dlcs[index].sabm_received = true;
        match self.dlcs[index].state {
            DlcState::Incoming => {
                if self.dlcs[index].accepted {
                    self.accept_dlc(index)?;
                }
            }
            DlcState::WaitPnResponse => {
                // The peer opened the DLC without waiting for our PN response.
                // Reply before accepting so the peer learns our parameters.
                // Without a PN answer there are no transmit credits, so treat
                // the DLC as not using credit-based flow control until a late
                // PN response arrives; otherwise every send would stall.
                debug!(
                    "rfcomm",
                    "sabm before pn response",
                    u8("dlci", frame.dlci),
                    text("credit flow control disabled")
                );
                self.dlcs[index].credit_based = false;
                self.dlcs[index].tx_credits = u16::MAX;
                self.dlcs[index].rx_credits = 0;
                self.send_pn_response(index)?;
                self.send_ua(index)?;
                self.open_dlc(index)?;
            }
            DlcState::WaitSabm | DlcState::WaitUa => {
                self.send_ua(index)?;
                self.open_dlc(index)?;
            }
            DlcState::Open => {
                self.send_ua(index)?;
            }
            DlcState::Closing | DlcState::Ending(_) => {
                warn!(
                    "rfcomm",
                    "sabm during close",
                    u8("dlci", frame.dlci),
                    text("answering with dm")
                );
                self.send_control(frame.dlci, FrameType::Dm, true, self.response_bit())?;
            }
        }
        Ok(())
    }

    pub(super) fn on_ua(&mut self, frame: Frame<'_>) -> Result<(), Error> {
        if frame.dlci == frame::CONTROL_DLCI {
            match self.mux_state {
                MuxState::WaitUa => {
                    self.on_mux_open()?;
                }
                MuxState::Closing => {
                    self.finish_mux_close();
                }
                _ => {}
            }
            return Ok(());
        }

        let Some(index) = self.dlc_index(frame.dlci) else {
            warn!(
                "rfcomm",
                "unexpected ua",
                u8("dlci", frame.dlci),
                text("unknown dlci")
            );
            return Ok(());
        };
        match self.dlcs[index].state {
            DlcState::WaitUa => {
                self.open_dlc(index)?;
            }
            DlcState::Closing => {
                self.finish_close(index, Status::CONNECTION_TERMINATED_BY_LOCAL_HOST);
            }
            _ => {
                debug!(
                    "rfcomm",
                    "unexpected ua",
                    u8("dlci", frame.dlci),
                    text("no ua outstanding")
                );
            }
        }
        Ok(())
    }

    pub(super) fn on_dm(&mut self, frame: Frame<'_>) -> Result<(), Error> {
        if frame.dlci == frame::CONTROL_DLCI {
            warn!(
                "rfcomm",
                "multiplexer rejected by peer",
                text("dm on control dlci")
            );
            self.abort_mux(Status::REJECTED_DUE_TO_LIMITED_RESOURCES);
            return Ok(());
        }
        let Some(index) = self.dlc_index(frame.dlci) else {
            warn!(
                "rfcomm",
                "unexpected dm",
                u8("dlci", frame.dlci),
                text("unknown dlci")
            );
            return Ok(());
        };
        let reason = match self.dlcs[index].state {
            DlcState::WaitPnResponse | DlcState::WaitSabm | DlcState::WaitUa => {
                Status::REJECTED_DUE_TO_LIMITED_RESOURCES
            }
            _ => Status::REMOTE_USER_TERMINATED_CONNECTION,
        };
        self.finish_close(index, reason);
        self.pump_tx();
        Ok(())
    }

    pub(super) fn on_disc(&mut self, frame: Frame<'_>) -> Result<(), Error> {
        if frame.dlci == frame::CONTROL_DLCI {
            self.send_control(0, FrameType::Ua, true, self.response_bit())?;
            self.abort_mux(Status::REMOTE_USER_TERMINATED_CONNECTION);
            return Ok(());
        }

        let Some(index) = self.dlc_index(frame.dlci) else {
            warn!(
                "rfcomm",
                "unexpected disc",
                u8("dlci", frame.dlci),
                text("unknown dlci")
            );
            self.send_control(frame.dlci, FrameType::Dm, true, self.response_bit())?;
            return Ok(());
        };
        self.send_control(frame.dlci, FrameType::Ua, true, self.response_bit())?;
        let reason = if matches!(
            self.dlcs[index].state,
            DlcState::Closing | DlcState::Ending(_)
        ) {
            Status::CONNECTION_TERMINATED_BY_LOCAL_HOST
        } else {
            Status::REMOTE_USER_TERMINATED_CONNECTION
        };
        self.finish_close(index, reason);
        self.pump_tx();
        Ok(())
    }

    pub(super) fn on_mcc(&mut self, info: &[u8]) -> Result<(), Error> {
        if info.is_empty() {
            // Some peers use an empty UIH on DLCI 0 as a keepalive.
            return Ok(());
        }
        let mcc = match Mcc::parse(info) {
            Ok(mcc) => mcc,
            Err(error) => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!(
                    "rfcomm",
                    "mcc rejected",
                    text("malformed command"),
                    dec("protocol_errors", self.protocol_errors)
                );
                return Err(error.into());
            }
        };
        match mcc.kind {
            MccType::Pn => self.on_pn(mcc),
            MccType::Msc => self.on_msc(mcc),
            MccType::Rpn => self.on_rpn(mcc),
            MccType::Rls => self.on_rls(mcc),
            MccType::Fcon | MccType::Fcoff => self.on_flow_control(mcc),
            MccType::Test => self.on_test(mcc),
            MccType::Nsc => Ok(()),
            MccType::Unknown(_) => {
                // The NSC response echoes the offending type octet.
                self.send_mcc(MccType::Nsc, false, &[mcc.type_octet])
            }
        }
    }

    pub(super) fn on_pn(&mut self, mcc: Mcc<'_>) -> Result<(), Error> {
        let pn = Pn::parse(mcc.value)?;
        if pn.dlci == frame::CONTROL_DLCI || !frame::is_data_dlci(pn.dlci) {
            if mcc.command {
                warn!(
                    "rfcomm",
                    "pn rejected",
                    u8("dlci", pn.dlci),
                    text("invalid dlci")
                );
                self.send_control(pn.dlci, FrameType::Dm, true, self.response_bit())?;
            }
            return Ok(());
        }
        let Some(server_channel) = ServerChannel::new(frame::server_channel(pn.dlci)) else {
            if mcc.command {
                warn!(
                    "rfcomm",
                    "pn rejected",
                    u8("dlci", pn.dlci),
                    text("invalid server channel")
                );
                self.send_control(pn.dlci, FrameType::Dm, true, self.response_bit())?;
            }
            return Ok(());
        };

        match self.dlc_index(pn.dlci) {
            None => {
                if !mcc.command {
                    return Ok(());
                }
                if !self.is_listening(server_channel) {
                    warn!(
                        "rfcomm",
                        "dlc rejected",
                        u8("dlci", pn.dlci),
                        u8("server_channel", server_channel.get()),
                        text("server channel not listened on")
                    );
                    self.send_control(pn.dlci, FrameType::Dm, true, self.response_bit())?;
                    return Ok(());
                }
                if self.dlcs_taken() {
                    warn!(
                        "rfcomm",
                        "dlc rejected",
                        u8("dlci", pn.dlci),
                        text("no free dlc slot")
                    );
                    self.send_control(pn.dlci, FrameType::Dm, true, self.response_bit())?;
                    return Ok(());
                }
                let mut dlc = Dlc::new(pn.dlci, self.config);
                dlc.peer_pn = Some(pn);
                dlc.accepted = self.config.auto_accept;
                self.dlcs.push(dlc).map_err(|_| Error::NoResources)?;
                let index = self.dlcs.len() - 1;
                if self.config.auto_accept {
                    self.accept_dlc(index)?;
                } else if let Some(handle) = self.handle {
                    self.emit(EventMeta::Incoming {
                        handle,
                        dlci: pn.dlci,
                        server_channel,
                    });
                }
            }
            Some(index) => {
                if mcc.command {
                    self.dlcs[index].peer_pn = Some(pn);
                    match self.dlcs[index].state {
                        DlcState::Incoming => {}
                        DlcState::WaitPnResponse => {
                            self.apply_pn(index, pn);
                            self.send_pn_response(index)?;
                            self.send_sabm(index)?;
                        }
                        DlcState::WaitSabm => {
                            self.apply_pn(index, pn);
                            self.send_pn_response(index)?;
                        }
                        DlcState::Open => {
                            self.apply_pn(index, pn);
                            self.send_pn_response(index)?;
                        }
                        DlcState::WaitUa | DlcState::Closing | DlcState::Ending(_) => {}
                    }
                } else if matches!(self.dlcs[index].state, DlcState::WaitPnResponse) {
                    self.apply_pn(index, pn);
                    self.send_sabm(index)?;
                } else {
                    self.apply_pn(index, pn);
                }
            }
        }
        Ok(())
    }

    pub(super) fn on_msc(&mut self, mcc: Mcc<'_>) -> Result<(), Error> {
        let msc = Msc::parse(mcc.value)?;
        let Some(index) = self.dlc_index(msc.dlci) else {
            if mcc.command {
                let mut value = [0u8; Msc::LEN];
                msc.encode(&mut value);
                self.send_mcc(MccType::Msc, false, &value)?;
            }
            return Ok(());
        };
        self.dlcs[index].remote_signals = msc.signals;
        if !self.dlcs[index].credit_based {
            self.dlcs[index].remote_flow_control = msc.flow_control();
        }
        if mcc.command {
            let mut value = [0u8; Msc::LEN];
            msc.encode(&mut value);
            self.send_mcc(MccType::Msc, false, &value)?;
        }
        self.pump_tx();
        Ok(())
    }

    pub(super) fn on_rpn(&mut self, mcc: Mcc<'_>) -> Result<(), Error> {
        if !mcc.command {
            return Ok(());
        }
        if mcc.value.len() == 1 {
            let dlci = frame::dlci(mcc.value[0]);
            let mut value = [0u8; Rpn::LEN];
            Rpn::default_for(dlci).encode(&mut value);
            return self.send_mcc(MccType::Rpn, false, &value);
        }
        let rpn = Rpn::parse(mcc.value)?;
        let mut value = [0u8; Rpn::LEN];
        rpn.encode(&mut value);
        // Echo the requested settings; the port is a byte stream to this
        // profile, so the serial parameters do not change frame handling.
        self.send_mcc(MccType::Rpn, false, &value)
    }

    pub(super) fn on_rls(&mut self, mcc: Mcc<'_>) -> Result<(), Error> {
        if !mcc.command {
            return Ok(());
        }
        let rls = Rls::parse(mcc.value)?;
        let mut value = [0u8; Rls::LEN];
        rls.encode(&mut value);
        self.send_mcc(MccType::Rls, false, &value)
    }

    pub(super) fn on_flow_control(&mut self, mcc: Mcc<'_>) -> Result<(), Error> {
        if !mcc.command {
            return Ok(());
        }
        self.flow_off = matches!(mcc.kind, MccType::Fcoff);
        debug!(
            "rfcomm",
            "aggregate flow control",
            bool("flow_off", self.flow_off)
        );
        self.send_mcc(mcc.kind, false, &[])?;
        if !self.flow_off {
            self.pump_tx();
        }
        Ok(())
    }

    pub(super) fn on_test(&mut self, mcc: Mcc<'_>) -> Result<(), Error> {
        if !mcc.command {
            return Ok(());
        }
        let value = &mcc.value[..mcc.value.len().min(mcc::MAX_VALUE_LEN)];
        self.send_mcc(MccType::Test, false, value)
    }

    pub(super) fn on_data(&mut self, frame: Frame<'_>) -> Result<(), Error> {
        let Some(index) = self.dlc_index(frame.dlci) else {
            warn!(
                "rfcomm",
                "unexpected data",
                u8("dlci", frame.dlci),
                text("unknown dlci")
            );
            self.send_control(frame.dlci, FrameType::Dm, true, self.response_bit())?;
            return Ok(());
        };
        if let DlcState::Closing | DlcState::Ending(_) = self.dlcs[index].state {
            // The peer has not seen the DISC yet.
            return Ok(());
        }
        if self.dlcs[index].state != DlcState::Open {
            warn!(
                "rfcomm",
                "unexpected data",
                u8("dlci", frame.dlci),
                text("dlc not open")
            );
            self.send_control(frame.dlci, FrameType::Dm, true, self.response_bit())?;
            return Ok(());
        }

        if let Some(credits) = frame.credit
            && self.dlcs[index].credit_based
        {
            let total = self.dlcs[index]
                .tx_credits
                .saturating_add(u16::from(credits))
                .min(255);
            self.dlcs[index].tx_credits = total;
            if let Some(handle) = self.handle {
                let dlci = self.dlcs[index].dlci;
                self.emit(EventMeta::Credit {
                    handle,
                    dlci,
                    credits,
                });
            }
        }

        if !frame.info.is_empty() {
            if self.dlcs[index].credit_based {
                if self.dlcs[index].rx_credits == 0 {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    warn!(
                        "rfcomm",
                        "receive credits exhausted",
                        u8("dlci", frame.dlci),
                        text("peer exceeded the credit grant")
                    );
                    self.abort_dlc(index, Status::CONNECTION_TERMINATED_BY_LOCAL_HOST);
                    return Err(Error::Protocol);
                }
                self.dlcs[index].rx_credits -= 1;
            }
            let handle = self.handle.ok_or(Error::UnexpectedState)?;
            let dlci = self.dlcs[index].dlci;
            self.emit_data(handle, dlci, frame.info);
        }
        self.pump_tx();
        Ok(())
    }
}
