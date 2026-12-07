//! Service Level Connection setup and teardown.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(super) fn send_brsf(&mut self) -> Result<(), Error> {
        let features = u32::from(self.config.hf_features());
        self.send_u32_command(b"AT+BRSF=", features, HfPending::Brsf)
    }

    pub(super) fn send_cind_test(&mut self) -> Result<(), Error> {
        self.send_command(b"AT+CIND=?", HfPending::CindTest)
    }

    pub(super) fn send_cind_read(&mut self) -> Result<(), Error> {
        self.send_command(b"AT+CIND?", HfPending::CindRead)
    }

    pub(super) fn send_cmer(&mut self) -> Result<(), Error> {
        self.send_command(b"AT+CMER=3,0,0,1", HfPending::Cmer)
    }

    pub(super) fn send_chld_test(&mut self) -> Result<(), Error> {
        self.send_command(b"AT+CHLD=?", HfPending::ChldTest)
    }

    pub(super) fn on_hf_ok(&mut self) {
        let pending = self.hf_pending;
        self.hf_pending = HfPending::None;
        let result = match pending {
            HfPending::Brsf => {
                if self.codec_negotiation_supported() {
                    self.send_hf_codecs()
                } else {
                    self.send_cind_test()
                }
            }
            HfPending::Bac => self.send_cind_test(),
            HfPending::CindTest => self.send_cind_read(),
            HfPending::CindRead => self.send_cmer(),
            HfPending::Cmer => {
                debug!(
                    "hfp",
                    "slc step",
                    bool("three_way", self.peer_features & AG_FEATURE_THREE_WAY != 0),
                    text("after AT+CMER")
                );
                if self.peer_features & AG_FEATURE_THREE_WAY != 0 {
                    self.send_chld_test()
                } else {
                    self.begin_hf_optional()
                }
            }
            HfPending::ChldTest
            | HfPending::Clip
            | HfPending::Ccwa
            | HfPending::Nrec
            | HfPending::Cmee => self.begin_hf_optional(),
            HfPending::None | HfPending::User => Ok(()),
        };
        if let Err(error) = result {
            self.emit(HfpEvent::Error(error));
        }
    }

    pub(super) fn on_hf_error(&mut self) {
        let pending = self.hf_pending;
        self.hf_pending = HfPending::None;
        match pending {
            HfPending::Brsf => {
                // Some gateways reject `AT+BRSF` even though their SDP record
                // carries the features. Keep the SLC going with what SDP
                // reported instead of failing the whole session.
                warn!(
                    "hfp",
                    "brsf rejected",
                    dec("sdp_features", self.peer_features),
                    text("continuing the SLC")
                );
                let result = if self.codec_negotiation_supported() {
                    self.send_hf_codecs()
                } else {
                    self.send_cind_test()
                };
                if let Err(error) = result {
                    self.emit(HfpEvent::Error(error));
                }
            }
            HfPending::CindTest | HfPending::CindRead | HfPending::Cmer => {
                warn!("hfp", "slc step rejected", |line| {
                    line.text(match pending {
                        HfPending::CindTest => "AT+CIND=?",
                        HfPending::CindRead => "AT+CIND?",
                        _ => "AT+CMER",
                    });
                });
                self.emit(HfpEvent::Error(Error::Protocol));
            }
            HfPending::Bac => {
                // Codec negotiation is optional; keep building the SLC.
                debug!(
                    "hfp",
                    "codec negotiation rejected",
                    text("continuing with CVSD")
                );
                if let Err(error) = self.send_cind_test() {
                    self.emit(HfpEvent::Error(error));
                }
            }
            HfPending::ChldTest
            | HfPending::Clip
            | HfPending::Ccwa
            | HfPending::Nrec
            | HfPending::Cmee => {
                if let Err(error) = self.begin_hf_optional() {
                    self.emit(HfpEvent::Error(error));
                }
            }
            HfPending::None | HfPending::User => {}
        }
    }

    pub(super) fn begin_hf_optional(&mut self) -> Result<(), Error> {
        if self.config.features.caller_id && !self.hf_optional_clip {
            self.hf_optional_clip = true;
            return self.send_command(b"AT+CLIP=1", HfPending::Clip);
        }
        if self.config.features.call_waiting
            && self.peer_features & AG_FEATURE_THREE_WAY != 0
            && !self.hf_optional_ccwa
        {
            self.hf_optional_ccwa = true;
            return self.send_command(b"AT+CCWA=1", HfPending::Ccwa);
        }
        if self.config.features.echo_cancel_noise_reduction && !self.hf_optional_nrec {
            self.hf_optional_nrec = true;
            return self.send_command(b"AT+NREC=0", HfPending::Nrec);
        }
        if self.config.features.extended_errors && !self.hf_optional_cmee {
            self.hf_optional_cmee = true;
            return self.send_command(b"AT+CMEE=1", HfPending::Cmee);
        }
        self.mark_hf_established();
        Ok(())
    }

    pub(super) fn mark_hf_established(&mut self) {
        if self.slc_established {
            return;
        }
        self.slc_established = true;
        self.hf_pending = HfPending::None;
        self.state = HfpState::Connected;
        info!("hfp", "slc established", |line| {
            line.text("hands-free");
            if let Some(handle) = self.handle {
                line.u16("handle", handle.raw());
            }
        });
        debug!(
            "hfp",
            "feature negotiation",
            dec("peer", self.peer_features),
            dec("local", u32::from(self.config.hf_features()))
        );
        if let Some(handle) = self.handle {
            self.emit(HfpEvent::ServiceLevelConnection { handle });
        }
    }

    pub(super) fn mark_ag_established(&mut self) {
        if !self.slc_established {
            self.slc_established = true;
            self.state = HfpState::Connected;
            info!("hfp", "slc established", |line| {
                line.text("audio gateway");
                if let Some(handle) = self.handle {
                    line.u16("handle", handle.raw());
                }
            });
            debug!(
                "hfp",
                "feature negotiation",
                dec("peer", self.peer_features),
                dec("local", u32::from(self.config.ag_features()))
            );
            // HFP 1.6 section 4.11.1: the Audio Gateway advertises the codecs
            // it accepts with `AT+BAC` once the SLC is up. BlueZ, BTstack, and
            // Zephyr all send it; a Hands-Free unit that needs the list before
            // it switches its audio path keeps decoding narrowband speech even
            // after a `+BCS` exchange, which sounds like noise when the host
            // then sends mSBC frames over a transparent link.
            if self.send_ag_codecs().is_err() {
                // The AT queue is bounded; a lost advertisement only costs the
                // peer's codec list, not the SLC.
                debug!("hfp", "codec list deferred", text("at queue full"));
            }
            if let Some(handle) = self.handle {
                self.emit(HfpEvent::ServiceLevelConnection { handle });
            }
        }
    }

    /// Advertises the Audio Gateway's codec list during SLC.
    pub(super) fn send_ag_codecs(&mut self) -> Result<(), Error> {
        if !self.codec_negotiation_supported() {
            debug!("hfp", "codec list skipped", |line| {
                line.text(if self.config.codecs.msbc {
                    "peer lacks codec negotiation"
                } else {
                    "local wideband disabled"
                });
            });
            return Ok(());
        }
        let mut line = LineBuilder::new();
        line.push(b"AT+BAC=").map_err(|_| Error::NoResources)?;
        self.push_codec_list(&mut line, self.config.codecs.mask())?;
        self.send_built(&line)
    }

    /// Sends the Hands-Free unit's available codec list during SLC.
    pub(super) fn send_hf_codecs(&mut self) -> Result<(), Error> {
        if !self.config.codecs.msbc || self.peer_features & AG_FEATURE_CODEC_NEGOTIATION == 0 {
            debug!(
                "hfp",
                "codec negotiation skipped",
                bool("local_msbc", self.config.codecs.msbc),
                bool(
                    "peer_supported",
                    self.peer_features & AG_FEATURE_CODEC_NEGOTIATION != 0,
                )
            );
            return Ok(());
        }
        let mut line = LineBuilder::new();
        line.push(b"AT+BAC=").map_err(|_| Error::NoResources)?;
        self.push_codec_list(&mut line, self.config.codecs.mask())?;
        self.hf_pending = HfPending::Bac;
        self.send_built(&line)
    }

    pub(super) fn push_codec_list(&self, line: &mut LineBuilder, mask: u16) -> Result<(), Error> {
        let mut first = true;
        for id in 1..16u8 {
            if mask & (1 << id) == 0 {
                continue;
            }
            if !first {
                line.push_byte(b',').map_err(|_| Error::NoResources)?;
            }
            first = false;
            line.push_decimal(u32::from(id))
                .map_err(|_| Error::NoResources)?;
        }
        Ok(())
    }
}
