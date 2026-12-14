//! Local service bindings for a composed stack.
//!
//! [`ComposedStack`](crate::ComposedStack) owns one RFCOMM multiplexer and one
//! L2CAP PSM registry. RFCOMM server channels and PSMs are device-local
//! resources, so two enabled profiles must not claim the same value. A
//! [`ServicePlan`] collects every binding from a [`Config`] and rejects
//! duplicates before any facade or session is constructed.

use bt_classic_core::{Psm, Service};
use bt_classic_rfcomm::ServerChannel;

#[cfg(feature = "avrcp-target")]
use crate::config::AvrcpRoleConfig;
use crate::config::Config;
#[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
use crate::config::HfpRoleConfig;
#[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
use crate::config::HspRoleConfig;
#[cfg(any(feature = "pbap-server", feature = "map-server"))]
use crate::config::ObexServerConfig;

/// One enabled profile or shared service in a composed stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Slot {
    /// The core's SDP server, which always reserves the SDP PSM.
    #[display("SDP")]
    Sdp,
    /// The shared RFCOMM multiplexer.
    #[display("RFCOMM")]
    Rfcomm,
    /// The A2DP profile.
    #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
    #[display("A2DP")]
    A2dp,
    /// The AVRCP control channel.
    #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
    #[display("AVRCP control")]
    AvrcpControl,
    /// The AVRCP browsing channel.
    #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
    #[display("AVRCP browsing")]
    AvrcpBrowsing,
    /// The Hands-Free Profile.
    #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
    #[display("HFP")]
    Hfp,
    /// The Headset Profile.
    #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
    #[display("HSP")]
    Hsp,
    /// The Serial Port Profile.
    #[cfg(feature = "spp")]
    #[display("SPP")]
    Spp,
    /// The PBAP PSE or MAP MAS OBEX server.
    #[cfg(any(feature = "pbap-server", feature = "map-server"))]
    #[display("OBEX server")]
    Obex,
    /// The MAP notification server.
    #[cfg(feature = "map-server")]
    #[display("MAP notification")]
    MapNotification,
}

/// A conflict between two enabled profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PlanError {
    /// Two profiles claim the same RFCOMM server channel.
    #[display("RFCOMM channel {channel} is claimed by {first} and {second}")]
    RfcommChannelInUse {
        /// The conflicting channel.
        channel: ServerChannel,
        /// The profile that claimed it first.
        first: Slot,
        /// The profile that claims it again.
        second: Slot,
    },
    /// Two profiles claim the same L2CAP PSM.
    #[display("L2CAP PSM {psm} is claimed by {first} and {second}")]
    PsmInUse {
        /// The conflicting PSM.
        psm: Psm,
        /// The profile that claimed it first.
        first: Slot,
        /// The profile that claims it again.
        second: Slot,
    },
    /// The bounded RFCOMM route table is too small for the enabled profiles.
    #[display("too many RFCOMM server channels")]
    TooManyRfcommChannels,
    /// The bounded PSM table is too small for the enabled profiles.
    #[display("too many L2CAP PSMs")]
    TooManyPsms,
    /// A facade did not register a PSM with the owner the plan assigned.
    #[display("{slot} did not register PSM {psm} with the planned owner")]
    PsmNotRegistered {
        /// The missing or mis-owned PSM.
        psm: Psm,
        /// The slot expected to own it.
        slot: Slot,
    },
    /// No service advertises an RFCOMM channel the plan must register.
    #[display("{slot} does not advertise RFCOMM channel {channel}")]
    ServiceMissingRfcomm {
        /// The unadvertised RFCOMM channel.
        channel: ServerChannel,
        /// The slot that owns the binding.
        slot: Slot,
    },
    /// No service advertises an L2CAP PSM the plan must register.
    #[display("{slot} does not advertise L2CAP PSM {psm}")]
    ServiceMissingPsm {
        /// The unadvertised PSM.
        psm: Psm,
        /// The slot that owns the binding.
        slot: Slot,
    },
}

const MAX_RFCOMM_BINDINGS: usize = 5;
const MAX_PSM_BINDINGS: usize = 8;

/// The validated local service bindings of a composed stack.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServicePlan {
    rfcomm: [Option<(Slot, ServerChannel)>; MAX_RFCOMM_BINDINGS],
    psms: [Option<(Slot, Psm)>; MAX_PSM_BINDINGS],
}

impl ServicePlan {
    /// Creates an empty plan.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rfcomm: [None; MAX_RFCOMM_BINDINGS],
            psms: [None; MAX_PSM_BINDINGS],
        }
    }

    /// Adds an RFCOMM server-channel binding.
    ///
    /// Re-adding the same slot and channel is idempotent. A different slot for
    /// the same channel is rejected.
    pub fn bind_rfcomm(&mut self, slot: Slot, channel: ServerChannel) -> Result<(), PlanError> {
        if let Some((first, _)) = self
            .rfcomm
            .iter()
            .flatten()
            .find(|(_, candidate)| *candidate == channel)
        {
            return if *first == slot {
                Ok(())
            } else {
                Err(PlanError::RfcommChannelInUse {
                    channel,
                    first: *first,
                    second: slot,
                })
            };
        }
        if let Some(free) = self.rfcomm.iter_mut().find(|entry| entry.is_none()) {
            *free = Some((slot, channel));
            return Ok(());
        }
        Err(PlanError::TooManyRfcommChannels)
    }

    /// Adds an L2CAP PSM binding.
    ///
    /// Re-adding the same slot and PSM is idempotent. A different slot for the
    /// same PSM is rejected.
    pub fn bind_psm(&mut self, slot: Slot, psm: Psm) -> Result<(), PlanError> {
        if let Some((first, _)) = self
            .psms
            .iter()
            .flatten()
            .find(|(_, candidate)| *candidate == psm)
        {
            return if *first == slot {
                Ok(())
            } else {
                Err(PlanError::PsmInUse {
                    psm,
                    first: *first,
                    second: slot,
                })
            };
        }
        if let Some(free) = self.psms.iter_mut().find(|entry| entry.is_none()) {
            *free = Some((slot, psm));
            return Ok(());
        }
        Err(PlanError::TooManyPsms)
    }

    /// Builds and validates the plan for `config`.
    pub fn from_config(config: &Config) -> Result<Self, PlanError> {
        let mut plan = Self::new();
        plan.bind_psm(Slot::Sdp, Psm::SDP)?;

        #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
        if let Some(hfp) = &config.hfp {
            let channel = match hfp {
                #[cfg(feature = "hfp-ag")]
                HfpRoleConfig::AudioGateway(config) => config.server_channel,
                #[cfg(feature = "hfp-hf")]
                HfpRoleConfig::HandsFree(config) => config.server_channel,
            };
            plan.bind_rfcomm(Slot::Hfp, channel)?;
        }

        #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
        if let Some(hsp) = &config.hsp {
            let channel = match hsp {
                #[cfg(feature = "hsp-ag")]
                HspRoleConfig::AudioGateway(config) => config.server_channel,
                #[cfg(feature = "hsp-hs")]
                HspRoleConfig::Headset(config) => config.server_channel,
            };
            plan.bind_rfcomm(Slot::Hsp, channel)?;
        }

        #[cfg(feature = "spp")]
        if let Some(spp) = &config.spp {
            plan.bind_rfcomm(Slot::Spp, spp.server_channel)?;
        }

        #[cfg(any(feature = "pbap-server", feature = "map-server"))]
        if let Some(obex) = &config.obex_server {
            let channel = match obex {
                #[cfg(feature = "pbap-server")]
                ObexServerConfig::Pbap(config) => config.rfcomm_server_channel,
                #[cfg(feature = "map-server")]
                ObexServerConfig::Map(config) => config.mas_rfcomm_server_channel,
            };
            plan.bind_rfcomm(Slot::Obex, channel)?;
        }

        #[cfg(feature = "map-server")]
        if let Some(mns) = &config.map_notification {
            plan.bind_rfcomm(Slot::MapNotification, mns.mns_rfcomm_server_channel)?;
        }

        if config.uses_rfcomm() {
            plan.bind_psm(Slot::Rfcomm, Psm::RFCOMM)?;
        }

        #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
        if config.a2dp.is_some() {
            plan.bind_psm(Slot::A2dp, Psm::AVDTP)?;
        }

        #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
        if let Some(avrcp) = &config.avrcp {
            plan.bind_psm(Slot::AvrcpControl, Psm::AVCTP)?;
            // A target accepts the browsing channel; a controller only opens
            // it outbound, so it does not register an accepting policy.
            #[cfg(feature = "avrcp-target")]
            if let AvrcpRoleConfig::Target(config) = avrcp
                && config.browsing
            {
                plan.bind_psm(Slot::AvrcpBrowsing, Psm::AVCTP_BROWSING)?;
            }
        }

        #[cfg(any(feature = "pbap-server", feature = "map-server"))]
        if let Some(obex) = &config.obex_server {
            let psm = match obex {
                #[cfg(feature = "pbap-server")]
                ObexServerConfig::Pbap(_) => Psm::OBEX,
                #[cfg(feature = "map-server")]
                ObexServerConfig::Map(config) => config.mas_psm,
            };
            plan.bind_psm(Slot::Obex, psm)?;
        }

        #[cfg(feature = "map-server")]
        if let Some(mns) = &config.map_notification {
            plan.bind_psm(Slot::MapNotification, mns.mns_psm)?;
        }

        Ok(plan)
    }

    /// Iterates over the RFCOMM server-channel bindings.
    pub fn rfcomm_bindings(&self) -> impl Iterator<Item = (Slot, ServerChannel)> + '_ {
        self.rfcomm.iter().copied().flatten()
    }

    /// Iterates over the L2CAP PSM bindings.
    pub fn psm_bindings(&self) -> impl Iterator<Item = (Slot, Psm)> + '_ {
        self.psms.iter().copied().flatten()
    }

    /// Verifies that every bearer the plan registers is advertised by a
    /// service record.
    ///
    /// The SDP server PSM is reserved by the core and has no service record of
    /// its own, so it is skipped. The check is one-directional: a record may
    /// advertise a bearer the local role does not listen on (an AVRCP
    /// controller advertises the browsing PSM but only opens it outbound).
    pub fn validate_services(&self, services: &[Service]) -> Result<(), PlanError> {
        for (slot, channel) in self.rfcomm_bindings() {
            let advertised = services
                .iter()
                .any(|service| service.advertises_rfcomm_channel(channel.get()));
            if !advertised {
                return Err(PlanError::ServiceMissingRfcomm { channel, slot });
            }
        }

        for (slot, psm) in self.psm_bindings() {
            if slot == Slot::Sdp {
                continue;
            }
            let advertised = services
                .iter()
                .any(|service| service.advertises_l2cap_psm(psm.get()));
            if !advertised {
                return Err(PlanError::ServiceMissingPsm { psm, slot });
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel(raw: u8) -> ServerChannel {
        ServerChannel::new(raw).unwrap()
    }

    #[cfg(feature = "spp")]
    #[test]
    fn duplicate_channels_and_psms_are_rejected() {
        let mut plan = ServicePlan::new();
        plan.bind_rfcomm(Slot::Rfcomm, channel(1)).unwrap();
        assert_eq!(
            plan.bind_rfcomm(Slot::Spp, channel(1)),
            Err(PlanError::RfcommChannelInUse {
                channel: channel(1),
                first: Slot::Rfcomm,
                second: Slot::Spp,
            })
        );

        plan.bind_psm(Slot::Rfcomm, Psm::RFCOMM).unwrap();
        assert_eq!(
            plan.bind_psm(Slot::Spp, Psm::RFCOMM),
            Err(PlanError::PsmInUse {
                psm: Psm::RFCOMM,
                first: Slot::Rfcomm,
                second: Slot::Spp,
            })
        );
    }

    #[cfg(feature = "spp")]
    #[test]
    fn re_binding_the_same_slot_is_idempotent() {
        let mut plan = ServicePlan::new();
        plan.bind_rfcomm(Slot::Spp, channel(1)).unwrap();
        plan.bind_rfcomm(Slot::Spp, channel(1)).unwrap();
        plan.bind_psm(Slot::Rfcomm, Psm::RFCOMM).unwrap();
        plan.bind_psm(Slot::Rfcomm, Psm::RFCOMM).unwrap();
    }

    #[test]
    fn default_config_has_no_conflicts() {
        ServicePlan::from_config(&Config::default()).unwrap();
    }

    #[cfg(feature = "spp")]
    #[test]
    fn services_must_advertise_the_planned_bearers() {
        use bt_classic_core::{Service, ServiceSet};
        use bt_classic_core::{sdp::Attribute, sdp::ServiceRecord, sdp::Value};
        use bt_core::well_known;

        static CLASSES: &[Value<'static>] = &[Value::Uuid(well_known::SERIAL_PORT)];
        static L2CAP: &[Value<'static>] = &[Value::Uuid(well_known::L2CAP), Value::Uint16(0x0003)];
        static RFCOMM: &[Value<'static>] = &[Value::Uuid(well_known::RFCOMM), Value::Uint(5)];
        static PROTOCOLS: &[Value<'static>] = &[Value::Sequence(L2CAP), Value::Sequence(RFCOMM)];
        static ATTRIBUTES: &[Attribute] = &[
            Attribute::new(0x0001, Value::Sequence(CLASSES)),
            Attribute::new(0x0004, Value::Sequence(PROTOCOLS)),
        ];
        static RECORD: ServiceRecord = ServiceRecord::new(0x0006_0001, ATTRIBUTES);
        static SERVICES: [Service; 1] = [Service::new(&RECORD)];
        static SET: ServiceSet = ServiceSet::new(&SERVICES);

        let matching = Config {
            spp: Some(bt_classic_spp::SppConfig::server(channel(5))),
            ..Config::empty()
        };
        ServicePlan::from_config(&matching)
            .unwrap()
            .validate_services(SET.as_slice())
            .unwrap();

        let missing = Config {
            spp: Some(bt_classic_spp::SppConfig::server(channel(6))),
            ..Config::empty()
        };
        assert_eq!(
            ServicePlan::from_config(&missing)
                .unwrap()
                .validate_services(SET.as_slice()),
            Err(PlanError::ServiceMissingRfcomm {
                channel: channel(6),
                slot: Slot::Spp,
            })
        );
    }

    #[cfg(all(feature = "hfp-ag", feature = "spp"))]
    #[test]
    fn config_rejects_two_profiles_on_the_same_rfcomm_channel() {
        use bt_classic_hfp::HfpConfig;
        use bt_classic_spp::SppConfig;

        let config = Config {
            hfp: Some(HfpRoleConfig::AudioGateway(HfpConfig::audio_gateway(
                channel(5),
            ))),
            spp: Some(SppConfig::server(channel(5))),
            ..Config::default()
        };

        assert_eq!(
            ServicePlan::from_config(&config),
            Err(PlanError::RfcommChannelInUse {
                channel: channel(5),
                first: Slot::Hfp,
                second: Slot::Spp,
            })
        );
    }

    #[cfg(feature = "map-server")]
    #[test]
    fn config_rejects_a_profile_that_claims_the_sdp_psm() {
        use bt_classic_map::MapConfig;

        let config = Config {
            obex_server: Some(ObexServerConfig::Map(MapConfig {
                mas_psm: Psm::SDP,
                ..MapConfig::DEFAULT
            })),
            ..Config::default()
        };

        assert_eq!(
            ServicePlan::from_config(&config),
            Err(PlanError::PsmInUse {
                psm: Psm::SDP,
                first: Slot::Sdp,
                second: Slot::Obex,
            })
        );
    }

    #[cfg(feature = "pbap-server")]
    #[test]
    fn default_pbap_service_matches_the_default_config() {
        use bt_classic_core::{Service, ServiceSet};

        let config = Config {
            obex_server: Some(ObexServerConfig::Pbap(bt_classic_pbap::PbapConfig::DEFAULT)),
            ..Config::empty()
        };
        static SERVICES: [Service; 1] = [bt_classic_pbap::sdp::PSE_SERVICE];
        ServicePlan::from_config(&config)
            .unwrap()
            .validate_services(ServiceSet::new(&SERVICES).as_slice())
            .unwrap();
    }

    #[cfg(feature = "map-server")]
    #[test]
    fn default_map_services_match_the_default_config() {
        use bt_classic_core::{Service, ServiceSet};

        let config = Config {
            obex_server: Some(ObexServerConfig::Map(bt_classic_map::MapConfig::DEFAULT)),
            map_notification: Some(bt_classic_map::MapConfig::DEFAULT),
            ..Config::empty()
        };
        static SERVICES: [Service; 2] = [
            bt_classic_map::sdp::MAS_SERVICE,
            bt_classic_map::sdp::MNS_SERVICE,
        ];
        ServicePlan::from_config(&config)
            .unwrap()
            .validate_services(ServiceSet::new(&SERVICES).as_slice())
            .unwrap();
    }

    #[cfg(all(feature = "pbap-server", feature = "map-server"))]
    #[test]
    fn config_rejects_two_profiles_on_the_same_psm() {
        use bt_classic_map::MapConfig;
        use bt_classic_pbap::PbapConfig;

        let config = Config {
            obex_server: Some(ObexServerConfig::Pbap(PbapConfig::DEFAULT)),
            map_notification: Some(MapConfig {
                mns_psm: Psm::OBEX,
                ..MapConfig::DEFAULT
            }),
            ..Config::default()
        };

        assert_eq!(
            ServicePlan::from_config(&config),
            Err(PlanError::PsmInUse {
                psm: Psm::OBEX,
                first: Slot::Obex,
                second: Slot::MapNotification,
            })
        );
    }
}
