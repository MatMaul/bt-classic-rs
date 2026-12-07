//! Compile-time checks for the uniform profile lifecycle.
//!
//! Every standalone facade must satisfy the same contract: it consumes core
//! events, registers its PSMs with an owner, reports timers, and exposes either
//! the core action queue (`ActionProfile`) or the OBEX action queue
//! (`ObexProfile`). Listening facades additionally implement `Listening`.

use bt_classic_core::{ActionProfile, ListeningProfile};
use bt_classic_obex::{ListeningObexProfile, ObexProfile};

fn action_profile<T: ActionProfile>() {}
fn listening_profile<T: ListeningProfile>() {}
fn obex_profile<T: ObexProfile>() {}
fn listening_obex_profile<T: ListeningObexProfile>() {}

#[test]
fn every_facade_shares_the_lifecycle() {
    // Core-action profiles.
    action_profile::<bt_classic_a2dp::A2dpSink<'static>>();
    action_profile::<bt_classic_a2dp::DefaultSource<'static>>();
    action_profile::<bt_classic_avrcp::DefaultAvrcpController>();
    action_profile::<bt_classic_avrcp::DefaultAvrcpTarget>();
    action_profile::<bt_classic_avrcp::DefaultAvrcpCoverArt>();
    action_profile::<bt_classic_hid::DefaultHidHost>();
    action_profile::<bt_classic_hid::DefaultHidDevice>();
    action_profile::<bt_classic_spp::DefaultSpp>();
    action_profile::<bt_classic_pan::DefaultPan>();
    action_profile::<bt_classic_obex::DefaultObexL2cap>();
    action_profile::<bt_classic_obex::DefaultBipClient>();
    action_profile::<bt_classic_obex::DefaultBipServer>();
    action_profile::<bt_classic_hfp::DefaultHfpHandsFree<'static>>();
    action_profile::<bt_classic_hfp::DefaultHfpAudioGateway<'static>>();
    action_profile::<bt_classic_hfp::DefaultHspHeadset<'static>>();
    action_profile::<bt_classic_hfp::DefaultHspAudioGateway<'static>>();
    action_profile::<bt_classic_rfcomm::DefaultRfcommSession>();

    // OBEX-action profiles.
    obex_profile::<bt_classic_obex::DefaultObexRfcomm>();
    obex_profile::<bt_classic_pbap::DefaultPbapClient>();
    obex_profile::<bt_classic_pbap::DefaultPbapServer>();
    obex_profile::<bt_classic_map::DefaultMapClient>();
    obex_profile::<bt_classic_map::DefaultMapServer>();
    obex_profile::<bt_classic_map::DefaultMapNotificationClient>();
    obex_profile::<bt_classic_map::DefaultMapNotificationServer>();

    // Listening facades.
    listening_profile::<bt_classic_a2dp::A2dpSink<'static>>();
    listening_profile::<bt_classic_avrcp::DefaultAvrcpTarget>();
    listening_profile::<bt_classic_avrcp::DefaultAvrcpCoverArt>();
    listening_profile::<bt_classic_spp::DefaultSpp>();
    listening_profile::<bt_classic_pan::DefaultPan>();
    listening_profile::<bt_classic_obex::DefaultObexL2cap>();
    listening_profile::<bt_classic_obex::DefaultBipServer>();
    listening_profile::<bt_classic_hfp::DefaultHfpHandsFree<'static>>();
    listening_profile::<bt_classic_hfp::DefaultHfpAudioGateway<'static>>();
    listening_profile::<bt_classic_hfp::DefaultHspHeadset<'static>>();
    listening_profile::<bt_classic_hfp::DefaultHspAudioGateway<'static>>();

    listening_obex_profile::<bt_classic_obex::DefaultObexRfcomm>();
    listening_obex_profile::<bt_classic_pbap::DefaultPbapServer>();
    listening_obex_profile::<bt_classic_map::DefaultMapServer>();
    listening_obex_profile::<bt_classic_map::DefaultMapNotificationServer>();
}
