use super::*;
use crate::{l2cap::frame, l2cap::frame::Control, l2cap::frame::Sar};

const TEST_PSM: u16 = 0x1001;
const PEER_CID: u16 = 0x0042;

fn configure_state(
    direction: ChannelDirection,
    accept_modes: L2capModeMask,
) -> (L2capState<2, 4, 64>, ConnHandle, u16, u8) {
    configure_state_with_rtx(direction, accept_modes, Duration::from_secs(30))
}

/// Marks the peer as advertising ERTM and FCS, as if its Extended Feature
/// Mask had already been queried.
fn mark_peer_features(state: &mut L2capState<2, 4, 64>, handle: ConnHandle) {
    let index = state.connection_index(handle).unwrap();
    state.connections[index].as_mut().unwrap().peer_features = Some(extended_features::SUPPORTED);
}

/// Returns the offset of `option_type` in a signaling command's configuration
/// options.
fn option_offset(pdu: &[u8], option_type: u8) -> Option<usize> {
    let mut index = 12;
    while index + 2 <= pdu.len() {
        let kind = pdu[index];
        let len = usize::from(pdu[index + 1]);
        if kind == option_type {
            return Some(index);
        }
        index += 2 + len;
    }
    None
}

/// Returns whether a signaling command carries `option_type` in its
/// configuration options.
fn has_option(pdu: &[u8], option_type: u8) -> bool {
    option_offset(pdu, option_type).is_some()
}

/// Auto-accepts an inbound ERTM channel with the given cached peer mask and
/// drains the Connection Response.
fn inbound_ertm_state(peer_features: Option<u32>) -> (L2capState<2, 4, 64>, ConnHandle, usize) {
    let now = Instant::from_micros(0);
    let mut state = L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
    let handle = ConnHandle::new(1).unwrap();
    state.add_connection(handle).unwrap();
    let conn_index = state.connection_index(handle).unwrap();
    state.connections[conn_index]
        .as_mut()
        .unwrap()
        .peer_features = peer_features;

    let policy = PsmPolicy::accepting(MIN_MTU).with_ertm(ErtmParams::new());
    state.register_psm(TEST_PSM, policy).unwrap();
    let psm = TEST_PSM.to_le_bytes();
    let peer = PEER_CID.to_le_bytes();
    let data = [psm[0], psm[1], peer[0], peer[1]];
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::CONNECTION_REQUEST, 1, &data)),
            now,
        )
        .unwrap();
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONNECTION_RESPONSE);
    (state, handle, conn_index)
}

#[test]
fn peer_ertm_and_fcs_mask_allows_ertm() {
    let now = Instant::from_micros(0);
    let (mut state, _handle, _conn_index) = inbound_ertm_state(Some(
        extended_features::ENHANCED_RETRANSMISSION | extended_features::FCS,
    ));
    let configure = poll_signaling(&mut state, now);
    assert_eq!(configure[4], code::CONFIGURE_REQUEST);
    assert!(
        has_option(&configure, option::RETRANSMISSION_AND_FLOW_CONTROL),
        "an advertised ERTM peer must receive the RFC option"
    );
    assert!(
        has_option(&configure, option::FCS),
        "an advertised FCS peer must receive the FCS option"
    );
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
}

#[test]
fn peer_without_the_ertm_bit_falls_back_to_basic() {
    let now = Instant::from_micros(0);
    let (mut state, _handle, _conn_index) = inbound_ertm_state(Some(0));
    let configure = poll_signaling(&mut state, now);
    assert_eq!(configure[4], code::CONFIGURE_REQUEST);
    assert!(
        !has_option(&configure, option::RETRANSMISSION_AND_FLOW_CONTROL),
        "ERTM must not be offered without the advertised bit"
    );
    assert!(!has_option(&configure, option::FCS));
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.mode, L2capMode::Basic);
}

#[test]
fn fcs_option_is_omitted_when_the_peer_lacks_the_bit() {
    let now = Instant::from_micros(0);
    let (mut state, _handle, _conn_index) =
        inbound_ertm_state(Some(extended_features::ENHANCED_RETRANSMISSION));
    let configure = poll_signaling(&mut state, now);
    assert_eq!(configure[4], code::CONFIGURE_REQUEST);
    assert!(
        has_option(&configure, option::RETRANSMISSION_AND_FLOW_CONTROL),
        "ERTM is supported by this peer"
    );
    assert!(
        !has_option(&configure, option::FCS),
        "the FCS option requires the advertised bit"
    );
    let channel = state.channels.iter().flatten().next().unwrap();
    assert!(
        channel.params.segmented.fcs,
        "the default FCS stays enabled"
    );
}

/// Returns the positive Configure Response emitted for an inbound ERTM
/// Configure Request, after draining the local Configure Request.
fn inbound_ertm_configure_accept(peer_features: u32, request: &[u8]) -> std::vec::Vec<u8> {
    let now = Instant::from_micros(0);
    let (mut state, handle, _conn_index) = inbound_ertm_state(Some(peer_features));
    let local_request = poll_signaling(&mut state, now);
    assert_eq!(local_request[4], code::CONFIGURE_REQUEST);
    state
        .receive(handle, PbFlag::Complete, request, now)
        .unwrap();
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    response
}

#[test]
fn configure_accept_omits_fcs_when_the_peer_lacks_the_bit() {
    let local_cid = MIN_DYNAMIC_CID;
    let response = inbound_ertm_configure_accept(
        extended_features::ENHANCED_RETRANSMISSION,
        &ertm_configure_request_without_fcs(local_cid, 9),
    );
    assert_eq!(response[5], 9);
    assert_eq!(response_result(&response), config_result::SUCCESS);
    assert!(
        has_option(&response, option::RETRANSMISSION_AND_FLOW_CONTROL),
        "ERTM must still be confirmed"
    );
    assert!(
        !has_option(&response, option::FCS),
        "the FCS option requires the peer's Extended Feature Mask bit"
    );
}

#[test]
fn configure_accept_includes_fcs_when_the_peer_advertised_it() {
    let local_cid = MIN_DYNAMIC_CID;
    let response = inbound_ertm_configure_accept(
        extended_features::ENHANCED_RETRANSMISSION | extended_features::FCS,
        &ertm_configure_request_without_fcs(local_cid, 9),
    );
    assert_eq!(response[5], 9);
    assert_eq!(response_result(&response), config_result::SUCCESS);
    assert!(
        has_option(&response, option::FCS),
        "an advertised FCS peer must receive the FCS option"
    );
}

#[test]
fn ertm_configuration_queries_the_peer_mask_first() {
    let now = Instant::from_micros(0);
    let (mut state, handle, _conn_index) = inbound_ertm_state(None);

    let query = poll_signaling(&mut state, now);
    assert_eq!(query[4], code::INFORMATION_REQUEST);
    assert_eq!(
        u16::from_le_bytes([query[8], query[9]]),
        info_type::EXTENDED_FEATURES,
        "the query asks for the Extended Feature Mask"
    );
    assert!(
        state
            .channels
            .iter()
            .flatten()
            .all(|channel| !channel.local_cfg_sent),
        "no Configure Request may precede the answer"
    );

    let mask = (extended_features::ENHANCED_RETRANSMISSION | extended_features::FCS).to_le_bytes();
    let mut response = std::vec::Vec::new();
    response.extend_from_slice(&info_type::EXTENDED_FEATURES.to_le_bytes());
    response.extend_from_slice(&info_result::SUCCESS.to_le_bytes());
    response.extend_from_slice(&mask);
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::INFORMATION_RESPONSE, query[5], &response)),
            now,
        )
        .unwrap();

    let configure = poll_signaling(&mut state, now);
    assert_eq!(configure[4], code::CONFIGURE_REQUEST);
    assert!(has_option(
        &configure,
        option::RETRANSMISSION_AND_FLOW_CONTROL
    ));
    assert!(has_option(&configure, option::FCS));
}

#[test]
fn a_rejected_feature_query_falls_back_to_basic() {
    let now = Instant::from_micros(0);
    let (mut state, handle, _conn_index) = inbound_ertm_state(None);

    let query = poll_signaling(&mut state, now);
    assert_eq!(query[4], code::INFORMATION_REQUEST);
    let reject = signal::reject_reason::NOT_UNDERSTOOD.to_le_bytes();
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::COMMAND_REJECT, query[5], &reject)),
            now,
        )
        .unwrap();

    let configure = poll_signaling(&mut state, now);
    assert_eq!(configure[4], code::CONFIGURE_REQUEST);
    assert!(!has_option(
        &configure,
        option::RETRANSMISSION_AND_FLOW_CONTROL
    ));
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.mode, L2capMode::Basic);
}

#[test]
fn an_unanswered_feature_query_falls_back_to_basic() {
    let now = Instant::from_micros(0);
    let (mut state, _handle, _conn_index) = inbound_ertm_state(None);

    let query = poll_signaling(&mut state, now);
    assert_eq!(query[4], code::INFORMATION_REQUEST);

    let later = now.wrapping_add(Duration::from_secs(31));
    let _effects = state.handle_timeout(later);
    let configure = poll_signaling(&mut state, later);
    assert_eq!(configure[4], code::CONFIGURE_REQUEST);
    assert!(
        !has_option(&configure, option::RETRANSMISSION_AND_FLOW_CONTROL),
        "an unanswered query must not deadlock or offer ERTM"
    );
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.mode, L2capMode::Basic);
}

fn configure_state_with_rtx(
    direction: ChannelDirection,
    accept_modes: L2capModeMask,
    rtx: Duration,
) -> (L2capState<2, 4, 64>, ConnHandle, u16, u8) {
    let now = Instant::from_micros(0);
    let mut state = L2capState::<2, 4, 64>::new(rtx, Duration::from_secs(300));
    let handle = ConnHandle::new(1).unwrap();
    state.add_connection(handle).unwrap();
    // These tests exercise the configuration state machine itself; the
    // peer's Extended Feature Mask exchange is covered separately.
    mark_peer_features(&mut state, handle);

    let configure = match direction {
        ChannelDirection::Inbound => {
            let policy = PsmPolicy::accepting(MIN_MTU)
                .with_ertm(ErtmParams::new())
                .with_accept_modes(accept_modes);
            state.register_psm(TEST_PSM, policy).unwrap();
            let mut data = std::vec::Vec::new();
            data.extend_from_slice(&TEST_PSM.to_le_bytes());
            data.extend_from_slice(&PEER_CID.to_le_bytes());
            state
                .receive(
                    handle,
                    PbFlag::Complete,
                    &signal_pdu(&command(code::CONNECTION_REQUEST, 1, &data)),
                    now,
                )
                .unwrap();
            let response = poll_signaling(&mut state, now);
            assert_eq!(response[4], code::CONNECTION_RESPONSE);
            poll_signaling(&mut state, now)
        }
        ChannelDirection::Outbound => {
            let params = L2capChannelParams::enhanced_retransmission(
                MIN_MTU,
                SegmentedParams::new(),
                ErtmParams::new(),
            )
            .with_accept_modes(accept_modes);
            let cid = state.connect_with(handle, TEST_PSM, params, now).unwrap();
            let request = poll_signaling(&mut state, now);
            assert_eq!(request[4], code::CONNECTION_REQUEST);
            let mut data = std::vec::Vec::new();
            data.extend_from_slice(&PEER_CID.to_le_bytes());
            data.extend_from_slice(&cid.raw().to_le_bytes());
            data.extend_from_slice(&0u16.to_le_bytes());
            data.extend_from_slice(&0u16.to_le_bytes());
            state
                .receive(
                    handle,
                    PbFlag::Complete,
                    &signal_pdu(&command(code::CONNECTION_RESPONSE, request[5], &data)),
                    now,
                )
                .unwrap();
            poll_signaling(&mut state, now)
        }
    };
    assert_eq!(configure[4], code::CONFIGURE_REQUEST);
    assert_eq!(
        configure[16],
        option::RETRANSMISSION_AND_FLOW_CONTROL,
        "the local preference must be ERTM"
    );

    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
    assert!(channel.local_cfg_sent);
    let local_cid = channel.local_cid;
    (state, handle, local_cid, configure[5])
}

/// Starts an outbound channel with explicit parameters, completes the
/// Connection Request/Response exchange, and returns the first local
/// Configure Request along with its identifier.
fn outbound_config_with(
    params: L2capChannelParams,
) -> (L2capState<2, 4, 64>, ConnHandle, u16, u8, std::vec::Vec<u8>) {
    let now = Instant::from_micros(0);
    let mut state = L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
    let handle = ConnHandle::new(1).unwrap();
    state.add_connection(handle).unwrap();
    mark_peer_features(&mut state, handle);
    let cid = state.connect_with(handle, TEST_PSM, params, now).unwrap();
    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::CONNECTION_REQUEST);

    let mut data = std::vec::Vec::new();
    data.extend_from_slice(&PEER_CID.to_le_bytes());
    data.extend_from_slice(&cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::CONNECTION_RESPONSE, request[5], &data)),
            now,
        )
        .unwrap();

    let configure = poll_signaling(&mut state, now);
    assert_eq!(configure[4], code::CONFIGURE_REQUEST);
    let local_cid = state.channels.iter().flatten().next().unwrap().local_cid;
    (state, handle, local_cid, configure[5], configure)
}

fn poll_signaling(state: &mut L2capState<2, 4, 64>, now: Instant) -> std::vec::Vec<u8> {
    let mut out = [0u8; 64];
    let capacity = out.len();
    let tx = state
        .poll_tx(&mut out, capacity, now)
        .expect("expected an outgoing signaling PDU");
    assert_eq!(tx.pb, PbFlag::FirstNonFlushable);
    out[..tx.len].to_vec()
}

fn signal_pdu(command: &[u8]) -> std::vec::Vec<u8> {
    let mut pdu = std::vec::Vec::new();
    pdu.extend_from_slice(&(command.len() as u16).to_le_bytes());
    pdu.extend_from_slice(&SIGNALING_CID.to_le_bytes());
    pdu.extend_from_slice(command);
    pdu
}

fn command(command_code: u8, identifier: u8, data: &[u8]) -> std::vec::Vec<u8> {
    let mut command = std::vec::Vec::new();
    command.push(command_code);
    command.push(identifier);
    command.extend_from_slice(&(data.len() as u16).to_le_bytes());
    command.extend_from_slice(data);
    command
}

fn basic_configure_request(destination_cid: u16, identifier: u8) -> std::vec::Vec<u8> {
    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[option::MTU, 2]);
    options.extend_from_slice(&MIN_MTU.to_le_bytes());
    // Spell out Basic mode so a reconfiguration of an ERTM channel explicitly
    // requests the downgrade instead of inheriting the previous mode (§4.4).
    options.extend_from_slice(&signal::encode_mode_option(
        L2capMode::Basic,
        &SegmentedParams::new(),
        &ErtmParams::new(),
    ));
    configure_request_with_flags(destination_cid, identifier, 0, &options)
}

/// An ERTM Configure Request matching [`configure_state`]'s preference, so
/// the peer direction completes without a mode switch.
fn ertm_configure_request(destination_cid: u16, identifier: u8) -> std::vec::Vec<u8> {
    ertm_configure_request_with(destination_cid, identifier, &ErtmParams::new())
}

/// An ERTM Configure Request carrying exactly `params`.
///
/// The RFC option is encoded with a fresh default [`SegmentedParams`], so a
/// test can request a non-zero timeout value that a conformant ACL-U peer would
/// not send.
fn ertm_configure_request_with(
    destination_cid: u16,
    identifier: u8,
    params: &ErtmParams,
) -> std::vec::Vec<u8> {
    ertm_configure_request_full(destination_cid, identifier, &SegmentedParams::new(), params)
}

/// An ERTM Configure Request carrying explicit segmentation and flow-control
/// parameters.
fn ertm_configure_request_full(
    destination_cid: u16,
    identifier: u8,
    segmented: &SegmentedParams,
    params: &ErtmParams,
) -> std::vec::Vec<u8> {
    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[option::MTU, 2]);
    options.extend_from_slice(&MIN_MTU.to_le_bytes());
    options.extend_from_slice(&signal::encode_rfc_mode_option(
        L2capMode::EnhancedRetransmission,
        segmented,
        params,
    ));
    options.extend_from_slice(&signal::encode_fcs_option(segmented.fcs));
    configure_request_with_flags(destination_cid, identifier, 0, &options)
}

/// An ERTM Configure Request without an FCS option, leaving the 16-bit FCS
/// default in force (§5.5).
fn ertm_configure_request_without_fcs(destination_cid: u16, identifier: u8) -> std::vec::Vec<u8> {
    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[option::MTU, 2]);
    options.extend_from_slice(&MIN_MTU.to_le_bytes());
    options.extend_from_slice(&signal::encode_rfc_mode_option(
        L2capMode::EnhancedRetransmission,
        &SegmentedParams::new(),
        &ErtmParams::new(),
    ));
    configure_request_with_flags(destination_cid, identifier, 0, &options)
}

fn configure_response(source_cid: u16, identifier: u8, result: u16) -> std::vec::Vec<u8> {
    configure_response_with_flags(source_cid, identifier, 0, result, &[])
}

fn configure_request_with_flags(
    destination_cid: u16,
    identifier: u8,
    flags: u16,
    options: &[u8],
) -> std::vec::Vec<u8> {
    let mut data = std::vec::Vec::new();
    data.extend_from_slice(&destination_cid.to_le_bytes());
    data.extend_from_slice(&flags.to_le_bytes());
    data.extend_from_slice(options);
    signal_pdu(&command(code::CONFIGURE_REQUEST, identifier, &data))
}

fn configure_response_with_flags(
    source_cid: u16,
    identifier: u8,
    flags: u16,
    result: u16,
    options: &[u8],
) -> std::vec::Vec<u8> {
    let mut data = std::vec::Vec::new();
    data.extend_from_slice(&source_cid.to_le_bytes());
    data.extend_from_slice(&flags.to_le_bytes());
    data.extend_from_slice(&result.to_le_bytes());
    data.extend_from_slice(options);
    signal_pdu(&command(code::CONFIGURE_RESPONSE, identifier, &data))
}

fn response_flags(pdu: &[u8]) -> u16 {
    u16::from_le_bytes([pdu[10], pdu[11]])
}

fn response_result(pdu: &[u8]) -> u16 {
    u16::from_le_bytes([pdu[12], pdu[13]])
}

/// An inbound channel whose local preference is Basic mode, already in
/// CONFIG with its own Configure Request outstanding.
fn basic_inbound_config() -> (L2capState<2, 4, 64>, ConnHandle, u16) {
    basic_inbound_config_with_mtu(MIN_MTU)
}

/// Like [`basic_inbound_config`], with an explicit local MTU.
fn basic_inbound_config_with_mtu(mtu: u16) -> (L2capState<2, 4, 64>, ConnHandle, u16) {
    let now = Instant::from_micros(0);
    let mut state = L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
    let handle = ConnHandle::new(1).unwrap();
    state.add_connection(handle).unwrap();
    state
        .register_psm(TEST_PSM, PsmPolicy::accepting(mtu))
        .unwrap();

    let mut data = std::vec::Vec::new();
    data.extend_from_slice(&TEST_PSM.to_le_bytes());
    data.extend_from_slice(&PEER_CID.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::CONNECTION_REQUEST, 1, &data)),
            now,
        )
        .unwrap();
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONNECTION_RESPONSE);
    let configure = poll_signaling(&mut state, now);
    assert_eq!(configure[4], code::CONFIGURE_REQUEST);

    let local_cid = state
        .channels
        .iter()
        .flatten()
        .next()
        .expect("channel created")
        .local_cid;
    (state, handle, local_cid)
}

/// A state-1 channel that prefers ERTM accepts the peer's Basic request
/// immediately, even while its own ERTM request is outstanding, and then
/// re-issues its Configure Request in Basic.
fn state1_downgrade_is_accepted(direction: ChannelDirection) {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, our_request) =
        configure_state(direction, L2capModeMask::ALL);

    state
        .receive(
            handle,
            PbFlag::Complete,
            &basic_configure_request(local_cid, 9),
            now,
        )
        .unwrap();

    // Basic wins in state 1: answer positively instead of deferring behind
    // the outstanding request or rejecting the peer's mode.
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 9, "the response keeps the request identifier");
    assert_eq!(
        u16::from_le_bytes([response[12], response[13]]),
        config_result::SUCCESS
    );
    assert_eq!(
        &response[14..],
        &[
            option::MTU,
            2,
            MIN_MTU.to_le_bytes()[0],
            MIN_MTU.to_le_bytes()[1],
        ],
        "a Basic accept must carry only the agreed MTU option, not an RFC option"
    );

    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.mode, L2capMode::Basic);
    assert_eq!(channel.remote_mode, Some(L2capMode::Basic));
    assert!(channel.local_cfg_superseded);

    // The answer to the superseded ERTM request is ignored; it triggers the
    // replacement request, which now proposes Basic.
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(
                local_cid,
                our_request,
                config_result::UNACCEPTABLE_PARAMETERS,
            ),
            now,
        )
        .unwrap();
    let replacement = poll_signaling(&mut state, now);
    assert_eq!(replacement[4], code::CONFIGURE_REQUEST);
    assert_eq!(
        &replacement[12..],
        &[
            option::MTU,
            2,
            MIN_MTU.to_le_bytes()[0],
            MIN_MTU.to_le_bytes()[1],
        ],
        "the replacement request must propose Basic"
    );

    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.mode, L2capMode::Basic);
    assert_eq!(channel.remote_mode, Some(L2capMode::Basic));
    assert!(!channel.local_cfg_superseded);
    assert!(!channel.local_cfg_rsp_received);
}

/// A mode the channel genuinely requires (state 2) is refused and the channel
/// is disconnected, per §5.4 state 2.
fn required_mode_is_rejected(direction: ChannelDirection) {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) =
        configure_state(direction, L2capModeMask::ENHANCED_RETRANSMISSION);

    state
        .receive(
            handle,
            PbFlag::Complete,
            &basic_configure_request(local_cid, 9),
            now,
        )
        .unwrap();

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 9);
    assert_eq!(
        u16::from_le_bytes([response[12], response[13]]),
        config_result::UNACCEPTABLE_PARAMETERS
    );
    assert_eq!(
        &response[14..16],
        &[option::RETRANSMISSION_AND_FLOW_CONTROL, 9],
        "the rejection must propose the retransmission option"
    );
    assert_eq!(response[16], L2capMode::EnhancedRetransmission.as_raw());

    // §5.4 state 2: the channel must be disconnected. Our own Configure
    // Request is still outstanding, so the Disconnection Request is deferred.
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
    assert_eq!(channel.state, ChannelState::WaitDisconnect);
    assert!(channel.disconnect_deferred);
    let mut out = [0u8; 64];
    assert!(state.poll_tx(&mut out, 64, now).is_none());

    // Its response releases the transaction and sends the Disconnection
    // Request.
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, configure_id, config_result::SUCCESS),
            now,
        )
        .unwrap();
    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::DISCONNECTION_REQUEST);
}

#[test]
fn state1_downgrade_is_accepted_in_both_directions() {
    state1_downgrade_is_accepted(ChannelDirection::Inbound);
    state1_downgrade_is_accepted(ChannelDirection::Outbound);
}

#[test]
fn required_mode_is_rejected_in_both_directions() {
    required_mode_is_rejected(ChannelDirection::Inbound);
    required_mode_is_rejected(ChannelDirection::Outbound);
}

#[test]
fn best_effort_qos_is_accepted_without_a_qos_response() {
    let now = Instant::from_micros(0);
    for service_type in [0x00, 0x01] {
        let (mut state, handle, local_cid) = basic_inbound_config();

        let mut qos = [0u8; signal::QOS_OPTION_LEN + 2];
        qos[0] = option::QOS;
        qos[1] = signal::QOS_OPTION_LEN as u8;
        qos[3] = service_type;
        let mut options = std::vec::Vec::new();
        options.extend_from_slice(&[option::MTU, 2]);
        options.extend_from_slice(&MIN_MTU.to_le_bytes());
        options.extend_from_slice(&qos);

        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_request_with_flags(local_cid, 9, 0, &options),
                now,
            )
            .unwrap();

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE);
        assert_eq!(
            u16::from_le_bytes([response[12], response[13]]),
            config_result::SUCCESS,
            "service type {service_type:#04x}"
        );
        assert_eq!(
            &response[14..],
            &[
                option::MTU,
                2,
                MIN_MTU.to_le_bytes()[0],
                MIN_MTU.to_le_bytes()[1],
            ],
            "Best effort may omit the QoS option from the response"
        );
    }
}

/// §5.1: a positive Basic-mode Configure Response advertises the actual agreed
/// MTU, clamped to the local capability and the requester's request.
#[test]
fn basic_configure_accept_advertises_agreed_mtu() {
    let now = Instant::from_micros(0);

    // The peer requests a larger MTU than the local 64-octet capability.
    let (mut state, handle, local_cid) = basic_inbound_config_with_mtu(64);
    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[option::MTU, 2]);
    options.extend_from_slice(&512u16.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(local_cid, 9, 0, &options),
            now,
        )
        .unwrap();
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response_result(&response), config_result::SUCCESS);
    assert_eq!(
        &response[14..],
        &[option::MTU, 2, 64, 0],
        "the response must clamp the MTU to the local capability"
    );

    // The peer requests a smaller MTU than the local cap; the agreed value is
    // the requester's value.
    let (mut state, handle, local_cid) = basic_inbound_config_with_mtu(64);
    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[option::MTU, 2]);
    options.extend_from_slice(&MIN_MTU.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(local_cid, 9, 0, &options),
            now,
        )
        .unwrap();
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response_result(&response), config_result::SUCCESS);
    assert_eq!(
        &response[14..],
        &[
            option::MTU,
            2,
            MIN_MTU.to_le_bytes()[0],
            MIN_MTU.to_le_bytes()[1],
        ],
        "the response must advertise the requester's smaller MTU"
    );
}

#[test]
fn guaranteed_qos_is_rejected_with_a_best_effort_proposal() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = basic_inbound_config();

    let mut qos = [0u8; signal::QOS_OPTION_LEN + 2];
    qos[0] = option::QOS;
    qos[1] = signal::QOS_OPTION_LEN as u8;
    qos[3] = 0x02; // Guaranteed
    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[option::MTU, 2]);
    options.extend_from_slice(&MIN_MTU.to_le_bytes());
    options.extend_from_slice(&qos);

    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(local_cid, 9, 0, &options),
            now,
        )
        .unwrap();

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 9);
    assert_eq!(
        u16::from_le_bytes([response[12], response[13]]),
        config_result::UNACCEPTABLE_PARAMETERS
    );
    assert_eq!(
        &response[14..],
        &signal::encode_qos_best_effort_option(),
        "the rejection must propose Best effort"
    );

    // The requester may retry; the channel stays in CONFIG.
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.state, ChannelState::Config);
}

/// Returns a channel in CONFIG with no outstanding signaling request.
fn settled_config(direction: ChannelDirection) -> (L2capState<2, 4, 64>, ConnHandle, u16) {
    let (mut state, handle, local_cid, _) = configure_state(direction, L2capModeMask::ALL);
    let conn_index = state.connection_index(handle).unwrap();
    if let Some(conn) = state.connections[conn_index].as_mut() {
        // The test starts from a settled CONFIG channel, not one waiting
        // for its own Configure Response.
        conn.pending = None;
    }
    (state, handle, local_cid)
}

fn disconnect_in_config_sends_request_and_waits(direction: ChannelDirection) {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = settled_config(direction);
    let remote_cid = remote_cid_of(&state, local_cid);

    let effects = state
        .disconnect(ChannelId::from_raw(local_cid), now)
        .unwrap();
    assert!(effects.is_empty(), "the close is reported on completion");

    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert_eq!(channel.state, ChannelState::WaitDisconnect);
    assert!(!channel.disconnect_deferred);

    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::DISCONNECTION_REQUEST);
    assert_eq!(u16::from_le_bytes([request[8], request[9]]), remote_cid);
    assert_eq!(u16::from_le_bytes([request[10], request[11]]), local_cid);

    // The peer's response completes the transaction and closes the
    // channel exactly once.
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &disconnection(
                code::DISCONNECTION_RESPONSE,
                request[5],
                remote_cid,
                local_cid,
            ),
            now,
        )
        .unwrap();
    assert!(matches!(
        effects.as_slice(),
        [L2capEvent::ChannelClosed { cid, .. }] if *cid == ChannelId::from_raw(local_cid)
    ));
    assert!(
        state
            .channels
            .iter()
            .flatten()
            .all(|channel| channel.local_cid != local_cid)
    );
    let conn_index = state.connection_index(handle).unwrap();
    assert!(
        state.connections[conn_index]
            .as_ref()
            .unwrap()
            .pending
            .is_none()
    );
}

#[test]
fn disconnect_in_config_sends_request_and_waits_in_both_directions() {
    disconnect_in_config_sends_request_and_waits(ChannelDirection::Inbound);
    disconnect_in_config_sends_request_and_waits(ChannelDirection::Outbound);
}

#[test]
fn disconnect_in_wait_connect_is_local() {
    let now = Instant::from_micros(0);
    let mut state = L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
    let handle = ConnHandle::new(1).unwrap();
    state
        .register_psm(TEST_PSM, PsmPolicy::manual(MIN_MTU))
        .unwrap();
    state.add_connection(handle).unwrap();

    let mut data = std::vec::Vec::new();
    data.extend_from_slice(&TEST_PSM.to_le_bytes());
    data.extend_from_slice(&PEER_CID.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::CONNECTION_REQUEST, 1, &data)),
            now,
        )
        .unwrap();

    // A manual policy holds the request but still tells the peer it is pending.
    let pending = poll_signaling(&mut state, now);
    assert_eq!(pending[4], code::CONNECTION_RESPONSE);
    assert_eq!(
        u16::from_le_bytes([pending[12], pending[13]]),
        ConnectionResult::Pending.as_raw()
    );

    let local_cid = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.state == ChannelState::WaitConnect)
        .unwrap()
        .local_cid;

    let effects = state
        .disconnect(ChannelId::from_raw(local_cid), now)
        .unwrap();
    assert!(matches!(
        effects.as_slice(),
        [L2capEvent::ChannelClosed { cid, .. }] if *cid == ChannelId::from_raw(local_cid)
    ));
    assert!(
        state
            .channels
            .iter()
            .flatten()
            .all(|channel| channel.local_cid != local_cid)
    );
    // §4.3: the Pending response must be followed by a final refusal; no
    // Disconnection Request is sent because no channel was established.
    let refusal = poll_signaling(&mut state, now);
    assert_eq!(refusal[4], code::CONNECTION_RESPONSE);
    assert_eq!(refusal[5], 1);
    assert_eq!(
        response_result(&refusal),
        ConnectionResult::NoResourcesAvailable.as_raw()
    );
    let mut out = [0u8; 64];
    assert!(state.poll_tx(&mut out, 64, now).is_none());
}

#[test]
fn disconnect_in_config_defers_behind_own_configure_request() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) =
        configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

    let effects = state
        .disconnect(ChannelId::from_raw(local_cid), now)
        .unwrap();
    assert!(effects.is_empty());
    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert_eq!(channel.state, ChannelState::WaitDisconnect);
    assert!(channel.disconnect_deferred);

    // The signaling transaction is still owned by the Configure Request,
    // so the Disconnection Request must wait.
    let mut out = [0u8; 64];
    assert!(state.poll_tx(&mut out, 64, now).is_none());

    // A successful Configure Response releases the transaction, after which
    // the deferred Disconnection Request is sent before anything else.
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, configure_id, config_result::SUCCESS),
            now,
        )
        .unwrap();
    assert!(effects.is_empty(), "the channel is not open or closed yet");
    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::DISCONNECTION_REQUEST);
    let remote_cid = u16::from_le_bytes([request[8], request[9]]);
    assert_eq!(u16::from_le_bytes([request[10], request[11]]), local_cid);

    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert_eq!(channel.state, ChannelState::WaitDisconnect);
    assert!(!channel.disconnect_deferred);

    // The peer's response closes the channel normally, once.
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &disconnection(
                code::DISCONNECTION_RESPONSE,
                request[5],
                remote_cid,
                local_cid,
            ),
            now,
        )
        .unwrap();
    assert!(matches!(
        effects.as_slice(),
        [L2capEvent::ChannelClosed { cid, .. }] if *cid == ChannelId::from_raw(local_cid)
    ));
}

/// Advances a channel straight to OPEN so the disconnection paths can be
/// exercised without replaying the whole configuration exchange.
fn open_channel_with_modes(
    direction: ChannelDirection,
    accept_modes: L2capModeMask,
) -> (L2capState<2, 4, 64>, ConnHandle, u16) {
    let (mut state, handle, local_cid, _) = configure_state(direction, accept_modes);
    force_open(&mut state, handle, local_cid);
    (state, handle, local_cid)
}

fn open_channel(direction: ChannelDirection) -> (L2capState<2, 4, 64>, ConnHandle, u16) {
    open_channel_with_modes(direction, L2capModeMask::ALL)
}

/// Puts an existing channel straight into OPEN and releases its outstanding
/// Configure transaction.
fn force_open(state: &mut L2capState<2, 4, 64>, handle: ConnHandle, local_cid: u16) {
    let conn_index = state.connection_index(handle).unwrap();
    if let Some(conn) = state.connections[conn_index].as_mut() {
        conn.pending = None;
    }
    if let Some(channel) = state
        .channels
        .iter_mut()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
    {
        channel.state = ChannelState::Open;
        channel.deadline = None;
    }
}

/// §4.3: a successful Connection Response whose DCID is already the remote
/// CID of another channel on the link must not establish the new channel.
#[test]
fn connection_response_reusing_a_peer_cid_closes_only_the_new_channel() {
    let now = Instant::from_micros(0);
    let (mut state, handle, first_cid) = open_channel(ChannelDirection::Outbound);
    let first = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == first_cid)
        .expect("the first channel must exist");
    let peer_cid = first.remote_cid.expect("the first channel has a peer CID");
    let first_state = first.state;

    let second_cid = state
        .connect_with(handle, TEST_PSM, L2capChannelParams::basic(MIN_MTU), now)
        .unwrap();
    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::CONNECTION_REQUEST);

    // The peer answers the second connect with the CID it already assigned
    // to the first channel.
    let mut data = std::vec::Vec::new();
    data.extend_from_slice(&peer_cid.to_le_bytes());
    data.extend_from_slice(&second_cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::CONNECTION_RESPONSE, request[5], &data)),
            now,
        )
        .unwrap();

    assert!(
        effects.iter().any(
            |effect| matches!(effect, L2capEvent::ChannelClosed { cid, .. } if *cid == second_cid)
        ),
        "the duplicate-DCID channel must be closed: {effects:?}"
    );
    assert!(
        state
            .channels
            .iter()
            .flatten()
            .all(|channel| channel.local_cid != second_cid.raw())
    );

    // The first channel keeps its peer CID and state.
    let first = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == first_cid)
        .expect("the first channel must survive");
    assert_eq!(first.remote_cid, Some(peer_cid));
    assert_eq!(first.state, first_state);
}

fn disconnection(
    command_code: u8,
    identifier: u8,
    destination_cid: u16,
    source_cid: u16,
) -> std::vec::Vec<u8> {
    let mut data = std::vec::Vec::new();
    data.extend_from_slice(&destination_cid.to_le_bytes());
    data.extend_from_slice(&source_cid.to_le_bytes());
    signal_pdu(&command(command_code, identifier, &data))
}

fn remote_cid_of(state: &L2capState<2, 4, 64>, local_cid: u16) -> u16 {
    state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .and_then(|channel| channel.remote_cid)
        .unwrap()
}

/// Vol 3 Part A §6.1.5 Table 6.7: an acceptable Configure Request on an OPEN
/// channel is a reconfiguration. The channel re-enters CONFIG, the reverse
/// direction is renegotiated, and it returns to OPEN once both directions
/// are configured. The peer's mode wins per the §5.4 state-1 rule.
#[test]
fn configure_request_in_open_reconfigures_and_reopens() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_channel(ChannelDirection::Outbound);

    // The channel prefers ERTM; the peer proposes Basic, which wins in
    // state 1 and is followed in both directions.
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &basic_configure_request(local_cid, 9),
            now,
        )
        .unwrap();
    assert!(
        matches!(
            effects.as_slice(),
            [L2capEvent::Reconfiguring { cid, mtu, .. }]
                if *cid == ChannelId::from_raw(local_cid) && *mtu == MIN_MTU
        ),
        "the peer request must start a reconfiguration: {effects:?}"
    );

    // The replacement request is sent before the response, while the peer
    // is still configuring.
    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::CONFIGURE_REQUEST);
    assert_eq!(
        &request[12..],
        &[],
        "unchanged MTU and Basic mode omit every option (§4.4)"
    );
    let reverse_id = request[5];

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 9, "the response keeps the request identifier");
    assert_eq!(response_result(&response), config_result::SUCCESS);

    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.state, ChannelState::Config);
    assert_eq!(channel.mode, L2capMode::Basic);
    assert_eq!(channel.remote_mode, Some(L2capMode::Basic));
    assert_eq!(channel.remote_mtu, Some(MIN_MTU));
    assert!(channel.remote_cfg_received);
    assert!(channel.remote_cfg_rsp_sent);
    assert!(channel.local_cfg_sent);
    assert!(!channel.local_cfg_rsp_received);

    // The reverse direction completes; the channel reopens exactly once and
    // is reported as a reconfiguration, not as a second open.
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, reverse_id, config_result::SUCCESS),
            now,
        )
        .unwrap();
    assert!(
        matches!(
            effects.as_slice(),
            [L2capEvent::Reconfigured { cid, mtu, .. }]
                if *cid == ChannelId::from_raw(local_cid) && *mtu == MIN_MTU
        ),
        "expected one reconfiguration completion: {effects:?}"
    );
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.state, ChannelState::Open);
    assert_eq!(channel.remote_mtu, Some(MIN_MTU));

    // A duplicate response cannot open the channel a second time.
    let duplicate = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, reverse_id, config_result::SUCCESS),
            now,
        )
        .unwrap();
    assert!(duplicate.is_empty());
    assert_eq!(state.protocol_errors, 1);
    assert_eq!(
        state
            .channels
            .iter()
            .flatten()
            .filter(|channel| channel.local_cid == local_cid)
            .count(),
        1
    );
}

/// A reconfiguration that keeps the mode still renegotiates both
/// directions: the response is accepted, then the stack sends its own
/// Configure Request and only reopens when that is answered.
#[test]
fn configure_request_in_open_renegotiates_both_directions() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_channel(ChannelDirection::Inbound);
    let remote_cid = remote_cid_of(&state, local_cid);

    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[option::MTU, 2]);
    options.extend_from_slice(&512u16.to_le_bytes());
    options.extend_from_slice(&signal::encode_rfc_request_option(
        L2capMode::EnhancedRetransmission,
        &SegmentedParams::new(),
        &ErtmParams::new(),
    ));
    options.extend_from_slice(&signal::encode_fcs_option(true));
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(local_cid, 7, 0, &options),
            now,
        )
        .unwrap();
    assert!(
        matches!(
            effects.as_slice(),
            [L2capEvent::Reconfiguring { mtu: 512, .. }]
        ),
        "the request must start a reconfiguration: {effects:?}"
    );

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 7);
    assert_eq!(response_result(&response), config_result::SUCCESS);

    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::CONFIGURE_REQUEST);
    assert_eq!(
        u16::from_le_bytes([request[8], request[9]]),
        remote_cid,
        "the reverse request addresses the peer channel"
    );
    let reverse_id = request[5];

    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.state, ChannelState::Config);
    assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
    assert_eq!(channel.remote_mtu, Some(512));
    assert!(channel.local_cfg_sent);
    assert!(!channel.local_cfg_rsp_received);

    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, reverse_id, config_result::SUCCESS),
            now,
        )
        .unwrap();
    assert!(
        matches!(
            effects.as_slice(),
            [L2capEvent::Reconfigured { mtu: 512, .. }]
        ),
        "expected a reconfiguration completion: {effects:?}"
    );
    assert_eq!(
        state
            .channels
            .iter()
            .flatten()
            .next()
            .map(|channel| channel.state),
        Some(ChannelState::Open)
    );
    assert_eq!(
        state
            .channels
            .iter()
            .flatten()
            .next()
            .and_then(|channel| channel.remote_mtu),
        Some(512)
    );
}

/// A mode change from Streaming to ERTM on an OPEN channel follows the state-1
/// precedence rule and reopens in the requested mode.
#[test]
fn mode_upgrade_in_open_is_accepted() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = basic_inbound_config();
    if let Some(channel) = state
        .channels
        .iter_mut()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
    {
        let mut params = channel.params;
        params.mode = L2capMode::Streaming;
        params.flush_timeout = Some(100);
        channel.set_params(params);
        channel.accept_modes = L2capModeMask::ALL;
    }
    force_open(&mut state, handle, local_cid);

    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &ertm_configure_request(local_cid, 5),
            now,
        )
        .unwrap();
    assert!(
        matches!(effects.as_slice(), [L2capEvent::Reconfiguring { .. }]),
        "the request must start a reconfiguration: {effects:?}"
    );

    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::CONFIGURE_REQUEST);
    assert!(
        !has_option(&request, option::MTU),
        "the unchanged local MTU is omitted in a reconfiguration"
    );
    assert_eq!(request[12], option::RETRANSMISSION_AND_FLOW_CONTROL);
    assert_eq!(
        request[14],
        L2capMode::EnhancedRetransmission.as_raw(),
        "the reverse request must propose ERTM"
    );
    let reverse_id = request[5];

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 5);

    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.state, ChannelState::Config);
    assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
    assert_eq!(channel.remote_mode, Some(L2capMode::EnhancedRetransmission));

    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, reverse_id, config_result::SUCCESS),
            now,
        )
        .unwrap();
    assert!(
        matches!(effects.as_slice(), [L2capEvent::Reconfigured { .. }]),
        "expected a reconfiguration completion: {effects:?}"
    );
    assert_eq!(
        state
            .channels
            .iter()
            .flatten()
            .next()
            .map(|channel| channel.mode),
        Some(L2capMode::EnhancedRetransmission)
    );
}

/// §5.4 state 1: Basic has the highest precedence. An ERTM proposal on an OPEN
/// Basic channel is refused with a negative response proposing Basic, and the
/// channel stays OPEN with its mode unchanged.
#[test]
fn basic_precedence_rejects_ertm_in_open_reconfiguration() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = basic_inbound_config();
    if let Some(channel) = state
        .channels
        .iter_mut()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
    {
        channel.accept_modes = L2capModeMask::ALL;
    }
    force_open(&mut state, handle, local_cid);

    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &ertm_configure_request(local_cid, 5),
            now,
        )
        .unwrap();
    assert!(
        effects.is_empty(),
        "no reconfiguration may start: {effects:?}"
    );

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 5);
    assert_eq!(
        response_result(&response),
        config_result::UNACCEPTABLE_PARAMETERS
    );
    assert_eq!(
        response[16],
        L2capMode::Basic.as_raw(),
        "the rejection must propose the higher-precedence local mode"
    );
    let mut out = [0u8; 64];
    assert!(state.poll_tx(&mut out, 64, now).is_none());

    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.state, ChannelState::Open);
    assert_eq!(channel.mode, L2capMode::Basic);
    assert!(channel.mode_conflict_rejected);
}

/// A reconfiguration whose reverse request cannot be sent yet (a sibling
/// transaction owns the signaling channel) waits for it instead of
/// deadlocking, and the requested direction is still answered immediately.
#[test]
fn reconfiguration_waits_for_a_sibling_transaction_without_deadlocking() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_channel(ChannelDirection::Inbound);
    let conn_index = state.connection_index(handle).unwrap();
    // A sibling channel's Connection Request now owns the signaling
    // transaction.
    let _sibling = state
        .connect_with(handle, TEST_PSM, L2capChannelParams::basic(MIN_MTU), now)
        .unwrap();

    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &basic_configure_request(local_cid, 9),
            now,
        )
        .unwrap();
    assert!(matches!(
        effects.as_slice(),
        [L2capEvent::Reconfiguring { .. }]
    ));
    assert_eq!(
        state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
            .map(|channel| channel.state),
        Some(ChannelState::Config)
    );
    assert_eq!(
        state.next_deadline(),
        Some(now.wrapping_add(Duration::from_secs(30))),
        "the reconfiguration must be bounded by RTX while it waits"
    );

    // The sibling's Connection Request is queued first, then this stack's
    // positive response. The reverse Configure Request must wait.
    let sibling_request = poll_signaling(&mut state, now);
    assert_eq!(sibling_request[4], code::CONNECTION_REQUEST);
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 9);
    let mut out = [0u8; 64];
    assert!(
        state.poll_tx(&mut out, 64, now).is_none(),
        "the reverse request must wait for the sibling transaction"
    );

    // The sibling transaction ends; the pending replacement request is
    // sent for the reverse direction.
    state.connections[conn_index].as_mut().unwrap().pending = None;
    let _ = state.start_next_configuration(conn_index, now);
    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::CONFIGURE_REQUEST);
    assert_eq!(
        u16::from_le_bytes([request[8], request[9]]),
        remote_cid_of(&state, local_cid)
    );
}

/// An unacceptable request on an OPEN channel is refused and leaves the
/// channel open with its previous parameters, without a half-applied
/// reconfiguration or a spurious reverse request.
#[test]
fn unacceptable_configure_request_in_open_keeps_the_channel_open() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_channel_with_modes(
        ChannelDirection::Outbound,
        L2capModeMask::ENHANCED_RETRANSMISSION,
    );

    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &basic_configure_request(local_cid, 9),
            now,
        )
        .unwrap();
    assert!(
        effects.is_empty(),
        "a refused reconfiguration must not report a state change: {effects:?}"
    );

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 9);
    assert_eq!(
        response_result(&response),
        config_result::UNACCEPTABLE_PARAMETERS
    );
    assert_eq!(
        &response[14..16],
        &[option::RETRANSMISSION_AND_FLOW_CONTROL, 9],
        "the rejection must propose the required mode"
    );
    let mut out = [0u8; 64];
    assert!(
        state.poll_tx(&mut out, 64, now).is_none(),
        "no reverse Configure Request may be sent for a refused reconfiguration"
    );

    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.state, ChannelState::Open);
    assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
    assert_eq!(channel.remote_mtu, None, "the request must not be applied");
    assert!(!channel.remote_cfg_received);
}

/// Opens an ERTM channel through the full two-phase exchange, so the live
/// [`SegmentedChannel`] exists and `remote_ertm` holds the peer's request.
fn open_ertm_channel() -> (L2capState<2, 4, 64>, ConnHandle, u16) {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) =
        configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, configure_id, config_result::SUCCESS),
            now,
        )
        .unwrap();
    state
        .receive(
            handle,
            PbFlag::Complete,
            &ertm_configure_request(local_cid, 2),
            now,
        )
        .unwrap();
    // Drain the positive response queued for the peer's request.
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response_result(&response), config_result::SUCCESS);

    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .expect("channel exists");
    assert_eq!(channel.state, ChannelState::Open);
    assert!(channel.segmented.is_some(), "the ERTM engine must be live");
    assert_eq!(channel.remote_segmented, Some(SegmentedParams::new()));
    assert_eq!(
        channel.remote_ertm,
        Some(ErtmParams::new().request_timeouts())
    );
    (state, handle, local_cid)
}

/// A connection request on another channel waits up to 30 s, but a lost I-frame
/// must still be retransmitted after two.
#[test]
fn next_deadline_keeps_the_retransmission_timer_visible() {
    let now = Instant::ZERO;
    let (mut state, handle, cid) = open_ertm_channel();
    state.send(ChannelId::from_raw(cid), b"lost").unwrap();
    let mut out = [0u8; 128];
    assert!(state.poll_tx(&mut out, 128, now).is_some());
    let retransmission = state.next_deadline();
    assert!(retransmission.is_some());

    state.connect(handle, TEST_PSM, now).unwrap();
    assert_eq!(state.next_deadline(), retransmission);
}

/// §5.4: a post-OPEN reconfiguration may change the Retransmission and
/// Monitor timeouts. The accepted values are applied to the live channel
/// and advertised in the positive response.
#[test]
fn post_open_reconfiguration_applies_timeout_changes() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_ertm_channel();

    let mut requested = ErtmParams::new();
    requested.retransmission_timeout = 5_000;
    requested.monitor_timeout = 12_000;
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &ertm_configure_request_with(local_cid, 11, &requested),
            now,
        )
        .unwrap();
    assert!(
        matches!(effects.as_slice(), [L2capEvent::Reconfiguring { .. }]),
        "the timeout change must start a reconfiguration: {effects:?}"
    );

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 11);
    assert_eq!(response_result(&response), config_result::SUCCESS);
    // MTU + RFC + FCS: the RFC option starts after the 4-byte MTU option.
    let rfc = &response[18..29];
    assert_eq!(rfc[0], option::RETRANSMISSION_AND_FLOW_CONTROL);
    assert_eq!(
        u16::from_le_bytes([rfc[5], rfc[6]]),
        5_000,
        "the response must advertise the applied Retransmission timeout"
    );
    assert_eq!(
        u16::from_le_bytes([rfc[7], rfc[8]]),
        12_000,
        "the response must advertise the applied Monitor timeout"
    );

    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert_eq!(channel.state, ChannelState::Config);
    assert_eq!(channel.params.ertm.retransmission_timeout, 5_000);
    assert_eq!(channel.params.ertm.monitor_timeout, 12_000);
    assert_eq!(
        channel.segmented.as_ref().unwrap().timeouts(),
        (Duration::from_millis(5_000), Duration::from_millis(12_000)),
        "the live reliability timers must be updated"
    );

    // The reverse direction completes and the channel returns to OPEN with
    // the renegotiated timers still in force.
    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::CONFIGURE_REQUEST);
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, request[5], config_result::SUCCESS),
            now,
        )
        .unwrap();
    assert!(
        matches!(effects.as_slice(), [L2capEvent::Reconfigured { .. }]),
        "expected a reconfiguration completion: {effects:?}"
    );
    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert_eq!(channel.state, ChannelState::Open);
    assert_eq!(
        channel.segmented.as_ref().unwrap().timeouts(),
        (Duration::from_millis(5_000), Duration::from_millis(12_000))
    );
}

/// §5.4: a post-OPEN reconfiguration that changes any other ERTM parameter
/// is refused with `Unacceptable Parameters`, and the channel stays OPEN
/// with its previous values.
#[test]
fn post_open_reconfiguration_rejects_forbidden_parameter_changes() {
    let now = Instant::from_micros(0);

    let base = ErtmParams::new();
    let mut tx_window = base;
    tx_window.tx_window = 8;
    let mut max_transmit = base;
    max_transmit.max_transmit = 7;
    let mut mps = SegmentedParams::new();
    mps.mps = 48;
    let mut fcs = SegmentedParams::new();
    fcs.fcs = false;

    for (label, requested_segmented, requested_ertm) in [
        ("tx_window", SegmentedParams::new(), tx_window),
        ("max_transmit", SegmentedParams::new(), max_transmit),
        ("mps", mps, ErtmParams::new()),
        ("fcs", fcs, ErtmParams::new()),
    ] {
        let (mut state, handle, local_cid) = open_ertm_channel();
        let channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
            .unwrap();
        let old_params = channel.params.ertm;
        let old_segmented = channel.params.segmented;
        let old_remote = channel.remote_ertm;
        let old_remote_segmented = channel.remote_segmented;
        let old_timeouts = channel.segmented.as_ref().unwrap().timeouts();

        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &ertm_configure_request_full(local_cid, 12, &requested_segmented, &requested_ertm),
                now,
            )
            .unwrap();
        assert!(
            effects.is_empty(),
            "{label}: a refused reconfiguration must not change state: {effects:?}"
        );

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE, "{label}");
        assert_eq!(
            response_result(&response),
            config_result::UNACCEPTABLE_PARAMETERS,
            "{label}: the change must be refused"
        );
        assert_eq!(
            response[14],
            option::RETRANSMISSION_AND_FLOW_CONTROL,
            "{label}: the rejection must propose acceptable ERTM values"
        );
        let mut out = [0u8; 64];
        assert!(
            state.poll_tx(&mut out, 64, now).is_none(),
            "{label}: no reverse request may be sent"
        );

        let channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
            .unwrap();
        assert_eq!(channel.state, ChannelState::Open, "{label}");
        assert_eq!(channel.params.ertm, old_params, "{label}: local params");
        assert_eq!(
            channel.params.segmented, old_segmented,
            "{label}: local segmentation params"
        );
        assert_eq!(channel.remote_ertm, old_remote, "{label}: remote params");
        assert_eq!(
            channel.remote_segmented, old_remote_segmented,
            "{label}: remote segmentation params"
        );
        assert_eq!(
            channel.segmented.as_ref().unwrap().timeouts(),
            old_timeouts,
            "{label}: live timers must be untouched"
        );
    }
}

/// §5.1: an ERTM channel's MTU may not be reconfigured to a smaller size. A
/// request that shrinks the peer receive MTU is refused with Unacceptable
/// Parameters and the channel stays OPEN with its previous value.
#[test]
fn post_open_reconfiguration_rejects_a_smaller_mtu() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_ertm_channel();
    // The helper opens with the minimum MTU; raise it so a shrink is possible.
    if let Some(channel) = state
        .channels
        .iter_mut()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
    {
        channel.remote_mtu = Some(600);
    }

    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[option::MTU, 2]);
    options.extend_from_slice(&500u16.to_le_bytes());
    options.extend_from_slice(&signal::encode_rfc_mode_option(
        L2capMode::EnhancedRetransmission,
        &SegmentedParams::new(),
        &ErtmParams::new(),
    ));
    options.extend_from_slice(&signal::encode_fcs_option(true));
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(local_cid, 21, 0, &options),
            now,
        )
        .unwrap();
    assert!(
        effects.is_empty(),
        "a refused reconfiguration must not change state: {effects:?}"
    );

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 21);
    assert_eq!(
        response_result(&response),
        config_result::UNACCEPTABLE_PARAMETERS
    );
    assert_eq!(
        response[14],
        option::MTU,
        "the rejection must propose an acceptable MTU"
    );
    let mut out = [0u8; 64];
    assert!(
        state.poll_tx(&mut out, 64, now).is_none(),
        "no reverse request may be sent"
    );

    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert_eq!(channel.state, ChannelState::Open);
    assert_eq!(channel.remote_mtu, Some(600), "the MTU must not shrink");
}

/// §5.1: a positive Configure Response may not shrink an ERTM channel's MTU
/// during a reconfiguration; the value in force is kept.
#[test]
fn reconfiguration_ignores_a_smaller_configure_response_mtu() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_ertm_channel();
    if let Some(channel) = state
        .channels
        .iter_mut()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
    {
        channel.local_mtu = 64;
        channel.params.mtu = 64;
    }

    // A peer-initiated reconfiguration that keeps ERTM and the current MTU.
    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[option::MTU, 2]);
    options.extend_from_slice(&MIN_MTU.to_le_bytes());
    options.extend_from_slice(&signal::encode_rfc_mode_option(
        L2capMode::EnhancedRetransmission,
        &SegmentedParams::new(),
        &ErtmParams::new(),
    ));
    options.extend_from_slice(&signal::encode_fcs_option(true));
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(local_cid, 7, 0, &options),
            now,
        )
        .unwrap();
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::CONFIGURE_REQUEST);
    let reverse_id = request[5];

    // The peer answers positively but proposes a smaller receive MTU.
    let mut rsp_options = std::vec::Vec::new();
    rsp_options.extend_from_slice(&[option::MTU, 2]);
    rsp_options.extend_from_slice(&MIN_MTU.to_le_bytes());
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(
                local_cid,
                reverse_id,
                0,
                config_result::SUCCESS,
                &rsp_options,
            ),
            now,
        )
        .unwrap();
    assert!(
        matches!(effects.as_slice(), [L2capEvent::Reconfigured { .. }]),
        "expected a reconfiguration completion: {effects:?}"
    );

    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert_eq!(channel.state, ChannelState::Open);
    assert_eq!(channel.local_mtu, 64, "the local MTU must not shrink");
    assert_eq!(channel.params.mtu, 64);
}

/// A post-OPEN switch to Basic follows the state-1 precedence rule and
/// tears down the ERTM engine so no stale sequence state survives.
#[test]
fn post_open_basic_downgrade_drops_the_ertm_engine() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_ertm_channel();

    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &basic_configure_request(local_cid, 13),
            now,
        )
        .unwrap();
    assert!(
        matches!(effects.as_slice(), [L2capEvent::Reconfiguring { .. }]),
        "the mode change must start a reconfiguration: {effects:?}"
    );

    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert_eq!(channel.state, ChannelState::Config);
    assert_eq!(channel.mode, L2capMode::Basic);
    assert!(
        channel.segmented.is_none(),
        "the ERTM engine must be dropped"
    );
    assert_eq!(channel.remote_ertm, None);

    // The reverse direction completes in Basic and no ERTM engine returns.
    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::CONFIGURE_REQUEST);
    assert_eq!(
        &request[12..],
        &[],
        "unchanged MTU and Basic mode omit every option (§4.4)"
    );
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, request[5], config_result::SUCCESS),
            now,
        )
        .unwrap();
    assert!(
        matches!(effects.as_slice(), [L2capEvent::Reconfigured { .. }]),
        "expected a reconfiguration completion: {effects:?}"
    );
    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert_eq!(channel.state, ChannelState::Open);
    assert!(channel.segmented.is_none());
}

fn disconnection_request_with_wrong_scid_is_discarded(direction: ChannelDirection) {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_channel(direction);
    let remote_cid = remote_cid_of(&state, local_cid);

    // The DCID resolves, but the SCID names no channel on this link.
    state
        .receive(
            handle,
            PbFlag::Complete,
            &disconnection(
                code::DISCONNECTION_REQUEST,
                20,
                local_cid,
                remote_cid.wrapping_add(1),
            ),
            now,
        )
        .unwrap();

    let conn_index = state.connection_index(handle).unwrap();
    assert!(
        state.connections[conn_index]
            .as_ref()
            .unwrap()
            .signal_tx
            .is_empty(),
        "a mismatched SCID must not be answered"
    );
    assert_eq!(state.protocol_errors, 0, "silent discard is not an error");
    assert!(
        state
            .channels
            .iter()
            .flatten()
            .any(|channel| channel.local_cid == local_cid),
        "the matched channel must survive a wrong SCID"
    );
}

fn disconnection_request_with_matching_cids_closes(direction: ChannelDirection) {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_channel(direction);
    let remote_cid = remote_cid_of(&state, local_cid);

    state
        .receive(
            handle,
            PbFlag::Complete,
            &disconnection(code::DISCONNECTION_REQUEST, 21, local_cid, remote_cid),
            now,
        )
        .unwrap();

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::DISCONNECTION_RESPONSE);
    assert_eq!(response[5], 21);
    assert_eq!(
        u16::from_le_bytes([response[8], response[9]]),
        local_cid,
        "the response repeats the request's DCID"
    );
    assert_eq!(
        u16::from_le_bytes([response[10], response[11]]),
        remote_cid,
        "the response repeats the request's SCID"
    );
    assert!(
        state
            .channels
            .iter()
            .flatten()
            .all(|channel| channel.local_cid != local_cid),
        "a matching request closes the channel"
    );
}

fn disconnection_response_with_wrong_cids_is_discarded(direction: ChannelDirection) {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_channel(direction);
    state
        .disconnect(ChannelId::from_raw(local_cid), now)
        .unwrap();
    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::DISCONNECTION_REQUEST);
    let identifier = request[5];
    let remote_cid = u16::from_le_bytes([request[8], request[9]]);
    assert_eq!(u16::from_le_bytes([request[10], request[11]]), local_cid);

    for (destination_cid, source_cid) in [
        (remote_cid.wrapping_add(1), local_cid),
        (remote_cid, local_cid.wrapping_add(1)),
    ] {
        state
            .receive(
                handle,
                PbFlag::Complete,
                &disconnection(
                    code::DISCONNECTION_RESPONSE,
                    identifier,
                    destination_cid,
                    source_cid,
                ),
                now,
            )
            .unwrap();

        let conn_index = state.connection_index(handle).unwrap();
        assert!(matches!(
            state.connections[conn_index].as_ref().unwrap().pending,
            Some(PendingRequest {
                kind: PendingKind::Disconnect(_),
                ..
            })
        ));
        let channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
            .unwrap();
        assert_eq!(channel.state, ChannelState::WaitDisconnect);
        assert_eq!(state.protocol_errors, 0, "silent discard is not an error");
    }

    // The transaction is still supervised and expires under RTX.
    let _ = state.handle_timeout(now.wrapping_add(Duration::from_secs(31)));
    assert!(
        state
            .channels
            .iter()
            .flatten()
            .all(|channel| channel.local_cid != local_cid)
    );
    let conn_index = state.connection_index(handle).unwrap();
    assert!(
        state.connections[conn_index]
            .as_ref()
            .unwrap()
            .pending
            .is_none()
    );
}

fn disconnection_response_with_matching_cids_closes(direction: ChannelDirection) {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_channel(direction);
    state
        .disconnect(ChannelId::from_raw(local_cid), now)
        .unwrap();
    let request = poll_signaling(&mut state, now);
    let identifier = request[5];
    let remote_cid = u16::from_le_bytes([request[8], request[9]]);

    state
        .receive(
            handle,
            PbFlag::Complete,
            &disconnection(
                code::DISCONNECTION_RESPONSE,
                identifier,
                remote_cid,
                local_cid,
            ),
            now,
        )
        .unwrap();

    assert!(
        state
            .channels
            .iter()
            .flatten()
            .all(|channel| channel.local_cid != local_cid),
        "a matching response closes the channel"
    );
    let conn_index = state.connection_index(handle).unwrap();
    assert!(
        state.connections[conn_index]
            .as_ref()
            .unwrap()
            .pending
            .is_none()
    );
}

#[test]
fn disconnection_request_with_wrong_scid_is_discarded_in_both_directions() {
    disconnection_request_with_wrong_scid_is_discarded(ChannelDirection::Inbound);
    disconnection_request_with_wrong_scid_is_discarded(ChannelDirection::Outbound);
}

#[test]
fn disconnection_request_with_matching_cids_closes_in_both_directions() {
    disconnection_request_with_matching_cids_closes(ChannelDirection::Inbound);
    disconnection_request_with_matching_cids_closes(ChannelDirection::Outbound);
}

/// §4: a retransmitted Connection Request whose source CID is already in
/// use must repeat the original success response instead of rejecting it
/// as `SourceCidAlreadyAllocated`.
#[test]
fn duplicate_connection_request_replays_success() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, _) =
        configure_state(ChannelDirection::Inbound, L2capModeMask::ALL);

    let mut data = std::vec::Vec::new();
    data.extend_from_slice(&TEST_PSM.to_le_bytes());
    data.extend_from_slice(&PEER_CID.to_le_bytes());
    let request = signal_pdu(&command(code::CONNECTION_REQUEST, 1, &data));

    // The channel is already in CONFIG and owns `PEER_CID`.
    let effects = state
        .receive(handle, PbFlag::Complete, &request, now)
        .unwrap();
    assert!(effects.is_empty());

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONNECTION_RESPONSE);
    assert_eq!(response[5], 1);
    assert_eq!(
        u16::from_le_bytes([response[8], response[9]]),
        local_cid,
        "the replay names the allocated local CID"
    );
    assert_eq!(u16::from_le_bytes([response[10], response[11]]), PEER_CID);
    assert_eq!(
        u16::from_le_bytes([response[12], response[13]]),
        ConnectionResult::Success.as_raw(),
        "a retransmission must not be answered as already allocated"
    );
    assert_eq!(
        state.channels.iter().flatten().count(),
        1,
        "the retransmission must not allocate a second channel"
    );
}

/// §4: a retransmitted Disconnection Request for a channel that is already
/// removed must repeat the original Disconnection Response instead of
/// answering with an `Invalid CID` Command Reject.
#[test]
fn duplicate_disconnection_request_replays_response() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_channel(ChannelDirection::Inbound);
    let remote_cid = remote_cid_of(&state, local_cid);
    let request = disconnection(code::DISCONNECTION_REQUEST, 21, local_cid, remote_cid);

    state
        .receive(handle, PbFlag::Complete, &request, now)
        .unwrap();
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::DISCONNECTION_RESPONSE);
    assert_eq!(response[5], 21);
    assert!(
        state
            .channels
            .iter()
            .flatten()
            .all(|channel| channel.local_cid != local_cid),
        "the channel is removed by the first request"
    );

    // The peer missed the response and retransmits the same request.
    state
        .receive(handle, PbFlag::Complete, &request, now)
        .unwrap();
    let replay = poll_signaling(&mut state, now);
    assert_eq!(replay, response, "the retransmission replays the response");
    assert_eq!(state.protocol_errors, 0);

    // A new request that reuses a different identifier is not a
    // retransmission and is still rejected for the missing channel.
    state
        .receive(
            handle,
            PbFlag::Complete,
            &disconnection(code::DISCONNECTION_REQUEST, 22, local_cid, remote_cid),
            now,
        )
        .unwrap();
    let reject = poll_signaling(&mut state, now);
    assert_eq!(reject[4], code::COMMAND_REJECT);
    assert_eq!(reject[5], 22);
    assert_eq!(
        u16::from_le_bytes([reject[8], reject[9]]),
        signal::reject_reason::INVALID_CID_IN_REQUEST
    );
}

/// §4: recent request/response pairs are kept in a ring, so an interleaved
/// retransmission still replays its original response after another request is
/// answered.
#[test]
fn interleaved_disconnection_request_replays_response() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_channel(ChannelDirection::Inbound);
    let remote_cid = remote_cid_of(&state, local_cid);
    let disconnect = disconnection(code::DISCONNECTION_REQUEST, 21, local_cid, remote_cid);

    state
        .receive(handle, PbFlag::Complete, &disconnect, now)
        .unwrap();
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::DISCONNECTION_RESPONSE);

    // Another request is answered before the peer retransmits the disconnect.
    let echo = signal_pdu(&command(code::ECHO_REQUEST, 22, &[0xaa]));
    state.receive(handle, PbFlag::Complete, &echo, now).unwrap();
    let echo_response = poll_signaling(&mut state, now);
    assert_eq!(echo_response[4], code::ECHO_RESPONSE);

    state
        .receive(handle, PbFlag::Complete, &disconnect, now)
        .unwrap();
    let replay = poll_signaling(&mut state, now);
    assert_eq!(
        replay, response,
        "the interleaved retransmission replays its original response"
    );
    assert_eq!(state.protocol_errors, 0);
}

#[test]
fn disconnection_response_with_wrong_cids_is_discarded_in_both_directions() {
    disconnection_response_with_wrong_cids_is_discarded(ChannelDirection::Inbound);
    disconnection_response_with_wrong_cids_is_discarded(ChannelDirection::Outbound);
}

#[test]
fn disconnection_response_with_matching_cids_closes_in_both_directions() {
    disconnection_response_with_matching_cids_closes(ChannelDirection::Inbound);
    disconnection_response_with_matching_cids_closes(ChannelDirection::Outbound);
}

/// A request split over a C=1 fragment and a final C=0 fragment is answered
/// fragment by fragment, but only the C=0 fragment advances the channel and
/// contributes the options that the state machine sees.
#[test]
fn fragmented_configure_request_is_processed_only_at_c0() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = basic_inbound_config();

    // First fragment: MTU 100, C=1.
    let mut mtu = std::vec::Vec::new();
    mtu.extend_from_slice(&[option::MTU, 2]);
    mtu.extend_from_slice(&100u16.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(
                local_cid,
                10,
                signal::configure_flags::CONTINUATION,
                &mtu,
            ),
            now,
        )
        .unwrap();

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 10, "each fragment is answered in kind");
    assert_eq!(
        response_flags(&response),
        signal::configure_flags::CONTINUATION,
        "the response mirrors C=1"
    );
    assert_eq!(response_result(&response), config_result::SUCCESS);

    let channel = state.channels.iter().flatten().next().unwrap();
    assert!(
        !channel.remote_cfg_received,
        "a C=1 fragment must not advance the state machine"
    );
    assert_eq!(channel.remote_mtu, None);

    // Second fragment: flush timeout, C=0. The MTU from the first fragment
    // is joined and parsed now.
    let mut flush = std::vec::Vec::new();
    flush.extend_from_slice(&[option::FLUSH_TIMEOUT, 2]);
    flush.extend_from_slice(&500u16.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(local_cid, 11, 0, &flush),
            now,
        )
        .unwrap();

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 11);
    assert_eq!(
        response_flags(&response),
        0,
        "the final response mirrors C=0"
    );
    assert_eq!(response_result(&response), config_result::SUCCESS);

    let channel = state.channels.iter().flatten().next().unwrap();
    assert!(channel.remote_cfg_received);
    assert_eq!(
        channel.remote_mtu,
        Some(100),
        "the first fragment is joined"
    );
    assert!(
        channel.remote_cfg_options.is_empty(),
        "the join buffer is reset"
    );
}

/// §4.4: the Continuation flag exists so an option list larger than the
/// receiver's `MTU_sig` can be spread over several Configure Requests. The join
/// must therefore not be capped at the signaling MTU.
#[test]
fn fragmented_configure_request_may_exceed_the_signaling_mtu() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = basic_inbound_config();

    // First fragment: a large hint option (type 0x80), ignored by the parser.
    // Its 52 value octets plus the two header octets still fit one C-frame.
    let mut first = std::vec::Vec::new();
    first.extend_from_slice(&[0x80, 52]);
    first.extend_from_slice(&[0u8; 52]);

    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(
                local_cid,
                10,
                signal::configure_flags::CONTINUATION,
                &first,
            ),
            now,
        )
        .unwrap();
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response_result(&response), config_result::SUCCESS);
    assert_eq!(
        response_flags(&response),
        signal::configure_flags::CONTINUATION
    );

    // Final fragment: the MTU plus another hint option. The two fragments
    // together exceed the signaling PDU limit, which the join must tolerate.
    let mut last = std::vec::Vec::new();
    last.extend_from_slice(&[option::MTU, 2]);
    last.extend_from_slice(&MIN_MTU.to_le_bytes());
    last.extend_from_slice(&[0x81, 10]);
    last.extend_from_slice(&[0u8; 10]);
    assert!(
        first.len() + last.len() > signal::MAX_PDU,
        "the joined option list exceeds MTU_sig"
    );
    assert!(
        first.len() + last.len() <= signal::MAX_CONFIG_OPTIONS,
        "the joined option list fits the dedicated buffer"
    );

    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(local_cid, 11, 0, &last),
            now,
        )
        .unwrap();

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(
        response_result(&response),
        config_result::SUCCESS,
        "a fragment list larger than MTU_sig is still accepted"
    );
    assert_eq!(response_flags(&response), 0);

    let channel = state
        .channels
        .iter()
        .flatten()
        .next()
        .expect("the channel survives a join larger than MTU_sig");
    assert!(channel.remote_cfg_received);
    assert_eq!(channel.remote_mtu, Some(MIN_MTU));
    assert!(channel.remote_cfg_options.is_empty());
}

/// A Configure Response with C=1 keeps the transaction alive: the stack
/// sends a null-option Configure Request and only processes the final C=0
/// response.
#[test]
fn fragmented_configure_response_keeps_the_transaction_alive() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) =
        configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(
                local_cid,
                configure_id,
                signal::configure_flags::CONTINUATION,
                config_result::SUCCESS,
                &[],
            ),
            now,
        )
        .unwrap();

    let channel = state.channels.iter().flatten().next().unwrap();
    assert!(
        !channel.local_cfg_rsp_received,
        "a C=1 response must not complete the transaction"
    );

    // The stack asks for the rest with a null-option Configure Request.
    let follow_up = poll_signaling(&mut state, now);
    assert_eq!(follow_up[4], code::CONFIGURE_REQUEST);
    assert_eq!(
        u16::from_le_bytes([follow_up[10], follow_up[11]]),
        0,
        "the null-option follow-up has C=0"
    );
    assert_eq!(
        u16::from_le_bytes([follow_up[6], follow_up[7]]),
        4,
        "a null-option request carries only DCID and flags"
    );

    // The final C=0 response completes the local configuration.
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(local_cid, follow_up[5], 0, config_result::SUCCESS, &[]),
            now,
        )
        .unwrap();
    let channel = state.channels.iter().flatten().next().unwrap();
    assert!(channel.local_cfg_rsp_received);
    assert!(channel.local_cfg_rsp_options.is_empty());
    let mut out = [0u8; 64];
    assert!(
        state.poll_tx(&mut out, 64, now).is_none(),
        "no further request is sent after C=0"
    );
}

/// §4.5: a fragmented Configure Response may also carry an option list larger
/// than `MTU_sig`; the join uses the same dedicated buffer as the request
/// direction.
#[test]
fn fragmented_configure_response_may_exceed_the_signaling_mtu() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) =
        configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

    // A hint option (type 0x80), ignored by the parser, fills most of a frame.
    let mut hint = std::vec::Vec::new();
    hint.extend_from_slice(&[0x80, 52]);
    hint.extend_from_slice(&[0u8; 52]);

    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(
                local_cid,
                configure_id,
                signal::configure_flags::CONTINUATION,
                config_result::SUCCESS,
                &hint,
            ),
            now,
        )
        .unwrap();

    let follow_up = poll_signaling(&mut state, now);
    assert_eq!(follow_up[4], code::CONFIGURE_REQUEST);

    // Two fragments together exceed MTU_sig but still fit the join buffer.
    assert!(2 * hint.len() > signal::MAX_PDU);
    assert!(2 * hint.len() <= signal::MAX_CONFIG_OPTIONS);
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(
                local_cid,
                follow_up[5],
                0,
                config_result::SUCCESS,
                &hint,
            ),
            now,
        )
        .unwrap();

    let channel = state.channels.iter().flatten().next().unwrap();
    assert!(
        channel.local_cfg_rsp_received,
        "a response join larger than MTU_sig still completes the transaction"
    );
    assert!(channel.local_cfg_rsp_options.is_empty());
}

/// Observations joined from C=1 fragments are bounded; an accumulation beyond
/// the dedicated configuration buffer is rejected and closes the channel
/// without ever opening it.
#[test]
fn oversized_configure_request_accumulation_is_rejected() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = basic_inbound_config();

    // 56 bytes of an ignored hint option (type 0xBF, 54-byte value): the most a
    // single fragment can carry once the signaling headers are accounted for.
    let mut hint = std::vec::Vec::new();
    hint.push(0xbf);
    hint.push(54);
    hint.extend_from_slice(&[0u8; 54]);
    assert_eq!(hint.len(), 56);

    // Two fragments fill 112 octets, still inside the configuration buffer.
    for identifier in [12u8, 13] {
        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_request_with_flags(
                    local_cid,
                    identifier,
                    signal::configure_flags::CONTINUATION,
                    &hint,
                ),
                now,
            )
            .unwrap();
        let response = poll_signaling(&mut state, now);
        assert_eq!(response_result(&response), config_result::SUCCESS);
        assert_eq!(
            response_flags(&response),
            signal::configure_flags::CONTINUATION
        );
    }

    // A third fragment pushes the join past the dedicated buffer despite each
    // fragment fitting one signaling frame.
    assert!(3 * hint.len() > signal::MAX_CONFIG_OPTIONS);
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(local_cid, 14, 0, &hint),
            now,
        )
        .unwrap();

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response_result(&response), config_result::REJECTED);
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, L2capEvent::ChannelOpened { .. })),
        "an oversized configuration must not open the channel"
    );
    assert!(matches!(
        effects.as_slice(),
        [L2capEvent::ChannelClosed { cid, .. }] if *cid == ChannelId::from_raw(local_cid)
    ));
    assert!(state.channels.iter().flatten().next().is_none());
}

/// A structurally malformed non-final fragment is rejected straight away:
/// it is not joined with later fragments and the channel does not open.
#[test]
fn malformed_configure_fragment_is_rejected_without_opening() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = basic_inbound_config();

    // MTU declares two value octets but only one follows.
    let fragment = [option::MTU, 2, 0xa0];
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(
                local_cid,
                14,
                signal::configure_flags::CONTINUATION,
                &fragment,
            ),
            now,
        )
        .unwrap();

    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response_result(&response), config_result::REJECTED);
    assert_eq!(
        response_flags(&response),
        signal::configure_flags::CONTINUATION,
        "the response still mirrors the request's C bit"
    );
    assert!(matches!(
        effects.as_slice(),
        [L2capEvent::ChannelClosed { cid, .. }] if *cid == ChannelId::from_raw(local_cid)
    ));
    assert!(state.channels.iter().flatten().next().is_none());
}

/// §4.4/§4.5: a malformed final Configure Response option list fails the
/// configuration instead of opening the channel with unapplied parameters.
#[test]
fn malformed_configure_response_closes_without_opening() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) =
        configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

    // MTU declares two value octets but only one follows.
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(
                local_cid,
                configure_id,
                0,
                config_result::SUCCESS,
                &[option::MTU, 2, 0xa0],
            ),
            now,
        )
        .unwrap();

    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, L2capEvent::ChannelOpened { .. })),
        "a malformed response must not open the channel"
    );
    assert!(matches!(
        effects.as_slice(),
        [L2capEvent::ChannelClosed { cid, .. }] if *cid == ChannelId::from_raw(local_cid)
    ));
    assert_eq!(state.protocol_errors, 1);
    assert!(state.channels.iter().flatten().next().is_none());
}

/// A malformed non-final Configure Response fragment is rejected straight away
/// instead of being joined with later fragments.
#[test]
fn malformed_configure_response_fragment_is_rejected_without_opening() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) =
        configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(
                local_cid,
                configure_id,
                signal::configure_flags::CONTINUATION,
                config_result::SUCCESS,
                &[option::MTU, 2, 0xa0],
            ),
            now,
        )
        .unwrap();

    assert!(matches!(
        effects.as_slice(),
        [L2capEvent::ChannelClosed { cid, .. }] if *cid == ChannelId::from_raw(local_cid)
    ));
    assert_eq!(state.protocol_errors, 1);
    assert!(state.channels.iter().flatten().next().is_none());
}

/// A malformed option list in a Pending Configure Response is also a protocol
/// violation and fails the channel.
#[test]
fn malformed_pending_configure_response_closes() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) =
        configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(
                local_cid,
                configure_id,
                0,
                config_result::PENDING,
                &[option::MTU, 2, 0xa0],
            ),
            now,
        )
        .unwrap();

    assert!(matches!(
        effects.as_slice(),
        [L2capEvent::ChannelClosed { cid, .. }] if *cid == ChannelId::from_raw(local_cid)
    ));
    assert_eq!(state.protocol_errors, 1);
    assert!(state.channels.iter().flatten().next().is_none());
}

/// §4.5/§7.1.3: a Pending Configure Response keeps the request outstanding
/// under ERTX; the final Success for the same identifier completes the local
/// configuration and opens the channel exactly once.
#[test]
fn pending_configure_response_then_success_opens_once() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) =
        configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

    // Complete the peer's direction so only the local response is missing.
    state
        .receive(
            handle,
            PbFlag::Complete,
            &ertm_configure_request(local_cid, 9),
            now,
        )
        .unwrap();
    let accept = poll_signaling(&mut state, now);
    assert_eq!(accept[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response_result(&accept), config_result::SUCCESS);

    // Pending is not final: the request stays outstanding.
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, configure_id, config_result::PENDING),
            now,
        )
        .unwrap();
    let conn_index = state.connection_index(handle).unwrap();
    assert_eq!(
        state.connections[conn_index]
            .as_ref()
            .and_then(|conn| conn.pending)
            .map(|pending| pending.identifier),
        Some(configure_id),
        "a Pending response must keep the request alive"
    );
    assert_eq!(
        state.next_deadline(),
        Some(now.wrapping_add(Duration::from_secs(120))),
        "a Pending response switches to ERTX, capped by the 120 s configuration bound"
    );
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.state, ChannelState::Config);
    assert!(!channel.local_cfg_rsp_received);

    // 59 s after the Pending the channel is still alive; the 30 s RTX would
    // have closed it.
    assert!(
        state
            .handle_timeout(now.wrapping_add(Duration::from_secs(59)))
            .is_empty()
    );
    assert!(state.channels.iter().flatten().next().is_some());

    // The final Success for the same identifier completes the transaction.
    let final_now = now.wrapping_add(Duration::from_secs(59));
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, configure_id, config_result::SUCCESS),
            final_now,
        )
        .unwrap();
    assert!(
        matches!(
            effects.as_slice(),
            [L2capEvent::ChannelOpened { cid, .. }] if *cid == ChannelId::from_raw(local_cid)
        ),
        "expected the channel to open once: {effects:?}"
    );
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.state, ChannelState::Open);
    assert!(channel.local_cfg_rsp_received);

    // A duplicate final response is not a second open.
    let duplicate = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, configure_id, config_result::SUCCESS),
            final_now,
        )
        .unwrap();
    assert!(duplicate.is_empty());
    assert_eq!(state.protocol_errors, 1);
    assert_eq!(
        state
            .channels
            .iter()
            .flatten()
            .filter(|channel| channel.local_cid == local_cid)
            .count(),
        1
    );
}

/// A Pending response does not consume the transaction: the final negative
/// result for the same identifier is still handled by the standard process,
/// which retries in the other acceptable mode instead of opening.
#[test]
fn pending_configure_response_then_unacceptable_retries() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) =
        configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, configure_id, config_result::PENDING),
            now,
        )
        .unwrap();

    let final_now = now.wrapping_add(Duration::from_secs(59));
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(
                local_cid,
                configure_id,
                config_result::UNACCEPTABLE_PARAMETERS,
            ),
            final_now,
        )
        .unwrap();
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, L2capEvent::ChannelOpened { .. })),
        "a rejection after Pending must not open the channel"
    );

    // The channel switches to Basic and re-requests in that mode.
    let replacement = poll_signaling(&mut state, final_now);
    assert_eq!(replacement[4], code::CONFIGURE_REQUEST);
    assert_eq!(
        &replacement[12..],
        &[
            option::MTU,
            2,
            MIN_MTU.to_le_bytes()[0],
            MIN_MTU.to_le_bytes()[1],
        ],
        "the retry must propose the other mode"
    );
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.mode, L2capMode::Basic);
    assert_eq!(channel.state, ChannelState::Config);
    assert!(!channel.local_cfg_rsp_received);
}

/// A rejected Flush Timeout is retried with the value the peer proposed in
/// its negative response, not with the rejected value again (§7.1.4 rule 3).
#[test]
fn unacceptable_configure_response_uses_proposed_flush_timeout() {
    let now = Instant::from_micros(0);
    let params = L2capChannelParams::basic(MIN_MTU).with_flush_timeout(500);
    let (mut state, handle, local_cid, configure_id, rejected) = outbound_config_with(params);
    assert_eq!(
        signal::parse_config_options(&rejected[12..])
            .unwrap()
            .flush_timeout,
        Some(500),
        "the rejected request carries the local value"
    );

    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[option::FLUSH_TIMEOUT, 2]);
    options.extend_from_slice(&200u16.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(
                local_cid,
                configure_id,
                0,
                config_result::UNACCEPTABLE_PARAMETERS,
                &options,
            ),
            now,
        )
        .unwrap();

    let retried = poll_signaling(&mut state, now);
    assert_eq!(retried[4], code::CONFIGURE_REQUEST);
    assert_ne!(retried, rejected, "the retry must not repeat the request");
    let parsed = signal::parse_config_options(&retried[12..]).unwrap();
    assert_eq!(parsed.flush_timeout, Some(200));
    assert_eq!(parsed.mtu, Some(MIN_MTU));
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.params.flush_timeout, Some(200));
    assert!(channel.local_cfg_retried);
    assert!(channel.local_cfg_sent);
}

/// A rejected RFC option is retried with the mode and parameters the peer
/// proposed instead of switching modes or repeating the rejected values.
#[test]
fn unacceptable_configure_response_uses_proposed_ertm_parameters() {
    let now = Instant::from_micros(0);
    let params = L2capChannelParams::enhanced_retransmission(
        MIN_MTU,
        SegmentedParams::new(),
        ErtmParams::new(),
    )
    .with_accept_modes(L2capModeMask::ENHANCED_RETRANSMISSION);
    let (mut state, handle, local_cid, configure_id, rejected) = outbound_config_with(params);

    let proposed = ErtmParams {
        tx_window: 4,
        max_transmit: 2,
        retransmission_timeout: 0,
        monitor_timeout: 0,
    };
    let proposed_segmented = SegmentedParams {
        mps: 128,
        fcs: true,
    };
    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&signal::encode_rfc_mode_option(
        L2capMode::EnhancedRetransmission,
        &proposed_segmented,
        &proposed,
    ));
    options.extend_from_slice(&signal::encode_fcs_option(proposed_segmented.fcs));
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(
                local_cid,
                configure_id,
                0,
                config_result::UNACCEPTABLE_PARAMETERS,
                &options,
            ),
            now,
        )
        .unwrap();

    let retried = poll_signaling(&mut state, now);
    assert_eq!(retried[4], code::CONFIGURE_REQUEST);
    assert_ne!(retried, rejected, "the retry must not repeat the request");
    let parsed = signal::parse_config_options(&retried[12..]).unwrap();
    assert_eq!(parsed.mode, Some(L2capMode::EnhancedRetransmission));
    let ertm = parsed.ertm.expect("an ERTM RFC option");
    assert_eq!(ertm.tx_window, proposed.tx_window);
    assert_eq!(ertm.max_transmit, proposed.max_transmit);
    assert_eq!(
        parsed.segmented.expect("segmentation parameters").mps,
        proposed_segmented.mps
    );
    assert_eq!(
        ertm.retransmission_timeout, 0,
        "ACL-U request timeouts are zero"
    );
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
    assert_eq!(channel.params.ertm.tx_window, proposed.tx_window);
    assert!(channel.local_cfg_retried);
}

/// A rejected MTU is retried with the lower value the peer proposed.
#[test]
fn unacceptable_configure_response_uses_proposed_mtu() {
    let now = Instant::from_micros(0);
    let params = L2capChannelParams::basic(64);
    let (mut state, handle, local_cid, configure_id, rejected) = outbound_config_with(params);

    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[option::MTU, 2]);
    options.extend_from_slice(&MIN_MTU.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(
                local_cid,
                configure_id,
                0,
                config_result::UNACCEPTABLE_PARAMETERS,
                &options,
            ),
            now,
        )
        .unwrap();

    let retried = poll_signaling(&mut state, now);
    assert_eq!(retried[4], code::CONFIGURE_REQUEST);
    assert_ne!(retried, rejected, "the retry must not repeat the request");
    let parsed = signal::parse_config_options(&retried[12..]).unwrap();
    assert_eq!(parsed.mtu, Some(MIN_MTU));
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.local_mtu, MIN_MTU);
    assert_eq!(channel.params.mtu, MIN_MTU);
}

/// A negative response that proposes no acceptable alternative closes the
/// channel instead of re-sending the same rejected request.
#[test]
fn unacceptable_configure_response_without_new_values_closes() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) = configure_state(
        ChannelDirection::Outbound,
        L2capModeMask::ENHANCED_RETRANSMISSION,
    );

    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(
                local_cid,
                configure_id,
                config_result::UNACCEPTABLE_PARAMETERS,
            ),
            now,
        )
        .unwrap();

    let mut out = [0u8; 64];
    assert!(
        state.poll_tx(&mut out, 64, now).is_none(),
        "no doomed retry may be sent"
    );
    assert!(
        effects.iter().any(|effect| matches!(
            effect,
            L2capEvent::ChannelClosed { cid, .. } if cid.raw() == local_cid
        )),
        "the channel must close immediately: {effects:?}"
    );
    assert!(state.channels.iter().flatten().next().is_none());
}

/// A Pending response is supervised by ERTX, but the whole configuration
/// still stops at the §7.1.4 120 s bound.
#[test]
fn pending_configure_response_uses_ertx() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) =
        configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, configure_id, config_result::PENDING),
            now,
        )
        .unwrap();
    assert_eq!(
        state.next_deadline(),
        Some(now.wrapping_add(Duration::from_secs(120))),
        "ERTX must not extend configuration past 120 s"
    );

    // A response with a different identifier is out of order: it is counted
    // and leaves the outstanding transaction and its deadline untouched.
    let out_of_order = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(
                local_cid,
                configure_id.wrapping_add(1),
                config_result::SUCCESS,
            ),
            now,
        )
        .unwrap();
    assert!(out_of_order.is_empty());
    assert_eq!(state.protocol_errors, 1);
    assert_eq!(
        state.next_deadline(),
        Some(now.wrapping_add(Duration::from_secs(120)))
    );

    // 59 s after the Pending the channel is still alive.
    assert!(
        state
            .handle_timeout(now.wrapping_add(Duration::from_secs(59)))
            .is_empty()
    );
    assert!(state.channels.iter().flatten().next().is_some());

    // The configuration bound still terminates the pending channel.
    let effects = state.handle_timeout(now.wrapping_add(Duration::from_secs(120)));
    assert!(
        matches!(
            effects.as_slice(),
            [L2capEvent::ChannelClosed { cid, reason, .. }]
                if *cid == ChannelId::from_raw(local_cid) && *reason == Status::HOST_TIMEOUT
        ),
        "the pending channel did not time out: {effects:?}"
    );
    assert!(state.channels.iter().flatten().next().is_none());
    let conn_index = state.connection_index(handle).unwrap();
    assert!(
        state.connections[conn_index]
            .as_ref()
            .unwrap()
            .pending
            .is_none()
    );
}

/// §7.1.4: a peer that keeps the exchange alive with fragmented responses
/// cannot stretch configuration past 120 s from its start.
#[test]
fn fragmented_configuration_cannot_outlive_120_seconds() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) = configure_state_with_rtx(
        ChannelDirection::Outbound,
        L2capModeMask::ALL,
        Duration::from_secs(60),
    );

    // The first fragment arrives at the 60 s RTX limit. The follow-up
    // request would otherwise be bounded by another full RTX interval.
    let t60 = now.wrapping_add(Duration::from_secs(60));
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(
                local_cid,
                configure_id,
                signal::configure_flags::CONTINUATION,
                config_result::SUCCESS,
                &[],
            ),
            t60,
        )
        .unwrap();
    let follow_up = poll_signaling(&mut state, t60);
    assert_eq!(follow_up[4], code::CONFIGURE_REQUEST);

    // A second fragment near the end of the window must not move the
    // deadline past the bound.
    let t119 = now.wrapping_add(Duration::from_secs(119));
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(
                local_cid,
                follow_up[5],
                signal::configure_flags::CONTINUATION,
                config_result::SUCCESS,
                &[],
            ),
            t119,
        )
        .unwrap();
    assert_eq!(
        state.next_deadline(),
        Some(now.wrapping_add(Duration::from_secs(120))),
        "the configuration deadline must not exceed start + 120 s"
    );

    assert!(
        state
            .handle_timeout(now.wrapping_add(Duration::from_secs(119)))
            .is_empty()
    );
    let effects = state.handle_timeout(now.wrapping_add(Duration::from_secs(120)));
    assert!(
        matches!(
            effects.as_slice(),
            [L2capEvent::ChannelClosed { cid, reason, .. }]
                if *cid == ChannelId::from_raw(local_cid) && *reason == Status::HOST_TIMEOUT
        ),
        "the configuration outlived the 120 s bound: {effects:?}"
    );
}

/// A result code outside Table 4.8 is a protocol violation: the channel is
/// closed and the error counted.
#[test]
fn unknown_configure_result_closes_with_protocol_error() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) =
        configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, configure_id, 0x0006),
            now,
        )
        .unwrap();
    assert!(
        matches!(
            effects.as_slice(),
            [L2capEvent::ChannelClosed { cid, reason, .. }]
                if *cid == ChannelId::from_raw(local_cid)
                    && *reason == Status::HOST_PROTOCOL_ERROR
        ),
        "an unknown result must close the channel: {effects:?}"
    );
    assert_eq!(state.protocol_errors, 1);
    assert!(state.channels.iter().flatten().next().is_none());
}

/// Flow Spec Rejected (0x0005) is a defined negative result, so it closes
/// the channel as a configuration failure without counting a protocol error.
#[test]
fn flow_spec_rejected_closes_as_a_negative_result() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) =
        configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, configure_id, config_result::FLOW_SPEC_REJECTED),
            now,
        )
        .unwrap();
    assert!(
        matches!(
            effects.as_slice(),
            [L2capEvent::ChannelClosed { cid, reason, .. }]
                if *cid == ChannelId::from_raw(local_cid)
                    && *reason == Status::INVALID_HCI_COMMAND_PARAMETERS
        ),
        "flow spec rejection must close the channel: {effects:?}"
    );
    assert_eq!(state.protocol_errors, 0);
    assert!(state.channels.iter().flatten().next().is_none());
}

fn linked_state() -> (L2capState<2, 4, 64>, ConnHandle) {
    let mut state = L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
    let handle = ConnHandle::new(1).unwrap();
    state.add_connection(handle).unwrap();
    (state, handle)
}

/// Builds a signaling frame payload from several commands.
fn frame(commands: &[std::vec::Vec<u8>]) -> std::vec::Vec<u8> {
    let mut payload = std::vec::Vec::new();
    for command in commands {
        payload.extend_from_slice(command);
    }
    payload
}

fn poll_all_signaling(
    state: &mut L2capState<2, 4, 64>,
    now: Instant,
) -> std::vec::Vec<std::vec::Vec<u8>> {
    let mut pdus = std::vec::Vec::new();
    loop {
        let mut out = [0u8; 64];
        let capacity = out.len();
        let Some(tx) = state.poll_tx(&mut out, capacity, now) else {
            break;
        };
        assert_eq!(tx.pb, PbFlag::FirstNonFlushable);
        pdus.push(out[..tx.len].to_vec());
    }
    pdus
}

/// A C-frame may carry up to `MTU_sig / 4` minimum-size commands (§4).
/// Every Echo Request in such a frame must be answered, in order, even
/// though the old four-slot queue could hold only a quarter of them.
#[test]
fn full_echo_frame_is_answered_without_dropping_commands() {
    let now = Instant::from_micros(0);
    let (mut state, handle) = linked_state();

    // 16 four-octet Echo Requests fill the 64-octet MTU_sig exactly.
    let commands: std::vec::Vec<_> = (1..=16u8)
        .map(|identifier| command(code::ECHO_REQUEST, identifier, &[]))
        .collect();
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&frame(&commands)),
            now,
        )
        .unwrap();

    let conn_index = state.connection_index(handle).unwrap();
    {
        let conn = state.connections[conn_index].as_ref().unwrap();
        assert!(
            conn.deferred_signaling.len() <= 4,
            "at most one four-octet command waits for a slot"
        );
    }
    assert_eq!(state.protocol_errors, 0, "a full queue is flow control");

    let responses = poll_all_signaling(&mut state, now);
    assert_eq!(responses.len(), 16, "every Echo Request must be answered");
    for (offset, response) in responses.iter().enumerate() {
        assert_eq!(response[4], code::ECHO_RESPONSE);
        assert_eq!(response[5], offset as u8 + 1, "responses stay in order");
    }

    let conn = state.connections[conn_index].as_ref().unwrap();
    assert!(conn.signal_tx.is_empty());
    assert!(conn.deferred_signaling.is_empty());
    assert_eq!(state.protocol_errors, 0);
}

/// A response code that matches no outstanding request is discarded, not
/// rejected: §4.1 forbids sending a Command Reject for a response. An
/// Information Response is the realistic case (a stale answer after an RTX
/// retransmission); an Echo Response must be ignored the same way.
#[test]
fn uncorrelated_responses_are_ignored() {
    let now = Instant::from_micros(0);
    let (mut state, handle) = linked_state();

    for response in [
        command(code::INFORMATION_RESPONSE, 1, &[1, 0, 8, 0]),
        command(code::ECHO_RESPONSE, 2, &[0xaa]),
    ] {
        state
            .receive(handle, PbFlag::Complete, &signal_pdu(&response), now)
            .unwrap();
    }

    let mut out = [0u8; 64];
    assert!(
        state.poll_tx(&mut out, 64, now).is_none(),
        "a response must not be answered"
    );
    assert_eq!(state.protocol_errors, 0);
}

/// §4: identifier 0x00 is invalid and shall never be used in any command or
/// response. A command carrying it is dropped without an answer; the rest of
/// the frame is still handled, and the violation is counted.
#[test]
fn identifier_zero_is_dropped_and_counted() {
    let now = Instant::from_micros(0);
    let (mut state, handle) = linked_state();

    let payload = frame(&[
        command(code::ECHO_REQUEST, 0, &[]),
        command(code::ECHO_REQUEST, 7, &[]),
    ]);
    state
        .receive(handle, PbFlag::Complete, &signal_pdu(&payload), now)
        .unwrap();

    let responses = poll_all_signaling(&mut state, now);
    assert_eq!(responses.len(), 1, "the identifier-0 command is dropped");
    assert_eq!(responses[0][4], code::ECHO_RESPONSE);
    assert_eq!(responses[0][5], 7, "the rest of the frame is answered");
    assert_eq!(state.protocol_errors, 1);

    // An uncorrelated response is normally ignored without a counter bump,
    // but identifier 0x00 is invalid and is counted.
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::ECHO_RESPONSE, 0, &[])),
            now,
        )
        .unwrap();
    assert!(poll_all_signaling(&mut state, now).is_empty());
    assert_eq!(state.protocol_errors, 2);
}

/// §4.3: a Connection Response is exactly eight octets. A ninth octet is a
/// malformed Data Length, so the command is rejected instead of silently
/// ignoring the tail and completing the connection.
#[test]
fn over_long_connection_response_is_rejected_without_completing_connect() {
    let now = Instant::from_micros(0);
    let (mut state, handle) = linked_state();

    let params = L2capChannelParams::enhanced_retransmission(
        MIN_MTU,
        SegmentedParams::new(),
        ErtmParams::new(),
    )
    .with_accept_modes(L2capModeMask::ALL);
    let cid = state.connect_with(handle, TEST_PSM, params, now).unwrap();
    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::CONNECTION_REQUEST);

    let mut data = std::vec::Vec::new();
    data.extend_from_slice(&PEER_CID.to_le_bytes());
    data.extend_from_slice(&cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.push(0xff);
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::CONNECTION_RESPONSE, request[5], &data)),
            now,
        )
        .unwrap();

    let reject = poll_signaling(&mut state, now);
    assert_eq!(reject[4], code::COMMAND_REJECT);
    assert_eq!(reject[5], request[5]);
    assert_eq!(
        &reject[8..10],
        &signal::reject_reason::NOT_UNDERSTOOD.to_le_bytes()
    );

    // The malformed response is not consumed: the connect stays pending and
    // the channel has not learned a remote CID.
    let conn_index = state.connection_index(handle).unwrap();
    assert!(
        state.connections[conn_index]
            .as_ref()
            .unwrap()
            .pending
            .is_some()
    );
    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == cid.raw())
        .unwrap();
    assert_eq!(channel.state, ChannelState::WaitConnectRsp);
    assert_eq!(channel.remote_cid, None);
}

/// The other fixed-size commands already compare `!=`: an extra octet must
/// be treated as a malformed Data Length, not ignored.
#[test]
fn over_long_fixed_size_commands_are_rejected() {
    let now = Instant::from_micros(0);
    let (mut state, handle) = linked_state();

    for (command_code, payload) in [
        (code::CONNECTION_REQUEST, &[0u8; 5][..]),
        (code::DISCONNECTION_REQUEST, &[0u8; 5][..]),
        (code::DISCONNECTION_RESPONSE, &[0u8; 5][..]),
        (code::INFORMATION_REQUEST, &[0u8; 3][..]),
    ] {
        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&command(command_code, 9, payload)),
                now,
            )
            .unwrap();

        let reject = poll_signaling(&mut state, now);
        assert_eq!(reject[4], code::COMMAND_REJECT, "code {command_code:#x}");
        assert_eq!(reject[5], 9, "code {command_code:#x}");
        assert_eq!(
            &reject[8..10],
            &signal::reject_reason::NOT_UNDERSTOOD.to_le_bytes(),
            "code {command_code:#x}"
        );
    }
}

/// §4.1: a Command Reject always carries a two-octet Reason. A shorter
/// payload is malformed, so it is counted and dropped instead of closing
/// the pending transaction it names.
#[test]
fn short_command_reject_is_dropped_without_closing_the_channel() {
    let now = Instant::from_micros(0);
    let (mut state, handle) = linked_state();

    let params = L2capChannelParams::enhanced_retransmission(
        MIN_MTU,
        SegmentedParams::new(),
        ErtmParams::new(),
    )
    .with_accept_modes(L2capModeMask::ALL);
    let cid = state.connect_with(handle, TEST_PSM, params, now).unwrap();
    let request = poll_signaling(&mut state, now);

    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::COMMAND_REJECT, request[5], &[0x00])),
            now,
        )
        .unwrap();

    assert!(poll_all_signaling(&mut state, now).is_empty());
    assert_eq!(state.protocol_errors, 1);
    assert!(
        state
            .channels
            .iter()
            .flatten()
            .any(|channel| channel.local_cid == cid.raw()),
        "a malformed Command Reject must not close the pending channel"
    );
}

/// The response queue is shared with the single outstanding local request.
/// A full inbound frame plus that request must still be answered; a command
/// that does not fit yet is retained and resumed as TX slots free.
#[test]
fn shared_queue_keeps_a_local_request_and_answers_a_full_frame() {
    let now = Instant::from_micros(0);
    let (mut state, handle) = linked_state();
    state
        .connect_with(handle, TEST_PSM, L2capChannelParams::basic(MIN_MTU), now)
        .unwrap();
    let conn_index = state.connection_index(handle).unwrap();
    assert_eq!(
        state.connections[conn_index]
            .as_ref()
            .unwrap()
            .signal_tx
            .len(),
        1,
        "the local Connection Request occupies the first slot"
    );

    let commands: std::vec::Vec<_> = (1..=16u8)
        .map(|identifier| command(code::ECHO_REQUEST, identifier, &[]))
        .collect();
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&frame(&commands)),
            now,
        )
        .unwrap();

    // The last two commands still wait for room, but they are retained, not
    // dropped.
    let conn = state.connections[conn_index].as_ref().unwrap();
    assert_eq!(conn.deferred_signaling.len(), 8);
    assert_eq!(state.protocol_errors, 0, "a full queue is flow control");

    let responses = poll_all_signaling(&mut state, now);
    assert_eq!(responses.len(), 17, "the request and all 16 responses");
    assert_eq!(responses[0][4], code::CONNECTION_REQUEST);
    for (offset, response) in responses[1..].iter().enumerate() {
        assert_eq!(response[4], code::ECHO_RESPONSE);
        assert_eq!(response[5], offset as u8 + 1, "responses stay in order");
    }

    let conn = state.connections[conn_index].as_ref().unwrap();
    assert!(conn.signal_tx.is_empty());
    assert!(
        conn.deferred_signaling.is_empty(),
        "the retained command must be resumed, not lost"
    );
    assert!(
        conn.pending.is_some(),
        "the local transaction stays outstanding"
    );
    assert_eq!(state.protocol_errors, 0);
}

/// A command resumed from the TX path can produce application events, which
/// are returned through `deferred_effects` because the original `receive`
/// call is already gone.
#[test]
fn effects_from_a_resumed_command_are_returned_from_the_tx_path() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = settled_config(ChannelDirection::Inbound);
    let conn_index = state.connection_index(handle).unwrap();
    let index = state
        .channels
        .iter()
        .position(|slot| {
            slot.as_ref()
                .is_some_and(|channel| channel.local_cid == local_cid)
        })
        .unwrap();
    // The local direction is already configured; the peer's request opens it.
    state.channels[index]
        .as_mut()
        .unwrap()
        .local_cfg_rsp_received = true;

    let commands: std::vec::Vec<_> = (1..=16u8)
        .map(|identifier| command(code::ECHO_REQUEST, identifier, &[]))
        .collect();
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&frame(&commands)),
            now,
        )
        .unwrap();
    state
        .receive(
            handle,
            PbFlag::Complete,
            &ertm_configure_request(local_cid, 99),
            now,
        )
        .unwrap();
    assert!(
        !state.connections[conn_index]
            .as_ref()
            .unwrap()
            .deferred_signaling
            .is_empty(),
        "the Configure Request waits behind the queued responses"
    );

    let mut events = std::vec::Vec::new();
    loop {
        let mut out = [0u8; 64];
        let capacity = out.len();
        let Some(tx) = state.poll_tx(&mut out, capacity, now) else {
            break;
        };
        assert_eq!(tx.pb, PbFlag::FirstNonFlushable);
        events.extend(state.take_deferred_effects());
    }
    events.extend(state.take_deferred_effects());

    assert!(
        events.iter().any(|event| matches!(
            event,
            L2capEvent::ChannelOpened { cid, .. }
                if *cid == ChannelId::from_raw(local_cid)
        )),
        "a resumed command's effects must reach the host: {events:?}"
    );
    assert_eq!(state.protocol_errors, 0);
    assert!(
        state.connections[conn_index]
            .as_ref()
            .unwrap()
            .deferred_signaling
            .is_empty()
    );
}

/// A Streaming-mode Configure Request carrying `segmented`.
fn streaming_configure_request(
    destination_cid: u16,
    identifier: u8,
    segmented: &SegmentedParams,
) -> std::vec::Vec<u8> {
    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[option::MTU, 2]);
    options.extend_from_slice(&MIN_MTU.to_le_bytes());
    options.extend_from_slice(&signal::encode_rfc_mode_option(
        L2capMode::Streaming,
        segmented,
        &ErtmParams::new(),
    ));
    options.extend_from_slice(&signal::encode_fcs_option(segmented.fcs));
    configure_request_with_flags(destination_cid, identifier, 0, &options)
}

#[test]
fn streaming_requires_a_finite_flush_timeout() {
    let now = Instant::from_micros(0);
    let mut state = L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
    let handle = ConnHandle::new(1).unwrap();
    state.add_connection(handle).unwrap();
    let segmented = SegmentedParams::new();

    // §8.7: a Streaming transmitter needs a finite Flush Timeout; 0x0000 is
    // undefined for every mode (§5.2) and 0xFFFF is infinite.
    for timeout in [None, Some(0), Some(u16::MAX)] {
        let mut params = L2capChannelParams::streaming(MIN_MTU, segmented, 100);
        params.flush_timeout = timeout;
        assert_eq!(
            state.connect_with(handle, TEST_PSM, params, now),
            Err(Error::InvalidParameter),
            "streaming flush timeout {timeout:?}"
        );
    }
    let mut basic = L2capChannelParams::basic(MIN_MTU);
    basic.flush_timeout = Some(0);
    assert_eq!(
        state.connect_with(handle, TEST_PSM, basic, now),
        Err(Error::InvalidParameter)
    );
    assert!(
        state
            .connect_with(
                handle,
                TEST_PSM,
                L2capChannelParams::streaming(MIN_MTU, segmented, 100),
                now,
            )
            .is_ok()
    );

    let mut policy = PsmPolicy::accepting_streaming(MIN_MTU, segmented, 100);
    state.register_psm(TEST_PSM, policy).unwrap();
    for timeout in [None, Some(0), Some(u16::MAX)] {
        policy.flush_timeout = timeout;
        assert_eq!(
            state.register_psm(TEST_PSM, policy),
            Err(Error::InvalidParameter),
            "streaming policy flush timeout {timeout:?}"
        );
    }
    policy.flush_timeout = Some(100);
    state.register_psm(TEST_PSM, policy).unwrap();
}

/// Opens a Streaming-mode channel through the full two-phase exchange.
fn open_streaming_channel() -> (L2capState<2, 4, 64>, ConnHandle, u16) {
    let now = Instant::from_micros(0);
    let mut segmented = SegmentedParams::new();
    segmented.mps = MIN_MTU;
    let (mut state, handle, local_cid, configure_id, request) =
        outbound_config_with(L2capChannelParams::streaming(MIN_MTU, segmented, 0x0100));
    assert!(
        has_option(&request, option::RETRANSMISSION_AND_FLOW_CONTROL),
        "the Streaming RFC option must be offered"
    );
    let rfc = option_offset(&request, option::RETRANSMISSION_AND_FLOW_CONTROL)
        .expect("the Streaming RFC option must be offered");
    assert_eq!(
        request[rfc + 2],
        L2capMode::Streaming.as_raw(),
        "the RFC mode byte must select Streaming"
    );

    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, configure_id, config_result::SUCCESS),
            now,
        )
        .unwrap();
    state
        .receive(
            handle,
            PbFlag::Complete,
            &streaming_configure_request(local_cid, 2, &segmented),
            now,
        )
        .unwrap();
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response_result(&response), config_result::SUCCESS);

    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .expect("channel exists");
    assert_eq!(channel.state, ChannelState::Open);
    assert_eq!(channel.mode, L2capMode::Streaming);
    assert!(
        channel.segmented.is_some(),
        "the streaming engine must be live"
    );
    assert_eq!(channel.remote_segmented, Some(segmented));
    assert_eq!(channel.remote_ertm, None);
    (state, handle, local_cid)
}

#[test]
fn peer_without_the_streaming_bit_falls_back_to_basic() {
    let now = Instant::from_micros(0);
    let mut state = L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
    let handle = ConnHandle::new(1).unwrap();
    state.add_connection(handle).unwrap();
    let conn_index = state.connection_index(handle).unwrap();
    state.connections[conn_index]
        .as_mut()
        .unwrap()
        .peer_features = Some(extended_features::ENHANCED_RETRANSMISSION | extended_features::FCS);

    let policy = PsmPolicy::accepting_streaming(MIN_MTU, SegmentedParams::new(), 100);
    state.register_psm(TEST_PSM, policy).unwrap();
    let data = [TEST_PSM.to_le_bytes(), PEER_CID.to_le_bytes()].concat();
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::CONNECTION_REQUEST, 1, &data)),
            now,
        )
        .unwrap();
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONNECTION_RESPONSE);
    let configure = poll_signaling(&mut state, now);
    assert_eq!(configure[4], code::CONFIGURE_REQUEST);
    assert!(
        !has_option(&configure, option::RETRANSMISSION_AND_FLOW_CONTROL),
        "Streaming must not be offered without the advertised bit"
    );
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.mode, L2capMode::Basic);
}

#[test]
fn streaming_channel_sends_flushable_sequenced_frames() {
    let now = Instant::from_micros(0);
    let (mut state, _handle, local_cid) = open_streaming_channel();
    let cid = ChannelId::from_raw(local_cid);

    state.send(cid, b"hello").unwrap();
    let mut out = [0u8; 64];
    let capacity = out.len();
    let tx = state.poll_tx(&mut out, capacity, now).expect("no PDU");
    assert_eq!(
        tx.pb,
        PbFlag::FirstFlushable,
        "Streaming PDUs carry a finite flush timeout and must stay flushable"
    );
    let frame = frame::Frame::decode(&out[..tx.len], true).expect("bad frame");
    assert_eq!(
        frame.control,
        Control::I {
            sar: Sar::Complete,
            req_seq: 0,
            tx_seq: 0,
            final_bit: false,
        }
    );
    assert_eq!(frame.information, b"hello");
    assert_eq!(
        tx.completed,
        Some(cid),
        "the SDU completes with its last frame"
    );
}

#[test]
fn streaming_channel_reports_received_sdus() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_streaming_channel();
    let cid = ChannelId::from_raw(local_cid);

    let frame = TxFrame::I {
        seq: 0,
        req_seq: 0,
        sar: Sar::Complete,
        data_offset: 0,
        data_len: 3,
        sdu_length: None,
        final_bit: false,
    };
    let payload = b"abc";
    let mut buf = [0u8; 32];
    let len = reliability::write_frame(&frame, local_cid, true, payload, 0, &mut buf);
    let effects = state
        .receive(handle, PbFlag::Complete, &buf[..len], now)
        .unwrap();
    assert!(
        matches!(effects.as_slice(), [L2capEvent::Data { cid: event_cid, .. }] if event_cid.raw() == local_cid),
        "expected a data event: {effects:?}"
    );
    assert_eq!(state.rx_data(cid).unwrap(), payload);
    assert_eq!(
        state
            .channel(cid)
            .unwrap()
            .reliability_counters
            .unwrap()
            .iframes_received,
        1
    );
}

/// §5.4 state-1 part two: a lower-precedence mode proposed to a state-1 channel
/// is rejected with the local mode proposed, and a second request that still
/// lacks the desired mode disconnects the channel.
#[test]
fn lower_precedence_mode_conflict_is_rejected_then_disconnected() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, _) =
        configure_state(ChannelDirection::Inbound, L2capModeMask::ALL);
    let segmented = SegmentedParams::new();

    state
        .receive(
            handle,
            PbFlag::Complete,
            &streaming_configure_request(local_cid, 9, &segmented),
            now,
        )
        .unwrap();
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 9);
    assert_eq!(
        response_result(&response),
        config_result::UNACCEPTABLE_PARAMETERS
    );
    assert_eq!(response[16], L2capMode::EnhancedRetransmission.as_raw());
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
    assert!(channel.mode_conflict_rejected);

    // A second Streaming proposal still lacks ERTM: disconnect.
    state
        .receive(
            handle,
            PbFlag::Complete,
            &streaming_configure_request(local_cid, 10, &segmented),
            now,
        )
        .unwrap();
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.state, ChannelState::WaitDisconnect);
    let mut out = [0u8; 64];
    assert!(state.poll_tx(&mut out, 64, now).is_none());
}

/// §5.4 state-1 part two: receiving a negative Configure Response while a lower
/// mode conflict was rejected disconnects the channel.
#[test]
fn negative_configure_response_in_mode_conflict_disconnects() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) =
        configure_state(ChannelDirection::Inbound, L2capModeMask::ALL);
    let segmented = SegmentedParams::new();
    state
        .receive(
            handle,
            PbFlag::Complete,
            &streaming_configure_request(local_cid, 9, &segmented),
            now,
        )
        .unwrap();
    let _ = poll_signaling(&mut state, now);

    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(
                local_cid,
                configure_id,
                config_result::UNACCEPTABLE_PARAMETERS,
            ),
            now,
        )
        .unwrap();
    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::DISCONNECTION_REQUEST);
    assert_eq!(
        state
            .channels
            .iter()
            .flatten()
            .next()
            .map(|channel| channel.state),
        Some(ChannelState::WaitDisconnect)
    );
}

/// §4.4/§5.1: an omitted MTU or RFC option during a reconfiguration keeps the
/// previously agreed value instead of reverting to the default.
#[test]
fn reconfiguration_omitted_options_keep_previous_values() {
    let now = Instant::from_micros(0);

    let (mut state, handle, local_cid) = open_ertm_channel();
    if let Some(channel) = state
        .channels
        .iter_mut()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
    {
        channel.remote_mtu = Some(1000);
    }
    let previous_segmented = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .and_then(|channel| channel.remote_segmented);
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(local_cid, 9, 0, &[]),
            now,
        )
        .unwrap();
    assert!(
        matches!(
            effects.as_slice(),
            [L2capEvent::Reconfiguring { cid, mtu, .. }]
                if *cid == ChannelId::from_raw(local_cid) && *mtu == 1000
        ),
        "the omitted MTU must keep the previous value: {effects:?}"
    );
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response_result(&response), config_result::SUCCESS);
    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
    assert_eq!(channel.remote_mode, Some(L2capMode::EnhancedRetransmission));
    assert_eq!(channel.remote_mtu, Some(1000));
    assert_eq!(channel.remote_segmented, previous_segmented);
    assert!(channel.remote_ertm.is_some());

    // Completing the reverse direction reports the preserved MTU as well.
    let reverse = poll_signaling(&mut state, now);
    assert_eq!(reverse[4], code::CONFIGURE_REQUEST);
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, reverse[5], config_result::SUCCESS),
            now,
        )
        .unwrap();
    assert!(
        matches!(
            effects.as_slice(),
            [L2capEvent::Reconfigured { mtu, .. }] if *mtu == 1000
        ),
        "the completion must keep the previous MTU: {effects:?}"
    );

    // The same rule applies to a Basic channel whose previous MTU is not 672.
    let (mut state, handle, local_cid) = basic_inbound_config();
    if let Some(channel) = state
        .channels
        .iter_mut()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
    {
        channel.remote_mtu = Some(1500);
        channel.remote_mode = Some(L2capMode::Basic);
    }
    force_open(&mut state, handle, local_cid);
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(local_cid, 9, 0, &[]),
            now,
        )
        .unwrap();
    assert!(
        matches!(
            effects.as_slice(),
            [L2capEvent::Reconfiguring { mtu, .. }] if *mtu == 1500
        ),
        "the omitted MTU must keep the previous value: {effects:?}"
    );
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.remote_mtu, Some(1500));
}

/// §4.3/API-001: an inbound pending request timed out locally must still send
/// the final Connection Response.
#[test]
fn timed_out_pending_inbound_request_sends_final_refusal() {
    let now = Instant::from_micros(0);
    let mut state = L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
    let handle = ConnHandle::new(1).unwrap();
    state
        .register_psm(TEST_PSM, PsmPolicy::manual(MIN_MTU))
        .unwrap();
    state.add_connection(handle).unwrap();

    let mut data = std::vec::Vec::new();
    data.extend_from_slice(&TEST_PSM.to_le_bytes());
    data.extend_from_slice(&PEER_CID.to_le_bytes());
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::CONNECTION_REQUEST, 4, &data)),
            now,
        )
        .unwrap();
    let cid = match effects.as_slice() {
        [L2capEvent::ChannelRequest { cid, .. }] => *cid,
        other => panic!("expected a channel request, got {other:?}"),
    };
    let pending = poll_signaling(&mut state, now);
    assert_eq!(
        response_result(&pending),
        ConnectionResult::Pending.as_raw()
    );

    let expired = now.wrapping_add(Duration::from_secs(301));
    let effects = state.handle_timeout(expired);
    assert!(matches!(
        effects.as_slice(),
        [L2capEvent::ChannelClosed { cid: closed, .. }] if *closed == cid
    ));
    let refusal = poll_signaling(&mut state, expired);
    assert_eq!(refusal[4], code::CONNECTION_RESPONSE);
    assert_eq!(refusal[5], 4);
    assert_eq!(
        response_result(&refusal),
        ConnectionResult::NoResourcesAvailable.as_raw()
    );
    assert!(state.channels.iter().flatten().next().is_none());
}

/// §4.3: a security-pending request gets an ERTX bound and sends the final
/// Connection Response when it expires.
#[test]
fn timed_out_security_pending_request_sends_security_block() {
    let now = Instant::from_micros(0);
    let mut state = L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
    let handle = ConnHandle::new(1).unwrap();
    state
        .register_psm(
            TEST_PSM,
            PsmPolicy::accepting(MIN_MTU).with_security(SecurityRequirements::encrypted()),
        )
        .unwrap();
    state.add_connection(handle).unwrap();
    let mut data = std::vec::Vec::new();
    data.extend_from_slice(&TEST_PSM.to_le_bytes());
    data.extend_from_slice(&PEER_CID.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::CONNECTION_REQUEST, 6, &data)),
            now,
        )
        .unwrap();
    let pending = poll_signaling(&mut state, now);
    assert_eq!(
        response_result(&pending),
        ConnectionResult::Pending.as_raw()
    );
    assert_eq!(
        state.next_deadline(),
        Some(now.wrapping_add(Duration::from_secs(300)))
    );

    let expired = now.wrapping_add(Duration::from_secs(301));
    let effects = state.handle_timeout(expired);
    assert!(matches!(
        effects.as_slice(),
        [L2capEvent::ChannelClosed { .. }]
    ));
    let refusal = poll_signaling(&mut state, expired);
    assert_eq!(refusal[4], code::CONNECTION_RESPONSE);
    assert_eq!(refusal[5], 6);
    assert_eq!(
        response_result(&refusal),
        ConnectionResult::SecurityBlock.as_raw()
    );
}

/// §6.1.5 Table 6.7: a reconfiguration on an OPEN Basic channel waits for the
/// outgoing SDU to be transmitted before entering CONFIG and answering.
#[test]
fn reconfiguration_waits_for_outgoing_basic_sdu() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = basic_inbound_config();
    force_open(&mut state, handle, local_cid);
    state
        .send(ChannelId::from_raw(local_cid), b"hello")
        .unwrap();

    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &basic_configure_request(local_cid, 9),
            now,
        )
        .unwrap();
    assert!(
        effects.is_empty(),
        "the reconfiguration must be deferred: {effects:?}"
    );
    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert_eq!(channel.state, ChannelState::Open);
    assert!(channel.pending_reconfig.is_some());
    assert!(!channel.remote_cfg_rsp_sent);

    // The data PDU drains first.
    let mut out = [0u8; 64];
    let tx = state.poll_tx(&mut out, 64, now).expect("data PDU");
    assert_eq!(tx.pb, PbFlag::FirstNonFlushable);

    // The next poll resumes the reconfiguration and queues the response.
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 9);
    assert_eq!(response_result(&response), config_result::SUCCESS);
    let effects = state.take_deferred_effects();
    assert!(
        effects.iter().any(|event| matches!(
            event,
            L2capEvent::Reconfiguring { cid, .. } if *cid == ChannelId::from_raw(local_cid)
        )),
        "the deferred reconfiguration must start: {effects:?}"
    );
    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert_eq!(channel.state, ChannelState::Config);
    assert!(channel.pending_reconfig.is_none());
    assert!(channel.remote_cfg_rsp_sent);
}

/// §6.1.5 Table 6.7: an ERTM reconfiguration waits until the outgoing SDU is
/// acknowledged by the peer.
#[test]
fn reconfiguration_waits_for_ertm_sdu_acknowledgement() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_ertm_channel();
    state
        .send(ChannelId::from_raw(local_cid), &[0x5a; 8])
        .unwrap();
    let mut out = [0u8; 64];
    let tx = state.poll_tx(&mut out, 64, now).expect("I-frame");
    assert_eq!(tx.pb, PbFlag::FirstNonFlushable);

    let mut requested = ErtmParams::new();
    requested.retransmission_timeout = 5_000;
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &ertm_configure_request_with(local_cid, 11, &requested),
            now,
        )
        .unwrap();
    assert!(
        effects.is_empty(),
        "the reconfiguration must wait for the ack: {effects:?}"
    );

    let ack = TxFrame::S {
        function: frame::Supervisory::Rr,
        req_seq: 1,
        poll: false,
        final_bit: false,
    };
    let mut ack_buf = [0u8; 32];
    let len = reliability::write_frame(&ack, local_cid, true, &[], 0, &mut ack_buf);
    let effects = state
        .receive(handle, PbFlag::Complete, &ack_buf[..len], now)
        .unwrap();
    assert!(
        effects.iter().any(|event| matches!(
            event,
            L2capEvent::Reconfiguring { cid, .. } if *cid == ChannelId::from_raw(local_cid)
        )),
        "the acknowledged SDU must resume the reconfiguration: {effects:?}"
    );
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response_result(&response), config_result::SUCCESS);
    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert_eq!(channel.state, ChannelState::Config);
    assert_eq!(channel.params.ertm.retransmission_timeout, 5_000);
}

/// §4.5: a negative Configure Response whose option list exceeds one command is
/// sent as Continuation fragments instead of failing silently.
#[test]
fn negative_configure_response_fragments_unknown_options() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = basic_inbound_config();
    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[0x7f, 26]);
    options.extend_from_slice(&[0x11; 26]);
    options.extend_from_slice(&[0x7e, 26]);
    options.extend_from_slice(&[0x22; 26]);
    assert_eq!(options.len(), 56);

    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(local_cid, 9, 0, &options),
            now,
        )
        .unwrap();
    let first = poll_signaling(&mut state, now);
    assert_eq!(first[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response_result(&first), config_result::UNKNOWN_OPTIONS);
    assert_eq!(
        response_flags(&first),
        signal::configure_flags::CONTINUATION
    );
    assert_eq!(&first[14..], &options[..28]);

    // The peer collects the remaining complete option with a null request.
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(local_cid, 10, 0, &[]),
            now,
        )
        .unwrap();
    let second = poll_signaling(&mut state, now);
    assert_eq!(second[4], code::CONFIGURE_RESPONSE);
    assert_eq!(second[5], 10);
    assert_eq!(response_result(&second), config_result::UNKNOWN_OPTIONS);
    assert_eq!(response_flags(&second), 0);
    assert_eq!(&second[14..], &options[28..]);
    assert_eq!(state.protocol_errors(), 0);
    assert_eq!(
        state.channels.iter().flatten().next().map(|c| c.state),
        Some(ChannelState::Config)
    );
}

/// An unknown option too large to fit even one response command still produces
/// a valid complete-option response instead of no response at all.
#[test]
fn oversized_single_unknown_option_still_gets_a_response() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = basic_inbound_config();
    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[0x7f, 54]);
    options.extend_from_slice(&[0x33; 54]);
    assert_eq!(options.len(), 56);

    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_request_with_flags(local_cid, 9, 0, &options),
            now,
        )
        .unwrap();
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 9);
    assert_eq!(response_result(&response), config_result::UNKNOWN_OPTIONS);
    assert_eq!(response_flags(&response), 0);
    assert_eq!(state.protocol_errors(), 0);
    assert!(state.channels.iter().flatten().next().is_some());
}

/// §6.2.1: a deferred Disconnection Request must not arm RTX for a sibling's
/// transaction; the timer starts only when the request is sent.
#[test]
fn deferred_disconnect_does_not_time_out_behind_a_sibling() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = open_channel(ChannelDirection::Inbound);
    let sibling = state
        .connect_with(handle, TEST_PSM, L2capChannelParams::basic(MIN_MTU), now)
        .unwrap();
    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::CONNECTION_REQUEST);

    // The sibling is answered Pending, so its transaction is bounded by ERTX.
    let mut data = std::vec::Vec::new();
    data.extend_from_slice(&PEER_CID.to_le_bytes());
    data.extend_from_slice(&sibling.raw().to_le_bytes());
    data.extend_from_slice(&ConnectionResult::Pending.as_raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::CONNECTION_RESPONSE, request[5], &data)),
            now,
        )
        .unwrap();

    let effects = state
        .disconnect(ChannelId::from_raw(local_cid), now)
        .unwrap();
    assert!(effects.is_empty());
    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert_eq!(channel.state, ChannelState::WaitDisconnect);
    assert!(channel.disconnect_deferred);
    assert_eq!(channel.deadline, None, "no timer exists before sending");

    let later = now.wrapping_add(Duration::from_secs(31));
    let effects = state.handle_timeout(later);
    assert!(
        effects.is_empty(),
        "the deferred disconnect must not time out at RTX: {effects:?}"
    );
    assert!(
        state
            .channels
            .iter()
            .flatten()
            .any(|channel| channel.local_cid == local_cid)
    );

    // The sibling transaction ends; the deferred Disconnection Request is sent
    // and only then arms RTX.
    let mut data = std::vec::Vec::new();
    data.extend_from_slice(&PEER_CID.to_le_bytes());
    data.extend_from_slice(&sibling.raw().to_le_bytes());
    data.extend_from_slice(
        &ConnectionResult::NoResourcesAvailable
            .as_raw()
            .to_le_bytes(),
    );
    data.extend_from_slice(&0u16.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::CONNECTION_RESPONSE, request[5], &data)),
            later,
        )
        .unwrap();
    let disconnect_request = poll_signaling(&mut state, later);
    assert_eq!(disconnect_request[4], code::DISCONNECTION_REQUEST);
    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert!(!channel.disconnect_deferred);
    assert_eq!(
        channel.deadline,
        Some(later.wrapping_add(Duration::from_secs(30)))
    );
}

/// §7.1: a Configure Response must not be withheld behind a sibling signaling
/// transaction even when the mode switch also needs a replacement request.
#[test]
fn sibling_transaction_does_not_block_a_mode_upgrade_response() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid) = basic_inbound_config();
    mark_peer_features(&mut state, handle);
    if let Some(channel) = state
        .channels
        .iter_mut()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
    {
        let mut params = channel.params;
        params.mode = L2capMode::Streaming;
        params.flush_timeout = Some(100);
        channel.set_params(params);
        channel.accept_modes = L2capModeMask::ALL;
    }
    force_open(&mut state, handle, local_cid);
    let conn_index = state.connection_index(handle).unwrap();
    let _sibling = state
        .connect_with(handle, TEST_PSM, L2capChannelParams::basic(MIN_MTU), now)
        .unwrap();

    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &ertm_configure_request(local_cid, 9),
            now,
        )
        .unwrap();
    assert!(matches!(
        effects.as_slice(),
        [L2capEvent::Reconfiguring { .. }]
    ));

    let sibling_request = poll_signaling(&mut state, now);
    assert_eq!(sibling_request[4], code::CONNECTION_REQUEST);
    // The response is queued immediately behind the sibling request, not
    // withheld until the sibling transaction completes.
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response[5], 9);
    assert_eq!(response_result(&response), config_result::SUCCESS);
    let channel = state
        .channels
        .iter()
        .flatten()
        .find(|channel| channel.local_cid == local_cid)
        .unwrap();
    assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
    assert!(channel.remote_cfg_rsp_sent);

    state.connections[conn_index].as_mut().unwrap().pending = None;
    let _ = state.start_next_configuration(conn_index, now);
    let replacement = poll_signaling(&mut state, now);
    assert_eq!(replacement[4], code::CONFIGURE_REQUEST);
    assert!(!has_option(&replacement, option::MTU));
    assert_eq!(replacement[12], option::RETRANSMISSION_AND_FLOW_CONTROL);
    assert_eq!(replacement[14], L2capMode::EnhancedRetransmission.as_raw());
}

/// §4: a duplicate Pending Configure Response is silently discarded and does
/// not re-apply its option adjustments or restart the configuration timer.
#[test]
fn duplicate_pending_configure_response_is_discarded() {
    let now = Instant::from_micros(0);
    let params = L2capChannelParams::basic(64);
    let (mut state, handle, local_cid, configure_id, _) = outbound_config_with(params);

    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[option::MTU, 2]);
    options.extend_from_slice(&MIN_MTU.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(
                local_cid,
                configure_id,
                0,
                config_result::PENDING,
                &options,
            ),
            now,
        )
        .unwrap();
    assert_eq!(
        state.channels.iter().flatten().next().unwrap().local_mtu,
        MIN_MTU
    );
    let deadline = state.next_deadline();

    // A duplicate Pending carrying another MTU must be ignored.
    let mut duplicate = std::vec::Vec::new();
    duplicate.extend_from_slice(&[option::MTU, 2]);
    duplicate.extend_from_slice(&60u16.to_le_bytes());
    let effects = state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(
                local_cid,
                configure_id,
                0,
                config_result::PENDING,
                &duplicate,
            ),
            now.wrapping_add(Duration::from_secs(1)),
        )
        .unwrap();
    assert!(effects.is_empty());
    assert_eq!(state.protocol_errors(), 0);
    assert_eq!(state.next_deadline(), deadline);
    assert_eq!(
        state.channels.iter().flatten().next().unwrap().local_mtu,
        MIN_MTU
    );
}

/// §6.2.1/§7.1.4: once the positive Configure Response arrives, RTX is
/// disabled and only the overall 120 s configuration bound remains.
#[test]
fn positive_configure_response_does_not_arm_a_fresh_rtx() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id) = configure_state_with_rtx(
        ChannelDirection::Outbound,
        L2capModeMask::ALL,
        Duration::from_secs(5),
    );
    let received_at = now.wrapping_add(Duration::from_secs(4));
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response(local_cid, configure_id, config_result::SUCCESS),
            received_at,
        )
        .unwrap();
    assert_eq!(
        state.next_deadline(),
        Some(now.wrapping_add(Duration::from_secs(120))),
        "the remaining wait is bounded only by the 120 s configuration limit"
    );

    // A fresh 5 s RTX would have expired at 9 s; the channel must stay alive.
    assert!(
        state
            .handle_timeout(received_at.wrapping_add(Duration::from_secs(5)))
            .is_empty()
    );
    assert_eq!(
        state
            .channels
            .iter()
            .flatten()
            .next()
            .map(|channel| channel.state),
        Some(ChannelState::Config)
    );
    let effects = state.handle_timeout(now.wrapping_add(Duration::from_secs(120)));
    assert!(matches!(
        effects.as_slice(),
        [L2capEvent::ChannelClosed { cid, reason, .. }]
            if *cid == ChannelId::from_raw(local_cid) && *reason == Status::HOST_TIMEOUT
    ));
}

/// §5.4 state 2: a channel that requires ERTM is disconnected when the peer
/// does not advertise ERTM, instead of silently falling back to Basic.
#[test]
fn required_mode_missing_from_peer_features_disconnects() {
    let now = Instant::from_micros(0);
    let mut state = L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
    let handle = ConnHandle::new(1).unwrap();
    state.add_connection(handle).unwrap();
    let conn_index = state.connection_index(handle).unwrap();
    state.connections[conn_index]
        .as_mut()
        .unwrap()
        .peer_features = Some(0);

    let params = L2capChannelParams::enhanced_retransmission(
        MIN_MTU,
        SegmentedParams::new(),
        ErtmParams::new(),
    )
    .with_accept_modes(L2capModeMask::ENHANCED_RETRANSMISSION);
    let cid = state.connect_with(handle, TEST_PSM, params, now).unwrap();
    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::CONNECTION_REQUEST);

    let mut data = std::vec::Vec::new();
    data.extend_from_slice(&PEER_CID.to_le_bytes());
    data.extend_from_slice(&cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::CONNECTION_RESPONSE, request[5], &data)),
            now,
        )
        .unwrap();

    // No Configure Request may be sent; the state-2 channel disconnects.
    let next = poll_signaling(&mut state, now);
    assert_eq!(next[4], code::DISCONNECTION_REQUEST);
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.state, ChannelState::WaitDisconnect);
    assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
}

/// A peer that lacks the preferred mode but advertises another accepted mode
/// falls back to that higher-precedence accepted mode, not Basic if Basic is
/// excluded.
#[test]
fn missing_preferred_mode_uses_an_accepted_fallback() {
    let now = Instant::from_micros(0);
    let mut state = L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
    let handle = ConnHandle::new(1).unwrap();
    state.add_connection(handle).unwrap();
    let conn_index = state.connection_index(handle).unwrap();
    state.connections[conn_index]
        .as_mut()
        .unwrap()
        .peer_features = Some(extended_features::ENHANCED_RETRANSMISSION | extended_features::FCS);

    let params = L2capChannelParams::streaming(MIN_MTU, SegmentedParams::new(), 100)
        .with_accept_modes(L2capModeMask::ENHANCED_RETRANSMISSION | L2capModeMask::STREAMING);
    let cid = state.connect_with(handle, TEST_PSM, params, now).unwrap();
    let request = poll_signaling(&mut state, now);
    assert_eq!(request[4], code::CONNECTION_REQUEST);
    let mut data = std::vec::Vec::new();
    data.extend_from_slice(&PEER_CID.to_le_bytes());
    data.extend_from_slice(&cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &signal_pdu(&command(code::CONNECTION_RESPONSE, request[5], &data)),
            now,
        )
        .unwrap();

    let configure = poll_signaling(&mut state, now);
    assert_eq!(configure[4], code::CONFIGURE_REQUEST);
    let rfc = option_offset(&configure, option::RETRANSMISSION_AND_FLOW_CONTROL)
        .expect("the accepted ERTM fallback must carry the RFC option");
    assert_eq!(
        configure[rfc + 2],
        L2capMode::EnhancedRetransmission.as_raw()
    );
    let channel = state.channels.iter().flatten().next().unwrap();
    assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
}

/// §4.5: a positive Configure Response may adjust the Flush Timeout; the
/// adjustment is applied to outgoing traffic's reliability decision.
#[test]
fn positive_configure_response_applies_flush_timeout_adjustment() {
    let now = Instant::from_micros(0);
    let (mut state, handle, local_cid, configure_id, _) =
        outbound_config_with(L2capChannelParams::basic(MIN_MTU));

    let mut options = std::vec::Vec::new();
    options.extend_from_slice(&[option::FLUSH_TIMEOUT, 2]);
    options.extend_from_slice(&100u16.to_le_bytes());
    state
        .receive(
            handle,
            PbFlag::Complete,
            &configure_response_with_flags(
                local_cid,
                configure_id,
                0,
                config_result::SUCCESS,
                &options,
            ),
            now,
        )
        .unwrap();
    state
        .receive(
            handle,
            PbFlag::Complete,
            &basic_configure_request(local_cid, 9),
            now,
        )
        .unwrap();
    let response = poll_signaling(&mut state, now);
    assert_eq!(response[4], code::CONFIGURE_RESPONSE);
    assert_eq!(response_result(&response), config_result::SUCCESS);

    let cid = ChannelId::from_raw(local_cid);
    assert_eq!(state.channel(cid).unwrap().flush_timeout, Some(100));
    state.send(cid, b"hello").unwrap();
    let mut out = [0u8; 64];
    let tx = state
        .poll_tx(&mut out, 64, now)
        .expect("expected the data PDU");
    assert_eq!(
        tx.pb,
        PbFlag::FirstFlushable,
        "the adjusted finite flush timeout makes Basic data flushable"
    );
}

/// §4.4/§5.1/§5.2: a Configure Request with all-default parameters carries no
/// options (Data Length 4, C=0).
#[test]
fn all_default_configure_request_has_no_options() {
    let now = Instant::from_micros(0);
    for params in [
        L2capChannelParams::basic(DEFAULT_MTU),
        L2capChannelParams::basic(DEFAULT_MTU).with_flush_timeout(u16::MAX),
    ] {
        let mut state =
            L2capState::<2, 4, 1024>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        let cid = state.connect_with(handle, TEST_PSM, params, now).unwrap();
        let mut out = [0u8; 64];
        let _ = state
            .poll_tx(&mut out, 64, now)
            .expect("expected the Connection Request");
        assert_eq!(out[4], code::CONNECTION_REQUEST);
        let request_id = out[5];
        let mut data = std::vec::Vec::new();
        data.extend_from_slice(&PEER_CID.to_le_bytes());
        data.extend_from_slice(&cid.raw().to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&command(code::CONNECTION_RESPONSE, request_id, &data)),
                now,
            )
            .unwrap();
        let configure = state
            .poll_tx(&mut out, 64, now)
            .expect("expected the Configure Request");
        assert_eq!(out[4], code::CONFIGURE_REQUEST);
        assert_eq!(
            u16::from_le_bytes([out[6], out[7]]),
            4,
            "an all-default request carries only DCID and flags"
        );
        assert_eq!(&out[12..configure.len], &[]);
        assert_eq!(
            u16::from_le_bytes([out[10], out[11]]),
            0,
            "the continuation flag is clear"
        );
        assert!(!has_option(&out[..configure.len], option::MTU));
        assert!(!has_option(&out[..configure.len], option::FLUSH_TIMEOUT));
    }
}
