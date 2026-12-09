/*
 * Shared interface for the BTstack interoperability peer.
 *
 * This header holds the role/scenario model, the shared result fields used by
 * the result writer, and the small init/start/report API exposed by the
 * profile translation units. It is scoped to this peer only: the Zephyr peer
 * has its own header because its stack API and output format differ.
 */

#ifndef BTSTACK_PEER_H
#define BTSTACK_PEER_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "btstack.h"
#include "peer_result.h"

typedef enum {
    PEER_ROLE_SINK,
    PEER_ROLE_SOURCE,
    PEER_ROLE_ERTM,
    PEER_ROLE_RFCOMM_SERVER,
    PEER_ROLE_RFCOMM_CLIENT,
    PEER_ROLE_SPP_SERVER,
    PEER_ROLE_SPP_CLIENT,
    PEER_ROLE_HSP_AG,
    PEER_ROLE_HSP_HS,
    PEER_ROLE_HFP_AG,
    PEER_ROLE_HFP_HF,
    PEER_ROLE_A2DP_HF,
    PEER_ROLE_A2DP_AG,
    PEER_ROLE_A2DP_SOURCE_AG,
    PEER_ROLE_AVRCP_TARGET,
    PEER_ROLE_AVRCP_CONTROLLER,
    PEER_ROLE_HID_DEVICE,
    PEER_ROLE_HID_HOST,
    PEER_ROLE_PBAP_CLIENT,
    PEER_ROLE_PANU,
    PEER_ROLE_NAP,
    PEER_ROLE_GN,
} peer_role_t;

typedef enum {
    PEER_SCENARIO_STREAM,
    PEER_SCENARIO_LIFECYCLE,
    PEER_SCENARIO_SOURCE_LIFECYCLE,
    PEER_SCENARIO_ACCEPTOR,
    PEER_SCENARIO_SIGNALING,
    PEER_SCENARIO_SOURCE_RECONFIGURE,
    PEER_SCENARIO_SOURCE_ABORT,
    PEER_SCENARIO_MULTI_ENDPOINT,
    PEER_SCENARIO_RFCOMM_EXCHANGE,
    PEER_SCENARIO_SPP_SESSION,
    PEER_SCENARIO_HSP_SESSION,
    PEER_SCENARIO_HFP_SESSION,
    PEER_SCENARIO_AVRCP_SESSION,
    PEER_SCENARIO_AVRCP_COVER_ART,
    PEER_SCENARIO_HID_SESSION,
    PEER_SCENARIO_PBAP_SESSION,
    PEER_SCENARIO_PAN_SESSION,
} peer_scenario_t;

typedef struct {
    peer_role_t value;
    const char * name;
} peer_role_name_t;

typedef struct {
    peer_scenario_t value;
    const char * name;
} peer_scenario_name_t;

/* The SPP record and the rfcomm fix-ups use the same fixed server channel as
 * the Rust test. */
#define RFCOMM_SERVER_CHANNEL 3

/* Runtime configuration shared by every translation unit. */
extern peer_role_t role;
extern peer_scenario_t scenario;
extern bd_addr_t rust_addr;
extern l2cap_ertm_config_t ertm_config;

/* Read-only enum/name tables. The tables themselves are static const in
 * peer_result.c; these accessors keep them in one place. */
const peer_role_name_t * peer_role_table(size_t * count);
const peer_scenario_name_t * peer_scenario_table(size_t * count);
const char * peer_role_name(peer_role_t value);
const char * peer_scenario_name(peer_scenario_t value);
bool peer_parse_role(const char * value, peer_role_t * out);
bool peer_parse_scenario(const char * value, peer_scenario_t * out);

/* Shared result fields owned by btstack_peer.c and read by write_result(). */
extern bool configured;
extern bool streaming;
extern bool encrypted;
extern bool delay_sent;
extern bool delay_received;
extern uint16_t delay_100us;
extern uint32_t rtp_packets;
extern uint32_t sbc_frames;
extern uint32_t decoded_samples;
extern bool have_first_rtp;
extern uint16_t first_sequence;
extern uint32_t first_timestamp;
extern uint32_t first_ssrc;
extern uint8_t first_payload_type;
extern uint8_t first_frames;
extern uint8_t max_frames_per_packet;
extern uint16_t max_rtp_size;
extern uint32_t packets_sent;
extern bool reconfigured;
extern uint32_t reconfigure_sampling_frequency;
extern bool rfcomm_open;
extern bool rfcomm_echo_done;
extern bool rfcomm_valid;
extern uint32_t rfcomm_bytes_received;
extern uint32_t rfcomm_bytes_sent;
extern uint16_t spp_channel;
extern bool hsp_slc;
extern bool hsp_ring;
extern bool hsp_button;
extern bool hsp_volume;
extern bool hsp_audio;
extern uint32_t hsp_audio_rx;
extern uint32_t hsp_audio_tx;
extern bool hsp_audio_valid;
extern bool hfp_slc;
extern bool hfp_ring;
extern bool hfp_answer;
extern bool hfp_volume;
extern bool hfp_audio;
extern bool hfp_codec_msbc;
extern bool hfp_audio_valid;
extern uint32_t hfp_audio_rx;
extern uint32_t hfp_audio_tx;
extern bool ertm_channel_open;
extern uint32_t ertm_sdus_sent;
extern uint32_t ertm_bytes_sent;
extern uint32_t ertm_sdus_received;
extern uint32_t ertm_bytes_received;

/* PAN/BNEP profile. */
extern bool pan_connected;
extern bool pan_closed;
extern uint32_t pan_frames_sent;
extern uint32_t pan_frames_received;
extern uint32_t pan_bytes_received;
extern bool pan_net_filter_sent;
extern bool pan_multicast_filter_sent;
extern uint32_t pan_expected_frames;

/* HID device/host profile. */
void peer_hid_setup(void);
void peer_hid_start(void);
void peer_hid_write_result(FILE * output);
void peer_hid_check_deadline(void);

/* PBAP client profile. */
void peer_pbap_client_setup(void);
void peer_pbap_client_start(void);
void peer_pbap_write_result(FILE * output);
void peer_pbap_check_deadline(void);

/* AVRCP target/controller and cover art. */
void peer_avrcp_setup(void);
void peer_avrcp_controller_start(void);
void peer_avrcp_write_result(FILE * output);
void peer_avrcp_check_deadline(void);

#endif /* BTSTACK_PEER_H */
