/*
 * BTstack peer for the bt-classic-rs A2DP interoperability tests.
 *
 * This program is a thin, test-only A2DP source/sink, RFCOMM peer, and HSP/HFP
 * Audio Gateway/Headset built on BlueKitchen BTstack. It also combines an A2DP
 * sink with an HFP Hands-Free unit (`a2dp-hf`) or Audio Gateway (`a2dp-ag`) for
 * the profile-switch tests. It is not a product
 * example: it exists to put an independent C implementation of BR/EDR, L2CAP,
 * SDP, AVDTP, RTP, SBC, RFCOMM, and HFP on the other side of the HCI transport
 * from `bt-classic-core`.
 *
 * The peer talks H4 over a POSIX UART (`--uart`, normally a PTY slave created
 * by `btstack_peer.py`). It reports `key=value` observations to `--result` and
 * writes `--ready` once BTstack reaches `HCI_STATE_WORKING`. For the source
 * role it waits for `--start` before paging the Rust device, so the Rust stack
 * can finish its own HCI initialization first.
 */

#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "btstack.h"
#include "btstack_audio_generator.h"
#include "btstack_run_loop_posix.h"
#include "classic/btstack_sbc.h"
#include "classic/btstack_sbc_bluedroid.h"
#include "classic/hfp_ag.h"
#include "classic/hfp_hf.h"
#include "classic/hfp_msbc.h"
#include "hci_transport_h4.h"
#include "peer.h"

#define MAX_PACKETS 4096
#define SBC_STORAGE_SIZE 1030
#define MAX_SBC_FRAMES_PER_PACKET 15


peer_role_t role;
peer_scenario_t scenario;
static const char * ready_path;
static const char * start_path;
static const char * uart_path;
bd_addr_t rust_addr;
static uint32_t target_packets = 60;
static uint32_t duration_seconds = 30;

static uint16_t a2dp_cid;
static uint8_t local_seid;
static uint8_t remote_seid;

bool configured;
bool streaming;
static bool stream_opened;
bool encrypted;
static bool encrypt_link;

uint32_t rtp_packets;
uint32_t sbc_frames;
uint32_t decoded_samples;
uint32_t packets_sent;
bool delay_sent;
bool delay_received;
uint16_t delay_100us;
static unsigned int delay_attempts;

static bool have_last_rtp;
static uint16_t last_sequence;
static uint32_t last_timestamp;
static uint8_t last_frames;
static uint8_t sbc_blocks = 16;
static uint8_t sbc_subbands = 4;
static uint8_t sbc_allocation = 0;
static uint8_t sbc_channel_mode_value = AVDTP_CHANNEL_MODE_JOINT_STEREO;
static uint8_t sbc_bitpool = 53;
bool reconfigured;
uint32_t reconfigure_sampling_frequency;

// First and largest RTP header values observed by the sink. The Rust tests use
// these to check the source-side configuration knobs.
bool have_first_rtp;
uint16_t first_sequence;
uint32_t first_timestamp;
uint32_t first_ssrc;
uint8_t first_payload_type;
uint8_t first_frames;
uint8_t max_frames_per_packet;
uint16_t max_rtp_size;

static btstack_packet_callback_registration_t hci_event_callback_registration;
static btstack_timer_source_t deadline_timer;
static btstack_timer_source_t start_timer;
static btstack_timer_source_t audio_timer;
static btstack_timer_source_t lifecycle_timer;
static btstack_timer_source_t delay_timer;
static btstack_timer_source_t reconfigure_timer;

static uint8_t sink_codec_capabilities[] = { 0xFF, 0xFF, 2, 53 };
static uint8_t sink_codec_configuration[4];
static uint8_t source_codec_capabilities[] = { 0xFF, 0xFF, 2, 53 };
static uint8_t source_codec_configuration[4];
// An AAC endpoint that the Rust side must skip while looking for SBC. The
// bytes encode MPEG-4 AAC LC at 44.1 kHz stereo.
static uint8_t aac_codec_capabilities[] = { 0x40, 0x01, 0x04, 0x00, 0xE2, 0x04 };
static uint8_t aac_codec_configuration[6];
static uint8_t sdp_service_buffer[200];

static const btstack_sbc_decoder_t * sbc_decoder;
static btstack_sbc_decoder_bluedroid_t sbc_decoder_context;

static const btstack_sbc_encoder_t * sbc_encoder;
static btstack_sbc_encoder_bluedroid_t sbc_encoder_context;
static btstack_audio_generator_sine_t sine_generator;
static bool sine_initialized;
static uint32_t source_sample_rate = 44100;
static uint8_t source_channels = 2;
static uint32_t source_timestamp;
static uint32_t samples_ready;
static uint32_t sample_remainder;
static uint32_t last_audio_ms;
static uint8_t sbc_storage[SBC_STORAGE_SIZE];
static uint16_t sbc_storage_count;
static uint8_t sbc_queued_frames;
static uint16_t source_max_payload = 672;
static bool sbc_ready_to_send;
static int source_phase;
/* The full-reverse switch: an A2DP source and an HFP Audio Gateway on one
 * link. `profile_phase` tracks the source through the call: 0 sending, 1
 * suspended, 2 waiting for the HFP SLC to close, 3 resumed, 4 released. */
static bool profile_switch;
static uint8_t profile_phase;

/* ------------------------------------------------------------------------- */
/* Raw L2CAP ERTM peer                                                       */
/* ------------------------------------------------------------------------- */

#define ERTM_PSM 0x1001
#define ERTM_MTU 672
#define ERTM_STORAGE_SIZE 4096
#define ERTM_TX_BUFFERS 8
#define ERTM_RX_BUFFERS 8

static uint16_t ertm_cid;
bool ertm_channel_open;
static bool ertm_echo_pending;
static uint16_t ertm_echo_length;
static uint8_t ertm_echo[ERTM_STORAGE_SIZE];
static uint16_t ertm_local_mtu = ERTM_MTU;
static bool ertm_use_fcs = true;
uint32_t ertm_sdus_sent;
uint32_t ertm_bytes_sent;
uint32_t ertm_sdus_received;
uint32_t ertm_bytes_received;
static btstack_timer_source_t ertm_pump_timer;

// The ERTM state and packet buffers live in this storage. It must be aligned
// because BTstack stores typed state arrays at its start.
static uint8_t ertm_storage[ERTM_STORAGE_SIZE] __attribute__((aligned(16)));

l2cap_ertm_config_t ertm_config = {
    .ertm_mandatory = 1,
    .max_transmit = 8,
    .retransmission_timeout_ms = 2000,
    .monitor_timeout_ms = 12000,
    .local_mtu = ERTM_MTU,
    .num_tx_buffers = ERTM_TX_BUFFERS,
    .num_rx_buffers = ERTM_RX_BUFFERS,
    .fcs_option = 1,
};

/* ------------------------------------------------------------------------- */
/* PAN/BNEP peer                                                             */
/* ------------------------------------------------------------------------- */

#define PAN_SDP_BUFFER_SIZE 400
#define PAN_FRAME_BYTES 64
#define PAN_LARGE_FRAME_INDEX 3
/* The shared live HCI host reassembles L2CAP SDUs into a 672-octet buffer, so
 * the "larger" frame must stay below that even though the BNEP MTU is 1691.
 * ACL-MTU fragmentation remains covered in-process, as it is for the other
 * profiles. */
#define PAN_LARGE_FRAME_BYTES 640
#define PAN_MTU 1691

bool pan_connected;
bool pan_closed;
uint32_t pan_frames_sent;
uint32_t pan_frames_received;
uint32_t pan_bytes_received;
bool pan_net_filter_sent;
bool pan_multicast_filter_sent;
uint32_t pan_expected_frames;

static uint8_t pan_sdp_buffer[PAN_SDP_BUFFER_SIZE];
static uint16_t pan_cid;
static uint16_t pan_destination_uuid = BLUETOOTH_SERVICE_CLASS_NAP;
static uint32_t pan_next_frame;
static bool pan_started;
static btstack_timer_source_t pan_exchange_timer;
static bd_addr_t pan_local_addr;

static const uint8_t pan_peer_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x0a};
static const uint8_t pan_rust_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x0b};
static const uint8_t pan_alt_mac_1[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x0c};
static const uint8_t pan_alt_mac_2[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x0d};

static bnep_net_filter_t pan_net_filter = {0x0800, 0x0800};
static bnep_multi_filter_t pan_multicast_filter = {
    {0x01, 0x00, 0x5e, 0x00, 0x00, 0x00},
    {0x01, 0x00, 0x5e, 0x7f, 0xff, 0xff},
};

static uint16_t pan_frame_len(uint32_t index) {
    return index == PAN_LARGE_FRAME_INDEX ? PAN_LARGE_FRAME_BYTES : PAN_FRAME_BYTES;
}

static void pan_frame_payload(uint32_t index, uint8_t *out) {
    uint16_t len = pan_frame_len(index);
    for (uint16_t i = 0; i < len; i++) {
        out[i] = (uint8_t) ((index * 37u + i) & 0xffu);
    }
}

static void pan_send_frame(uint32_t index) {
    uint8_t frame[14 + PAN_LARGE_FRAME_BYTES];
    const uint8_t *destination;
    const uint8_t *source;

    switch (index % 8) {
        case 1:
        case 5:
            /* The destination equals the remote BD_ADDR, so BTstack sends the
             * compressed source-only form. */
            destination = rust_addr;
            source = pan_peer_mac;
            break;
        case 2:
        case 6:
            /* The source equals the local BD_ADDR, so BTstack sends the
             * compressed destination-only form. */
            destination = pan_alt_mac_2;
            source = pan_local_addr;
            break;
        case 4:
            /* Both addresses equal the link endpoints. */
            destination = rust_addr;
            source = pan_local_addr;
            break;
        default:
            destination = pan_alt_mac_1;
            source = pan_peer_mac;
            break;
    }

    uint16_t payload_len = pan_frame_len(index);
    memcpy(frame, destination, 6);
    memcpy(frame + 6, source, 6);
    big_endian_store_16(frame, 12, 0x0800);
    pan_frame_payload(index, frame + 14);

    int err = bnep_send(pan_cid, frame, (uint16_t) (14 + payload_len));
    if (err) {
        set_error("BTstack could not send a BNEP frame");
        schedule_finish(100);
        return;
    }
    pan_frames_sent++;
}

static void pan_send_filters(void) {
    if (!pan_net_filter_sent) {
        if (bnep_set_net_type_filter(pan_cid, &pan_net_filter, 1) != 0) {
            set_error("BTstack could not request the network-type filter");
            schedule_finish(100);
            return;
        }
        pan_net_filter_sent = true;
    }
    if (!pan_multicast_filter_sent) {
        if (bnep_set_multicast_filter(pan_cid, &pan_multicast_filter, 1) != 0) {
            set_error("BTstack could not request the multicast filter");
            schedule_finish(100);
            return;
        }
        pan_multicast_filter_sent = true;
    }
}

static void pan_send_pending(void) {
    if (!pan_connected || !pan_started) return;

    while (pan_next_frame < pan_expected_frames) {
        if (!bnep_can_send_packet_now(pan_cid)) {
            bnep_request_can_send_now_event(pan_cid);
            return;
        }
        pan_send_frame(pan_next_frame);
        if (!valid) return;
        pan_next_frame++;
    }

    pan_send_filters();
}

static void pan_exchange_timer_handler(btstack_timer_source_t *timer) {
    (void) timer;
    pan_started = true;
    pan_send_pending();
}

static void pan_packet_handler(uint8_t packet_type, uint16_t channel,
                               uint8_t * packet, uint16_t size) {
    (void) channel;

    if (packet_type == BNEP_DATA_PACKET) {
        if (pan_frames_received >= pan_expected_frames) {
            set_error("BTstack received an unexpected extra BNEP frame");
            return;
        }
        uint16_t expected_len = (uint16_t) (14 + pan_frame_len(pan_frames_received));
        if (size != expected_len) {
            set_error("BTstack received a BNEP frame with the wrong size");
            return;
        }
        if (big_endian_read_16(packet, 12) != 0x0800) {
            set_error("BTstack received a non-IPv4 BNEP frame");
            return;
        }
        if (memcmp(packet, pan_peer_mac, 6) != 0 ||
            memcmp(packet + 6, pan_rust_mac, 6) != 0) {
            set_error("BTstack received a BNEP frame with unexpected addresses");
            return;
        }
        uint8_t expected[PAN_LARGE_FRAME_BYTES];
        pan_frame_payload(pan_frames_received, expected);
        if (memcmp(packet + 14, expected, size - 14) != 0) {
            set_error("BTstack received a BNEP frame with an invalid payload");
            return;
        }
        pan_frames_received++;
        pan_bytes_received += size;
        return;
    }

    if (packet_type != HCI_EVENT_PACKET) return;

    switch (hci_event_packet_get_type(packet)) {
        case BNEP_EVENT_CHANNEL_OPENED: {
            uint8_t status = bnep_event_channel_opened_get_status(packet);
            if (status != ERROR_CODE_SUCCESS) {
                set_error("BTstack could not open the BNEP channel");
                schedule_finish(100);
                return;
            }
            pan_cid = bnep_event_channel_opened_get_bnep_cid(packet);
            pan_connected = true;
            gap_local_bd_addr(pan_local_addr);
            add_event("pan-open");

            /* Give the Rust side time to process the setup handshake before
             * the first data frame arrives. */
            btstack_run_loop_remove_timer(&pan_exchange_timer);
            btstack_run_loop_set_timer_handler(&pan_exchange_timer,
                                               &pan_exchange_timer_handler);
            btstack_run_loop_set_timer(&pan_exchange_timer, 100);
            btstack_run_loop_add_timer(&pan_exchange_timer);
            break;
        }

        case BNEP_EVENT_CHANNEL_CLOSED:
            pan_closed = true;
            add_event("pan-closed");
            /* Let BTstack finish the L2CAP teardown before the process exits. */
            schedule_finish(300);
            break;

        case BNEP_EVENT_CHANNEL_TIMEOUT:
            set_error("BTstack's BNEP setup timed out");
            schedule_finish(100);
            break;

        case BNEP_EVENT_CAN_SEND_NOW:
            pan_send_pending();
            break;

        default:
            break;
    }
}

static void pan_setup(void) {
    l2cap_init();
    sdp_init();
    bnep_init();

    pan_expected_frames = target_packets;

    uint16_t network_packet_types[] = {0x0800, 0x0806, 0x0000};
    uint32_t record_handle = sdp_create_service_record_handle();
    memset(pan_sdp_buffer, 0, sizeof(pan_sdp_buffer));
    if (role == PEER_ROLE_NAP) {
        pan_create_nap_sdp_record(pan_sdp_buffer, record_handle, network_packet_types,
                                  "bt-classic PAN NAP", NULL, BNEP_SECURITY_NONE,
                                  PAN_NET_ACCESS_TYPE_OTHER, 0, NULL, NULL);
    } else if (role == PEER_ROLE_GN) {
        pan_create_gn_sdp_record(pan_sdp_buffer, record_handle, network_packet_types,
                                 "bt-classic PAN GN", NULL, BNEP_SECURITY_NONE, NULL, NULL);
    } else {
        pan_create_panu_sdp_record(pan_sdp_buffer, record_handle, network_packet_types,
                                   "bt-classic PANU", NULL, BNEP_SECURITY_NONE);
    }
    uint8_t status = sdp_register_service(pan_sdp_buffer);
    if (status != ERROR_CODE_SUCCESS) {
        set_error("BTstack could not register the PAN SDP record");
        finish(1);
    }

    uint16_t service_uuid = role == PEER_ROLE_NAP ? BLUETOOTH_SERVICE_CLASS_NAP
                           : role == PEER_ROLE_GN ? BLUETOOTH_SERVICE_CLASS_GN
                                                  : BLUETOOTH_SERVICE_CLASS_PANU;
    status = bnep_register_service(&pan_packet_handler, service_uuid, PAN_MTU);
    if (status != ERROR_CODE_SUCCESS) {
        set_error("BTstack could not register the BNEP service");
        finish(1);
    }
}

static void pan_start(void) {
    int err = bnep_connect(&pan_packet_handler, rust_addr, BLUETOOTH_PSM_BNEP,
                           BLUETOOTH_SERVICE_CLASS_PANU, pan_destination_uuid);
    if (err) {
        set_error("BTstack could not start the BNEP connection");
        finish(1);
    }
}

/* ------------------------------------------------------------------------- */
/* RFCOMM peer                                                               */
/* ------------------------------------------------------------------------- */

// The Rust test uses the same server channel, frame size, credit grant, and
// ``--packets * 64`` payload length.
#define RFCOMM_MAX_FRAME_SIZE 127
#define RFCOMM_INITIAL_CREDITS 7
#define RFCOMM_CHUNK_BYTES 64
#define RFCOMM_MAX_PAYLOAD 1024

/* ------------------------------------------------------------------------- */
/* HSP peer                                                                  */
/* ------------------------------------------------------------------------- */

#define HSP_SERVER_CHANNEL 3
#define HSP_SCO_PACKET_BYTES 60

static uint8_t hsp_sdp_buffer[400];
bool hsp_slc;
bool hsp_ring;
bool hsp_button;
bool hsp_volume;
bool hsp_audio;
bool hsp_audio_valid = true;
uint32_t hsp_audio_rx;
uint32_t hsp_audio_tx;
static uint32_t hsp_audio_target;
static hci_con_handle_t hsp_sco_handle = HCI_CON_HANDLE_INVALID;

/* ------------------------------------------------------------------------- */
/* HFP peer                                                                  */
/* ------------------------------------------------------------------------- */

#define HFP_SERVER_CHANNEL 3
#define HFP_MSBC_SAMPLES_PER_PACKET 120
#define HFP_SCO_PACKET_BYTES 60
#define HFP_MSBC_PACKET_BYTES 60

static uint8_t hfp_sdp_buffer[400];
bool hfp_slc;
bool hfp_ring;
bool hfp_answer;
bool hfp_volume;
bool hfp_audio;
bool hfp_codec_msbc;
bool hfp_audio_valid;
uint32_t hfp_audio_rx;
uint32_t hfp_audio_tx;
static bool hfp_audio_exchange;
static uint32_t hfp_audio_target;
static btstack_sbc_decoder_state_t hfp_msbc_decoder;
static bool hfp_msbc_decoder_active;
static hci_con_handle_t hfp_acl_handle = HCI_CON_HANDLE_INVALID;
static hci_con_handle_t hfp_sco_handle = HCI_CON_HANDLE_INVALID;






static uint16_t rfcomm_cid;
bool rfcomm_open;
bool rfcomm_echo_done;
bool rfcomm_valid = true;
static uint16_t rfcomm_expected_length;
static uint8_t rfcomm_rx[RFCOMM_MAX_PAYLOAD];
static uint16_t rfcomm_rx_len;
static uint8_t rfcomm_tx[RFCOMM_MAX_PAYLOAD];
static uint16_t rfcomm_tx_len;
static uint16_t rfcomm_tx_offset;
uint32_t rfcomm_bytes_received;
uint32_t rfcomm_bytes_sent;
static uint8_t spp_service_buffer[200];
uint16_t spp_channel;


static void deadline_handler(btstack_timer_source_t * timer) {
    (void) timer;
    if (role == PEER_ROLE_ERTM) {
        if (!ertm_channel_open || ertm_sdus_sent < target_packets ||
            ertm_sdus_received < target_packets) {
            set_error("the ERTM exchange did not complete");
        }
        finish(0);
        return;
    }
    if (role == PEER_ROLE_PBAP_CLIENT) {
        peer_pbap_check_deadline();
        finish(0);
        return;
    }
    if (role == PEER_ROLE_RFCOMM_SERVER || role == PEER_ROLE_RFCOMM_CLIENT) {
        if (!rfcomm_open || !rfcomm_echo_done ||
            rfcomm_bytes_received < rfcomm_expected_length ||
            rfcomm_bytes_sent < rfcomm_expected_length) {
            set_error("the RFCOMM exchange did not complete");
        }
        finish(0);
        return;
    }
    if (role == PEER_ROLE_SPP_SERVER || role == PEER_ROLE_SPP_CLIENT) {
        if (spp_channel != RFCOMM_SERVER_CHANNEL) {
            set_error("the SPP service did not advertise the expected RFCOMM channel");
        }
        if (!rfcomm_open || !rfcomm_echo_done ||
            rfcomm_bytes_received < rfcomm_expected_length ||
            rfcomm_bytes_sent < rfcomm_expected_length) {
            set_error("the SPP exchange did not complete");
        }
        finish(0);
        return;
    }
    if (role == PEER_ROLE_HSP_AG || role == PEER_ROLE_HSP_HS) {
        if (!hsp_slc || !hsp_audio) {
            set_error("the HSP session did not complete");
        }
        finish(0);
        return;
    }
    if (role == PEER_ROLE_A2DP_SOURCE_AG) {
        if (packets_sent < target_packets + 2) {
            snprintf(error_message, sizeof(error_message),
                     "source sent %" PRIu32 " of %" PRIu32 " packets",
                     packets_sent, target_packets + 2);
        }
        if (!hfp_slc || !hfp_ring || !hfp_answer || !hfp_audio) {
            set_error("the HFP session did not complete");
        }
        finish(0);
        return;
    }
    if (role == PEER_ROLE_A2DP_HF || role == PEER_ROLE_A2DP_AG) {
        if (rtp_packets < target_packets) {
            snprintf(error_message, sizeof(error_message),
                     "sink received %" PRIu32 " of %" PRIu32 " packets",
                     rtp_packets, target_packets);
            valid = false;
        }
        if (!hfp_slc || !hfp_ring || !hfp_answer || !hfp_audio) {
            set_error("the HFP session did not complete");
        }
        finish(0);
        return;
    }
    if (role == PEER_ROLE_HFP_AG || role == PEER_ROLE_HFP_HF) {
        if (!hfp_slc || !hfp_ring || !hfp_answer || !hfp_audio) {
            set_error("the HFP session did not complete");
        }
        finish(0);
        return;
    }
    if (role == PEER_ROLE_AVRCP_TARGET || role == PEER_ROLE_AVRCP_CONTROLLER) {
        peer_avrcp_check_deadline();
        finish(0);
        return;
    }
    if (role == PEER_ROLE_HID_DEVICE || role == PEER_ROLE_HID_HOST) {
        peer_hid_check_deadline();
        finish(0);
        return;
    }
    if (role == PEER_ROLE_SOURCE && packets_sent < target_packets &&
        scenario != PEER_SCENARIO_SOURCE_ABORT) {
        snprintf(error_message, sizeof(error_message),
                 "source sent %" PRIu32 " of %" PRIu32 " packets",
                 packets_sent, target_packets);
    }
    if (role == PEER_ROLE_SINK && scenario != PEER_SCENARIO_SIGNALING &&
        rtp_packets < target_packets) {
        snprintf(error_message, sizeof(error_message),
                 "sink received %" PRIu32 " of %" PRIu32 " packets",
                 rtp_packets, target_packets);
        valid = false;
    }
    finish(0);
}

static void service_started(void) {
    btstack_run_loop_remove_timer(&deadline_timer);
    btstack_run_loop_set_timer_handler(&deadline_timer, &deadline_handler);
    btstack_run_loop_set_timer(&deadline_timer, duration_seconds * 1000);
    btstack_run_loop_add_timer(&deadline_timer);
}

/* ------------------------------------------------------------------------- */
/* Sink                                                                      */
/* ------------------------------------------------------------------------- */

static void sink_pcm_handler(int16_t * data, int num_samples, int num_channels,
                             int sample_rate, void * context) {
    (void) data;
    (void) num_channels;
    (void) sample_rate;
    (void) context;
    decoded_samples += (uint32_t) num_samples;
}

static void sink_media_handler(uint8_t seid, uint8_t * packet, uint16_t size) {
    (void) seid;

    rtp_packets++;

    if (size < 14) {
        set_error("RTP packet shorter than its header");
        if (rtp_packets >= target_packets) schedule_finish(300);
        return;
    }
    if (((packet[0] >> 6) & 0x03) != 2) {
        set_error("RTP version is not 2");
        if (rtp_packets >= target_packets) schedule_finish(300);
        return;
    }

    uint16_t sequence = big_endian_read_16(packet, 2);
    uint32_t timestamp = big_endian_read_32(packet, 4);
    uint8_t header = packet[12];
    uint8_t frames = header & 0x0F;

    if ((header & 0x80) != 0) {
        set_error("unexpected fragmented RTP media packet");
        if (rtp_packets >= target_packets) schedule_finish(300);
        return;
    }
    if (frames == 0) {
        set_error("RTP media packet contains no SBC frames");
        if (rtp_packets >= target_packets) schedule_finish(300);
        return;
    }
    if (packet[13] != 0x9C) {
        set_error("RTP media payload does not start with an SBC sync word");
        if (rtp_packets >= target_packets) schedule_finish(300);
        return;
    }

    // The payload type is reported rather than rejected so the Rust tests can
    // exercise a non-default RTP payload type against a live stack.
    if (!have_first_rtp) {
        have_first_rtp = true;
        first_sequence = sequence;
        first_timestamp = timestamp;
        first_ssrc = big_endian_read_32(packet, 8);
        first_payload_type = packet[1] & 0x7F;
        first_frames = frames;
    }
    if (frames > max_frames_per_packet) max_frames_per_packet = frames;
    if (size > max_rtp_size) max_rtp_size = size;

    if (have_last_rtp) {
        uint16_t expected_sequence = (uint16_t) (last_sequence + 1);
        if (sequence != expected_sequence) {
            set_error("RTP sequence discontinuity");
            if (rtp_packets >= target_packets) schedule_finish(300);
            return;
        }
        uint32_t samples_per_frame = (uint32_t) sbc_blocks * sbc_subbands;
        uint32_t expected_timestamp = last_timestamp + samples_per_frame * last_frames;
        if (timestamp != expected_timestamp) {
            set_error("RTP timestamp discontinuity");
            if (rtp_packets >= target_packets) schedule_finish(300);
            return;
        }
    }

    have_last_rtp = true;
    last_sequence = sequence;
    last_timestamp = timestamp;
    last_frames = frames;

    sbc_frames += frames;

    if (sbc_decoder) {
        sbc_decoder->decode_signed_16(&sbc_decoder_context, 0, packet + 13,
                                      (uint16_t) (size - 13));
    }

    if ((role == PEER_ROLE_SINK) &&
        (scenario == PEER_SCENARIO_STREAM ||
         scenario == PEER_SCENARIO_MULTI_ENDPOINT) &&
        rtp_packets >= target_packets) {
        schedule_finish(300);
    }
}

static void delay_timer_handler(btstack_timer_source_t * timer) {
    if (!streaming) return;

    uint8_t status = a2dp_sink_delay_report(a2dp_cid, local_seid, 1500);
    if (status == ERROR_CODE_SUCCESS) {
        delay_sent = true;
        add_event("delay-report");
        return;
    }

    if (status == ERROR_CODE_COMMAND_DISALLOWED && delay_attempts++ < 20) {
        btstack_run_loop_set_timer(timer, 50);
        btstack_run_loop_add_timer(timer);
        return;
    }

    set_error("BTstack sink could not send a delay report");
}

static void schedule_delay_report(void) {
    delay_attempts = 0;
    btstack_run_loop_remove_timer(&delay_timer);
    btstack_run_loop_set_timer_handler(&delay_timer, &delay_timer_handler);
    btstack_run_loop_set_timer(&delay_timer, 50);
    btstack_run_loop_add_timer(&delay_timer);
}

static void sink_packet_handler(uint8_t packet_type, uint16_t channel,
                                uint8_t * packet, uint16_t size) {
    (void) channel;
    (void) size;
    if (packet_type != HCI_EVENT_PACKET) return;
    if (hci_event_packet_get_type(packet) != HCI_EVENT_A2DP_META) return;

    switch (hci_event_a2dp_meta_get_subevent_code(packet)) {
        case A2DP_SUBEVENT_SIGNALING_CONNECTION_ESTABLISHED: {
            if (scenario == PEER_SCENARIO_SIGNALING) {
                // Keep the sink passive so the Rust test is the only side that
                // drives AVDTP. BTstack starts its own SEP discovery for an
                // incoming AVDTP channel unless the other role's config
                // process is marked as the originator.
                uint16_t cid =
                    a2dp_subevent_signaling_connection_established_get_a2dp_cid(packet);
                avdtp_connection_t * connection = avdtp_get_connection_for_avdtp_cid(cid);
                if (connection != NULL) {
                    connection->a2dp_source_config_process.outgoing_active = true;
                }
            }
            add_event("signaling");
            break;
        }

        case A2DP_SUBEVENT_SIGNALING_MEDIA_CODEC_SBC_CONFIGURATION:
            configured = true;
            sbc_blocks = a2dp_subevent_signaling_media_codec_sbc_configuration_get_block_length(packet);
            sbc_subbands = a2dp_subevent_signaling_media_codec_sbc_configuration_get_subbands(packet);
            add_event("configure");
            break;

        case A2DP_SUBEVENT_STREAM_ESTABLISHED:
            if (a2dp_subevent_stream_established_get_status(packet) != ERROR_CODE_SUCCESS) {
                set_error("BTstack sink failed to establish the stream");
                break;
            }
            a2dp_cid = a2dp_subevent_stream_established_get_a2dp_cid(packet);
            local_seid = a2dp_subevent_stream_established_get_local_seid(packet);
            stream_opened = true;
            add_event("establish");
            break;

        case A2DP_SUBEVENT_STREAM_STARTED:
            streaming = true;
            add_event("start");
            if (scenario != PEER_SCENARIO_SIGNALING) {
                schedule_delay_report();
            }
            break;

        case A2DP_SUBEVENT_STREAM_SUSPENDED:
            streaming = false;
            add_event("suspend");
            break;

        case A2DP_SUBEVENT_STREAM_RECONFIGURED:
            add_event("reconfigure");
            break;

        case A2DP_SUBEVENT_STREAM_STOPPED:
            streaming = false;
            add_event("stream-stopped");
            break;

        case A2DP_SUBEVENT_STREAM_RELEASED:
            streaming = false;
            add_event("close");
            if (scenario == PEER_SCENARIO_LIFECYCLE) {
                schedule_finish(300);
            }
            break;

        case A2DP_SUBEVENT_SIGNALING_CONNECTION_RELEASED:
            streaming = false;
            add_event("signaling-close");
            if (scenario == PEER_SCENARIO_LIFECYCLE ||
                scenario == PEER_SCENARIO_SIGNALING) {
                schedule_finish(300);
            }
            break;

        default:
            break;
    }
}

static void sink_protocol_setup(void) {
    a2dp_sink_init();

    a2dp_sink_register_packet_handler(&sink_packet_handler);
    a2dp_sink_register_media_handler(&sink_media_handler);

    if (scenario == PEER_SCENARIO_MULTI_ENDPOINT) {
        // Expose an incompatible AAC endpoint first so the Rust source must
        // walk past it before configuring the SBC endpoint below.
        avdtp_stream_endpoint_t * aac = a2dp_sink_create_stream_endpoint(
            AVDTP_AUDIO, AVDTP_CODEC_MPEG_2_4_AAC,
            aac_codec_capabilities, sizeof(aac_codec_capabilities),
            aac_codec_configuration, sizeof(aac_codec_configuration));
        if (!aac) {
            set_error("could not create the BTstack sink AAC endpoint");
            finish(1);
        }
    }

    avdtp_stream_endpoint_t * endpoint = a2dp_sink_create_stream_endpoint(
        AVDTP_AUDIO, AVDTP_CODEC_SBC,
        sink_codec_capabilities, sizeof(sink_codec_capabilities),
        sink_codec_configuration, sizeof(sink_codec_configuration));
    if (!endpoint) {
        set_error("could not create the BTstack sink stream endpoint");
        finish(1);
    }
    local_seid = avdtp_local_seid(endpoint);

    a2dp_sink_create_sdp_record(sdp_service_buffer,
                                sdp_create_service_record_handle(),
                                AVDTP_SINK_FEATURE_MASK_HEADPHONE, NULL, NULL);
    sdp_register_service(sdp_service_buffer);

    sbc_decoder = btstack_sbc_decoder_bluedroid_init_instance(&sbc_decoder_context);
    sbc_decoder->configure(&sbc_decoder_context, SBC_MODE_STANDARD,
                           &sink_pcm_handler, NULL);
}

static void sink_setup(void) {
    l2cap_init();
    sdp_init();
    sink_protocol_setup();

    gap_set_local_name("bt-classic BTstack sink");
    gap_set_class_of_device(0x240404);
    gap_connectable_control(1);
}

/* ------------------------------------------------------------------------- */
/* Source                                                                    */
/* ------------------------------------------------------------------------- */

static btstack_sbc_channel_mode_t sbc_channel_mode(uint8_t avdtp_mode) {
    switch (avdtp_mode) {
        case AVDTP_CHANNEL_MODE_JOINT_STEREO:
            return SBC_CHANNEL_MODE_JOINT_STEREO;
        case AVDTP_CHANNEL_MODE_STEREO:
            return SBC_CHANNEL_MODE_STEREO;
        case AVDTP_CHANNEL_MODE_DUAL_CHANNEL:
            return SBC_CHANNEL_MODE_DUAL_CHANNEL;
        default:
            return SBC_CHANNEL_MODE_MONO;
    }
}

static void send_media_packet(void) {
    if (!sbc_encoder || sbc_storage_count == 0 || sbc_queued_frames == 0) {
        sbc_ready_to_send = 0;
        return;
    }

    uint8_t frames = sbc_queued_frames;
    if (frames > MAX_SBC_FRAMES_PER_PACKET) {
        frames = MAX_SBC_FRAMES_PER_PACKET;
    }

    uint16_t payload_size = sbc_storage_count;
    sbc_storage[0] = frames;
    uint8_t status = a2dp_source_stream_send_media_payload_rtp(
        a2dp_cid, local_seid, 0, source_timestamp, sbc_storage,
        (uint16_t) (payload_size + 1));
    if (status != ERROR_CODE_SUCCESS) {
        return;
    }

    source_timestamp +=
        (uint32_t) frames * sbc_encoder->num_audio_frames(&sbc_encoder_context);
    packets_sent++;
    sbc_storage_count = 0;
    sbc_queued_frames = 0;
    sbc_ready_to_send = 0;

    if (profile_switch) {
        if (profile_phase == 0 && packets_sent >= target_packets) {
            profile_phase = 1;
            btstack_run_loop_remove_timer(&audio_timer);
            a2dp_source_pause_stream(a2dp_cid, local_seid);
        } else if (profile_phase == 3 && packets_sent >= target_packets + 2) {
            profile_phase = 4;
            btstack_run_loop_remove_timer(&audio_timer);
            a2dp_source_disconnect(a2dp_cid);
            schedule_finish(500);
        }
    } else if (scenario == PEER_SCENARIO_SOURCE_LIFECYCLE) {
        if (source_phase == 0 && packets_sent >= target_packets / 2) {
            source_phase = 1;
            btstack_run_loop_remove_timer(&audio_timer);
            a2dp_source_pause_stream(a2dp_cid, local_seid);
        } else if (source_phase == 1 && packets_sent >= target_packets) {
            source_phase = 2;
            btstack_run_loop_remove_timer(&audio_timer);
            a2dp_source_disconnect(a2dp_cid);
            schedule_finish(500);
        }
    } else if (scenario == PEER_SCENARIO_ACCEPTOR) {
        if (packets_sent >= target_packets) {
            btstack_run_loop_remove_timer(&audio_timer);
            schedule_finish(500);
        }
    } else if (scenario == PEER_SCENARIO_SOURCE_RECONFIGURE) {
        if (source_phase == 0 && packets_sent >= target_packets / 2) {
            source_phase = 1;
            btstack_run_loop_remove_timer(&audio_timer);
            a2dp_source_pause_stream(a2dp_cid, local_seid);
        } else if (source_phase == 3 && packets_sent >= target_packets) {
            source_phase = 4;
            btstack_run_loop_remove_timer(&audio_timer);
            a2dp_source_disconnect(a2dp_cid);
            schedule_finish(500);
        }
    } else if (scenario == PEER_SCENARIO_SOURCE_ABORT) {
        if (source_phase == 0 && packets_sent >= target_packets / 2) {
            source_phase = 1;
            btstack_run_loop_remove_timer(&audio_timer);
            uint8_t abort_status = avdtp_abort_stream(a2dp_cid, local_seid);
            if (abort_status == ERROR_CODE_SUCCESS) {
                add_event("abort");
                schedule_finish(800);
            } else {
                set_error("BTstack could not abort the stream");
                schedule_finish(300);
            }
        }
    } else if (packets_sent >= target_packets) {
        btstack_run_loop_remove_timer(&audio_timer);
        a2dp_source_disconnect(a2dp_cid);
        schedule_finish(500);
    }
}

static void audio_timer_handler(btstack_timer_source_t * timer) {
    btstack_run_loop_set_timer(timer, 10);
    btstack_run_loop_add_timer(timer);

    uint32_t now = btstack_run_loop_get_time_ms();
    uint32_t elapsed = now - last_audio_ms;
    last_audio_ms = now;

    uint32_t samples = (elapsed * source_sample_rate) / 1000;
    sample_remainder += (elapsed * source_sample_rate) % 1000;
    while (sample_remainder >= 1000) {
        samples++;
        sample_remainder -= 1000;
    }
    samples_ready += samples;

    if (sbc_ready_to_send) return;
    if (!sbc_encoder || !sine_initialized) return;

    uint16_t frames_per_sbc = sbc_encoder->num_audio_frames(&sbc_encoder_context);
    if (frames_per_sbc == 0 || frames_per_sbc > 256) return;

    // BTstack's Bluedroid encoder only reports its frame length after the
    // first encode, so reserve room for the largest possible SBC frame instead
    // of dividing by a not-yet-initialized value.
    while (samples_ready >= frames_per_sbc &&
           sbc_queued_frames < MAX_SBC_FRAMES_PER_PACKET &&
           sbc_storage_count + 1 + SBC_MAX_FRAME_LEN <= source_max_payload) {
        int16_t pcm[256 * 2];
        btstack_audio_generator_generate(&sine_generator.base, pcm, frames_per_sbc);
        sbc_encoder->encode_signed_16(&sbc_encoder_context, pcm,
                                      &sbc_storage[1 + sbc_storage_count]);
        uint16_t frame_length = sbc_encoder->sbc_buffer_length(&sbc_encoder_context);
        if (frame_length == 0) break;
        sbc_storage_count += frame_length;
        sbc_queued_frames++;
        samples_ready -= frames_per_sbc;
    }

    if (sbc_storage_count > 0 &&
        (sbc_queued_frames >= MAX_SBC_FRAMES_PER_PACKET ||
         sbc_storage_count + 1 + SBC_MAX_FRAME_LEN > source_max_payload)) {
        sbc_ready_to_send = 1;
        a2dp_source_stream_endpoint_request_can_send_now(a2dp_cid, local_seid);
    }
}

static void source_start_audio(void) {
    if (sine_initialized) {
        btstack_audio_generator_finalize(&sine_generator.base);
    }
    btstack_audio_generator_sine_init(&sine_generator, (uint16_t) source_sample_rate,
                                      source_channels, 441);
    sine_initialized = true;

    int max_payload = a2dp_max_media_payload_size(a2dp_cid, local_seid);
    if (max_payload <= 0 || max_payload > SBC_STORAGE_SIZE - 1) {
        max_payload = SBC_STORAGE_SIZE - 1;
    }
    source_max_payload = (uint16_t) max_payload;

    sbc_storage_count = 0;
    sbc_queued_frames = 0;
    sbc_ready_to_send = 0;
    samples_ready = 0;
    sample_remainder = 0;
    last_audio_ms = btstack_run_loop_get_time_ms();

    btstack_run_loop_remove_timer(&audio_timer);
    btstack_run_loop_set_timer_handler(&audio_timer, &audio_timer_handler);
    btstack_run_loop_set_timer(&audio_timer, 10);
    btstack_run_loop_add_timer(&audio_timer);
}

static void resume_timer_handler(btstack_timer_source_t * timer) {
    (void) timer;
    if (source_phase == 1) {
        a2dp_source_start_stream(a2dp_cid, local_seid);
    }
}

static void reconfigure_timer_handler(btstack_timer_source_t * timer) {
    (void) timer;
    if (scenario != PEER_SCENARIO_SOURCE_RECONFIGURE || source_phase != 1) return;

    uint8_t status =
        a2dp_source_reconfigure_stream_sampling_frequency(a2dp_cid, 48000);
    if (status == ERROR_CODE_SUCCESS) {
        source_phase = 2;
        add_event("reconfigure-request");
        return;
    }
    set_error("BTstack could not start Reconfigure");
    schedule_finish(300);
}

static void source_packet_handler(uint8_t packet_type, uint16_t channel,
                                  uint8_t * packet, uint16_t size) {
    (void) channel;
    (void) size;
    if (packet_type != HCI_EVENT_PACKET) return;
    if (hci_event_packet_get_type(packet) != HCI_EVENT_A2DP_META) return;

    switch (hci_event_a2dp_meta_get_subevent_code(packet)) {
        case A2DP_SUBEVENT_SIGNALING_CONNECTION_ESTABLISHED: {
            uint8_t status = a2dp_subevent_signaling_connection_established_get_status(packet);
            if (status != ERROR_CODE_SUCCESS) {
                set_error("BTstack source could not open the AVDTP signaling channel");
                finish(1);
            }
            a2dp_cid = a2dp_subevent_signaling_connection_established_get_a2dp_cid(packet);
            add_event("signaling");
            break;
        }

        case A2DP_SUBEVENT_SIGNALING_MEDIA_CODEC_SBC_CONFIGURATION: {
            configured = true;
            remote_seid = a2dp_subevent_signaling_media_codec_sbc_configuration_get_remote_seid(packet);
            source_sample_rate =
                a2dp_subevent_signaling_media_codec_sbc_configuration_get_sampling_frequency(packet);
            source_channels =
                a2dp_subevent_signaling_media_codec_sbc_configuration_get_num_channels(packet);
            sbc_blocks =
                a2dp_subevent_signaling_media_codec_sbc_configuration_get_block_length(packet);
            sbc_subbands =
                a2dp_subevent_signaling_media_codec_sbc_configuration_get_subbands(packet);

            uint8_t allocation =
                a2dp_subevent_signaling_media_codec_sbc_configuration_get_allocation_method(packet);
            uint8_t channel_mode =
                a2dp_subevent_signaling_media_codec_sbc_configuration_get_channel_mode(packet);
            uint8_t bitpool =
                a2dp_subevent_signaling_media_codec_sbc_configuration_get_max_bitpool_value(packet);
            sbc_allocation = allocation;
            sbc_channel_mode_value = channel_mode;
            sbc_bitpool = bitpool;

            sbc_encoder = btstack_sbc_encoder_bluedroid_init_instance(&sbc_encoder_context);
            uint8_t configure_status = sbc_encoder->configure(
                &sbc_encoder_context, SBC_MODE_STANDARD,
                sbc_blocks, sbc_subbands,
                (btstack_sbc_allocation_method_t) (allocation - 1),
                (uint16_t) source_sample_rate, bitpool,
                sbc_channel_mode(channel_mode));
            if (configure_status != ERROR_CODE_SUCCESS) {
                set_error("BTstack could not configure the SBC encoder");
            }
            add_event("configure");
            break;
        }

        case A2DP_SUBEVENT_STREAM_ESTABLISHED:
            if (a2dp_subevent_stream_established_get_status(packet) != ERROR_CODE_SUCCESS) {
                set_error("BTstack source failed to establish the stream");
                break;
            }
            a2dp_cid = a2dp_subevent_stream_established_get_a2dp_cid(packet);
            local_seid = a2dp_subevent_stream_established_get_local_seid(packet);
            stream_opened = true;
            add_event("establish");
            // In the acceptor and multi-endpoint scenarios the Rust sink
            // drives Open and Start.
            if (scenario != PEER_SCENARIO_ACCEPTOR &&
                scenario != PEER_SCENARIO_MULTI_ENDPOINT) {
                a2dp_source_start_stream(a2dp_cid, local_seid);
            }
            break;

        case A2DP_SUBEVENT_STREAM_STARTED:
            streaming = true;
            add_event("start");
            source_start_audio();
            break;

        case A2DP_SUBEVENT_STREAMING_CAN_SEND_MEDIA_PACKET_NOW:
            send_media_packet();
            break;

        case A2DP_SUBEVENT_SIGNALING_DELAY_REPORT:
            delay_received = true;
            delay_100us = a2dp_subevent_signaling_delay_report_get_delay_100us(packet);
            add_event("delay-report");
            break;

        case A2DP_SUBEVENT_STREAM_RECONFIGURED: {
            uint8_t status = a2dp_subevent_stream_reconfigured_get_status(packet);
            if (status != ERROR_CODE_SUCCESS) {
                add_event("reconfigure-failed");
                set_error("BTstack source Reconfigure failed");
                schedule_finish(300);
                break;
            }
            if (!sbc_encoder) {
                set_error("BTstack source has no SBC encoder to reconfigure");
                schedule_finish(300);
                break;
            }
            source_sample_rate = 48000;
            reconfigured = true;
            reconfigure_sampling_frequency = 48000;
            uint8_t configure_status = sbc_encoder->configure(
                &sbc_encoder_context, SBC_MODE_STANDARD,
                sbc_blocks, sbc_subbands,
                (btstack_sbc_allocation_method_t) (sbc_allocation - 1),
                (uint16_t) source_sample_rate, sbc_bitpool,
                sbc_channel_mode(sbc_channel_mode_value));
            if (configure_status != ERROR_CODE_SUCCESS) {
                set_error("BTstack could not reconfigure the SBC encoder");
                schedule_finish(300);
                break;
            }
            add_event("reconfigure");
            if (scenario == PEER_SCENARIO_SOURCE_RECONFIGURE && source_phase == 2) {
                source_phase = 3;
                a2dp_source_start_stream(a2dp_cid, local_seid);
            }
            break;
        }

        case A2DP_SUBEVENT_STREAM_SUSPENDED:
            streaming = false;
            add_event("suspend");
            btstack_run_loop_remove_timer(&audio_timer);
            if (profile_switch && profile_phase == 1) {
                /* The Hands-Free unit is about to open the SLC. Wait for it to
                 * close before resuming; do not use the lifecycle timer. */
                profile_phase = 2;
            }
            if (scenario == PEER_SCENARIO_SOURCE_LIFECYCLE && source_phase == 1) {
                btstack_run_loop_remove_timer(&lifecycle_timer);
                btstack_run_loop_set_timer_handler(&lifecycle_timer, &resume_timer_handler);
                btstack_run_loop_set_timer(&lifecycle_timer, 200);
                btstack_run_loop_add_timer(&lifecycle_timer);
            }
            if (scenario == PEER_SCENARIO_SOURCE_RECONFIGURE && source_phase == 1) {
                btstack_run_loop_remove_timer(&reconfigure_timer);
                btstack_run_loop_set_timer_handler(&reconfigure_timer,
                                                   &reconfigure_timer_handler);
                btstack_run_loop_set_timer(&reconfigure_timer, 200);
                btstack_run_loop_add_timer(&reconfigure_timer);
            }
            break;

        case A2DP_SUBEVENT_STREAM_STOPPED:
            streaming = false;
            add_event("stream-stopped");
            btstack_run_loop_remove_timer(&audio_timer);
            schedule_finish(300);
            break;

        case A2DP_SUBEVENT_STREAM_RELEASED:
            streaming = false;
            add_event("close");
            btstack_run_loop_remove_timer(&audio_timer);
            if ((profile_switch && profile_phase >= 4) ||
                (!profile_switch && source_phase >= 2)) {
                schedule_finish(300);
            }
            break;

        case A2DP_SUBEVENT_SIGNALING_CONNECTION_RELEASED:
            streaming = false;
            add_event("signaling-close");
            btstack_run_loop_remove_timer(&audio_timer);
            if ((profile_switch && profile_phase >= 4) ||
                (!profile_switch && source_phase >= 2) ||
                scenario == PEER_SCENARIO_ACCEPTOR) {
                schedule_finish(300);
            }
            break;

        default:
            break;
    }
}

static void hfp_protocol_setup(void);

static void source_protocol_setup(void) {
    a2dp_source_init();

    a2dp_source_register_packet_handler(&source_packet_handler);

    if (scenario == PEER_SCENARIO_MULTI_ENDPOINT) {
        // Expose an incompatible AAC endpoint first so the Rust sink must walk
        // past it before configuring the SBC endpoint below.
        avdtp_stream_endpoint_t * aac = a2dp_source_create_stream_endpoint(
            AVDTP_AUDIO, AVDTP_CODEC_MPEG_2_4_AAC,
            aac_codec_capabilities, sizeof(aac_codec_capabilities),
            aac_codec_configuration, sizeof(aac_codec_configuration));
        if (!aac) {
            set_error("could not create the BTstack source AAC endpoint");
            finish(1);
        }
    }

    avdtp_stream_endpoint_t * endpoint = a2dp_source_create_stream_endpoint(
        AVDTP_AUDIO, AVDTP_CODEC_SBC,
        source_codec_capabilities, sizeof(source_codec_capabilities),
        source_codec_configuration, sizeof(source_codec_configuration));
    if (!endpoint) {
        set_error("could not create the BTstack source stream endpoint");
        finish(1);
    }
    local_seid = avdtp_local_seid(endpoint);
    avdtp_set_preferred_sampling_frequency(endpoint, 44100);

    a2dp_source_create_sdp_record(sdp_service_buffer,
                                  sdp_create_service_record_handle(),
                                  AVDTP_SOURCE_FEATURE_MASK_PLAYER, NULL, NULL);
    sdp_register_service(sdp_service_buffer);
}

static void source_setup(void) {
    l2cap_init();
    sdp_init();
    source_protocol_setup();

    gap_set_local_name("bt-classic BTstack source");
    gap_set_class_of_device(0x200408);
    gap_connectable_control(1);
}

/* The full-reverse profile-switch peer: an A2DP source and an HFP Audio
 * Gateway behind one ACL link. Our Rust side is the A2DP sink and Hands-Free
 * unit, so this peer pages it, drives the stream, and suspends while the call
 * runs. */
static void a2dp_source_ag_setup(void) {
    l2cap_init();
    sdp_init();
    rfcomm_init();
    source_protocol_setup();
    hfp_protocol_setup();

    gap_set_local_name("bt-classic BTstack A2DP source/AG peer");
    gap_set_class_of_device(0x240404);
    gap_connectable_control(1);
}

/* ------------------------------------------------------------------------- */
/* Raw L2CAP ERTM peer                                                       */
/* ------------------------------------------------------------------------- */

// Builds a deterministic SDU for the Rust side to verify. The caller supplies
// the index; the same sequence is reproduced in the Rust test.
static uint16_t ertm_sdu_payload(uint32_t index, uint8_t * out, uint16_t capacity) {
    uint16_t length = (uint16_t) (160u + (index % 4u) * 80u);
    if (length > capacity) {
        length = capacity;
    }
    for (uint16_t offset = 0; offset < length; offset++) {
        uint32_t value = index * 37u + (uint32_t) offset * 11u + 5u;
        out[offset] = (uint8_t) (value & 0xffu);
    }
    return length;
}

static void schedule_ertm_pump(void);

static void ertm_pump(void) {
    if (!ertm_channel_open) return;

    if (ertm_echo_pending) {
        uint8_t status = l2cap_send(ertm_cid, ertm_echo, ertm_echo_length);
        if (status == ERROR_CODE_SUCCESS) {
            ertm_echo_pending = false;
        } else if (status != BTSTACK_ACL_BUFFERS_FULL) {
            set_error("BTstack could not echo an ERTM SDU");
        }
    }

    while (!ertm_echo_pending && ertm_sdus_sent < target_packets) {
        uint16_t length = ertm_sdu_payload(ertm_sdus_sent, ertm_echo, sizeof(ertm_echo));
        uint8_t status = l2cap_send(ertm_cid, ertm_echo, length);
        if (status == ERROR_CODE_SUCCESS) {
            ertm_sdus_sent++;
            ertm_bytes_sent += length;
        } else if (status == BTSTACK_ACL_BUFFERS_FULL) {
            break;
        } else {
            set_error("BTstack could not send an ERTM SDU");
            break;
        }
    }

    if (ertm_echo_pending || ertm_sdus_sent < target_packets) {
        schedule_ertm_pump();
    }
}

static void ertm_pump_timer_handler(btstack_timer_source_t * timer) {
    (void) timer;
    ertm_pump();
}

static void schedule_ertm_pump(void) {
    btstack_run_loop_remove_timer(&ertm_pump_timer);
    btstack_run_loop_set_timer_handler(&ertm_pump_timer, &ertm_pump_timer_handler);
    btstack_run_loop_set_timer(&ertm_pump_timer, 5);
    btstack_run_loop_add_timer(&ertm_pump_timer);
}

static void ertm_packet_handler(uint8_t packet_type, uint16_t channel,
                                uint8_t * packet, uint16_t size) {
    switch (packet_type) {
        case L2CAP_DATA_PACKET:
            if (!ertm_channel_open || channel != ertm_cid) break;
            if (size > sizeof(ertm_echo)) {
                set_error("received an oversized ERTM SDU");
                break;
            }
            if (ertm_echo_pending) {
                set_error("received overlapping ERTM SDUs");
                break;
            }
            memcpy(ertm_echo, packet, size);
            ertm_echo_length = size;
            ertm_echo_pending = true;
            ertm_sdus_received++;
            ertm_bytes_received += size;
            ertm_pump();
            break;

        case HCI_EVENT_PACKET:
            switch (hci_event_packet_get_type(packet)) {
                case L2CAP_EVENT_INCOMING_CONNECTION: {
                    uint16_t psm = l2cap_event_incoming_connection_get_psm(packet);
                    uint16_t local_cid = l2cap_event_incoming_connection_get_local_cid(packet);
                    if (psm != ERTM_PSM) {
                        l2cap_decline_connection(local_cid);
                        break;
                    }
                    uint8_t status = l2cap_ertm_accept_connection(
                        local_cid, &ertm_config, ertm_storage, sizeof(ertm_storage));
                    if (status != ERROR_CODE_SUCCESS) {
                        set_error("BTstack could not accept the ERTM channel");
                        l2cap_decline_connection(local_cid);
                    }
                    break;
                }

                case L2CAP_EVENT_CHANNEL_OPENED: {
                    if (l2cap_event_channel_opened_get_psm(packet) != ERTM_PSM) break;
                    uint8_t status = l2cap_event_channel_opened_get_status(packet);
                    if (status != ERROR_CODE_SUCCESS) {
                        set_error("BTstack failed to open the ERTM channel");
                        schedule_finish(300);
                        break;
                    }
                    ertm_cid = l2cap_event_channel_opened_get_local_cid(packet);
                    ertm_channel_open = true;
                    add_event("open");
                    ertm_pump();
                    break;
                }

                case L2CAP_EVENT_CHANNEL_CLOSED: {
                    if (l2cap_event_channel_closed_get_local_cid(packet) != ertm_cid) break;
                    ertm_channel_open = false;
                    add_event("close");
                    btstack_run_loop_remove_timer(&ertm_pump_timer);
                    if (ertm_sdus_received < target_packets) {
                        set_error("BTstack received fewer ERTM SDUs than expected");
                    }
                    schedule_finish(300);
                    break;
                }

                default:
                    break;
            }
            break;

        default:
            break;
    }
}

static void ertm_setup(void) {
    l2cap_init();

    ertm_config.local_mtu = ertm_local_mtu;
    ertm_config.fcs_option = ertm_use_fcs ? 1 : 0;
    uint8_t status = l2cap_register_service(&ertm_packet_handler,
                                            ERTM_PSM,
                                            ertm_local_mtu,
                                            LEVEL_0);
    if (status != ERROR_CODE_SUCCESS) {
        set_error("BTstack could not register the ERTM test PSM");
        finish(1);
    }

    gap_set_local_name("bt-classic BTstack ERTM peer");
    gap_set_class_of_device(0x240404);
    gap_connectable_control(1);
}

/* ------------------------------------------------------------------------- */
/* RFCOMM peer                                                               */
/* ------------------------------------------------------------------------- */

static uint8_t rfcomm_payload_byte(uint16_t index) {
    return (uint8_t) (index & 0xff);
}

static void rfcomm_pump_tx(void) {
    while (rfcomm_tx_offset < rfcomm_tx_len) {
        uint16_t remaining = (uint16_t) (rfcomm_tx_len - rfcomm_tx_offset);
        uint16_t chunk = remaining > RFCOMM_MAX_FRAME_SIZE ? RFCOMM_MAX_FRAME_SIZE : remaining;
        uint8_t status = rfcomm_send(rfcomm_cid, rfcomm_tx + rfcomm_tx_offset, chunk);
        if (status == ERROR_CODE_SUCCESS) {
            rfcomm_tx_offset = (uint16_t) (rfcomm_tx_offset + chunk);
            rfcomm_bytes_sent = rfcomm_tx_offset;
            continue;
        }
        if (status == BTSTACK_ACL_BUFFERS_FULL || status == RFCOMM_NO_OUTGOING_CREDITS ||
            status == RFCOMM_AGGREGATE_FLOW_OFF) {
            rfcomm_request_can_send_now_event(rfcomm_cid);
            return;
        }
        set_error("BTstack could not send RFCOMM data");
        return;
    }

    if (!rfcomm_echo_done) {
        rfcomm_echo_done = true;
        add_event("rfcomm-echo");
    }
}

static void rfcomm_packet_handler(uint8_t packet_type, uint16_t channel,
                                  uint8_t * packet, uint16_t size) {
    (void) channel;

    if (packet_type == RFCOMM_DATA_PACKET) {
        if (rfcomm_rx_len + size > RFCOMM_MAX_PAYLOAD) {
            set_error("RFCOMM payload exceeded the peer buffer");
            return;
        }
        memcpy(rfcomm_rx + rfcomm_rx_len, packet, size);
        rfcomm_rx_len = (uint16_t) (rfcomm_rx_len + size);
        rfcomm_bytes_received = rfcomm_rx_len;

        if (rfcomm_rx_len < rfcomm_expected_length || rfcomm_echo_done) return;

        for (uint16_t i = 0; i < rfcomm_expected_length; i++) {
            if (rfcomm_rx[i] != rfcomm_payload_byte(i)) {
                rfcomm_valid = false;
                set_error("the Rust RFCOMM payload did not match");
                return;
            }
        }

        memcpy(rfcomm_tx, rfcomm_rx, rfcomm_expected_length);
        rfcomm_tx_len = rfcomm_expected_length;
        rfcomm_tx_offset = 0;
        rfcomm_pump_tx();
        return;
    }

    if (packet_type != HCI_EVENT_PACKET) return;

    switch (hci_event_packet_get_type(packet)) {
        case RFCOMM_EVENT_INCOMING_CONNECTION:
            rfcomm_cid = rfcomm_event_incoming_connection_get_rfcomm_cid(packet);
            rfcomm_accept_connection(rfcomm_cid);
            break;

        case RFCOMM_EVENT_CHANNEL_OPENED:
            if (rfcomm_event_channel_opened_get_status(packet) != ERROR_CODE_SUCCESS) {
                set_error("BTstack could not open the RFCOMM channel");
                break;
            }
            rfcomm_cid = rfcomm_event_channel_opened_get_rfcomm_cid(packet);
            rfcomm_open = true;
            add_event("rfcomm-open");
            break;

        case RFCOMM_EVENT_CAN_SEND_NOW:
            if (rfcomm_event_can_send_now_get_rfcomm_cid(packet) == rfcomm_cid) {
                rfcomm_pump_tx();
            }
            break;

        case RFCOMM_EVENT_CHANNEL_CLOSED:
            if (rfcomm_event_channel_closed_get_rfcomm_cid(packet) == rfcomm_cid) {
                add_event("rfcomm-close");
                // Give the Rust side time to tear down the multiplexer before
                // this process exits and closes the HCI transport.
                schedule_finish(1000);
            }
            break;

        default:
            break;
    }
}

/* ------------------------------------------------------------------------- */
/* HSP peer                                                                  */
/* ------------------------------------------------------------------------- */

/* The link carries 16-bit little-endian PCM. The low octet of each sample is
 * zero, and the high octet follows the sequence of the Rust harness. */
static uint8_t hsp_audio_payload_byte(uint32_t index) {
    return (index & 1u) != 0 ? (uint8_t)((index / 2u * 3u) & 0xffu) : 0;
}

static void hsp_send_audio(hci_con_handle_t sco_handle) {
    if (sco_handle == HCI_CON_HANDLE_INVALID) return;
    if (hsp_audio_tx >= hsp_audio_target) return;

    uint16_t packet_length = hci_get_sco_packet_length_for_connection(sco_handle);
    if (packet_length < 3) return;

    uint32_t remaining = hsp_audio_target - hsp_audio_tx;
    uint16_t payload_length = packet_length - 3;
    if (remaining < payload_length) {
        payload_length = (uint16_t) remaining;
    }
    if (payload_length == 0) return;

    hci_reserve_packet_buffer();
    uint8_t * packet = hci_get_outgoing_packet_buffer();
    for (uint16_t i = 0; i < payload_length; i++) {
        packet[3 + i] = hsp_audio_payload_byte(hsp_audio_tx + i);
    }
    little_endian_store_16(packet, 0, sco_handle);
    packet[2] = (uint8_t) payload_length;

    uint8_t status = hci_send_sco_packet_buffer(3 + payload_length);
    if (status != ERROR_CODE_SUCCESS) {
        hci_request_sco_can_send_now_event_for_con_handle(sco_handle);
        return;
    }

    hsp_audio_tx += payload_length;
    if (hsp_audio_tx < hsp_audio_target) {
        hci_request_sco_can_send_now_event_for_con_handle(sco_handle);
    }
}

static void hsp_sco_packet_handler(uint8_t packet_type, uint16_t channel,
                                   uint8_t * packet, uint16_t size) {
    (void) channel;

    if (packet_type == HCI_EVENT_PACKET) {
        if (hci_event_packet_get_type(packet) == HCI_EVENT_SCO_CAN_SEND_NOW) {
            hci_con_handle_t handle = hci_event_sco_can_send_now_get_handle(packet);
            if (handle == hsp_sco_handle) {
                hsp_send_audio(handle);
            }
        }
        return;
    }

    if (packet_type != HCI_SCO_DATA_PACKET || size < 3) return;
    if (READ_SCO_CONNECTION_HANDLE(packet) != hsp_sco_handle) return;

    uint16_t payload_length = size - 3;
    for (uint16_t i = 0; i < payload_length; i++) {
        if (packet[3 + i] != hsp_audio_payload_byte(hsp_audio_rx + i)) {
            hsp_audio_valid = false;
        }
    }
    hsp_audio_rx += payload_length;
}

static void hsp_packet_handler(uint8_t packet_type, uint16_t channel,
                               uint8_t * packet, uint16_t size) {
    (void) channel;
    (void) size;

    if (packet_type != HCI_EVENT_PACKET) return;
    if (hci_event_packet_get_type(packet) != HCI_EVENT_HSP_META) return;

    switch (hci_event_hsp_meta_get_subevent_code(packet)) {
        case HSP_SUBEVENT_RFCOMM_CONNECTION_COMPLETE:
            if (hsp_subevent_rfcomm_connection_complete_get_status(packet) != ERROR_CODE_SUCCESS) {
                set_error("BTstack could not open the HSP RFCOMM channel");
                break;
            }
            hsp_slc = true;
            add_event("slc");
            if (role == PEER_ROLE_HSP_AG) {
                /* Ring the headset and push the AG's initial gains. */
                hsp_ring = true;
                add_event("ring");
                hsp_ag_start_ringing();
                hsp_ag_set_speaker_gain(7);
                hsp_ag_set_microphone_gain(7);
            } else {
                /* The Rust Audio Gateway sends RING and +VGS/+VGM; report
                 * our own gains so the AG exercises AT+VGS/AT+VGM. */
                hsp_hs_set_speaker_gain(5);
                hsp_hs_set_microphone_gain(12);
            }
            break;

        case HSP_SUBEVENT_RING:
            hsp_ring = true;
            add_event("ring");
            if (role == PEER_ROLE_HSP_HS) {
                hsp_button = true;
                add_event("button");
                hsp_hs_send_button_press();
            }
            break;

        case HSP_SUBEVENT_BUTTON_PRESSED:
            hsp_button = true;
            add_event("button");
            if (role == PEER_ROLE_HSP_AG) {
                if (!hsp_audio) {
                    /* The first button press answers the call. */
                    hsp_ag_stop_ringing();
                    hsp_ag_establish_audio_connection();
                } else if (hsp_sco_handle != HCI_CON_HANDLE_INVALID) {
                    /* A later press hangs up the active call. */
                    hsp_ag_release_audio_connection();
                }
            }
            break;

        case HSP_SUBEVENT_SPEAKER_GAIN_CHANGED:
        case HSP_SUBEVENT_MICROPHONE_GAIN_CHANGED:
            hsp_volume = true;
            add_event("volume");
            break;

        case HSP_SUBEVENT_AUDIO_CONNECTION_COMPLETE:
            if (hsp_subevent_audio_connection_complete_get_status(packet) != ERROR_CODE_SUCCESS) {
                set_error("BTstack could not establish the SCO link");
                break;
            }
            hsp_audio = true;
            hsp_audio_valid = true;
            hsp_audio_rx = 0;
            hsp_audio_tx = 0;
            hsp_sco_handle =
                hsp_subevent_audio_connection_complete_get_sco_handle(packet);
            hci_request_sco_can_send_now_event_for_con_handle(hsp_sco_handle);
            add_event("audio");
            break;

        case HSP_SUBEVENT_AUDIO_DISCONNECTION_COMPLETE:
            hsp_sco_handle = HCI_CON_HANDLE_INVALID;
            add_event("audio-close");
            break;

        case HSP_SUBEVENT_RFCOMM_DISCONNECTION_COMPLETE:
            add_event("close");
            schedule_finish(500);
            break;

        default:
            break;
    }
}

static void hsp_setup(void) {
    l2cap_init();
    sdp_init();
    rfcomm_init();

    hsp_audio_target = target_packets * HSP_SCO_PACKET_BYTES;
    hci_register_sco_packet_handler(&hsp_sco_packet_handler);

    memset(hsp_sdp_buffer, 0, sizeof(hsp_sdp_buffer));
    if (role == PEER_ROLE_HSP_AG) {
        hsp_ag_create_sdp_record(hsp_sdp_buffer, sdp_create_service_record_handle(),
                                 HSP_SERVER_CHANNEL, "bt-classic HSP AG");
    } else {
        hsp_hs_create_sdp_record(hsp_sdp_buffer, sdp_create_service_record_handle(),
                                 HSP_SERVER_CHANNEL, "bt-classic HSP HS", 1);
    }
    if (sdp_register_service(hsp_sdp_buffer) != ERROR_CODE_SUCCESS) {
        set_error("BTstack could not register the HSP SDP record");
        finish(1);
    }

    if (role == PEER_ROLE_HSP_AG) {
        hsp_ag_init(HSP_SERVER_CHANNEL);
        hsp_ag_register_packet_handler(&hsp_packet_handler);
    } else {
        hsp_hs_init(HSP_SERVER_CHANNEL);
        hsp_hs_register_packet_handler(&hsp_packet_handler);
    }

    gap_set_local_name("bt-classic BTstack HSP peer");
    gap_set_class_of_device(0x200404);
    gap_connectable_control(1);
}

/* ------------------------------------------------------------------------- */
/* HFP peer                                                                  */
/* ------------------------------------------------------------------------- */

static const uint8_t hfp_codecs_cvsd[] = { HFP_CODEC_CVSD };
static const uint8_t hfp_codecs_wideband[] = { HFP_CODEC_CVSD, HFP_CODEC_MSBC };
static bool wideband_speech;

/* In-band ring tone is deliberately absent: BTstack would open a CVSD SCO
 * link before the call is answered, which prevents a later mSBC negotiation.
 * The Rust harness drives ring/answer through +CIEV and RING instead. */
static const uint32_t hfp_ag_features =
    (1u << HFP_AGSF_THREE_WAY_CALLING) |
    (1u << HFP_AGSF_EC_NR_FUNCTION) |
    (1u << HFP_AGSF_ABILITY_TO_REJECT_A_CALL) |
    (1u << HFP_AGSF_ENHANCED_CALL_STATUS) |
    (1u << HFP_AGSF_ENHANCED_CALL_CONTROL) |
    (1u << HFP_AGSF_EXTENDED_ERROR_RESULT_CODES);

static const uint32_t hfp_hf_features =
    (1u << HFP_HFSF_EC_NR_FUNCTION) |
    (1u << HFP_HFSF_THREE_WAY_CALLING) |
    (1u << HFP_HFSF_CLI_PRESENTATION_CAPABILITY) |
    (1u << HFP_HFSF_REMOTE_VOLUME_CONTROL) |
    (1u << HFP_HFSF_ENHANCED_CALL_STATUS) |
    (1u << HFP_HFSF_ENHANCED_CALL_CONTROL);

static hfp_ag_indicator_t hfp_ag_indicators[] = {
    /* index, name, min range, max range, status, mandatory, enabled, changed */
    {1, "service",   0, 1, 1, 0, 0, 0},
    {2, "call",      0, 1, 0, 1, 1, 0},
    {3, "callsetup", 0, 3, 0, 1, 1, 0},
    {4, "battchg",   0, 5, 3, 0, 0, 0},
    {5, "signal",    0, 5, 5, 0, 1, 0},
    {6, "roam",      0, 1, 0, 0, 1, 0},
    {7, "callheld",  0, 2, 0, 1, 1, 0}
};

static const char * hfp_call_hold_services[] = { "1", "1x", "2", "2x", "3" };

/* Deterministic PCM fixtures shared with the Rust harness. The CVSD byte
 * sequence matches the HSP peer; the mSBC 16-bit fixture is a repeating
 * sawtooth so the SBC encoder produces a non-trivial bitstream. */
static uint8_t hfp_audio_payload_byte(uint32_t index) {
    return hsp_audio_payload_byte(index);
}

static int16_t hfp_audio_fixture_sample(uint32_t index) {
    int32_t phase = (int32_t)(index % 32u);
    return (int16_t)((phase - 16) * 1000);
}

static void hfp_msbc_audio_callback(int16_t * data, int num_samples,
                                    int num_channels, int sample_rate,
                                    void * context) {
    (void) data;
    (void) num_channels;
    (void) sample_rate;
    (void) context;
    hfp_audio_rx += (uint32_t) num_samples;
}

static void hfp_send_audio(hci_con_handle_t sco_handle) {
    if (sco_handle == HCI_CON_HANDLE_INVALID) return;
    if (!hfp_audio_exchange) return;
    if (hfp_audio_tx >= hfp_audio_target) return;

    uint16_t packet_length = hci_get_sco_packet_length_for_connection(sco_handle);
    uint16_t payload_length = packet_length >= 3 ? (uint16_t)(packet_length - 3) : 0;
    if (payload_length == 0) {
        // Bumble's virtual controller reports zero rx/tx packet lengths in the
        // eSCO connection complete event, so BTstack cannot derive the payload
        // size. Fall back to the HFP packet size the Rust host sends.
        payload_length = HFP_SCO_PACKET_BYTES;
    }

    if (hfp_codec_msbc) {
        if (payload_length < HFP_MSBC_PACKET_BYTES) return;

        int16_t samples[HFP_MSBC_SAMPLES_PER_PACKET];
        for (int i = 0; i < HFP_MSBC_SAMPLES_PER_PACKET; i++) {
            samples[i] = hfp_audio_fixture_sample(hfp_audio_tx + (uint32_t) i);
        }
        uint8_t stream[HFP_MSBC_PACKET_BYTES];
        hfp_msbc_encode_audio_frame(samples);
        hfp_msbc_read_from_stream(stream, HFP_MSBC_PACKET_BYTES);

        hci_reserve_packet_buffer();
        uint8_t * packet = hci_get_outgoing_packet_buffer();
        memcpy(packet + 3, stream, HFP_MSBC_PACKET_BYTES);
        little_endian_store_16(packet, 0, sco_handle);
        packet[2] = HFP_MSBC_PACKET_BYTES;

        uint8_t status = hci_send_sco_packet_buffer(3 + HFP_MSBC_PACKET_BYTES);
        if (status != ERROR_CODE_SUCCESS) {
            hci_request_sco_can_send_now_event_for_con_handle(sco_handle);
            return;
        }

        hfp_audio_tx += HFP_MSBC_SAMPLES_PER_PACKET;
        if (hfp_audio_tx < hfp_audio_target) {
            hci_request_sco_can_send_now_event_for_con_handle(sco_handle);
        }
        return;
    }

    uint32_t remaining = hfp_audio_target - hfp_audio_tx;
    if (remaining < payload_length) {
        payload_length = (uint16_t) remaining;
    }
    if (payload_length == 0) return;

    hci_reserve_packet_buffer();
    uint8_t * packet = hci_get_outgoing_packet_buffer();
    for (uint16_t i = 0; i < payload_length; i++) {
        packet[3 + i] = hfp_audio_payload_byte(hfp_audio_tx + i);
    }
    little_endian_store_16(packet, 0, sco_handle);
    packet[2] = (uint8_t) payload_length;

    uint8_t status = hci_send_sco_packet_buffer(3 + payload_length);
    if (status != ERROR_CODE_SUCCESS) {
        hci_request_sco_can_send_now_event_for_con_handle(sco_handle);
        return;
    }

    hfp_audio_tx += payload_length;
    if (hfp_audio_tx < hfp_audio_target) {
        hci_request_sco_can_send_now_event_for_con_handle(sco_handle);
    }
}

static void hfp_sco_packet_handler(uint8_t packet_type, uint16_t channel,
                                   uint8_t * packet, uint16_t size) {
    (void) channel;

    if (packet_type == HCI_EVENT_PACKET) {
        if (hci_event_packet_get_type(packet) == HCI_EVENT_SCO_CAN_SEND_NOW) {
            hci_con_handle_t handle = hci_event_sco_can_send_now_get_handle(packet);
            if (handle == hfp_sco_handle) {
                hfp_send_audio(handle);
            }
        }
        return;
    }

    if (packet_type != HCI_SCO_DATA_PACKET || size < 3) return;
    if (READ_SCO_CONNECTION_HANDLE(packet) != hfp_sco_handle) return;
    if (!hfp_audio_exchange) return;

    uint16_t payload_length = size - 3;
    if (hfp_codec_msbc) {
        if (!hfp_msbc_decoder_active) return;
        btstack_sbc_decoder_process_data(&hfp_msbc_decoder, 0, packet + 3,
                                         (int) payload_length);
        if (hfp_msbc_decoder.bad_frames_nr > 0 ||
            hfp_msbc_decoder.zero_frames_nr > 0) {
            hfp_audio_valid = false;
        }
    } else {
        for (uint16_t i = 0; i < payload_length; i++) {
            if (packet[3 + i] != hfp_audio_payload_byte(hfp_audio_rx + i)) {
                hfp_audio_valid = false;
            }
        }
        hfp_audio_rx += payload_length;
    }
}

static void hfp_packet_handler(uint8_t packet_type, uint16_t channel,
                               uint8_t * packet, uint16_t size) {
    (void) channel;
    (void) size;

    if (packet_type != HCI_EVENT_PACKET) return;
    if (hci_event_packet_get_type(packet) != HCI_EVENT_HFP_META) return;

    switch (hci_event_hfp_meta_get_subevent_code(packet)) {
        case HFP_SUBEVENT_SERVICE_LEVEL_CONNECTION_ESTABLISHED:
            if (hfp_subevent_service_level_connection_established_get_status(packet) !=
                ERROR_CODE_SUCCESS) {
                set_error("BTstack could not establish the HFP service level connection");
                break;
            }
            hfp_slc = true;
            hfp_acl_handle =
                hfp_subevent_service_level_connection_established_get_acl_handle(packet);
            add_event("slc");
            if (role == PEER_ROLE_HFP_AG || role == PEER_ROLE_A2DP_AG ||
                role == PEER_ROLE_A2DP_SOURCE_AG) {
                /* Simulate an incoming call from the Audio Gateway. */
                hfp_ring = true;
                add_event("ring");
                hfp_ag_incoming_call();
            } else {
                /* Exercise the Rust Audio Gateway's AT+VGS/AT+VGM parsing. */
                hfp_hf_set_speaker_gain(hfp_acl_handle, 5);
                hfp_hf_set_microphone_gain(hfp_acl_handle, 12);
            }
            break;

        case HFP_SUBEVENT_RING:
            hfp_ring = true;
            add_event("ring");
            if (role == PEER_ROLE_HFP_HF || role == PEER_ROLE_A2DP_HF) {
                hfp_answer = true;
                add_event("answer");
                hfp_hf_answer_incoming_call(
                    hfp_subevent_ring_get_acl_handle(packet));
            }
            break;

        case HFP_SUBEVENT_CALL_ANSWERED:
            hfp_answer = true;
            add_event("answer");
            break;

        case HFP_SUBEVENT_CALL_TERMINATED:
            add_event("call-terminated");
            break;

        case HFP_SUBEVENT_SPEAKER_VOLUME:
        case HFP_SUBEVENT_MICROPHONE_VOLUME:
            hfp_volume = true;
            add_event("volume");
            break;

        case HFP_SUBEVENT_AUDIO_CONNECTION_ESTABLISHED:
            if (hfp_subevent_audio_connection_established_get_status(packet) !=
                ERROR_CODE_SUCCESS) {
                set_error("BTstack could not establish the HFP audio link");
                break;
            }
            hfp_audio = true;
            hfp_audio_valid = true;
            hfp_codec_msbc =
                hfp_subevent_audio_connection_established_get_negotiated_codec(packet) ==
                HFP_CODEC_MSBC;
            hfp_sco_handle =
                hfp_subevent_audio_connection_established_get_sco_handle(packet);
            if (hfp_audio_exchange) {
                hfp_audio_rx = 0;
                hfp_audio_tx = 0;
                hfp_msbc_decoder_active = false;
                if (hfp_codec_msbc) {
                    hfp_audio_target = target_packets * HFP_MSBC_SAMPLES_PER_PACKET;
                    hfp_msbc_init();
                    btstack_sbc_decoder_init(&hfp_msbc_decoder, SBC_MODE_mSBC,
                                             &hfp_msbc_audio_callback, NULL);
                    hfp_msbc_decoder_active = true;
                } else {
                    hfp_audio_target = target_packets * HFP_SCO_PACKET_BYTES;
                }
                hci_request_sco_can_send_now_event_for_con_handle(hfp_sco_handle);
            }
            add_event("audio");
            break;

        case HFP_SUBEVENT_AUDIO_CONNECTION_RELEASED:
            hfp_sco_handle = HCI_CON_HANDLE_INVALID;
            hfp_msbc_decoder_active = false;
            add_event("audio-close");
            break;

        case HFP_SUBEVENT_SERVICE_LEVEL_CONNECTION_RELEASED:
            add_event("close");
            if (profile_switch && profile_phase == 2) {
                /* Our Hands-Free unit hung up and closed the SLC. Resume A2DP;
                 * the source state machine releases the stream afterwards. */
                profile_phase = 3;
                a2dp_source_start_stream(a2dp_cid, local_seid);
            } else {
                schedule_finish(500);
            }
            break;

        default:
            break;
    }
}

static void hfp_protocol_setup(void) {
    const uint8_t * codecs = wideband_speech ? hfp_codecs_wideband : hfp_codecs_cvsd;
    const uint8_t codecs_nr = wideband_speech ?
        (uint8_t) (sizeof(hfp_codecs_wideband) / sizeof(hfp_codecs_wideband[0])) :
        (uint8_t) (sizeof(hfp_codecs_cvsd) / sizeof(hfp_codecs_cvsd[0]));
    uint32_t ag_features = hfp_ag_features;
    uint32_t hf_features = hfp_hf_features;
    if (wideband_speech) {
        ag_features |= 1u << HFP_AGSF_CODEC_NEGOTIATION;
        hf_features |= 1u << HFP_HFSF_CODEC_NEGOTIATION;
    }

    hci_register_sco_packet_handler(&hfp_sco_packet_handler);

    memset(hfp_sdp_buffer, 0, sizeof(hfp_sdp_buffer));
    if (role == PEER_ROLE_HFP_AG || role == PEER_ROLE_A2DP_AG ||
        role == PEER_ROLE_A2DP_SOURCE_AG) {
        hfp_ag_create_sdp_record_with_codecs(
            hfp_sdp_buffer, sdp_create_service_record_handle(),
            HFP_SERVER_CHANNEL, "bt-classic HFP AG", 1,
            (uint16_t) ag_features, codecs_nr, codecs);
    } else {
        hfp_hf_create_sdp_record_with_codecs(
            hfp_sdp_buffer, sdp_create_service_record_handle(),
            HFP_SERVER_CHANNEL, "bt-classic HFP HF",
            (uint16_t) hf_features, codecs_nr, codecs);
    }
    if (sdp_register_service(hfp_sdp_buffer) != ERROR_CODE_SUCCESS) {
        set_error("BTstack could not register the HFP SDP record");
        finish(1);
    }

    if (role == PEER_ROLE_HFP_AG || role == PEER_ROLE_A2DP_AG ||
        role == PEER_ROLE_A2DP_SOURCE_AG) {
        hfp_ag_init(HFP_SERVER_CHANNEL);
        hfp_ag_init_supported_features(ag_features);
        hfp_ag_init_codecs(codecs_nr, codecs);
        hfp_ag_init_ag_indicators(
            (int) (sizeof(hfp_ag_indicators) / sizeof(hfp_ag_indicators[0])),
            hfp_ag_indicators);
        hfp_ag_init_call_hold_services(
            (int) (sizeof(hfp_call_hold_services) / sizeof(hfp_call_hold_services[0])),
            hfp_call_hold_services);
        hfp_ag_register_packet_handler(&hfp_packet_handler);
    } else {
        hfp_hf_init(HFP_SERVER_CHANNEL);
        hfp_hf_init_supported_features(hf_features);
        hfp_hf_init_codecs(codecs_nr, codecs);
        hfp_hf_set_default_speaker_gain(5);
        hfp_hf_set_default_microphone_gain(12);
        hfp_hf_register_packet_handler(&hfp_packet_handler);
    }
}

static void hfp_setup(void) {
    l2cap_init();
    sdp_init();
    rfcomm_init();
    hfp_protocol_setup();

    gap_set_local_name("bt-classic BTstack HFP peer");
    gap_set_class_of_device(0x200404);
    gap_connectable_control(1);
}

/* The headset-like peer for the A2DP-to-HFP profile switch: an A2DP sink and
 * an HFP Hands-Free unit behind one ACL link. The Rust host streams A2DP,
 * suspends it, and then opens the HFP SLC itself, so neither protocol pages the
 * other here. */
static void a2dp_hf_setup(void) {
    l2cap_init();
    sdp_init();
    rfcomm_init();
    sink_protocol_setup();
    hfp_protocol_setup();

    gap_set_local_name("bt-classic BTstack A2DP/HF peer");
    gap_set_class_of_device(0x240404);
    gap_connectable_control(1);
}

static void a2dp_ag_setup(void) {
    l2cap_init();
    sdp_init();
    rfcomm_init();
    sink_protocol_setup();
    hfp_protocol_setup();

    gap_set_local_name("bt-classic BTstack A2DP/AG peer");
    gap_set_class_of_device(0x240404);
    gap_connectable_control(1);
}



static void rfcomm_setup(void) {
    l2cap_init();
    sdp_init();
    rfcomm_init();

    rfcomm_expected_length = (uint16_t) (target_packets * RFCOMM_CHUNK_BYTES);
    if (rfcomm_expected_length > RFCOMM_MAX_PAYLOAD) {
        set_error("the requested RFCOMM payload is too large");
        finish(1);
    }

    if (role == PEER_ROLE_RFCOMM_SERVER) {
        uint8_t status = rfcomm_register_service(rfcomm_packet_handler,
                                                 RFCOMM_SERVER_CHANNEL,
                                                 RFCOMM_MAX_FRAME_SIZE);
        if (status != ERROR_CODE_SUCCESS) {
            set_error("BTstack could not register the RFCOMM server channel");
            finish(1);
        }
    }

    if (role == PEER_ROLE_SPP_SERVER) {
        uint8_t status = rfcomm_register_service(rfcomm_packet_handler,
                                                 RFCOMM_SERVER_CHANNEL,
                                                 RFCOMM_MAX_FRAME_SIZE);
        if (status != ERROR_CODE_SUCCESS) {
            set_error("BTstack could not register the SPP server channel");
            finish(1);
        }
        memset(spp_service_buffer, 0, sizeof(spp_service_buffer));
        spp_create_sdp_record(spp_service_buffer, sdp_create_service_record_handle(),
                              RFCOMM_SERVER_CHANNEL, "bt-classic SPP peer");
        sdp_register_service(spp_service_buffer);
        spp_channel = RFCOMM_SERVER_CHANNEL;
    }

    gap_set_local_name("bt-classic BTstack RFCOMM peer");
    gap_set_class_of_device(0x200404);
    gap_connectable_control(1);
}

/* ------------------------------------------------------------------------- */
/* SPP client                                                                */
/* ------------------------------------------------------------------------- */

static void spp_sdp_query_handler(uint8_t packet_type, uint16_t channel,
                                  uint8_t * packet, uint16_t size) {
    (void) channel;
    (void) size;
    if (packet_type != HCI_EVENT_PACKET) return;

    switch (hci_event_packet_get_type(packet)) {
        case SDP_EVENT_QUERY_RFCOMM_SERVICE:
            spp_channel = sdp_event_query_rfcomm_service_get_rfcomm_channel(packet);
            break;

        case SDP_EVENT_QUERY_COMPLETE:
            if (sdp_event_query_complete_get_status(packet) != ERROR_CODE_SUCCESS) {
                set_error("the SDP query for the SPP service failed");
                schedule_finish(200);
                break;
            }
            if (spp_channel == 0) {
                set_error("the peer advertised no SPP RFCOMM channel");
                schedule_finish(200);
                break;
            }
            add_event("spp-sdp");
            {
                uint8_t status = rfcomm_create_channel_with_initial_credits(
                    rfcomm_packet_handler, rust_addr, spp_channel,
                    RFCOMM_INITIAL_CREDITS, &rfcomm_cid);
                if (status != ERROR_CODE_SUCCESS) {
                    set_error("BTstack could not start the SPP connection");
                    schedule_finish(200);
                }
            }
            break;

        default:
            break;
    }
}

static void spp_client_start(void) {
    uint8_t status = sdp_client_query_rfcomm_channel_and_name_for_uuid(
        spp_sdp_query_handler, rust_addr, BLUETOOTH_SERVICE_CLASS_SERIAL_PORT);
    if (status != ERROR_CODE_SUCCESS) {
        set_error("BTstack could not start the SPP SDP query");
        finish(1);
    }
}


/* ------------------------------------------------------------------------- */
/* HCI and startup                                                           */
/* ------------------------------------------------------------------------- */

static void start_timer_handler(btstack_timer_source_t * timer) {
    if (start_path && access(start_path, F_OK) != 0) {
        btstack_run_loop_set_timer(timer, 50);
        btstack_run_loop_add_timer(timer);
        return;
    }
    if (role == PEER_ROLE_PBAP_CLIENT) {
        peer_pbap_client_start();
        return;
    }
    if (role == PEER_ROLE_PANU) {
        pan_start();
        return;
    }
    if (role == PEER_ROLE_HSP_HS) {
        hsp_hs_connect(rust_addr);
        return;
    }
    if (role == PEER_ROLE_HFP_HF) {
        uint8_t status = hfp_hf_establish_service_level_connection(rust_addr);
        if (status != ERROR_CODE_SUCCESS) {
            set_error("BTstack could not start the HFP service level connection");
            finish(1);
        }
        return;
    }
    if (role == PEER_ROLE_HID_HOST || role == PEER_ROLE_HID_DEVICE) {
        peer_hid_start();
        return;
    }
    if (role == PEER_ROLE_RFCOMM_CLIENT) {
        uint8_t status = rfcomm_create_channel_with_initial_credits(
            rfcomm_packet_handler, rust_addr, RFCOMM_SERVER_CHANNEL, RFCOMM_INITIAL_CREDITS,
            &rfcomm_cid);
        if (status != ERROR_CODE_SUCCESS) {
            set_error("BTstack could not start the RFCOMM connection");
            finish(1);
        }
        return;
    }
    if (role == PEER_ROLE_SPP_CLIENT) {
        spp_client_start();
        return;
    }
    if (scenario == PEER_SCENARIO_ACCEPTOR ||
        scenario == PEER_SCENARIO_MULTI_ENDPOINT) {
        // Wait for the Rust sink to discover and configure this source.
        return;
    }
    uint8_t status = a2dp_source_establish_stream(rust_addr, &a2dp_cid);
    if (status != ERROR_CODE_SUCCESS) {
        set_error("BTstack source could not start the connection");
        finish(1);
    }
}

static void hci_packet_handler(uint8_t packet_type, uint16_t channel,
                               uint8_t * packet, uint16_t size) {
    (void) channel;
    (void) size;
    if (packet_type != HCI_EVENT_PACKET) return;

    switch (hci_event_packet_get_type(packet)) {
        case BTSTACK_EVENT_STATE:
            if (btstack_event_state_get_state(packet) != HCI_STATE_WORKING) return;
            if (ready_path) {
                FILE * marker = fopen(ready_path, "w");
                if (marker) {
                    fprintf(marker, "ready\n");
                    fclose(marker);
                }
            }
            if (hfp_audio_exchange) {
                // The virtual controller implements explicit SCO flow control but
                // does not advertise the command, so BTstack skips it during
                // init. Without it BTstack refuses to send on the transparent
                // eSCO link because the connection-complete event reports a zero
                // tx packet length.
                hci_send_cmd(&hci_write_synchronous_flow_control_enable, 1);
            }
            service_started();
            if (role == PEER_ROLE_SOURCE || role == PEER_ROLE_A2DP_SOURCE_AG ||
                role == PEER_ROLE_RFCOMM_CLIENT || role == PEER_ROLE_SPP_CLIENT ||
                role == PEER_ROLE_HSP_HS || role == PEER_ROLE_HFP_HF ||
                role == PEER_ROLE_HID_HOST || role == PEER_ROLE_HID_DEVICE ||
                role == PEER_ROLE_PBAP_CLIENT || role == PEER_ROLE_PANU) {
                if (start_path) {
                    btstack_run_loop_remove_timer(&start_timer);
                    btstack_run_loop_set_timer_handler(&start_timer, &start_timer_handler);
                    btstack_run_loop_set_timer(&start_timer, 50);
                    btstack_run_loop_add_timer(&start_timer);
                } else if (role == PEER_ROLE_RFCOMM_CLIENT) {
                    uint8_t status = rfcomm_create_channel_with_initial_credits(
                        rfcomm_packet_handler, rust_addr, RFCOMM_SERVER_CHANNEL,
                        RFCOMM_INITIAL_CREDITS, &rfcomm_cid);
                    if (status != ERROR_CODE_SUCCESS) {
                        set_error("BTstack could not start the RFCOMM connection");
                        finish(1);
                    }
                } else if (role == PEER_ROLE_SPP_CLIENT) {
                    spp_client_start();
                } else if (role == PEER_ROLE_HID_HOST ||
                           role == PEER_ROLE_HID_DEVICE) {
                    peer_hid_start();
                } else if (role == PEER_ROLE_PBAP_CLIENT) {
                    peer_pbap_client_start();
                } else if (role == PEER_ROLE_PANU) {
                    pan_start();
                } else {
                    a2dp_source_establish_stream(rust_addr, &a2dp_cid);
                }
            }
            break;

        case HCI_EVENT_CONNECTION_COMPLETE:
            if ((role == PEER_ROLE_HSP_AG || role == PEER_ROLE_HSP_HS) &&
                hci_event_connection_complete_get_status(packet) ==
                    ERROR_CODE_SUCCESS) {
                // HSP establishes a legacy SCO link without going through an
                // L2CAP security gate, so BTstack has not queried the remote
                // features that determine the SCO payload length. Query them
                // explicitly before the audio link is set up.
                hci_remote_features_query(
                    hci_event_connection_complete_get_connection_handle(packet));
            }
            if (role == PEER_ROLE_AVRCP_CONTROLLER &&
                hci_event_connection_complete_get_status(packet) ==
                    ERROR_CODE_SUCCESS) {
                peer_avrcp_controller_start();
            }
            break;

        case HCI_EVENT_ENCRYPTION_CHANGE:
        case HCI_EVENT_ENCRYPTION_CHANGE_V2:
            encrypted = hci_event_encryption_change_get_encryption_enabled(packet) != 0;
            add_event("encryption");
            break;

        case BTSTACK_EVENT_POWERON_FAILED:
            set_error("BTstack HCI power-on failed");
            finish(1);
            break;

        default:
            break;
    }
}

static void usage(const char * program) {
    fprintf(stderr, "usage: %s --uart PATH --role ", program);
    size_t role_count;
    const peer_role_name_t * roles = peer_role_table(&role_count);
    for (size_t i = 0; i < role_count; i++) {
        fprintf(stderr, "%s%s", i == 0 ? "" : "|", roles[i].name);
    }
    fprintf(stderr,
            " --rust-address ADDR "
            "--result PATH [--ready PATH] [--start PATH] [--scenario NAME] "
            "[--encrypt] [--wideband] [--hfp-audio] [--packets N] [--duration SECONDS] "
            "[--pan-destination nap|gn] [--ertm-mtu N] [--ertm-fcs 0|1]\n");
}

int main(int argc, char ** argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    static const struct option options[] = {
        { "uart", required_argument, NULL, 'u' },
        { "encrypt", no_argument, NULL, 'e' },
        { "role", required_argument, NULL, 'r' },
        { "scenario", required_argument, NULL, 's' },
        { "rust-address", required_argument, NULL, 'a' },
        { "result", required_argument, NULL, 'o' },
        { "ready", required_argument, NULL, 'R' },
        { "start", required_argument, NULL, 'S' },
        { "packets", required_argument, NULL, 'p' },
        { "duration", required_argument, NULL, 'd' },
        { "wideband", no_argument, NULL, 'w' },
        { "hfp-audio", no_argument, NULL, 1002 },
        { "pan-destination", required_argument, NULL, 1003 },
        { "ertm-mtu", required_argument, NULL, 1000 },
        { "ertm-fcs", required_argument, NULL, 1001 },
        { "help", no_argument, NULL, 'h' },
        { NULL, 0, NULL, 0 },
    };

    int option;
    while ((option = getopt_long(argc, argv, "u:r:s:a:o:R:S:p:d:ewh", options, NULL)) != -1) {
        switch (option) {
            case 'u':
                uart_path = optarg;
                break;
            case 'e':
                encrypt_link = true;
                break;
            case 'r':
                if (!peer_parse_role(optarg, &role)) {
                    usage(argv[0]);
                    return 2;
                }
                break;
            case 's':
                if (!peer_parse_scenario(optarg, &scenario)) {
                    usage(argv[0]);
                    return 2;
                }
                break;
            case 'a':
                if (!sscanf_bd_addr(optarg, rust_addr)) {
                    fprintf(stderr, "invalid Rust address: %s\n", optarg);
                    return 2;
                }
                break;
            case 'o':
                result_path = optarg;
                break;
            case 'R':
                ready_path = optarg;
                break;
            case 'S':
                start_path = optarg;
                break;
            case 'p':
                target_packets = (uint32_t) strtoul(optarg, NULL, 0);
                break;
            case 'd':
                duration_seconds = (uint32_t) strtoul(optarg, NULL, 0);
                break;
            case 'w':
                wideband_speech = true;
                break;
            case 1002:
                hfp_audio_exchange = true;
                break;
            case 1003:
                if (strcmp(optarg, "nap") == 0) {
                    pan_destination_uuid = BLUETOOTH_SERVICE_CLASS_NAP;
                } else if (strcmp(optarg, "gn") == 0) {
                    pan_destination_uuid = BLUETOOTH_SERVICE_CLASS_GN;
                } else {
                    fprintf(stderr, "invalid PAN destination: %s\n", optarg);
                    return 2;
                }
                break;
            case 1000: {
                unsigned long value = strtoul(optarg, NULL, 0);
                if (value < 48 || value > 1024) {
                    fprintf(stderr, "invalid ERTM MTU: %s\n", optarg);
                    return 2;
                }
                ertm_local_mtu = (uint16_t) value;
                break;
            }
            case 1001:
                ertm_use_fcs = strtoul(optarg, NULL, 0) != 0;
                break;
            case 'h':
                usage(argv[0]);
                return 0;
            default:
                usage(argv[0]);
                return 2;
        }
    }

    if (!uart_path || !result_path || !rust_addr[0]) {
        usage(argv[0]);
        return 2;
    }
    if (target_packets == 0) target_packets = 1;
    if (duration_seconds == 0) duration_seconds = 30;

    btstack_run_loop_init(btstack_run_loop_posix_get_instance());

    static hci_transport_config_uart_t transport_config = {
        .type = HCI_TRANSPORT_CONFIG_UART,
        .device_name = NULL,
        .baudrate_init = 115200,
        .baudrate_main = 0,
        .flowcontrol = BTSTACK_UART_FLOWCONTROL_OFF,
        .parity = BTSTACK_UART_PARITY_OFF,
    };
    transport_config.device_name = uart_path;

    // hci_init must precede the protocol stack: it initializes the HCI event
    // handler list that l2cap_init, sdp_init, and the A2DP services register on.
    hci_init(hci_transport_h4_instance_for_uart(btstack_uart_posix_instance()),
             &transport_config);

    hci_event_callback_registration.callback = &hci_packet_handler;
    hci_add_event_handler(&hci_event_callback_registration);

    // BTstack defaults every L2CAP service (including AVDTP) to security level
    // 2, which starts SSP as soon as an A2DP channel is opened. The Rust peer
    // is configured without a security requirement, so disable the default
    // here rather than adding a pairing exchange to this transport test.
    gap_set_security_level(LEVEL_0);

    if (encrypt_link) {
        // The Rust host initiates Secure Simple Pairing. Accept the resulting
        // numeric comparison automatically so the peer needs no operator.
        gap_ssp_set_auto_accept(1);
    }

    if (role == PEER_ROLE_SINK) {
        sink_setup();
    } else if (role == PEER_ROLE_SOURCE) {
        source_setup();
    } else if (role == PEER_ROLE_ERTM) {
        ertm_setup();
    } else if (role == PEER_ROLE_HSP_AG || role == PEER_ROLE_HSP_HS) {
        hsp_setup();
    } else if (role == PEER_ROLE_HFP_AG || role == PEER_ROLE_HFP_HF) {
        hfp_setup();
    } else if (role == PEER_ROLE_A2DP_HF) {
        a2dp_hf_setup();
    } else if (role == PEER_ROLE_A2DP_AG) {
        a2dp_ag_setup();
    } else if (role == PEER_ROLE_A2DP_SOURCE_AG) {
        profile_switch = true;
        a2dp_source_ag_setup();
    } else if (role == PEER_ROLE_AVRCP_TARGET || role == PEER_ROLE_AVRCP_CONTROLLER) {
        peer_avrcp_setup();
    } else if (role == PEER_ROLE_HID_DEVICE || role == PEER_ROLE_HID_HOST) {
        peer_hid_setup();
    } else if (role == PEER_ROLE_PBAP_CLIENT) {
        peer_pbap_client_setup();
    } else if (role == PEER_ROLE_PANU || role == PEER_ROLE_NAP || role == PEER_ROLE_GN) {
        pan_setup();
    } else {
        rfcomm_setup();
    }

    hci_power_control(HCI_POWER_ON);

    btstack_run_loop_execute();
    write_result();
    return 0;
}
