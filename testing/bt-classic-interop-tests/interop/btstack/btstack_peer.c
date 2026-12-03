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
#include "classic/avrcp.h"
#include "classic/avrcp_browsing.h"
#include "classic/avrcp_browsing_controller.h"
#include "classic/avrcp_browsing_target.h"
#include "classic/avrcp_controller.h"
#include "classic/avrcp_cover_art_client.h"
#include "classic/avrcp_target.h"
#include "classic/obex.h"
#include "classic/btstack_sbc_bluedroid.h"
#include "classic/hfp_ag.h"
#include "classic/hfp_hf.h"
#include "classic/hid_device.h"
#include "classic/hid_host.h"
#include "classic/pbap.h"
#include "classic/pbap_client.h"
#include "hci_transport_h4.h"

#define MAX_EVENTS 16
#define EVENT_NAME_MAX 32
#define MAX_PACKETS 4096
#define SBC_STORAGE_SIZE 1030
#define MAX_SBC_FRAMES_PER_PACKET 15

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
} peer_scenario_t;

static peer_role_t role;
static peer_scenario_t scenario;
static const char * result_path;
static const char * ready_path;
static const char * start_path;
static const char * uart_path;
static bd_addr_t rust_addr;
static uint32_t target_packets = 60;
static uint32_t duration_seconds = 30;

static uint16_t a2dp_cid;
static uint8_t local_seid;
static uint8_t remote_seid;

static bool configured;
static bool streaming;
static bool stream_opened;
static bool encrypted;
static bool encrypt_link;
static bool valid = true;
static char error_message[256];
static char events[MAX_EVENTS][EVENT_NAME_MAX];
static unsigned int event_count;

static uint32_t rtp_packets;
static uint32_t sbc_frames;
static uint32_t decoded_samples;
static uint32_t packets_sent;
static bool delay_sent;
static bool delay_received;
static uint16_t delay_100us;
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
static bool reconfigured;
static uint32_t reconfigure_sampling_frequency;

// First and largest RTP header values observed by the sink. The Rust tests use
// these to check the source-side configuration knobs.
static bool have_first_rtp;
static uint16_t first_sequence;
static uint32_t first_timestamp;
static uint32_t first_ssrc;
static uint8_t first_payload_type;
static uint8_t first_frames;
static uint8_t max_frames_per_packet;
static uint16_t max_rtp_size;

static btstack_packet_callback_registration_t hci_event_callback_registration;
static btstack_timer_source_t deadline_timer;
static btstack_timer_source_t finish_timer;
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
static bool ertm_channel_open;
static bool ertm_echo_pending;
static uint16_t ertm_echo_length;
static uint8_t ertm_echo[ERTM_STORAGE_SIZE];
static uint16_t ertm_local_mtu = ERTM_MTU;
static bool ertm_use_fcs = true;
static uint32_t ertm_sdus_sent;
static uint32_t ertm_bytes_sent;
static uint32_t ertm_sdus_received;
static uint32_t ertm_bytes_received;
static btstack_timer_source_t ertm_pump_timer;

// The ERTM state and packet buffers live in this storage. It must be aligned
// because BTstack stores typed state arrays at its start.
static uint8_t ertm_storage[ERTM_STORAGE_SIZE] __attribute__((aligned(16)));

static l2cap_ertm_config_t ertm_config = {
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
/* RFCOMM peer                                                               */
/* ------------------------------------------------------------------------- */

// The Rust test uses the same server channel, frame size, credit grant, and
// ``--packets * 64`` payload length.
#define RFCOMM_SERVER_CHANNEL 3
#define RFCOMM_MAX_FRAME_SIZE 127
#define RFCOMM_INITIAL_CREDITS 7
#define RFCOMM_CHUNK_BYTES 64
#define RFCOMM_MAX_PAYLOAD 1024

/* ------------------------------------------------------------------------- */
/* HSP peer                                                                  */
/* ------------------------------------------------------------------------- */

#define HSP_SERVER_CHANNEL 3
#define HSP_AUDIO_SAMPLES 60

static uint8_t hsp_sdp_buffer[400];
static bool hsp_slc;
static bool hsp_ring;
static bool hsp_button;
static bool hsp_volume;
static bool hsp_audio;
static bool hsp_audio_valid = true;
static uint32_t hsp_audio_rx;
static uint32_t hsp_audio_tx;
static uint32_t hsp_audio_target;
static hci_con_handle_t hsp_sco_handle = HCI_CON_HANDLE_INVALID;

/* ------------------------------------------------------------------------- */
/* HFP peer                                                                  */
/* ------------------------------------------------------------------------- */

#define HFP_SERVER_CHANNEL 3

static uint8_t hfp_sdp_buffer[400];
static bool hfp_slc;
static bool hfp_ring;
static bool hfp_answer;
static bool hfp_volume;
static bool hfp_audio;
static bool hfp_codec_msbc;
static hci_con_handle_t hfp_acl_handle = HCI_CON_HANDLE_INVALID;
static hci_con_handle_t hfp_sco_handle = HCI_CON_HANDLE_INVALID;

/* ------------------------------------------------------------------------- */
/* AVRCP peer                                                                */
/* ------------------------------------------------------------------------- */

#define AVRCP_SDP_BUFFER_SIZE 400

static uint8_t avrcp_sdp_buffer[AVRCP_SDP_BUFFER_SIZE];
static uint16_t avrcp_cid;
static bool avrcp_connected;
static bool avrcp_capabilities;
static bool avrcp_play_status;
static bool avrcp_metadata;
static bool avrcp_volume;
static bool avrcp_passthrough;
static bool avrcp_notification;
static bool avrcp_notification_update;
static bool avrcp_browsing_seen;
static bool avrcp_browsing_done;
static bool avrcp_started;
#ifdef ENABLE_AVRCP_COVER_ART
static avrcp_cover_art_client_t avrcp_cover_art_client;
static uint16_t avrcp_cover_art_cid;
static bool avrcp_cover_art_connected;
static bool avrcp_cover_art_properties;
static bool avrcp_cover_art_image;
static bool avrcp_cover_art_thumbnail;
static uint8_t avrcp_cover_art_step;
static uint32_t avrcp_cover_art_bytes;
static uint32_t avrcp_cover_art_properties_len;
static uint32_t avrcp_cover_art_image_len;
static uint32_t avrcp_cover_art_thumbnail_len;
static uint8_t avrcp_cover_art_properties_data[512];
static const char avrcp_cover_art_handle[] = "1234567";
#endif
static uint16_t avrcp_browsing_cid;
static uint8_t avrcp_browsing_step;
static uint8_t avrcp_browsing_ertm_buffer[4096] __attribute__((aligned(16)));
static bool avrcp_pass_through_sent;
static bool avrcp_metadata_timer_scheduled;
static btstack_timer_source_t avrcp_notification_timer;
static btstack_timer_source_t avrcp_metadata_timer;

/* ------------------------------------------------------------------------- */
/* HID peer                                                                  */
/* ------------------------------------------------------------------------- */

#define HID_SDP_BUFFER_SIZE 400
#define HID_DESCRIPTOR_STORAGE_SIZE 1024

static uint8_t hid_sdp_buffer[HID_SDP_BUFFER_SIZE];
static uint8_t hid_descriptor_storage[HID_DESCRIPTOR_STORAGE_SIZE];
static uint16_t hid_cid;
static bool hid_connected;
static bool hid_input_sent;
static bool hid_input_report_received;
static bool hid_output_received;
static bool hid_get_report_received;
static bool hid_set_report_ok;
static bool hid_get_report_ok;
static bool hid_get_report_sent;
static btstack_timer_source_t hid_get_report_timer;
static uint16_t hid_input_report_len;

/* ------------------------------------------------------------------------- */
/* PBAP client                                                               */
/* ------------------------------------------------------------------------- */

/* The Rust PSE serves this deterministic database. */
#define PBAP_EXPECTED_SIZE 2
#define PBAP_PHONEBOOK_CAPACITY 1024
#define PBAP_VCARD_CAPACITY 512

typedef enum {
    PBAP_PHASE_SIZE = 1,
    PBAP_PHASE_PHONEBOOK,
    PBAP_PHASE_SET_PATH_TELECOM,
    PBAP_PHASE_LISTING,
    PBAP_PHASE_SET_PATH_FOLDER,
    PBAP_PHASE_VCARD,
    PBAP_PHASE_DISCONNECT,
} pbap_phase_t;

static uint16_t pbap_cid;
static bool pbap_connected;
static bool pbap_size_received;
static uint16_t pbap_size;
static bool pbap_phonebook_valid;
static uint32_t pbap_phonebook_bytes;
static bool pbap_listing_valid;
static uint32_t pbap_listing_cards;
static bool pbap_card_1;
static bool pbap_card_2;
static bool pbap_vcard_valid;
static uint32_t pbap_vcard_bytes;
static pbap_phase_t pbap_phase;
static uint8_t pbap_phonebook_data[PBAP_PHONEBOOK_CAPACITY];
static uint8_t pbap_vcard_data[PBAP_VCARD_CAPACITY];
static uint16_t pbap_phonebook_len;
static uint16_t pbap_vcard_len;

// A simple keyboard with Report ID 1, close to USB HID 1.1 Appendix B.1.
static const uint8_t hid_descriptor_keyboard[] = {
    0x05, 0x01,        // Usage Page (Generic Desktop)
    0x09, 0x06,        // Usage (Keyboard)
    0xa1, 0x01,        // Collection (Application)
    0x85, 0x01,        // Report ID (1)
    0x75, 0x01,        // Report Size (1)
    0x95, 0x08,        // Report Count (8)
    0x05, 0x07,        // Usage Page (Key codes)
    0x19, 0xe0,        // Usage Minimum (Keyboard LeftControl)
    0x29, 0xe7,        // Usage Maximum (Keyboard Right GUI)
    0x15, 0x00,        // Logical Minimum (0)
    0x25, 0x01,        // Logical Maximum (1)
    0x81, 0x02,        // Input (Data, Variable, Absolute)
    0x75, 0x01,        // Report Size (1)
    0x95, 0x08,        // Report Count (8)
    0x81, 0x03,        // Input (Constant, Variable, Absolute)
    0x95, 0x05,        // Report Count (5)
    0x75, 0x01,        // Report Size (1)
    0x05, 0x08,        // Usage Page (LEDs)
    0x19, 0x01,        // Usage Minimum (Num Lock)
    0x29, 0x05,        // Usage Maximum (Kana)
    0x91, 0x02,        // Output (Data, Variable, Absolute)
    0x95, 0x01,        // Report Count (1)
    0x75, 0x03,        // Report Size (3)
    0x91, 0x03,        // Output (Constant, Variable, Absolute)
    0x95, 0x06,        // Report Count (6)
    0x75, 0x08,        // Report Size (8)
    0x15, 0x00,        // Logical Minimum (0)
    0x25, 0xff,        // Logical Maximum (255)
    0x05, 0x07,        // Usage Page (Key codes)
    0x19, 0x00,        // Usage Minimum (0)
    0x29, 0xff,        // Usage Maximum (255)
    0x81, 0x00,        // Input (Data, Array)
    0xc0,              // End Collection
};

static const uint8_t hid_input_report[8] = { 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00 };

static char avrcp_title[] = "Title";
static char avrcp_artist[] = "Artist";
static char avrcp_album[] = "Album";
static char avrcp_genre[] = "Rock";

static avrcp_track_t avrcp_track = {
    .track_id = {0, 0, 0, 0, 0, 0, 0, 1},
    .track_nr = 1,
    .title = avrcp_title,
    .artist = avrcp_artist,
    .album = avrcp_album,
    .genre = avrcp_genre,
    .song_length_ms = 123000,
    .song_position_ms = 4000,
};

static uint16_t rfcomm_cid;
static bool rfcomm_open;
static bool rfcomm_echo_done;
static bool rfcomm_valid = true;
static uint16_t rfcomm_expected_length;
static uint8_t rfcomm_rx[RFCOMM_MAX_PAYLOAD];
static uint16_t rfcomm_rx_len;
static uint8_t rfcomm_tx[RFCOMM_MAX_PAYLOAD];
static uint16_t rfcomm_tx_len;
static uint16_t rfcomm_tx_offset;
static uint32_t rfcomm_bytes_received;
static uint32_t rfcomm_bytes_sent;
static uint8_t spp_service_buffer[200];
static uint16_t spp_channel;

/* ------------------------------------------------------------------------- */
/* Results                                                                   */
/* ------------------------------------------------------------------------- */

static void add_event(const char * name) {
    if (event_count == MAX_EVENTS) return;
    snprintf(events[event_count], EVENT_NAME_MAX, "%s", name);
    event_count++;
}

static void set_error(const char * message) {
    snprintf(error_message, sizeof(error_message), "%s", message);
    valid = false;
}

static void write_result(void) {
    if (!result_path) return;

    char temporary[512];
    snprintf(temporary, sizeof(temporary), "%s.tmp", result_path);
    FILE * output = fopen(temporary, "w");
    if (!output) return;

    fprintf(output, "role=%s\n",
            role == PEER_ROLE_SINK ? "sink" :
            role == PEER_ROLE_SOURCE ? "source" :
            role == PEER_ROLE_ERTM ? "ertm" :
            role == PEER_ROLE_RFCOMM_SERVER ? "rfcomm-server" :
            role == PEER_ROLE_RFCOMM_CLIENT ? "rfcomm-client" :
            role == PEER_ROLE_SPP_SERVER ? "spp-server" :
            role == PEER_ROLE_SPP_CLIENT ? "spp-client" :
            role == PEER_ROLE_HSP_AG ? "hsp-ag" :
            role == PEER_ROLE_HSP_HS ? "hsp-hs" :
            role == PEER_ROLE_HFP_AG ? "hfp-ag" :
            role == PEER_ROLE_HFP_HF ? "hfp-hf" :
            role == PEER_ROLE_A2DP_HF ? "a2dp-hf" :
            role == PEER_ROLE_A2DP_AG ? "a2dp-ag" :
            role == PEER_ROLE_A2DP_SOURCE_AG ? "a2dp-source-ag" :
            role == PEER_ROLE_AVRCP_TARGET ? "avrcp-target" :
            role == PEER_ROLE_AVRCP_CONTROLLER ? "avrcp-controller" :
            role == PEER_ROLE_HID_DEVICE ? "hid-device" :
            role == PEER_ROLE_HID_HOST ? "hid-host" : "pbap-client");
    fprintf(output, "scenario=%s\n",
            scenario == PEER_SCENARIO_STREAM ? "stream" :
            scenario == PEER_SCENARIO_LIFECYCLE ? "lifecycle" :
            scenario == PEER_SCENARIO_SOURCE_LIFECYCLE ? "source-lifecycle" :
            scenario == PEER_SCENARIO_ACCEPTOR ? "acceptor" :
            scenario == PEER_SCENARIO_SIGNALING ? "signaling" :
            scenario == PEER_SCENARIO_SOURCE_RECONFIGURE ? "source-reconfigure" :
            scenario == PEER_SCENARIO_MULTI_ENDPOINT ? "multi-endpoint" :
            scenario == PEER_SCENARIO_RFCOMM_EXCHANGE ? "rfcomm-exchange" :
            scenario == PEER_SCENARIO_SPP_SESSION ? "spp-session" :
            scenario == PEER_SCENARIO_HSP_SESSION ? "hsp-session" :
            scenario == PEER_SCENARIO_HFP_SESSION ? "hfp-session" :
            scenario == PEER_SCENARIO_AVRCP_SESSION ? "avrcp-session" :
            scenario == PEER_SCENARIO_AVRCP_COVER_ART ? "avrcp-cover-art" :
            scenario == PEER_SCENARIO_HID_SESSION ? "hid-session" :
            scenario == PEER_SCENARIO_PBAP_SESSION ? "pbap-session" :
            "source-abort");
    fprintf(output, "configured=%s\n", configured ? "true" : "false");
    fprintf(output, "configured_codec=%s\n", configured ? "sbc" : "");
    fprintf(output, "streaming=%s\n", streaming ? "true" : "false");
    fprintf(output, "encrypted=%s\n", encrypted ? "true" : "false");
    fprintf(output, "delay_sent=%s\n", delay_sent ? "true" : "false");
    fprintf(output, "delay_received=%s\n", delay_received ? "true" : "false");
    fprintf(output, "delay_100us=%u\n", delay_received ? delay_100us : 0);
    fprintf(output, "events=");
    for (unsigned int i = 0; i < event_count; i++) {
        fprintf(output, "%s%s", i == 0 ? "" : ",", events[i]);
    }
    fprintf(output, "\n");
    if (role == PEER_ROLE_SINK || role == PEER_ROLE_A2DP_HF ||
        role == PEER_ROLE_A2DP_AG) {
        fprintf(output, "rtp_packets=%" PRIu32 "\n", rtp_packets);
        fprintf(output, "sbc_frames=%" PRIu32 "\n", sbc_frames);
        fprintf(output, "decoded_samples=%" PRIu32 "\n", decoded_samples);
        if (have_first_rtp) {
            fprintf(output, "first_sequence=%u\n", first_sequence);
            fprintf(output, "first_timestamp=%" PRIu32 "\n", first_timestamp);
            fprintf(output, "first_ssrc=%" PRIu32 "\n", first_ssrc);
            fprintf(output, "first_payload_type=%u\n", first_payload_type);
            fprintf(output, "first_frames=%u\n", first_frames);
            fprintf(output, "max_frames_per_packet=%u\n", max_frames_per_packet);
            fprintf(output, "max_rtp_size=%u\n", max_rtp_size);
        }
        fprintf(output, "valid=%s\n", valid ? "true" : "false");
    } else if (role == PEER_ROLE_SOURCE) {
        fprintf(output, "packets_sent=%" PRIu32 "\n", packets_sent);
        fprintf(output, "reconfigured=%s\n", reconfigured ? "true" : "false");
        fprintf(output, "reconfigure_sampling_frequency=%" PRIu32 "\n",
                reconfigure_sampling_frequency);
    } else if (role == PEER_ROLE_A2DP_SOURCE_AG) {
        fprintf(output, "packets_sent=%" PRIu32 "\n", packets_sent);
        fprintf(output, "valid=%s\n", valid ? "true" : "false");
    } else if (role == PEER_ROLE_RFCOMM_SERVER || role == PEER_ROLE_RFCOMM_CLIENT) {
        fprintf(output, "rfcomm_open=%s\n", rfcomm_open ? "true" : "false");
        fprintf(output, "rfcomm_bytes_received=%" PRIu32 "\n", rfcomm_bytes_received);
        fprintf(output, "rfcomm_bytes_sent=%" PRIu32 "\n", rfcomm_bytes_sent);
        fprintf(output, "rfcomm_valid=%s\n",
                (rfcomm_valid && rfcomm_echo_done) ? "true" : "false");
    } else if (role == PEER_ROLE_SPP_SERVER || role == PEER_ROLE_SPP_CLIENT) {
        fprintf(output, "rfcomm_open=%s\n", rfcomm_open ? "true" : "false");
        fprintf(output, "rfcomm_bytes_received=%" PRIu32 "\n", rfcomm_bytes_received);
        fprintf(output, "rfcomm_bytes_sent=%" PRIu32 "\n", rfcomm_bytes_sent);
        fprintf(output, "rfcomm_valid=%s\n",
                (rfcomm_valid && rfcomm_echo_done) ? "true" : "false");
        fprintf(output, "spp_channel=%u\n", spp_channel);
        fprintf(output, "spp_valid=%s\n",
                (valid && spp_channel == RFCOMM_SERVER_CHANNEL && rfcomm_valid &&
                 rfcomm_echo_done)
                    ? "true" : "false");
    } else if (role == PEER_ROLE_HSP_AG || role == PEER_ROLE_HSP_HS) {
        fprintf(output, "hsp_slc=%s\n", hsp_slc ? "true" : "false");
        fprintf(output, "hsp_ring=%s\n", hsp_ring ? "true" : "false");
        fprintf(output, "hsp_button=%s\n", hsp_button ? "true" : "false");
        fprintf(output, "hsp_volume=%s\n", hsp_volume ? "true" : "false");
        fprintf(output, "hsp_audio=%s\n", hsp_audio ? "true" : "false");
        fprintf(output, "hsp_audio_rx=%" PRIu32 "\n", hsp_audio_rx);
        fprintf(output, "hsp_audio_tx=%" PRIu32 "\n", hsp_audio_tx);
        fprintf(output, "hsp_audio_valid=%s\n",
                hsp_audio_valid ? "true" : "false");
        fprintf(output, "hsp_valid=%s\n",
                (valid && hsp_slc && hsp_audio && hsp_audio_valid)
                    ? "true" : "false");
    } else if (role == PEER_ROLE_AVRCP_TARGET || role == PEER_ROLE_AVRCP_CONTROLLER) {
        if (scenario == PEER_SCENARIO_AVRCP_COVER_ART) {
            bool cover_art_ok = false;
#ifdef ENABLE_AVRCP_COVER_ART
            cover_art_ok = avrcp_connected && avrcp_cover_art_connected &&
                           avrcp_cover_art_properties && avrcp_cover_art_image &&
                           avrcp_cover_art_thumbnail;
#endif
            fprintf(output, "avrcp_connected=%s\n", avrcp_connected ? "true" : "false");
            fprintf(output, "avrcp_bip_connected=%s\n",
                    avrcp_cover_art_connected ? "true" : "false");
            fprintf(output, "avrcp_bip_properties=%s\n",
                    avrcp_cover_art_properties ? "true" : "false");
            fprintf(output, "avrcp_bip_image=%s\n",
                    avrcp_cover_art_image ? "true" : "false");
            fprintf(output, "avrcp_bip_thumbnail=%s\n",
                    avrcp_cover_art_thumbnail ? "true" : "false");
            fprintf(output, "avrcp_bip_properties_bytes=%" PRIu32 "\n",
                    avrcp_cover_art_properties_len);
            fprintf(output, "avrcp_bip_image_bytes=%" PRIu32 "\n",
                    avrcp_cover_art_image_len);
            fprintf(output, "avrcp_bip_thumbnail_bytes=%" PRIu32 "\n",
                    avrcp_cover_art_thumbnail_len);
            fprintf(output, "avrcp_valid=%s\n",
                    (valid && cover_art_ok) ? "true" : "false");
        } else {
            bool controller = role == PEER_ROLE_AVRCP_CONTROLLER;
            bool browsing_ok = controller ? avrcp_browsing_done : avrcp_browsing_seen;
            bool avrcp_ok =
                avrcp_connected && avrcp_volume && avrcp_passthrough && browsing_ok;
            if (controller) {
                avrcp_ok = avrcp_ok && avrcp_capabilities && avrcp_play_status &&
                           avrcp_metadata && avrcp_notification &&
                           avrcp_notification_update;
            } else {
                avrcp_ok = avrcp_ok && avrcp_notification_update;
            }
            fprintf(output, "avrcp_connected=%s\n", avrcp_connected ? "true" : "false");
            fprintf(output, "avrcp_capabilities=%s\n",
                    avrcp_capabilities ? "true" : "false");
            fprintf(output, "avrcp_play_status=%s\n",
                    avrcp_play_status ? "true" : "false");
            fprintf(output, "avrcp_metadata=%s\n", avrcp_metadata ? "true" : "false");
            fprintf(output, "avrcp_volume=%s\n", avrcp_volume ? "true" : "false");
            fprintf(output, "avrcp_passthrough=%s\n",
                    avrcp_passthrough ? "true" : "false");
            fprintf(output, "avrcp_notification=%s\n",
                    avrcp_notification ? "true" : "false");
            fprintf(output, "avrcp_notification_update=%s\n",
                    avrcp_notification_update ? "true" : "false");
            fprintf(output, "avrcp_browsing=%s\n",
                    browsing_ok ? "true" : "false");
            fprintf(output, "avrcp_valid=%s\n",
                    (valid && avrcp_ok) ? "true" : "false");
        }
    } else if (role == PEER_ROLE_PBAP_CLIENT) {
        bool pbap_ok = pbap_connected && pbap_size_received && pbap_phonebook_valid &&
                       pbap_listing_valid && pbap_vcard_valid;
        fprintf(output, "pbap_connected=%s\n", pbap_connected ? "true" : "false");
        fprintf(output, "pbap_size=%u\n", pbap_size);
        fprintf(output, "pbap_phonebook_bytes=%" PRIu32 "\n", pbap_phonebook_bytes);
        fprintf(output, "pbap_phonebook_valid=%s\n",
                pbap_phonebook_valid ? "true" : "false");
        fprintf(output, "pbap_listing_cards=%" PRIu32 "\n", pbap_listing_cards);
        fprintf(output, "pbap_listing_valid=%s\n",
                pbap_listing_valid ? "true" : "false");
        fprintf(output, "pbap_vcard_bytes=%" PRIu32 "\n", pbap_vcard_bytes);
        fprintf(output, "pbap_vcard_valid=%s\n", pbap_vcard_valid ? "true" : "false");
        fprintf(output, "pbap_valid=%s\n", (valid && pbap_ok) ? "true" : "false");
    } else if (role == PEER_ROLE_HID_DEVICE || role == PEER_ROLE_HID_HOST) {
        bool hid_ok = hid_connected;
        if (role == PEER_ROLE_HID_DEVICE) {
            hid_ok = hid_ok && hid_input_sent && hid_output_received &&
                     hid_get_report_received;
        } else {
            hid_ok = hid_ok && hid_input_report_received && hid_set_report_ok &&
                     hid_get_report_ok;
        }
        fprintf(output, "hid_connected=%s\n", hid_connected ? "true" : "false");
        fprintf(output, "hid_input_sent=%s\n", hid_input_sent ? "true" : "false");
        fprintf(output, "hid_input_report_received=%s\n",
                hid_input_report_received ? "true" : "false");
        fprintf(output, "hid_output_received=%s\n",
                hid_output_received ? "true" : "false");
        fprintf(output, "hid_get_report_received=%s\n",
                hid_get_report_received ? "true" : "false");
        fprintf(output, "hid_set_report_ok=%s\n",
                hid_set_report_ok ? "true" : "false");
        fprintf(output, "hid_get_report_ok=%s\n",
                hid_get_report_ok ? "true" : "false");
        fprintf(output, "hid_input_report_len=%u\n", hid_input_report_len);
        fprintf(output, "hid_valid=%s\n", (valid && hid_ok) ? "true" : "false");
    } else if (role == PEER_ROLE_HFP_AG || role == PEER_ROLE_HFP_HF) {
        fprintf(output, "hfp_slc=%s\n", hfp_slc ? "true" : "false");
        fprintf(output, "hfp_ring=%s\n", hfp_ring ? "true" : "false");
        fprintf(output, "hfp_answer=%s\n", hfp_answer ? "true" : "false");
        fprintf(output, "hfp_volume=%s\n", hfp_volume ? "true" : "false");
        fprintf(output, "hfp_audio=%s\n", hfp_audio ? "true" : "false");
        fprintf(output, "hfp_audio_rx=0\n");
        fprintf(output, "hfp_audio_tx=0\n");
        fprintf(output, "hfp_audio_valid=%s\n", hfp_audio ? "true" : "false");
        fprintf(output, "hfp_codec=%s\n", hfp_codec_msbc ? "msbc" : "cvsd");
        fprintf(output, "hfp_valid=%s\n",
                (valid && hfp_slc && hfp_ring && hfp_answer && hfp_audio)
                    ? "true" : "false");
    } else {
        fprintf(output, "ertm_channel_open=%s\n", ertm_channel_open ? "true" : "false");
        fprintf(output, "sdus_sent=%" PRIu32 "\n", ertm_sdus_sent);
        fprintf(output, "bytes_sent=%" PRIu32 "\n", ertm_bytes_sent);
        fprintf(output, "sdus_received=%" PRIu32 "\n", ertm_sdus_received);
        fprintf(output, "bytes_received=%" PRIu32 "\n", ertm_bytes_received);
        fprintf(output, "valid=%s\n", valid ? "true" : "false");
    }
    if (role == PEER_ROLE_A2DP_HF || role == PEER_ROLE_A2DP_AG ||
        role == PEER_ROLE_A2DP_SOURCE_AG) {
        fprintf(output, "hfp_slc=%s\n", hfp_slc ? "true" : "false");
        fprintf(output, "hfp_ring=%s\n", hfp_ring ? "true" : "false");
        fprintf(output, "hfp_answer=%s\n", hfp_answer ? "true" : "false");
        fprintf(output, "hfp_volume=%s\n", hfp_volume ? "true" : "false");
        fprintf(output, "hfp_audio=%s\n", hfp_audio ? "true" : "false");
        fprintf(output, "hfp_audio_rx=0\n");
        fprintf(output, "hfp_audio_tx=0\n");
        fprintf(output, "hfp_audio_valid=%s\n", hfp_audio ? "true" : "false");
        fprintf(output, "hfp_codec=%s\n", hfp_codec_msbc ? "msbc" : "cvsd");
        fprintf(output, "hfp_valid=%s\n",
                (valid && hfp_slc && hfp_ring && hfp_answer && hfp_audio)
                    ? "true" : "false");
    }
    if (error_message[0]) {
        fprintf(output, "error=%s\n", error_message);
    }
    fclose(output);
    rename(temporary, result_path);
}

static void finish(int status) {
    write_result();
    exit(status);
}

static void finish_from_timer(btstack_timer_source_t * timer) {
    (void) timer;
    finish(0);
}

static void schedule_finish(uint32_t delay_ms) {
    btstack_run_loop_remove_timer(&finish_timer);
    btstack_run_loop_set_timer_handler(&finish_timer, &finish_from_timer);
    btstack_run_loop_set_timer(&finish_timer, delay_ms);
    btstack_run_loop_add_timer(&finish_timer);
}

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
        if (!pbap_connected || !pbap_size_received || !pbap_phonebook_valid ||
            !pbap_listing_valid || !pbap_vcard_valid) {
            set_error("the PBAP session did not complete");
        }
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
        if (scenario == PEER_SCENARIO_AVRCP_COVER_ART) {
            bool cover_art_ok = false;
#ifdef ENABLE_AVRCP_COVER_ART
            cover_art_ok = avrcp_connected && avrcp_cover_art_connected &&
                           avrcp_cover_art_properties && avrcp_cover_art_image &&
                           avrcp_cover_art_thumbnail;
#endif
            if (!cover_art_ok) {
                set_error("the AVRCP cover-art session did not complete");
            }
        } else {
            bool browsing_ok = role == PEER_ROLE_AVRCP_CONTROLLER ? avrcp_browsing_done
                                                                   : avrcp_browsing_seen;
            if (!avrcp_connected || !avrcp_volume || !avrcp_passthrough ||
                !browsing_ok) {
                set_error("the AVRCP session did not complete");
            }
        }
        finish(0);
        return;
    }
    if (role == PEER_ROLE_HID_DEVICE || role == PEER_ROLE_HID_HOST) {
        if (!hid_connected) {
            set_error("the HID connection did not open");
        } else if (role == PEER_ROLE_HID_DEVICE &&
                   (!hid_input_sent || !hid_output_received || !hid_get_report_received)) {
            set_error("the HID device session did not complete");
        } else if (role == PEER_ROLE_HID_HOST &&
                   (!hid_input_report_received || !hid_set_report_ok || !hid_get_report_ok)) {
            set_error("the HID host session did not complete");
        }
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

static uint8_t hsp_audio_payload_byte(uint32_t index) {
    return (uint8_t)((index * 3u) & 0xffu);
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

    hsp_audio_target = target_packets * HSP_AUDIO_SAMPLES;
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
            hfp_codec_msbc =
                hfp_subevent_audio_connection_established_get_negotiated_codec(packet) ==
                HFP_CODEC_MSBC;
            hfp_sco_handle =
                hfp_subevent_audio_connection_established_get_sco_handle(packet);
            add_event("audio");
            break;

        case HFP_SUBEVENT_AUDIO_CONNECTION_RELEASED:
            hfp_sco_handle = HCI_CON_HANDLE_INVALID;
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

/* ------------------------------------------------------------------------- */
/* AVRCP peer                                                                */
/* ------------------------------------------------------------------------- */

static void avrcp_notification_timer_handler(btstack_timer_source_t * timer) {
    (void) timer;
    /* The controller's SetAbsoluteVolume response and the CHANGED_STABLE
     * notification are prepared in the same callback; BTstack's target state
     * machine sends the response first and leaves the notification pending.
     * A later can-send request flushes it. */
    avrcp_target_volume_changed(avrcp_cid, 0x30);
}

static void avrcp_send_pass_through(void) {
    if (avrcp_pass_through_sent) return;
    avrcp_pass_through_sent = true;
    avrcp_controller_send_pass_through_cmd(avrcp_cid, AVRCP_OPERATION_ID_PLAY);
}

static void avrcp_metadata_timer_handler(btstack_timer_source_t * timer) {
    (void) timer;
    avrcp_metadata_timer_scheduled = false;
    avrcp_send_pass_through();
}

static void avrcp_schedule_pass_through(void) {
    avrcp_metadata = true;
    if (avrcp_pass_through_sent || avrcp_metadata_timer_scheduled) return;
    avrcp_metadata_timer_scheduled = true;
    btstack_run_loop_remove_timer(&avrcp_metadata_timer);
    btstack_run_loop_set_timer_handler(&avrcp_metadata_timer,
                                       &avrcp_metadata_timer_handler);
    btstack_run_loop_set_timer(&avrcp_metadata_timer, 100);
    btstack_run_loop_add_timer(&avrcp_metadata_timer);
}

static void avrcp_target_configure(void) {
    avrcp_target_support_event(avrcp_cid,
                               AVRCP_NOTIFICATION_EVENT_PLAYBACK_STATUS_CHANGED);
    avrcp_target_support_event(avrcp_cid, AVRCP_NOTIFICATION_EVENT_TRACK_CHANGED);
    avrcp_target_support_event(avrcp_cid, AVRCP_NOTIFICATION_EVENT_VOLUME_CHANGED);
    avrcp_target_set_unit_info(avrcp_cid, AVRCP_SUBUNIT_TYPE_PANEL, 0x001958);
    avrcp_target_set_now_playing_info(avrcp_cid, &avrcp_track, 9);
    avrcp_target_play_status(avrcp_cid, 123000, 4000,
                             AVRCP_PLAYBACK_STATUS_PLAYING);
    avrcp_target_set_playback_status(avrcp_cid, AVRCP_PLAYBACK_STATUS_PLAYING);
}

#ifdef ENABLE_AVRCP_COVER_ART
static void avrcp_cover_art_start_request(void) {
    uint8_t status = ERROR_CODE_SUCCESS;
    avrcp_cover_art_bytes = 0;
    switch (avrcp_cover_art_step) {
        case 0:
            avrcp_cover_art_properties_len = 0;
            status = avrcp_cover_art_client_get_image_properties(
                avrcp_cover_art_cid, avrcp_cover_art_handle);
            break;
        case 1:
            avrcp_cover_art_image_len = 0;
            status = avrcp_cover_art_client_get_image(
                avrcp_cover_art_cid, avrcp_cover_art_handle, "image/jpeg");
            break;
        case 2:
            avrcp_cover_art_thumbnail_len = 0;
            status = avrcp_cover_art_client_get_linked_thumbnail(
                avrcp_cover_art_cid, avrcp_cover_art_handle);
            break;
        default:
            status = avrcp_cover_art_client_disconnect(avrcp_cover_art_cid);
            break;
    }
    if (status != ERROR_CODE_SUCCESS) {
        set_error("BTstack could not start a cover-art request");
        finish(1);
    }
}

static void avrcp_cover_art_packet_handler(uint8_t packet_type, uint16_t channel,
                                           uint8_t * packet, uint16_t size) {
    (void) channel;
    if (packet_type == BIP_DATA_PACKET) {
        if (avrcp_cover_art_step == 0) {
            uint16_t offset = (uint16_t) avrcp_cover_art_properties_len;
            if ((uint32_t) offset + size <= sizeof(avrcp_cover_art_properties_data)) {
                memcpy(&avrcp_cover_art_properties_data[offset], packet, size);
            }
            avrcp_cover_art_properties_len += size;
        }
        avrcp_cover_art_bytes += size;
        return;
    }
    if (packet_type != HCI_EVENT_PACKET) return;
    if (hci_event_packet_get_type(packet) != HCI_EVENT_AVRCP_META) return;

    switch (hci_event_avrcp_meta_get_subevent_code(packet)) {
        case AVRCP_SUBEVENT_COVER_ART_CONNECTION_ESTABLISHED: {
            uint8_t status =
                avrcp_subevent_cover_art_connection_established_get_status(packet);
            if (status != ERROR_CODE_SUCCESS) {
                set_error("BTstack could not connect AVRCP cover art");
                break;
            }
            avrcp_cover_art_cid =
                avrcp_subevent_cover_art_connection_established_get_cover_art_cid(packet);
            avrcp_cover_art_connected = true;
            add_event("bip-connected");
            avrcp_cover_art_step = 0;
            avrcp_cover_art_start_request();
            break;
        }

        case AVRCP_SUBEVENT_COVER_ART_OPERATION_COMPLETE: {
            uint8_t status =
                avrcp_subevent_cover_art_operation_complete_get_status(packet);
            if (status != ERROR_CODE_SUCCESS) {
                // The OBEX disconnect completes with OBEX_DISCONNECTED, which
                // is not an error once all three objects were fetched.
                if (avrcp_cover_art_step < 3) {
                    set_error("a BTstack cover-art request failed");
                }
                break;
            }
            if (avrcp_cover_art_step >= 3) {
                break;
            }
            switch (avrcp_cover_art_step) {
                case 0:
                    avrcp_cover_art_properties_len = avrcp_cover_art_bytes;
                    avrcp_cover_art_properties = true;
                    add_event("bip-properties");
                    break;
                case 1:
                    avrcp_cover_art_image_len = avrcp_cover_art_bytes;
                    avrcp_cover_art_image = true;
                    add_event("bip-image");
                    break;
                case 2:
                    avrcp_cover_art_thumbnail_len = avrcp_cover_art_bytes;
                    avrcp_cover_art_thumbnail = true;
                    add_event("bip-thumbnail");
                    break;
                default:
                    break;
            }
            avrcp_cover_art_step++;
            avrcp_cover_art_start_request();
            break;
        }

        case AVRCP_SUBEVENT_COVER_ART_CONNECTION_RELEASED:
            // Keep the "connected" flag sticky: the result reports that the
            // channel was established, and teardown happens immediately after
            // the three objects are fetched.
            add_event("bip-disconnected");
            avrcp_disconnect(avrcp_cid);
            break;

        default:
            break;
    }
}
#endif /* ENABLE_AVRCP_COVER_ART */

static void avrcp_core_packet_handler(uint8_t packet_type, uint16_t channel,
                                      uint8_t * packet, uint16_t size) {
    (void) channel;
    (void) size;

    if (packet_type != HCI_EVENT_PACKET) return;
    if (hci_event_packet_get_type(packet) != HCI_EVENT_AVRCP_META) return;

    switch (hci_event_avrcp_meta_get_subevent_code(packet)) {
        case AVRCP_SUBEVENT_CONNECTION_ESTABLISHED:
            if (avrcp_subevent_connection_established_get_status(packet) !=
                ERROR_CODE_SUCCESS) {
                set_error("BTstack could not open the AVRCP control channel");
                break;
            }
            avrcp_cid = avrcp_subevent_connection_established_get_avrcp_cid(packet);
            avrcp_connected = true;
            add_event("connected");
            if (role == PEER_ROLE_AVRCP_TARGET) {
                avrcp_target_configure();
            } else if (scenario == PEER_SCENARIO_AVRCP_COVER_ART) {
#ifdef ENABLE_AVRCP_COVER_ART
                uint8_t status = avrcp_cover_art_client_connect(
                    &avrcp_cover_art_client, &avrcp_cover_art_packet_handler,
                    rust_addr, avrcp_browsing_ertm_buffer,
                    sizeof(avrcp_browsing_ertm_buffer), &ertm_config,
                    &avrcp_cover_art_cid);
                if (status != ERROR_CODE_SUCCESS) {
                    set_error("BTstack could not connect AVRCP cover art");
                }
#else
                set_error("BTstack was built without AVRCP cover art");
#endif
            } else {
                avrcp_controller_get_supported_events(avrcp_cid);
                avrcp_browsing_connect(
                    rust_addr, avrcp_browsing_ertm_buffer,
                    sizeof(avrcp_browsing_ertm_buffer), &ertm_config,
                    &avrcp_browsing_cid);
            }
            break;

        case AVRCP_SUBEVENT_CONNECTION_RELEASED:
            add_event("disconnected");
            schedule_finish(300);
            break;

        default:
            break;
    }
}

static void avrcp_packet_handler(uint8_t packet_type, uint16_t channel,
                                 uint8_t * packet, uint16_t size) {
    (void) channel;
    (void) size;

    if (packet_type != HCI_EVENT_PACKET) return;
    if (hci_event_packet_get_type(packet) != HCI_EVENT_AVRCP_META) return;

    switch (hci_event_avrcp_meta_get_subevent_code(packet)) {
        case AVRCP_SUBEVENT_OPERATION:
            if (avrcp_subevent_operation_get_operation_id(packet) ==
                AVRCP_OPERATION_ID_PLAY) {
                avrcp_passthrough = true;
                add_event("passthrough");
            }
            break;

        case AVRCP_SUBEVENT_PLAY_STATUS_QUERY:
            avrcp_target_play_status(avrcp_cid, 123000, 4000,
                                     AVRCP_PLAYBACK_STATUS_PLAYING);
            break;

        case AVRCP_SUBEVENT_NOTIFICATION_VOLUME_CHANGED: {
            uint8_t volume =
                avrcp_subevent_notification_volume_changed_get_absolute_volume(packet);
            uint8_t command_type =
                avrcp_subevent_notification_volume_changed_get_command_type(packet);
            if (role == PEER_ROLE_AVRCP_CONTROLLER) {
                if (command_type == AVRCP_CTYPE_RESPONSE_CHANGED_STABLE &&
                    volume == 0x20) {
                    avrcp_notification_update = true;
                    add_event("notification-update");
                    avrcp_disconnect(avrcp_cid);
                }
            } else {
                avrcp_volume = true;
                avrcp_notification = true;
                avrcp_notification_update = true;
                add_event("volume");
                /* BTstack already stored the controller's volume before
                 * emitting this event, so notify a different value to force a
                 * CHANGED_STABLE response on the registration label. */
                btstack_run_loop_remove_timer(&avrcp_notification_timer);
                btstack_run_loop_set_timer_handler(&avrcp_notification_timer,
                                                   &avrcp_notification_timer_handler);
                btstack_run_loop_set_timer(&avrcp_notification_timer, 50);
                btstack_run_loop_add_timer(&avrcp_notification_timer);
            }
            break;
        }

        case AVRCP_SUBEVENT_OPERATION_COMPLETE:
            if (avrcp_subevent_operation_complete_get_operation_id(packet) ==
                    AVRCP_OPERATION_ID_PLAY &&
                avrcp_subevent_operation_complete_get_status(packet) ==
                    ERROR_CODE_SUCCESS) {
                avrcp_passthrough = true;
                add_event("passthrough");
                avrcp_controller_enable_notification(
                    avrcp_cid, AVRCP_NOTIFICATION_EVENT_VOLUME_CHANGED);
            }
            break;

        case AVRCP_SUBEVENT_GET_CAPABILITY_EVENT_ID:
        case AVRCP_SUBEVENT_GET_CAPABILITY_COMPANY_ID:
            avrcp_capabilities = true;
            break;

        case AVRCP_SUBEVENT_GET_CAPABILITY_EVENT_ID_DONE:
            if (avrcp_subevent_get_capability_event_id_done_get_status(packet) ==
                ERROR_CODE_SUCCESS) {
                avrcp_capabilities = true;
                add_event("capabilities");
            }
            avrcp_controller_get_supported_company_ids(avrcp_cid);
            break;

        case AVRCP_SUBEVENT_GET_CAPABILITY_COMPANY_ID_DONE:
            avrcp_controller_get_play_status(avrcp_cid);
            break;

        case AVRCP_SUBEVENT_PLAY_STATUS:
            avrcp_play_status =
                avrcp_subevent_play_status_get_play_status(packet) ==
                AVRCP_PLAYBACK_STATUS_PLAYING;
            add_event("play-status");
            avrcp_controller_get_now_playing_info(avrcp_cid);
            break;

        case AVRCP_SUBEVENT_NOW_PLAYING_TITLE_INFO: {
            uint8_t value_len =
                avrcp_subevent_now_playing_title_info_get_value_len(packet);
            const uint8_t * value =
                avrcp_subevent_now_playing_title_info_get_value(packet);
            if (value_len == (uint8_t) strlen(avrcp_title) &&
                memcmp(value, avrcp_title, value_len) == 0) {
                avrcp_metadata = true;
            }
            avrcp_schedule_pass_through();
            break;
        }

        case AVRCP_SUBEVENT_NOW_PLAYING_ARTIST_INFO: {
            uint8_t value_len =
                avrcp_subevent_now_playing_artist_info_get_value_len(packet);
            const uint8_t * value =
                avrcp_subevent_now_playing_artist_info_get_value(packet);
            if (value_len == (uint8_t) strlen(avrcp_artist) &&
                memcmp(value, avrcp_artist, value_len) == 0) {
                avrcp_metadata = true;
            }
            avrcp_schedule_pass_through();
            break;
        }

        case AVRCP_SUBEVENT_NOW_PLAYING_INFO_DONE:
            add_event("metadata");
            avrcp_send_pass_through();
            break;

        case AVRCP_SUBEVENT_NOTIFICATION_STATE:
            if (avrcp_subevent_notification_state_get_event_id(packet) ==
                    AVRCP_NOTIFICATION_EVENT_VOLUME_CHANGED &&
                avrcp_subevent_notification_state_get_enabled(packet) == 1) {
                avrcp_notification = true;
                add_event("notification");
                avrcp_controller_set_absolute_volume(avrcp_cid, 0x20);
            }
            break;

        case AVRCP_SUBEVENT_SET_ABSOLUTE_VOLUME_RESPONSE:
            avrcp_volume = true;
            add_event("volume");
            break;

        default:
            break;
    }
}

static void avrcp_browsing_packet_handler(uint8_t packet_type, uint16_t channel,
                                         uint8_t * packet, uint16_t size) {
    (void) channel;
    (void) size;

    if (packet_type != HCI_EVENT_PACKET) return;
    if (hci_event_packet_get_type(packet) != HCI_EVENT_AVRCP_META) return;

    switch (hci_event_avrcp_meta_get_subevent_code(packet)) {
        case AVRCP_SUBEVENT_INCOMING_BROWSING_CONNECTION:
            if (role == PEER_ROLE_AVRCP_TARGET) {
                avrcp_browsing_cid =
                    avrcp_subevent_incoming_browsing_connection_get_browsing_cid(packet);
                avrcp_browsing_configure_incoming_connection(
                    avrcp_browsing_cid, avrcp_browsing_ertm_buffer,
                    sizeof(avrcp_browsing_ertm_buffer), &ertm_config);
            }
            break;

        case AVRCP_SUBEVENT_BROWSING_CONNECTION_ESTABLISHED:
            if (avrcp_subevent_browsing_connection_established_get_status(packet) ==
                ERROR_CODE_SUCCESS) {
                avrcp_browsing_cid =
                    avrcp_subevent_browsing_connection_established_get_browsing_cid(packet);
                avrcp_browsing_seen = true;
                add_event("browsing");
                if (role == PEER_ROLE_AVRCP_CONTROLLER) {
                    avrcp_browsing_step = 1;
                    avrcp_browsing_controller_set_browsed_player(avrcp_browsing_cid, 1);
                }
            } else {
                set_error("BTstack could not open the AVRCP browsing channel");
            }
            break;

        case AVRCP_SUBEVENT_BROWSING_SET_BROWSED_PLAYER:
            if (role == PEER_ROLE_AVRCP_TARGET) {
                uint16_t player_id =
                    avrcp_subevent_browsing_set_browsed_player_get_player_id(packet);
                /* Folder count (4), character set (2), depth (1). */
                uint8_t folder_info[7] = {0x00, 0x00, 0x00, 0x03, 0x00, 0x6a, 0x00};
                avrcp_browsing_target_send_accept_set_browsed_player(
                    avrcp_browsing_cid, 7, player_id, folder_info,
                    sizeof(folder_info));
            }
            break;

        case AVRCP_SUBEVENT_BROWSING_GET_TOTAL_NUM_ITEMS:
            if (role == PEER_ROLE_AVRCP_TARGET) {
                avrcp_browsing_target_send_get_total_num_items_response(
                    avrcp_browsing_cid, 7, 3);
            }
            break;

        case AVRCP_SUBEVENT_BROWSING_DONE:
            if (role == PEER_ROLE_AVRCP_CONTROLLER &&
                avrcp_subevent_browsing_done_get_browsing_status(packet) ==
                    AVRCP_BROWSING_ERROR_CODE_SUCCESS) {
                if (avrcp_browsing_step == 1) {
                    avrcp_browsing_step = 2;
                    avrcp_browsing_controller_get_total_nr_items_for_scope(
                        avrcp_browsing_cid, AVRCP_BROWSING_MEDIA_PLAYER_LIST);
                } else if (avrcp_browsing_step == 2) {
                    avrcp_browsing_done = true;
                    add_event("browsing-items");
                    avrcp_browsing_disconnect(avrcp_browsing_cid);
                }
            }
            break;

        case AVRCP_SUBEVENT_BROWSING_CONNECTION_RELEASED:
            avrcp_browsing_seen = true;
            add_event("browsing-close");
            break;

        default:
            break;
    }
}

static void avrcp_setup(void) {
    l2cap_init();
    sdp_init();

    avrcp_init();
    avrcp_controller_init();
    avrcp_target_init();
#ifdef ENABLE_AVRCP_COVER_ART
    avrcp_cover_art_client_init();
#endif
    avrcp_browsing_init();
    avrcp_browsing_controller_init();
    avrcp_browsing_target_init();
    avrcp_register_packet_handler(&avrcp_core_packet_handler);
    avrcp_controller_register_packet_handler(&avrcp_packet_handler);
    avrcp_target_register_packet_handler(&avrcp_packet_handler);
    avrcp_browsing_register_packet_handler(&avrcp_browsing_packet_handler);
    avrcp_browsing_controller_register_packet_handler(&avrcp_browsing_packet_handler);
    avrcp_browsing_target_register_packet_handler(&avrcp_browsing_packet_handler);

    memset(avrcp_sdp_buffer, 0, sizeof(avrcp_sdp_buffer));
    if (role == PEER_ROLE_AVRCP_TARGET) {
        avrcp_target_create_sdp_record(
            avrcp_sdp_buffer, sdp_create_service_record_handle(),
            AVRCP_FEATURE_MASK_CATEGORY_PLAYER_OR_RECORDER |
                AVRCP_FEATURE_MASK_PLAYER_APPLICATION_SETTINGS |
                AVRCP_FEATURE_MASK_BROWSING,
            "bt-classic AVRCP Target", "BlueKitchen");
    } else {
        avrcp_controller_create_sdp_record(
            avrcp_sdp_buffer, sdp_create_service_record_handle(),
            AVRCP_FEATURE_MASK_CATEGORY_PLAYER_OR_RECORDER |
                AVRCP_FEATURE_MASK_BROWSING,
            "bt-classic AVRCP Controller", "BlueKitchen");
    }
    if (sdp_register_service(avrcp_sdp_buffer) != ERROR_CODE_SUCCESS) {
        set_error("BTstack could not register the AVRCP SDP record");
        finish(1);
    }

    gap_set_local_name("bt-classic BTstack AVRCP peer");
    gap_set_class_of_device(0x200404);
    gap_connectable_control(1);
}

/* ------------------------------------------------------------------------- */
/* HID peer                                                                  */
/* ------------------------------------------------------------------------- */

static void maybe_finish_hid(void) {
    bool complete = false;
    if (role == PEER_ROLE_HID_DEVICE) {
        complete = hid_connected && hid_input_sent && hid_output_received &&
                   hid_get_report_received;
    } else if (role == PEER_ROLE_HID_HOST) {
        complete = hid_connected && hid_input_report_received && hid_set_report_ok &&
                   hid_get_report_ok;
    }
    // Let BTstack flush the response that triggered the last observation
    // before the process writes its result and exits.
    if (complete) schedule_finish(100);
}

static int hid_device_get_report_cb(uint16_t cid, hid_report_type_t report_type,
                                    uint16_t report_id, int * out_report_size,
                                    uint8_t * out_report) {
    (void) cid;
    if (report_id != 1) return -1;
    switch (report_type) {
        case HID_REPORT_TYPE_INPUT:
            memcpy(out_report, hid_input_report, sizeof(hid_input_report));
            *out_report_size = sizeof(hid_input_report);
            hid_get_report_received = true;
            add_event("hid-get-report");
            maybe_finish_hid();
            return 1;
        case HID_REPORT_TYPE_OUTPUT:
            out_report[0] = 0;
            *out_report_size = 1;
            hid_get_report_received = true;
            add_event("hid-get-report");
            maybe_finish_hid();
            return 1;
        case HID_REPORT_TYPE_FEATURE:
            out_report[0] = 0xaa;
            *out_report_size = 1;
            hid_get_report_received = true;
            add_event("hid-get-report");
            maybe_finish_hid();
            return 1;
        default:
            return -1;
    }
}

static void hid_device_set_report_cb(uint16_t cid, hid_report_type_t report_type,
                                     int report_size, uint8_t * report) {
    (void) cid;
    if (report_type != HID_REPORT_TYPE_OUTPUT || report_size < 2 || report[0] != 1 ||
        report[1] != 0x02) {
        set_error("unexpected HID output report");
        return;
    }
    hid_output_received = true;
    add_event("hid-output");
    maybe_finish_hid();
}

static void hid_device_packet_handler(uint8_t packet_type, uint16_t channel,
                                      uint8_t * packet, uint16_t size) {
    (void) channel;
    (void) size;
    if (packet_type != HCI_EVENT_PACKET) return;
    if (hci_event_packet_get_type(packet) != HCI_EVENT_HID_META) return;

    switch (hci_event_hid_meta_get_subevent_code(packet)) {
        case HID_SUBEVENT_CONNECTION_OPENED:
            if (hid_subevent_connection_opened_get_status(packet) != ERROR_CODE_SUCCESS) {
                set_error("the HID device connection failed");
                finish(1);
                return;
            }
            hid_cid = hid_subevent_connection_opened_get_hid_cid(packet);
            hid_connected = true;
            add_event("hid-connected");
            hid_device_request_can_send_now_event(hid_cid);
            break;
        case HID_SUBEVENT_CAN_SEND_NOW:
            if (!hid_input_sent && hid_cid != 0) {
                uint8_t message[] = {0xa1, 0x01, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00};
                hid_device_send_interrupt_message(hid_cid, message, sizeof(message));
                hid_input_sent = true;
                add_event("hid-input-sent");
            }
            break;
        case HID_SUBEVENT_VIRTUAL_CABLE_UNPLUG:
            add_event("hid-unplug");
            break;
        case HID_SUBEVENT_CONNECTION_CLOSED:
            add_event("hid-closed");
            break;
        default:
            break;
    }
    maybe_finish_hid();
}

static void hid_get_report_timer_handler(btstack_timer_source_t * timer) {
    (void) timer;
    if (hid_cid == 0) return;
    uint8_t status = hid_host_send_get_report(hid_cid, HID_REPORT_TYPE_INPUT,
                                              HID_REPORT_ID_UNDEFINED);
    if (status != ERROR_CODE_SUCCESS) {
        set_error("the HID host could not request the input report");
    }
}

static void hid_host_packet_handler(uint8_t packet_type, uint16_t channel,
                                    uint8_t * packet, uint16_t size) {
    (void) channel;
    (void) size;
    if (packet_type != HCI_EVENT_PACKET) return;
    if (hci_event_packet_get_type(packet) != HCI_EVENT_HID_META) return;

    switch (hci_event_hid_meta_get_subevent_code(packet)) {
        case HID_SUBEVENT_INCOMING_CONNECTION:
            if (hid_subevent_incoming_connection_get_status(packet) == ERROR_CODE_SUCCESS) {
                hid_host_accept_connection(
                    hid_subevent_incoming_connection_get_hid_cid(packet),
                    HID_PROTOCOL_MODE_REPORT);
            } else {
                set_error("the HID host incoming connection failed");
            }
            break;
        case HID_SUBEVENT_CONNECTION_OPENED:
            if (hid_subevent_connection_opened_get_status(packet) != ERROR_CODE_SUCCESS) {
                set_error("the HID host connection failed");
                finish(1);
                return;
            }
            hid_cid = hid_subevent_connection_opened_get_hid_cid(packet);
            hid_connected = true;
            add_event("hid-connected");
            break;
        case HID_SUBEVENT_DESCRIPTOR_AVAILABLE:
            if (hid_subevent_descriptor_available_get_status(packet) != ERROR_CODE_SUCCESS) {
                set_error("the HID descriptor was not available");
                break;
            }
            add_event("hid-descriptor");
            {
                uint8_t output = 0x02;
                uint8_t status = hid_host_send_set_report(hid_cid, HID_REPORT_TYPE_OUTPUT,
                                                          HID_REPORT_ID_UNDEFINED, &output, 1);
                if (status != ERROR_CODE_SUCCESS) {
                    set_error("the HID host could not send the output report");
                }
            }
            break;
        case HID_SUBEVENT_REPORT:
            hid_input_report_received = true;
            hid_input_report_len = hid_subevent_report_get_report_len(packet);
            add_event("hid-input-report");
            break;
        case HID_SUBEVENT_SET_REPORT_RESPONSE:
            hid_set_report_ok =
                hid_subevent_set_report_response_get_handshake_status(packet) ==
                HID_HANDSHAKE_PARAM_TYPE_SUCCESSFUL;
            if (hid_set_report_ok) add_event("hid-set-report");
            if (hid_set_report_ok && !hid_get_report_sent) {
                // BTstack restores its connection state after this callback
                // returns, so issue GET_REPORT from a short timer instead of
                // from inside the SET_REPORT_RESPONSE handler.
                hid_get_report_sent = true;
                btstack_run_loop_set_timer_handler(&hid_get_report_timer,
                                                   &hid_get_report_timer_handler);
                btstack_run_loop_set_timer(&hid_get_report_timer, 20);
                btstack_run_loop_add_timer(&hid_get_report_timer);
            }
            break;
        case HID_SUBEVENT_GET_REPORT_RESPONSE:
            hid_get_report_ok =
                hid_subevent_get_report_response_get_handshake_status(packet) ==
                    HID_HANDSHAKE_PARAM_TYPE_SUCCESSFUL &&
                hid_subevent_get_report_response_get_report_len(packet) >= 8;
            if (hid_get_report_ok) add_event("hid-get-report-response");
            break;
        case HID_SUBEVENT_CONNECTION_CLOSED:
            add_event("hid-closed");
            break;
        default:
            break;
    }
    maybe_finish_hid();
}

static void hid_device_setup(void) {
    l2cap_init();
    sdp_init();

    hid_sdp_record_t params = {
        .hid_device_subclass = 0x40,
        .hid_country_code = 0,
        .hid_virtual_cable = 1,
        .hid_remote_wake = 1,
        .hid_reconnect_initiate = 1,
        .hid_normally_connectable = true,
        .hid_boot_device = true,
        .hid_ssr_host_max_latency = 0xffff,
        .hid_ssr_host_min_timeout = 0xffff,
        .hid_supervision_timeout = 0x0c80,
        .hid_descriptor = hid_descriptor_keyboard,
        .hid_descriptor_size = sizeof(hid_descriptor_keyboard),
        .device_name = "BTstack HID Keyboard",
    };
    hid_create_sdp_record(hid_sdp_buffer, sdp_create_service_record_handle(), &params);
    sdp_register_service(hid_sdp_buffer);

    hid_device_init(true, sizeof(hid_descriptor_keyboard), hid_descriptor_keyboard);
    hid_device_register_packet_handler(hid_device_packet_handler);
    hid_device_register_report_request_callback(hid_device_get_report_cb);
    hid_device_register_set_report_callback(hid_device_set_report_cb);

    gap_set_local_name("bt-classic BTstack HID device");
    gap_set_class_of_device(0x2540);
    gap_connectable_control(1);
}

static void hid_host_setup(void) {
    l2cap_init();
    sdp_init();
    hid_host_init(hid_descriptor_storage, sizeof(hid_descriptor_storage));
    hid_host_register_packet_handler(hid_host_packet_handler);

    gap_set_local_name("bt-classic BTstack HID host");
    gap_set_class_of_device(0x2540);
    gap_connectable_control(1);
    gap_discoverable_control(0);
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
/* PBAP client                                                               */
/* ------------------------------------------------------------------------- */

static bool pbap_contains(const uint8_t * data, uint16_t data_len, const char * needle) {
    size_t needle_len = strlen(needle);
    if (needle_len == 0 || needle_len > data_len) return false;
    for (uint16_t i = 0; i + needle_len <= data_len; i++) {
        if (memcmp(&data[i], needle, needle_len) == 0) return true;
    }
    return false;
}

static void pbap_append(uint8_t * data, uint16_t * data_len, uint16_t capacity,
                        const uint8_t * source, uint16_t source_len) {
    if ((uint32_t) *data_len + source_len > capacity) {
        set_error("PBAP object exceeds the peer buffer");
        return;
    }
    memcpy(&data[*data_len], source, source_len);
    *data_len = (uint16_t) (*data_len + source_len);
}

static void pbap_card_result(uint8_t * packet) {
    const uint8_t * name = pbap_subevent_card_result_get_name(packet);
    uint8_t name_len = pbap_subevent_card_result_get_name_len(packet);
    const uint8_t * handle = pbap_subevent_card_result_get_handle(packet);
    uint8_t handle_len = pbap_subevent_card_result_get_handle_len(packet);
    pbap_listing_cards++;
    if (handle_len == 5 && memcmp(handle, "1.vcf", 5) == 0 &&
        name_len == 5 && memcmp(name, "Alice", 5) == 0) {
        pbap_card_1 = true;
    }
    if (handle_len == 5 && memcmp(handle, "2.vcf", 5) == 0 &&
        name_len == 3 && memcmp(name, "Bob", 3) == 0) {
        pbap_card_2 = true;
    }
}

static void pbap_operation_completed(uint8_t status) {
    if (status != ERROR_CODE_SUCCESS && pbap_phase != PBAP_PHASE_DISCONNECT) {
        snprintf(error_message, sizeof(error_message),
                 "PBAP operation failed with status 0x%02x in phase %u",
                 status, (unsigned int) pbap_phase);
        valid = false;
    }
    switch (pbap_phase) {
        case PBAP_PHASE_PHONEBOOK:
            pbap_phonebook_bytes = pbap_phonebook_len;
            pbap_phonebook_valid = pbap_phonebook_len > 0 &&
                pbap_contains(pbap_phonebook_data, pbap_phonebook_len, "BEGIN:VCARD") &&
                pbap_contains(pbap_phonebook_data, pbap_phonebook_len, "FN:Alice") &&
                pbap_contains(pbap_phonebook_data, pbap_phonebook_len, "FN:Bob");
            if (!pbap_phonebook_valid) {
                set_error("the pulled phonebook did not contain both contacts");
            }
            add_event("pbap-phonebook");
            pbap_phase = PBAP_PHASE_SET_PATH_TELECOM;
            if (pbap_set_phonebook(pbap_cid, "telecom") != ERROR_CODE_SUCCESS) {
                set_error("BTstack could not set the PBAP telecom folder");
            }
            break;
        case PBAP_PHASE_SET_PATH_TELECOM:
            add_event("pbap-path-telecom");
            pbap_phase = PBAP_PHASE_LISTING;
            if (pbap_pull_vcard_listing(pbap_cid, "pb") != ERROR_CODE_SUCCESS) {
                set_error("BTstack could not pull the PBAP vCard listing");
            }
            break;
        case PBAP_PHASE_LISTING:
            pbap_listing_valid = pbap_card_1 && pbap_card_2;
            if (!pbap_listing_valid) {
                set_error("the pulled vCard listing did not contain both cards");
            }
            add_event("pbap-listing");
            pbap_phase = PBAP_PHASE_SET_PATH_FOLDER;
            if (pbap_set_phonebook(pbap_cid, "telecom/pb") != ERROR_CODE_SUCCESS) {
                set_error("BTstack could not set the PBAP phonebook folder");
            }
            break;
        case PBAP_PHASE_SET_PATH_FOLDER:
            add_event("pbap-path-phonebook");
            pbap_phase = PBAP_PHASE_VCARD;
            if (pbap_pull_vcard_entry(pbap_cid, "1.vcf") != ERROR_CODE_SUCCESS) {
                set_error("BTstack could not pull the PBAP vCard");
            }
            break;
        case PBAP_PHASE_VCARD:
            pbap_vcard_bytes = pbap_vcard_len;
            pbap_vcard_valid = pbap_vcard_len > 0 &&
                pbap_contains(pbap_vcard_data, pbap_vcard_len, "BEGIN:VCARD") &&
                pbap_contains(pbap_vcard_data, pbap_vcard_len, "FN:Alice");
            if (!pbap_vcard_valid) {
                set_error("the pulled vCard did not contain the first contact");
            }
            add_event("pbap-vcard");
            pbap_phase = PBAP_PHASE_DISCONNECT;
            if (pbap_disconnect(pbap_cid) != ERROR_CODE_SUCCESS) {
                set_error("BTstack could not disconnect the PBAP session");
            }
            break;
        case PBAP_PHASE_DISCONNECT:
            break;
        default:
            set_error("unexpected PBAP operation completion");
            break;
    }
}

static void pbap_packet_handler(uint8_t packet_type, uint16_t channel,
                                uint8_t * packet, uint16_t size) {
    (void) channel;
    uint8_t status;

    switch (packet_type) {
        case HCI_EVENT_PACKET:
            if (hci_event_packet_get_type(packet) != HCI_EVENT_PBAP_META) return;
            switch (hci_event_pbap_meta_get_subevent_code(packet)) {
                case PBAP_SUBEVENT_CONNECTION_OPENED:
                    pbap_cid = pbap_subevent_connection_opened_get_pbap_cid(packet);
                    status = pbap_subevent_connection_opened_get_status(packet);
                    if (status != ERROR_CODE_SUCCESS) {
                        snprintf(error_message, sizeof(error_message),
                                 "the PBAP connection failed with status 0x%02x", status);
                        valid = false;
                        finish(1);
                        return;
                    }
                    pbap_connected = true;
                    add_event("pbap-connect");
                    pbap_phase = PBAP_PHASE_SIZE;
                    if (pbap_get_phonebook_size(pbap_cid, "telecom/pb.vcf") !=
                        ERROR_CODE_SUCCESS) {
                        set_error("BTstack could not request the PBAP phonebook size");
                        finish(1);
                    }
                    break;

                case PBAP_SUBEVENT_PHONEBOOK_SIZE:
                    if (pbap_phase != PBAP_PHASE_SIZE) break;
                    status = pbap_subevent_phonebook_size_get_status(packet);
                    if (status != ERROR_CODE_SUCCESS) {
                        set_error("the PBAP phonebook-size request failed");
                        break;
                    }
                    pbap_size = pbap_subevent_phonebook_size_get_phonebook_size(packet);
                    pbap_size_received = pbap_size == PBAP_EXPECTED_SIZE;
                    if (!pbap_size_received) {
                        snprintf(error_message, sizeof(error_message),
                                 "unexpected PBAP phonebook size %u", pbap_size);
                        valid = false;
                    }
                    add_event("pbap-size");
                    pbap_phase = PBAP_PHASE_PHONEBOOK;
                    pbap_phonebook_len = 0;
                    if (pbap_pull_phonebook(pbap_cid, "telecom/pb.vcf") !=
                        ERROR_CODE_SUCCESS) {
                        set_error("BTstack could not pull the PBAP phonebook");
                    }
                    break;

                case PBAP_SUBEVENT_OPERATION_COMPLETED:
                    pbap_operation_completed(
                        pbap_subevent_operation_completed_get_status(packet));
                    break;

                case PBAP_SUBEVENT_CARD_RESULT:
                    if (pbap_phase == PBAP_PHASE_LISTING) {
                        pbap_card_result(packet);
                    }
                    break;

                case PBAP_SUBEVENT_CONNECTION_CLOSED:
                    if (pbap_phase == PBAP_PHASE_DISCONNECT) {
                        add_event("pbap-close");
                        finish(0);
                    }
                    break;

                default:
                    break;
            }
            break;

        case PBAP_DATA_PACKET:
            if (pbap_phase == PBAP_PHASE_PHONEBOOK) {
                pbap_append(pbap_phonebook_data, &pbap_phonebook_len,
                            sizeof(pbap_phonebook_data), packet, size);
            } else if (pbap_phase == PBAP_PHASE_VCARD) {
                pbap_append(pbap_vcard_data, &pbap_vcard_len,
                            sizeof(pbap_vcard_data), packet, size);
            }
            break;

        default:
            break;
    }
}

static void pbap_client_setup(void) {
    l2cap_init();
    sdp_init();
    pbap_client_init();

    gap_set_local_name("bt-classic BTstack PBAP client");
    gap_set_class_of_device(0x200404);
    gap_connectable_control(1);
}

static void pbap_client_start(void) {
    uint8_t status = pbap_connect(pbap_packet_handler, rust_addr, &pbap_cid);
    if (status != ERROR_CODE_SUCCESS) {
        set_error("BTstack could not start the PBAP connection");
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
        pbap_client_start();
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
    if (role == PEER_ROLE_HID_HOST) {
        uint8_t status = hid_host_connect(rust_addr, HID_PROTOCOL_MODE_REPORT, &hid_cid);
        if (status != ERROR_CODE_SUCCESS) {
            set_error("BTstack could not start the HID host connection");
            finish(1);
        }
        return;
    }
    if (role == PEER_ROLE_HID_DEVICE) {
        uint8_t status = hid_device_connect(rust_addr, &hid_cid);
        if (status != ERROR_CODE_SUCCESS) {
            set_error("BTstack could not start the HID device connection");
            finish(1);
        }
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
            service_started();
            if (role == PEER_ROLE_SOURCE || role == PEER_ROLE_A2DP_SOURCE_AG ||
                role == PEER_ROLE_RFCOMM_CLIENT || role == PEER_ROLE_SPP_CLIENT ||
                role == PEER_ROLE_HSP_HS || role == PEER_ROLE_HFP_HF ||
                role == PEER_ROLE_HID_HOST || role == PEER_ROLE_HID_DEVICE ||
                role == PEER_ROLE_PBAP_CLIENT) {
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
                } else if (role == PEER_ROLE_HID_HOST) {
                    uint8_t status = hid_host_connect(rust_addr, HID_PROTOCOL_MODE_REPORT,
                                                      &hid_cid);
                    if (status != ERROR_CODE_SUCCESS) {
                        set_error("BTstack could not start the HID host connection");
                        finish(1);
                    }
                } else if (role == PEER_ROLE_HID_DEVICE) {
                    uint8_t status = hid_device_connect(rust_addr, &hid_cid);
                    if (status != ERROR_CODE_SUCCESS) {
                        set_error("BTstack could not start the HID device connection");
                        finish(1);
                    }
                } else if (role == PEER_ROLE_PBAP_CLIENT) {
                    pbap_client_start();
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
            if (role == PEER_ROLE_AVRCP_CONTROLLER && !avrcp_started &&
                hci_event_connection_complete_get_status(packet) ==
                    ERROR_CODE_SUCCESS) {
                avrcp_started = true;
                uint8_t status = avrcp_connect(rust_addr, &avrcp_cid);
                if (status != ERROR_CODE_SUCCESS) {
                    set_error("BTstack could not connect AVRCP");
                    finish(1);
                }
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
    fprintf(stderr,
            "usage: %s --uart PATH "
            "--role sink|source|ertm|rfcomm-server|rfcomm-client|spp-server|spp-client|"
            "hsp-ag|hsp-hs|hfp-ag|hfp-hf|"
            "a2dp-hf|a2dp-ag|a2dp-source-ag|avrcp-target|avrcp-controller|hid-device|hid-host|"
            "pbap-client "
            "--rust-address ADDR "
            "--result PATH [--ready PATH] [--start PATH] [--scenario NAME] "
            "[--encrypt] [--wideband] [--packets N] [--duration SECONDS] "
            "[--ertm-mtu N] [--ertm-fcs 0|1]\n",
            program);
}

static int parse_role(const char * value) {
    if (strcmp(value, "sink") == 0) {
        role = PEER_ROLE_SINK;
        return 1;
    }
    if (strcmp(value, "source") == 0) {
        role = PEER_ROLE_SOURCE;
        return 1;
    }
    if (strcmp(value, "ertm") == 0) {
        role = PEER_ROLE_ERTM;
        return 1;
    }
    if (strcmp(value, "rfcomm-server") == 0) {
        role = PEER_ROLE_RFCOMM_SERVER;
        return 1;
    }
    if (strcmp(value, "rfcomm-client") == 0) {
        role = PEER_ROLE_RFCOMM_CLIENT;
        return 1;
    }
    if (strcmp(value, "spp-server") == 0) {
        role = PEER_ROLE_SPP_SERVER;
        return 1;
    }
    if (strcmp(value, "spp-client") == 0) {
        role = PEER_ROLE_SPP_CLIENT;
        return 1;
    }
    if (strcmp(value, "hsp-ag") == 0) {
        role = PEER_ROLE_HSP_AG;
        return 1;
    }
    if (strcmp(value, "hsp-hs") == 0) {
        role = PEER_ROLE_HSP_HS;
        return 1;
    }
    if (strcmp(value, "hfp-ag") == 0) {
        role = PEER_ROLE_HFP_AG;
        return 1;
    }
    if (strcmp(value, "hfp-hf") == 0) {
        role = PEER_ROLE_HFP_HF;
        return 1;
    }
    if (strcmp(value, "a2dp-hf") == 0) {
        role = PEER_ROLE_A2DP_HF;
        return 1;
    }
    if (strcmp(value, "a2dp-ag") == 0) {
        role = PEER_ROLE_A2DP_AG;
        return 1;
    }
    if (strcmp(value, "a2dp-source-ag") == 0) {
        role = PEER_ROLE_A2DP_SOURCE_AG;
        return 1;
    }
    if (strcmp(value, "avrcp-target") == 0) {
        role = PEER_ROLE_AVRCP_TARGET;
        return 1;
    }
    if (strcmp(value, "avrcp-controller") == 0) {
        role = PEER_ROLE_AVRCP_CONTROLLER;
        return 1;
    }
    if (strcmp(value, "hid-device") == 0) {
        role = PEER_ROLE_HID_DEVICE;
        return 1;
    }
    if (strcmp(value, "hid-host") == 0) {
        role = PEER_ROLE_HID_HOST;
        return 1;
    }
    if (strcmp(value, "pbap-client") == 0) {
        role = PEER_ROLE_PBAP_CLIENT;
        return 1;
    }
    return 0;
}

static int parse_scenario(const char * value) {
    if (strcmp(value, "stream") == 0) {
        scenario = PEER_SCENARIO_STREAM;
        return 1;
    }
    if (strcmp(value, "lifecycle") == 0) {
        scenario = PEER_SCENARIO_LIFECYCLE;
        return 1;
    }
    if (strcmp(value, "source-lifecycle") == 0) {
        scenario = PEER_SCENARIO_SOURCE_LIFECYCLE;
        return 1;
    }
    if (strcmp(value, "acceptor") == 0) {
        scenario = PEER_SCENARIO_ACCEPTOR;
        return 1;
    }
    if (strcmp(value, "signaling") == 0) {
        scenario = PEER_SCENARIO_SIGNALING;
        return 1;
    }
    if (strcmp(value, "source-reconfigure") == 0) {
        scenario = PEER_SCENARIO_SOURCE_RECONFIGURE;
        return 1;
    }
    if (strcmp(value, "source-abort") == 0) {
        scenario = PEER_SCENARIO_SOURCE_ABORT;
        return 1;
    }
    if (strcmp(value, "multi-endpoint") == 0) {
        scenario = PEER_SCENARIO_MULTI_ENDPOINT;
        return 1;
    }
    if (strcmp(value, "rfcomm-exchange") == 0) {
        scenario = PEER_SCENARIO_RFCOMM_EXCHANGE;
        return 1;
    }
    if (strcmp(value, "spp-session") == 0) {
        scenario = PEER_SCENARIO_SPP_SESSION;
        return 1;
    }
    if (strcmp(value, "hsp-session") == 0) {
        scenario = PEER_SCENARIO_HSP_SESSION;
        return 1;
    }
    if (strcmp(value, "hfp-session") == 0) {
        scenario = PEER_SCENARIO_HFP_SESSION;
        return 1;
    }
    if (strcmp(value, "avrcp-session") == 0) {
        scenario = PEER_SCENARIO_AVRCP_SESSION;
        return 1;
    }
    if (strcmp(value, "avrcp-cover-art") == 0) {
        scenario = PEER_SCENARIO_AVRCP_COVER_ART;
        return 1;
    }
    if (strcmp(value, "hid-session") == 0) {
        scenario = PEER_SCENARIO_HID_SESSION;
        return 1;
    }
    if (strcmp(value, "pbap-session") == 0) {
        scenario = PEER_SCENARIO_PBAP_SESSION;
        return 1;
    }
    return 0;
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
                if (!parse_role(optarg)) {
                    usage(argv[0]);
                    return 2;
                }
                break;
            case 's':
                if (!parse_scenario(optarg)) {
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
        avrcp_setup();
    } else if (role == PEER_ROLE_HID_DEVICE) {
        hid_device_setup();
    } else if (role == PEER_ROLE_HID_HOST) {
        hid_host_setup();
    } else if (role == PEER_ROLE_PBAP_CLIENT) {
        pbap_client_setup();
    } else {
        rfcomm_setup();
    }

    hci_power_control(HCI_POWER_ON);

    btstack_run_loop_execute();
    write_result();
    return 0;
}
