/*
 * Zephyr BR/EDR interoperability peer.
 *
 * This application is test infrastructure. It runs Zephyr's classic host on
 * native_sim/native/64 and talks to the harness over the rootless
 * BT_USERCHAN Unix-socket transport. The role, scenario, peer address, and
 * packet target come from environment variables so one image can serve every
 * scenario:
 *
 *   BT_ZEPHYR_ROLE          sink | source | rfcomm-server | rfcomm-client |
 *                           hfp-ag | hfp-hf | a2dp-hf | a2dp-ag |
 *                           avrcp-target | avrcp-controller | map-mse | map-mce
 *   BT_ZEPHYR_SCENARIO      stream | lifecycle | source-lifecycle |
 *                           source-reconfigure | source-abort | acceptor |
 *                           signaling | rfcomm-exchange |
 *                           hfp-session | avrcp-cover-art | map-session
 *   BT_ZEPHYR_RUST_ADDRESS  Rust-side controller address
 *   BT_ZEPHYR_PEER_ADDRESS  expected local controller address
 *   BT_ZEPHYR_PACKETS       target RTP packet count
 *   BT_ZEPHYR_DURATION      scenario deadline in seconds
 *   BT_ZEPHYR_ENCRYPT       1 to auto-confirm SSP
 *
 * Output is line-oriented and parsed by zephyr_peer.py:
 *
 *   READY address=F5:F4:F3:F2:F1:F0 role=sink scenario=stream
 *   EVENT configured
 *   RESULT rtp_packets=60
 *   ERROR <message>
 *
 * The application never exits on its own; it prints `RESULT done=true` and the
 * supervisor terminates it.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/slist.h>
#include <zephyr/sys/util.h>

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/bluetooth/classic/a2dp.h>
#include <zephyr/bluetooth/classic/a2dp_codec_sbc.h>
#include <zephyr/bluetooth/classic/avrcp.h>
#include <zephyr/bluetooth/classic/avrcp_cover_art.h>
#include <zephyr/bluetooth/classic/bip.h>
#include <zephyr/bluetooth/classic/classic.h>
#include <zephyr/bluetooth/classic/hfp_ag.h>
#include <zephyr/bluetooth/classic/hfp_hf.h>
#include <zephyr/bluetooth/classic/map.h>
#include <zephyr/bluetooth/classic/obex.h>
#include <zephyr/bluetooth/classic/rfcomm.h>
#include <zephyr/bluetooth/classic/sdp.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/sbc.h>

#define A2DP_VERSION 0x0104
#define SEND_INTERVAL_MS 20
#define MAX_FRAMES_PER_PACKET 4
#define REPORT_INTERVAL_MS 100
#define DRAIN_GRACE_MS 500
#define RECONFIGURE_PAUSE_MS 300
#define DELAY_REPORT_100US 1500
#define EVENT_TEXT_LEN 512

/* RFCOMM parameters. The Rust test uses the same fixed server channel, frame
 * size, credit grant, and BT_ZEPHYR_PACKETS * 64 payload length.
 */
#define RFCOMM_SERVER_CHANNEL 3
#define RFCOMM_MAX_FRAME_SIZE 127
#define RFCOMM_CHUNK_BYTES 64
#define RFCOMM_MAX_PAYLOAD 1024

/* HFP parameters. The Rust Audio Gateway listens on this fixed channel. */
#define HFP_SERVER_CHANNEL 3
#define HFP_REMOTE_NUMBER "1234567"

/* AVRCP 1.6 cover art. The Rust target uses the standard OBEX PSM and serves
 * the same seven-character handle and 400-octet image as the other peers. */
#define AVRCP_COVER_ART_PSM 0x1001
#define AVRCP_COVER_ART_HANDLE "1234567"
#define AVRCP_COVER_ART_IMAGE_SIZE 400
#define AVRCP_COVER_ART_MAX_CHUNK 1024

/* ------------------------------------------------------------------------- */
/* Runtime configuration                                                     */
/* ------------------------------------------------------------------------- */
static const char *role = "sink";
static const char *scenario = "stream";
static bool role_is_source;
static bool role_is_rfcomm_server;
static bool role_is_rfcomm_client;
static bool role_is_rfcomm;
static bool role_is_hfp_ag;
static bool role_is_hfp_hf;
static bool role_is_hfp;
static bool role_is_a2dp_hf;
static bool role_is_a2dp_ag;
static bool role_is_a2dp_source_ag;
static bool role_is_avrcp_target;
static bool role_is_avrcp_controller;
static bool role_is_avrcp;
static bool role_is_map_mse;
static bool role_is_map_mce;
static bool role_is_map;

/* MAP session milestones. The MCE client drives a deterministic session and
 * the MSE server records the requests our Rust client sends.
 */
static bool map_connected;
static bool map_folder;
static bool map_listing;
static bool map_message;
static bool map_notification;
static bool map_status;
static bool map_upload;
static bool map_update;
static bool map_disconnect;
static bool map_done;
static uint8_t map_mce_step;
static bool avrcp_connected;
static bool avrcp_cover_art_connected;
/* The peer tears the session down before the periodic report runs, so keep
 * sticky copies of the connection milestones for `avrcp_valid`.
 */
static bool avrcp_connected_once;
static bool avrcp_cover_art_connected_once;
static bool avrcp_properties;
static bool avrcp_image;
static bool avrcp_thumbnail;
static bool avrcp_closed;
static uint32_t avrcp_properties_len;
static uint32_t avrcp_image_len;
static uint32_t avrcp_thumbnail_len;

/* HFP state. Declared before the reporting helpers for the same reason. */
static bool hfp_slc;
static bool hfp_ring;
static bool hfp_answer;
static bool hfp_volume;
static bool hfp_audio;
static bool hfp_codec_msbc;
static bool hfp_closed;
static struct bt_hfp_hf *hfp_hf;
static struct bt_hfp_ag *hfp_ag;
static bool hfp_hf_connecting;
static bool accepting;               /* Passive source: our sink drives AVDTP. */
static bool multi_endpoint_scenario;
static bool lifecycle_scenario;
static bool reconfigure_scenario;
static bool abort_scenario;
/* Full-reverse profile switch: this peer is the A2DP source and the HFP Audio
 * Gateway. `profile_phase` is 0 while sending, 1 while suspended, 2 once the
 * SLC closes and the stream resumes, and 3 after the release. */
static bool profile_switch_source;
static uint8_t profile_phase;
static bool encrypt;
static bt_addr_t rust_addr;
static bool rust_addr_valid;
static uint32_t target_packets = 60;
static uint32_t target_duration_ms = 30000;

/* ------------------------------------------------------------------------- */
/* Protocol state                                                            */
/* ------------------------------------------------------------------------- */
static struct bt_a2dp *default_a2dp;
static struct bt_a2dp_stream sbc_stream;
static struct bt_a2dp_codec_ie local_cfg_ie;
static struct bt_a2dp_codec_cfg local_cfg;
static struct bt_a2dp_codec_ie reconfig_cfg_ie;
static struct bt_a2dp_codec_cfg reconfig_cfg;
static struct bt_a2dp_codec_ie remote_ep_cap;
static struct bt_a2dp_ep remote_ep;
static struct bt_avdtp_sep_info found_seps[5];
static struct bt_a2dp_discover_param ep_discover_param;
static bool peer_sbc_found;
static bool configured;
static bool streaming;
static bool saw_streaming;
static bool released;
static bool encrypted;
static bool reported;
static bool saw_error;

static uint32_t rtp_packets;
static uint32_t sbc_frames_received;
static uint32_t decoded_samples;
static uint32_t sequence_gaps;
static uint32_t timestamp_gaps;
static uint32_t malformed;
static uint32_t packets_sent;
static uint32_t sbc_frames_sent;
static uint16_t send_sequence;
static uint32_t send_timestamp;
static uint16_t last_sequence;
static uint32_t last_timestamp;
static bool have_last_sequence;
static uint32_t peer_delay_100us;
static bool delay_received;
static bool delay_sent;
static bool reconfig_done;
static uint32_t negotiated_sampling_frequency;
static bool have_first_rtp;
static bool have_first_frames;
static uint8_t first_payload_type;
static uint16_t first_rtp_sequence;
static uint32_t first_rtp_timestamp;
static uint32_t first_rtp_ssrc;
static uint8_t first_frames;
static uint8_t max_frames_per_packet;
static uint32_t max_rtp_size;
static uint64_t started_at_ms;

/* RFCOMM state. The same DLC object serves both the server and client roles. */
static bool rfcomm_open;
static bool rfcomm_echo_done;
static bool rfcomm_closed;
static bool rfcomm_started;
static bool rfcomm_valid = true;
static uint16_t rfcomm_expected_length;
static uint8_t rfcomm_rx[RFCOMM_MAX_PAYLOAD];
static uint16_t rfcomm_rx_len;
static uint8_t rfcomm_tx[RFCOMM_MAX_PAYLOAD];
static uint16_t rfcomm_tx_len;
static uint16_t rfcomm_tx_offset;
static uint32_t rfcomm_bytes_received;
static uint32_t rfcomm_bytes_sent;
static struct bt_conn *rfcomm_conn;

static uint8_t sink_channels = 2;
static uint8_t sink_blocks = 16;
static uint8_t sink_subbands = 8;

static char events[EVENT_TEXT_LEN];

static struct sbc_encoder encoder;
static int16_t pcm_buffer[MAX_FRAMES_PER_PACKET * 16 * 8 * 2];
static int32_t pcm_phase;
static bool encoder_ready;

/* ------------------------------------------------------------------------- */
/* Endpoint definitions                                                      */
/* ------------------------------------------------------------------------- */
BT_A2DP_SBC_SINK_EP_DEFAULT(sbc_sink_ep);
/* The default source endpoint disables delay reporting. Enable it here so the
 * source scenarios also exercise our sink's delay-report path.
 */
BT_A2DP_SBC_SOURCE_EP(sbc_source_ep,
		      A2DP_SBC_SAMP_FREQ_44100 | A2DP_SBC_SAMP_FREQ_48000,
		      A2DP_SBC_CH_MODE_MONO | A2DP_SBC_CH_MODE_STEREO |
			      A2DP_SBC_CH_MODE_JOINT,
		      A2DP_SBC_BLK_LEN_16, A2DP_SBC_SUBBAND_8,
		      A2DP_SBC_ALLOC_MTHD_LOUDNESS, 18U, 35U, true);

/* An endpoint of a codec this stack does not implement. The multi-endpoint
 * scenario registers it first so the Rust side must discover past it. */
static struct bt_a2dp_codec_ie incompatible_cap_ie = {
	.len = BT_A2DP_MPEG_2_4_IE_LENGTH,
	.codec_ie = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
};
static struct bt_a2dp_ep incompatible_sink_ep =
	BT_A2DP_SINK_EP_INIT(BT_A2DP_MPEG2, &incompatible_cap_ie, false);
static struct bt_a2dp_ep incompatible_source_ep =
	BT_A2DP_SOURCE_EP_INIT(BT_A2DP_MPEG2, &incompatible_cap_ie, false);

/* ------------------------------------------------------------------------- */
/* SDP records                                                               */
/* ------------------------------------------------------------------------- */
static struct bt_sdp_attribute a2dp_sink_attrs[] = {
	BT_SDP_NEW_SERVICE,
	BT_SDP_LIST(
		BT_SDP_ATTR_SVCLASS_ID_LIST,
		BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 3),
		BT_SDP_DATA_ELEM_LIST(
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
			BT_SDP_ARRAY_16(BT_SDP_AUDIO_SINK_SVCLASS)
		},
		)
	),
	BT_SDP_LIST(
		BT_SDP_ATTR_PROTO_DESC_LIST,
		BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 16),
		BT_SDP_DATA_ELEM_LIST(
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 6),
			BT_SDP_DATA_ELEM_LIST(
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
				BT_SDP_ARRAY_16(BT_SDP_PROTO_L2CAP)
			},
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
				BT_SDP_ARRAY_16(BT_UUID_AVDTP_VAL)
			},
			)
		},
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 6),
			BT_SDP_DATA_ELEM_LIST(
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
				BT_SDP_ARRAY_16(BT_UUID_AVDTP_VAL)
			},
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
				BT_SDP_ARRAY_16(AVDTP_VERSION)
			},
			)
		},
		)
	),
	BT_SDP_LIST(
		BT_SDP_ATTR_PROFILE_DESC_LIST,
		BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 8),
		BT_SDP_DATA_ELEM_LIST(
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 6),
			BT_SDP_DATA_ELEM_LIST(
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
				BT_SDP_ARRAY_16(BT_SDP_ADVANCED_AUDIO_SVCLASS)
			},
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
				BT_SDP_ARRAY_16(A2DP_VERSION)
			},
			)
		},
		)
	),
	BT_SDP_SERVICE_NAME("A2DPSink"),
	BT_SDP_SUPPORTED_FEATURES(0x0001U),
};

static struct bt_sdp_record a2dp_sink_rec = BT_SDP_RECORD(a2dp_sink_attrs);

static struct bt_sdp_attribute a2dp_source_attrs[] = {
	BT_SDP_NEW_SERVICE,
	BT_SDP_LIST(
		BT_SDP_ATTR_SVCLASS_ID_LIST,
		BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 3),
		BT_SDP_DATA_ELEM_LIST(
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
			BT_SDP_ARRAY_16(BT_SDP_AUDIO_SOURCE_SVCLASS)
		},
		)
	),
	BT_SDP_LIST(
		BT_SDP_ATTR_PROTO_DESC_LIST,
		BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 16),
		BT_SDP_DATA_ELEM_LIST(
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 6),
			BT_SDP_DATA_ELEM_LIST(
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
				BT_SDP_ARRAY_16(BT_SDP_PROTO_L2CAP)
			},
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
				BT_SDP_ARRAY_16(BT_UUID_AVDTP_VAL)
			},
			)
		},
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 6),
			BT_SDP_DATA_ELEM_LIST(
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
				BT_SDP_ARRAY_16(BT_UUID_AVDTP_VAL)
			},
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
				BT_SDP_ARRAY_16(AVDTP_VERSION)
			},
			)
		},
		)
	),
	BT_SDP_LIST(
		BT_SDP_ATTR_PROFILE_DESC_LIST,
		BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 8),
		BT_SDP_DATA_ELEM_LIST(
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 6),
			BT_SDP_DATA_ELEM_LIST(
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
				BT_SDP_ARRAY_16(BT_SDP_ADVANCED_AUDIO_SVCLASS)
			},
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
				BT_SDP_ARRAY_16(A2DP_VERSION)
			},
			)
		},
		)
	),
	BT_SDP_SERVICE_NAME("A2DPSource"),
	BT_SDP_SUPPORTED_FEATURES(0x0001U),
};

static struct bt_sdp_record a2dp_source_rec = BT_SDP_RECORD(a2dp_source_attrs);

/* ------------------------------------------------------------------------- */
/* Output helpers                                                            */
/* ------------------------------------------------------------------------- */
static void record_event(const char *name)
{
	size_t used = strlen(events);
	size_t length = strlen(name);

	if (used + length + 2 >= sizeof(events)) {
		return;
	}
	if (used != 0) {
		events[used++] = ',';
	}
	memcpy(&events[used], name, length + 1);
}

static void print_error(const char *message)
{
	saw_error = true;
	printk("ERROR %s\n", message);
}

static void report_results(void)
{
	bool valid;

	if (reported) {
		return;
	}
	reported = true;

	if (role_is_map) {
		bool map_valid_result = !saw_error && map_connected && map_folder &&
					map_listing && map_message && map_notification &&
					map_status && map_upload && map_update &&
					map_disconnect;

		printk("RESULT map_connected=%s\n", map_connected ? "true" : "false");
		printk("RESULT map_folder=%s\n", map_folder ? "true" : "false");
		printk("RESULT map_listing=%s\n", map_listing ? "true" : "false");
		printk("RESULT map_message=%s\n", map_message ? "true" : "false");
		printk("RESULT map_notification=%s\n",
		       map_notification ? "true" : "false");
		printk("RESULT map_status=%s\n", map_status ? "true" : "false");
		printk("RESULT map_upload=%s\n", map_upload ? "true" : "false");
		printk("RESULT map_update=%s\n", map_update ? "true" : "false");
		printk("RESULT map_disconnect=%s\n",
		       map_disconnect ? "true" : "false");
		printk("RESULT map_valid=%s\n", map_valid_result ? "true" : "false");
		printk("RESULT encrypted=%s\n", encrypted ? "true" : "false");
		printk("RESULT events=%s\n", events);
		printk("RESULT done=true\n");
		return;
	}

	if (role_is_a2dp_hf || role_is_a2dp_ag) {
		bool a2dp_valid = !saw_error && rtp_packets >= target_packets &&
				  malformed == 0;
		bool hfp_valid_result =
			!saw_error && hfp_slc && hfp_ring && hfp_answer && hfp_audio;

		printk("RESULT rtp_packets=%u\n", rtp_packets);
		printk("RESULT sbc_frames=%u\n", sbc_frames_received);
		printk("RESULT decoded_samples=%u\n", decoded_samples);
		printk("RESULT configured=%s\n", configured ? "true" : "false");
		printk("RESULT configured_codec=sbc\n");
		printk("RESULT streaming=%s\n", saw_streaming ? "true" : "false");
		printk("RESULT valid=%s\n", a2dp_valid ? "true" : "false");
		printk("RESULT hfp_slc=%s\n", hfp_slc ? "true" : "false");
		printk("RESULT hfp_ring=%s\n", hfp_ring ? "true" : "false");
		printk("RESULT hfp_answer=%s\n", hfp_answer ? "true" : "false");
		printk("RESULT hfp_volume=%s\n", hfp_volume ? "true" : "false");
		printk("RESULT hfp_audio=%s\n", hfp_audio ? "true" : "false");
		printk("RESULT hfp_audio_rx=0\n");
		printk("RESULT hfp_audio_tx=0\n");
		printk("RESULT hfp_audio_valid=%s\n", hfp_audio ? "true" : "false");
		printk("RESULT hfp_codec=%s\n", hfp_codec_msbc ? "msbc" : "cvsd");
		printk("RESULT hfp_valid=%s\n",
		       hfp_valid_result ? "true" : "false");
		printk("RESULT encrypted=%s\n", encrypted ? "true" : "false");
		printk("RESULT events=%s\n", events);
		printk("RESULT done=true\n");
		return;
	}

	if (role_is_a2dp_source_ag) {
		bool a2dp_valid = !saw_error && released &&
				  packets_sent >= target_packets + 2 &&
				  encoder_ready;
		bool hfp_valid_result =
			!saw_error && hfp_slc && hfp_ring && hfp_answer && hfp_audio;

		printk("RESULT packets_sent=%u\n", packets_sent);
		printk("RESULT sbc_frames=%u\n", sbc_frames_sent);
		printk("RESULT configured=%s\n", configured ? "true" : "false");
		printk("RESULT configured_codec=sbc\n");
		printk("RESULT streaming=%s\n", saw_streaming ? "true" : "false");
		printk("RESULT valid=%s\n", a2dp_valid ? "true" : "false");
		printk("RESULT hfp_slc=%s\n", hfp_slc ? "true" : "false");
		printk("RESULT hfp_ring=%s\n", hfp_ring ? "true" : "false");
		printk("RESULT hfp_answer=%s\n", hfp_answer ? "true" : "false");
		printk("RESULT hfp_volume=%s\n", hfp_volume ? "true" : "false");
		printk("RESULT hfp_audio=%s\n", hfp_audio ? "true" : "false");
		printk("RESULT hfp_audio_rx=0\n");
		printk("RESULT hfp_audio_tx=0\n");
		printk("RESULT hfp_audio_valid=%s\n", hfp_audio ? "true" : "false");
		printk("RESULT hfp_codec=%s\n", hfp_codec_msbc ? "msbc" : "cvsd");
		printk("RESULT hfp_valid=%s\n",
		       hfp_valid_result ? "true" : "false");
		printk("RESULT encrypted=%s\n", encrypted ? "true" : "false");
		printk("RESULT events=%s\n", events);
		printk("RESULT done=true\n");
		return;
	}

	if (role_is_hfp) {
		bool hfp_valid_result =
			!saw_error && hfp_slc && hfp_ring && hfp_answer && hfp_audio;

		printk("RESULT hfp_slc=%s\n", hfp_slc ? "true" : "false");
		printk("RESULT hfp_ring=%s\n", hfp_ring ? "true" : "false");
		printk("RESULT hfp_answer=%s\n", hfp_answer ? "true" : "false");
		printk("RESULT hfp_volume=%s\n", hfp_volume ? "true" : "false");
		printk("RESULT hfp_audio=%s\n", hfp_audio ? "true" : "false");
		printk("RESULT hfp_audio_rx=0\n");
		printk("RESULT hfp_audio_tx=0\n");
		printk("RESULT hfp_audio_valid=%s\n", hfp_audio ? "true" : "false");
		printk("RESULT hfp_codec=%s\n", hfp_codec_msbc ? "msbc" : "cvsd");
		printk("RESULT hfp_valid=%s\n",
		       hfp_valid_result ? "true" : "false");
		printk("RESULT encrypted=%s\n", encrypted ? "true" : "false");
		printk("RESULT events=%s\n", events);
		printk("RESULT done=true\n");
		return;
	}

	if (role_is_avrcp) {
		bool avrcp_valid_result = !saw_error && avrcp_connected_once &&
					  avrcp_cover_art_connected_once &&
					  avrcp_properties && avrcp_image &&
					  avrcp_thumbnail;

		printk("RESULT avrcp_connected=%s\n",
		       avrcp_connected_once ? "true" : "false");
		printk("RESULT avrcp_bip_connected=%s\n",
		       avrcp_cover_art_connected_once ? "true" : "false");
		printk("RESULT avrcp_bip_properties=%s\n",
		       avrcp_properties ? "true" : "false");
		printk("RESULT avrcp_bip_image=%s\n", avrcp_image ? "true" : "false");
		printk("RESULT avrcp_bip_thumbnail=%s\n",
		       avrcp_thumbnail ? "true" : "false");
		printk("RESULT avrcp_bip_properties_bytes=%u\n", avrcp_properties_len);
		printk("RESULT avrcp_bip_image_bytes=%u\n", avrcp_image_len);
		printk("RESULT avrcp_bip_thumbnail_bytes=%u\n", avrcp_thumbnail_len);
		printk("RESULT avrcp_valid=%s\n",
		       avrcp_valid_result ? "true" : "false");
		printk("RESULT encrypted=%s\n", encrypted ? "true" : "false");
		printk("RESULT events=%s\n", events);
		printk("RESULT done=true\n");
		return;
	}

	if (role_is_rfcomm) {
		bool rfcomm_valid_result =
			!saw_error && rfcomm_open && rfcomm_echo_done && rfcomm_valid;

		printk("RESULT rfcomm_open=%s\n", rfcomm_open ? "true" : "false");
		printk("RESULT rfcomm_bytes_received=%u\n", rfcomm_bytes_received);
		printk("RESULT rfcomm_bytes_sent=%u\n", rfcomm_bytes_sent);
		printk("RESULT rfcomm_valid=%s\n",
		       rfcomm_valid_result ? "true" : "false");
		printk("RESULT encrypted=%s\n", encrypted ? "true" : "false");
		printk("RESULT events=%s\n", events);
		printk("RESULT done=true\n");
		return;
	}

	if (role_is_source) {
		valid = !saw_error && packets_sent > 0 && encoder_ready;
		printk("RESULT packets_sent=%u\n", packets_sent);
		printk("RESULT sbc_frames=%u\n", sbc_frames_sent);
	} else {
		valid = !saw_error && rtp_packets > 0 && malformed == 0;
		printk("RESULT rtp_packets=%u\n", rtp_packets);
		printk("RESULT sbc_frames=%u\n", sbc_frames_received);
		printk("RESULT decoded_samples=%u\n", decoded_samples);
		printk("RESULT sequence_gaps=%u\n", sequence_gaps);
		printk("RESULT timestamp_gaps=%u\n", timestamp_gaps);
		printk("RESULT malformed=%u\n", malformed);
	}

	printk("RESULT configured=%s\n", configured ? "true" : "false");
	printk("RESULT configured_codec=sbc\n");
	printk("RESULT streaming=%s\n", saw_streaming ? "true" : "false");
	printk("RESULT valid=%s\n", valid ? "true" : "false");
	printk("RESULT delay_received=%s\n", delay_received ? "true" : "false");
	printk("RESULT delay_sent=%s\n", delay_sent ? "true" : "false");
	printk("RESULT delay_100us=%u\n", peer_delay_100us);
	printk("RESULT reconfigured=%s\n", reconfig_done ? "true" : "false");
	printk("RESULT reconfigure_sampling_frequency=%u\n",
	       negotiated_sampling_frequency);
	printk("RESULT first_payload_type=%u\n", first_payload_type);
	printk("RESULT first_sequence=%u\n", first_rtp_sequence);
	printk("RESULT first_timestamp=%u\n", first_rtp_timestamp);
	printk("RESULT first_ssrc=%u\n", first_rtp_ssrc);
	printk("RESULT first_frames=%u\n", first_frames);
	printk("RESULT max_frames_per_packet=%u\n", max_frames_per_packet);
	printk("RESULT max_rtp_size=%u\n", max_rtp_size);
	printk("RESULT encrypted=%s\n", encrypted ? "true" : "false");
	printk("RESULT events=%s\n", events);
	printk("RESULT done=true\n");
}

/* ------------------------------------------------------------------------- */
/* Media generation and sending                                              */
/* ------------------------------------------------------------------------- */
static int16_t next_pcm_sample(void)
{
	/* A deterministic sawtooth is enough to prove non-silent audio. */
	pcm_phase += 440;
	if (pcm_phase >= 32768) {
		pcm_phase -= 65536;
	}
	return (int16_t)pcm_phase;
}

static bool setup_encoder(void)
{
	struct bt_a2dp_codec_sbc_params *params =
		(struct bt_a2dp_codec_sbc_params *)&sbc_stream.codec_config.codec_ie[0];
	struct sbc_encoder_init_param init = {
		.bit_rate = 229,
		.samp_freq = bt_a2dp_sbc_get_sampling_frequency(params),
		.blk_len = bt_a2dp_sbc_get_block_length(params),
		.subband = bt_a2dp_sbc_get_subband_num(params),
		.alloc_mthd = bt_a2dp_sbc_get_allocation_method(params),
		.ch_mode = bt_a2dp_sbc_get_channel_mode(params),
		.ch_num = bt_a2dp_sbc_get_channel_num(params),
		.min_bitpool = params->min_bitpool,
		.max_bitpool = params->max_bitpool,
	};

	if (sbc_setup_encoder(&encoder, &init) != 0) {
		print_error("cannot initialize the SBC encoder");
		return false;
	}
	encoder_ready = true;
	return true;
}

NET_BUF_POOL_DEFINE(a2dp_tx_pool, 10, BT_L2CAP_BUF_SIZE(700),
		    CONFIG_BT_CONN_TX_USER_DATA_SIZE, NULL);

static void media_work_handler(struct k_work *work);
static K_WORK_DELAYABLE_DEFINE(media_work, media_work_handler);

static void resume_work_handler(struct k_work *work);
static K_WORK_DELAYABLE_DEFINE(resume_work, resume_work_handler);

static void stop_media(void)
{
	k_work_cancel_delayable(&media_work);
	streaming = false;
}

static bool phase_suspended;
static bool phase_resumed;
static bool phase_reconfigured;
static bool phase_aborted;
static bool phase_released;
static bool pending_start_after_reconfigure;

static void maybe_advance_source_scenario(void);

static void start_media_work(void)
{
	if (role_is_source) {
		k_work_reschedule(&media_work, K_MSEC(SEND_INTERVAL_MS));
	}
}

static void begin_send_stream(void)
{
	streaming = true;
	saw_streaming = true;
	started_at_ms = k_uptime_get();
	record_event("streaming");
	start_media_work();
}

static void media_work_handler(struct k_work *work)
{
	struct net_buf *buf;
	uint8_t *sbc_hdr;
	uint32_t frame_size;
	uint32_t samples_per_frame;
	uint32_t frames;
	uint32_t index;
	uint32_t out_size;
	int err;

	ARG_UNUSED(work);

	if (!streaming || default_a2dp == NULL || !encoder_ready) {
		return;
	}

	buf = bt_a2dp_stream_create_pdu(&a2dp_tx_pool, K_NO_WAIT);
	if (buf == NULL) {
		k_work_reschedule(&media_work, K_MSEC(SEND_INTERVAL_MS));
		return;
	}

	frame_size = sbc_frame_encoded_bytes(&encoder);
	samples_per_frame = sbc_frame_samples(&encoder);
	frames = net_buf_tailroom(buf) / frame_size;
	if (frames > MAX_FRAMES_PER_PACKET) {
		frames = MAX_FRAMES_PER_PACKET;
	}
	if (frames == 0) {
		net_buf_unref(buf);
		k_work_reschedule(&media_work, K_MSEC(SEND_INTERVAL_MS));
		return;
	}

	for (index = 0; index < frames * samples_per_frame; index++) {
		pcm_buffer[index] = next_pcm_sample();
	}

	sbc_hdr = net_buf_add(buf, 1);
	for (index = 0; index < frames; index++) {
		out_size = sbc_encode(
			&encoder,
			&pcm_buffer[index * samples_per_frame * sink_channels],
			net_buf_tail(buf));
		if (out_size != frame_size) {
			print_error("SBC encode produced an unexpected frame size");
			net_buf_unref(buf);
			stop_media();
			return;
		}
		net_buf_add(buf, frame_size);
	}
	*sbc_hdr = BT_A2DP_SBC_MEDIA_HDR_ENCODE(frames, 0, 0, 0);

	err = bt_a2dp_stream_send(&sbc_stream, buf, send_sequence, send_timestamp);
	if (err != 0) {
		net_buf_unref(buf);
		print_error("cannot send A2DP media");
		stop_media();
		return;
	}

	send_sequence++;
	send_timestamp += frames * samples_per_frame;
	packets_sent++;
	sbc_frames_sent += frames;

	maybe_advance_source_scenario();

	if (abort_scenario && !phase_aborted) {
		uint32_t third = target_packets / 3;

		if (third == 0) {
			third = 1;
		}
		if (packets_sent >= third) {
			phase_aborted = true;
			stop_media();
			if (bt_a2dp_stream_abort(&sbc_stream) != 0) {
				print_error("cannot abort the stream");
			}
		}
	} else if (profile_switch_source) {
		if (profile_phase == 0 && packets_sent >= target_packets) {
			profile_phase = 1;
			stop_media();
			if (bt_a2dp_stream_suspend(&sbc_stream) != 0) {
				print_error("cannot suspend the stream");
			}
		} else if (profile_phase == 2 &&
			   packets_sent >= target_packets + 2) {
			profile_phase = 3;
			stop_media();
			if (bt_a2dp_stream_release(&sbc_stream) != 0) {
				print_error("cannot release the stream");
			}
		}
	} else if (packets_sent >= target_packets) {
		if ((lifecycle_scenario || reconfigure_scenario) && !phase_released) {
			phase_released = true;
			stop_media();
			if (bt_a2dp_stream_release(&sbc_stream) != 0) {
				print_error("cannot release the stream");
			}
		} else if (!abort_scenario && !lifecycle_scenario &&
			   !reconfigure_scenario) {
			stop_media();
		}
	}

	if (streaming) {
		k_work_reschedule(&media_work, K_MSEC(SEND_INTERVAL_MS));
	}
}

static void resume_work_handler(struct k_work *work)
{
	int err;

	ARG_UNUSED(work);

	if (!role_is_source || accepting || !configured) {
		return;
	}

	if (reconfigure_scenario && phase_suspended && !phase_reconfigured) {
		phase_reconfigured = true;
		pending_start_after_reconfigure = true;
		err = bt_a2dp_stream_reconfig(&sbc_stream, &reconfig_cfg);
		if (err != 0) {
			pending_start_after_reconfigure = false;
			print_error("cannot reconfigure the stream");
		}
		return;
	}

	if ((lifecycle_scenario || reconfigure_scenario) && phase_suspended &&
	    !phase_resumed) {
		err = bt_a2dp_stream_start(&sbc_stream);
		if (err != 0) {
			print_error("cannot resume the stream");
			return;
		}
		phase_resumed = true;
	}
}

/* Resumes A2DP after the Hands-Free unit closes the HFP SLC. Running in a work
 * item keeps the RFCOMM teardown path free of AVDTP signaling. */
static void profile_resume_work_handler(struct k_work *work)
{
	ARG_UNUSED(work);

	if (!profile_switch_source || profile_phase != 2) {
		return;
	}

	if (bt_a2dp_stream_start(&sbc_stream) != 0) {
		print_error("cannot resume the stream after HFP");
	}
}

static K_WORK_DEFINE(profile_resume_work, profile_resume_work_handler);

static void maybe_advance_source_scenario(void)
{
	uint32_t third = target_packets / 3;

	if (!role_is_source || accepting || third == 0) {
		return;
	}

	if ((lifecycle_scenario || reconfigure_scenario) && !phase_suspended &&
	    packets_sent >= third) {
		if (bt_a2dp_stream_suspend(&sbc_stream) == 0) {
			phase_suspended = true;
			stop_media();
			k_work_reschedule(&resume_work, K_MSEC(RECONFIGURE_PAUSE_MS));
		}
	}
}

/* ------------------------------------------------------------------------- */
/* Sink delay reports                                                        */
/* ------------------------------------------------------------------------- */
static void delay_work_handler(struct k_work *work)
{
	int err;

	ARG_UNUSED(work);

	if (!streaming || role_is_source) {
		return;
	}

	err = bt_a2dp_stream_delay_report(&sbc_stream, DELAY_REPORT_100US);
	if (err == 0) {
		delay_sent = true;
	}
}

static K_WORK_DELAYABLE_DEFINE(delay_work, delay_work_handler);

/* ------------------------------------------------------------------------- */
/* RFCOMM                                                                    */
/* ------------------------------------------------------------------------- */
NET_BUF_POOL_FIXED_DEFINE(rfcomm_tx_pool, 8,
			  BT_RFCOMM_BUF_SIZE(RFCOMM_MAX_FRAME_SIZE),
			  CONFIG_BT_CONN_TX_USER_DATA_SIZE, NULL);

static int rfcomm_recv(struct bt_rfcomm_dlc *dlc, struct net_buf *buf);
static void rfcomm_connected(struct bt_rfcomm_dlc *dlc);
static void rfcomm_disconnected(struct bt_rfcomm_dlc *dlc);

static struct bt_rfcomm_dlc_ops rfcomm_ops = {
	.recv = rfcomm_recv,
	.connected = rfcomm_connected,
	.disconnected = rfcomm_disconnected,
};

static struct bt_rfcomm_dlc rfcomm_dlc = {
	.ops = &rfcomm_ops,
	.mtu = RFCOMM_MAX_FRAME_SIZE,
};

static void rfcomm_send_next(void)
{
	while (rfcomm_tx_offset < rfcomm_tx_len) {
		size_t chunk = MIN(RFCOMM_MAX_FRAME_SIZE,
				   (size_t)(rfcomm_tx_len - rfcomm_tx_offset));
		struct net_buf *buf = bt_rfcomm_create_pdu(&rfcomm_tx_pool);
		int err;

		if (buf == NULL) {
			print_error("no RFCOMM TX buffer available");
			return;
		}
		net_buf_add_mem(buf, &rfcomm_tx[rfcomm_tx_offset], chunk);
		err = bt_rfcomm_dlc_send(&rfcomm_dlc, buf);
		if (err < 0) {
			net_buf_unref(buf);
			print_error("cannot send RFCOMM data");
			return;
		}
		rfcomm_tx_offset += chunk;
		rfcomm_bytes_sent = rfcomm_tx_offset;
	}

	if (!rfcomm_echo_done) {
		rfcomm_echo_done = true;
		record_event("rfcomm-echo");
	}
}

static int rfcomm_recv(struct bt_rfcomm_dlc *dlc, struct net_buf *buf)
{
	uint16_t index;

	ARG_UNUSED(dlc);

	if ((size_t)rfcomm_rx_len + buf->len > sizeof(rfcomm_rx)) {
		print_error("RFCOMM payload exceeded the peer buffer");
		return 0;
	}

	memcpy(&rfcomm_rx[rfcomm_rx_len], buf->data, buf->len);
	rfcomm_rx_len += buf->len;
	rfcomm_bytes_received = rfcomm_rx_len;

	if (rfcomm_rx_len < rfcomm_expected_length || rfcomm_echo_done) {
		return 0;
	}

	for (index = 0; index < rfcomm_expected_length; index++) {
		if (rfcomm_rx[index] != (uint8_t)index) {
			rfcomm_valid = false;
			print_error("the Rust RFCOMM payload did not match");
			return 0;
		}
	}

	memcpy(rfcomm_tx, rfcomm_rx, rfcomm_expected_length);
	rfcomm_tx_len = rfcomm_expected_length;
	rfcomm_tx_offset = 0;
	rfcomm_send_next();

	return 0;
}

static void rfcomm_connected(struct bt_rfcomm_dlc *dlc)
{
	ARG_UNUSED(dlc);

	rfcomm_open = true;
	record_event("rfcomm-open");
}

static void rfcomm_disconnected(struct bt_rfcomm_dlc *dlc)
{
	ARG_UNUSED(dlc);

	rfcomm_closed = true;
	record_event("rfcomm-close");
	if (rfcomm_conn != NULL) {
		bt_conn_unref(rfcomm_conn);
		rfcomm_conn = NULL;
	}
}

static int rfcomm_accept(struct bt_conn *conn, struct bt_rfcomm_server *server,
			 struct bt_rfcomm_dlc **dlc)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(server);

	*dlc = &rfcomm_dlc;
	return 0;
}

static struct bt_rfcomm_server rfcomm_server = {
	.channel = RFCOMM_SERVER_CHANNEL,
	.accept = rfcomm_accept,
};

/* ------------------------------------------------------------------------- */
/* HFP peer                                                                  */
/* ------------------------------------------------------------------------- */

static void hfp_hf_connected(struct bt_conn *conn, struct bt_hfp_hf *hf)
{
	ARG_UNUSED(conn);

	hfp_hf = hf;
	hfp_slc = true;
	record_event("slc");
	/* Exercise the Rust Audio Gateway's AT+VGS/AT+VGM parsing. */
	(void)bt_hfp_hf_vgs(hf, 5);
	(void)bt_hfp_hf_vgm(hf, 12);
}

static void hfp_hf_disconnected(struct bt_hfp_hf *hf)
{
	ARG_UNUSED(hf);

	hfp_hf = NULL;
	hfp_closed = true;
	record_event("close");
}

static void hfp_hf_sco_connected(struct bt_hfp_hf *hf, struct bt_conn *sco_conn)
{
	ARG_UNUSED(hf);
	ARG_UNUSED(sco_conn);

	hfp_audio = true;
	record_event("audio");
}

static void hfp_hf_codec_negotiate(struct bt_hfp_hf *hf, uint8_t id)
{
	hfp_codec_msbc = id == BT_HFP_HF_CODEC_MSBC;
	record_event("codec");
	if (bt_hfp_hf_select_codec(hf, id) != 0) {
		print_error("cannot select the HFP codec");
	}
}

static void hfp_hf_sco_disconnected(struct bt_conn *sco_conn, uint8_t reason)
{
	ARG_UNUSED(sco_conn);
	ARG_UNUSED(reason);

	record_event("audio-close");
}

static void hfp_hf_ring(struct bt_hfp_hf_call *call)
{
	hfp_ring = true;
	hfp_answer = true;
	record_event("ring");
	record_event("answer");
	if (bt_hfp_hf_accept(call) != 0) {
		print_error("cannot answer the HFP call");
	}
}

static void hfp_hf_accept(struct bt_hfp_hf_call *call)
{
	ARG_UNUSED(call);

	hfp_answer = true;
	record_event("answer");
}

static void hfp_hf_vgs(struct bt_hfp_hf *hf, uint8_t gain)
{
	ARG_UNUSED(hf);
	ARG_UNUSED(gain);

	hfp_volume = true;
	record_event("volume");
}

static void hfp_hf_vgm(struct bt_hfp_hf *hf, uint8_t gain)
{
	ARG_UNUSED(hf);
	ARG_UNUSED(gain);

	hfp_volume = true;
	record_event("volume");
}

static struct bt_hfp_hf_cb hfp_hf_callbacks = {
	.connected = hfp_hf_connected,
	.disconnected = hfp_hf_disconnected,
	.sco_connected = hfp_hf_sco_connected,
	.sco_disconnected = hfp_hf_sco_disconnected,
	.ring_indication = hfp_hf_ring,
	.codec_negotiate = hfp_hf_codec_negotiate,
	.accept = hfp_hf_accept,
	.vgs = hfp_hf_vgs,
	.vgm = hfp_hf_vgm,
};

static void hfp_ag_incoming_work_handler(struct k_work *work)
{
	ARG_UNUSED(work);

	if (hfp_ag == NULL) {
		return;
	}
	if (bt_hfp_ag_remote_incoming(hfp_ag, HFP_REMOTE_NUMBER) != 0) {
		print_error("cannot announce an incoming HFP call");
	}
}

static K_WORK_DEFINE(hfp_incoming_work, hfp_ag_incoming_work_handler);

static void hfp_ag_connected(struct bt_conn *conn, struct bt_hfp_ag *ag)
{
	ARG_UNUSED(conn);

	hfp_ag = ag;
	hfp_slc = true;
	record_event("slc");
	/* Zephyr resets its call-setup indicator while it notifies the SLC's
	 * ongoing calls, so start the simulated call after this callback returns.
	 */
	k_work_submit(&hfp_incoming_work);
}

static void hfp_ag_disconnected(struct bt_hfp_ag *ag)
{
	ARG_UNUSED(ag);

	hfp_ag = NULL;
	hfp_closed = true;
	record_event("close");

	if (profile_switch_source && profile_phase == 1) {
		/* Our Hands-Free unit closed the SLC, so resume the suspended A2DP
		 * stream. A work item keeps the AVDTP request off the RX path. */
		profile_phase = 2;
		k_work_submit(&profile_resume_work);
	}
}

static void hfp_ag_sco_connected(struct bt_hfp_ag *ag, struct bt_conn *sco_conn)
{
	ARG_UNUSED(ag);
	ARG_UNUSED(sco_conn);

	hfp_audio = true;
	record_event("audio");
}

static void hfp_ag_codec(struct bt_hfp_ag *ag, uint32_t ids)
{
	ARG_UNUSED(ag);

	hfp_codec_msbc = (ids & BIT(BT_HFP_AG_CODEC_MSBC)) != 0;
	record_event("codec");
}

static void hfp_ag_codec_negotiate(struct bt_hfp_ag *ag, int err)
{
	ARG_UNUSED(ag);

	if (err != 0) {
		hfp_codec_msbc = false;
	}
}

static void hfp_ag_sco_disconnected(struct bt_conn *sco_conn, uint8_t reason)
{
	ARG_UNUSED(sco_conn);
	ARG_UNUSED(reason);

	record_event("audio-close");
}

static void hfp_ag_incoming(struct bt_hfp_ag *ag, struct bt_hfp_ag_call *call,
			    const char *number)
{
	ARG_UNUSED(ag);
	ARG_UNUSED(call);
	ARG_UNUSED(number);

	hfp_ring = true;
	record_event("ring");
}

static void hfp_ag_accept(struct bt_hfp_ag_call *call)
{
	ARG_UNUSED(call);

	hfp_answer = true;
	record_event("answer");
}

static void hfp_ag_vgs(struct bt_hfp_ag *ag, uint8_t gain)
{
	ARG_UNUSED(ag);
	ARG_UNUSED(gain);

	hfp_volume = true;
	record_event("volume");
}

static void hfp_ag_vgm(struct bt_hfp_ag *ag, uint8_t gain)
{
	ARG_UNUSED(ag);
	ARG_UNUSED(gain);

	hfp_volume = true;
	record_event("volume");
}

static struct bt_hfp_ag_cb hfp_ag_callbacks = {
	.connected = hfp_ag_connected,
	.disconnected = hfp_ag_disconnected,
	.sco_connected = hfp_ag_sco_connected,
	.sco_disconnected = hfp_ag_sco_disconnected,
	.incoming = hfp_ag_incoming,
	.codec = hfp_ag_codec,
	.codec_negotiate = hfp_ag_codec_negotiate,
	.accept = hfp_ag_accept,
	.vgs = hfp_ag_vgs,
	.vgm = hfp_ag_vgm,
};

/* ------------------------------------------------------------------------- */
/* AVRCP 1.6 cover art                                                       */
/* ------------------------------------------------------------------------- */
static bool avrcp_started;
static bool avrcp_conn_id_valid;
static uint32_t avrcp_conn_id;
static uint8_t avrcp_ct_step;
static uint32_t avrcp_ct_bytes;
static struct bt_conn *avrcp_conn;
static struct bt_avrcp_ct *avrcp_ct;
static struct bt_avrcp_tg *avrcp_tg;
static struct bt_avrcp_cover_art_ct *avrcp_cover_art_ct;
static struct bt_avrcp_cover_art_tg *avrcp_cover_art_tg;
/* Zephyr clears the BIP client's pending response callback only after its
 * response handler returns, so the next request must be queued instead of
 * sent from inside the callback.
 */
static struct k_work avrcp_ct_request_work;
static bool avrcp_ct_avrcp_disconnecting;

static const uint8_t avrcp_cover_art_properties[] =
	"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
	"<image-properties version=\"1.0\">\n"
	"<handle>1234567</handle>\n"
	"<name>cover.jpg</name>\n"
	"<format>JPEG</format>\n"
	"<size>400</size>\n"
	"<width>300</width>\n"
	"<height>300</height>\n"
	"<bits-per-pixel>24</bits-per-pixel>\n"
	"<encoding>JPEG</encoding>\n"
	"</image-properties>";
static const uint8_t avrcp_cover_art_thumbnail[] = {
	0xff, 0xd8, 'l', 'i', 'n', 'k', 'e', 'd', '-', 't', 'h', 'u',
	'm', 'b', 'n', 'a', 'i', 'l', 0xff, 0xd9,
};
static uint8_t avrcp_cover_art_image[AVRCP_COVER_ART_IMAGE_SIZE];

/* OBEX helpers for the BIP headers that Zephyr has no dedicated setters for. */
static int avrcp_add_type(struct net_buf *buf, const char *type)
{
	return bt_obex_add_header_type(buf, (uint16_t)(strlen(type) + 1),
				       (const uint8_t *)type);
}

static int avrcp_add_img_handle(struct net_buf *buf, const char *handle)
{
	size_t len = strlen(handle);
	uint16_t total = (uint16_t)(3 + 2 * len + 2);

	if (net_buf_tailroom(buf) < total) {
		return -ENOMEM;
	}
	net_buf_add_u8(buf, BT_BIP_HEADER_ID_IMG_HANDLE);
	net_buf_add_be16(buf, total);
	for (size_t index = 0; index < len; index++) {
		net_buf_add_be16(buf, (uint16_t)handle[index]);
	}
	net_buf_add_be16(buf, 0);
	return 0;
}

static int avrcp_add_img_descriptor(struct net_buf *buf, const char *descriptor)
{
	size_t len = strlen(descriptor);

	if (net_buf_tailroom(buf) < 3 + len) {
		return -ENOMEM;
	}
	net_buf_add_u8(buf, BT_BIP_HEADER_ID_IMG_DESC);
	net_buf_add_be16(buf, (uint16_t)(3 + len));
	net_buf_add_mem(buf, descriptor, len);
	return 0;
}

static void avrcp_ct_close_avrcp(void);
static void avrcp_ct_request_next(void);

static void avrcp_ct_request_work_handler(struct k_work *work)
{
	ARG_UNUSED(work);
	avrcp_ct_request_next();
}

static void avrcp_ct_request_next(void)
{
	struct net_buf *buf;
	int err = 0;

	if (avrcp_cover_art_ct == NULL) {
		return;
	}

	if (avrcp_ct_step > 2) {
		(void)bt_avrcp_cover_art_ct_disconnect(avrcp_cover_art_ct);
		/* Our target closes the OBEX channel as soon as it answers the OBEX
		 * disconnect, which can overtake the response at the L2CAP layer.
		 * Close AVRCP here instead of waiting for the OBEX response
		 * callback.
		 */
		avrcp_ct_close_avrcp();
		return;
	}

	buf = bt_avrcp_cover_art_ct_create_pdu(avrcp_cover_art_ct, NULL);
	if (buf == NULL) {
		print_error("cannot allocate a cover-art request");
		return;
	}

	if (avrcp_conn_id_valid) {
		err = bt_obex_add_header_conn_id(buf, avrcp_conn_id);
	}
	avrcp_ct_bytes = 0;

	switch (avrcp_ct_step) {
	case 0:
		if (err == 0) {
			err = avrcp_add_type(buf, BT_BIP_HDR_TYPE_GET_IMAGE_PROPERTIES);
		}
		if (err == 0) {
			err = avrcp_add_img_handle(buf, AVRCP_COVER_ART_HANDLE);
		}
		if (err == 0) {
			err = bt_avrcp_cover_art_ct_get_image_properties(
				avrcp_cover_art_ct, true, buf);
		}
		break;
	case 1:
		if (err == 0) {
			err = avrcp_add_type(buf, BT_BIP_HDR_TYPE_GET_IMAGE);
		}
		if (err == 0) {
			err = avrcp_add_img_descriptor(buf, "image/jpeg");
		}
		if (err == 0) {
			err = avrcp_add_img_handle(buf, AVRCP_COVER_ART_HANDLE);
		}
		if (err == 0) {
			err = bt_avrcp_cover_art_ct_get_image(avrcp_cover_art_ct, true, buf);
		}
		break;
	case 2:
		if (err == 0) {
			err = avrcp_add_type(buf, BT_BIP_HDR_TYPE_GET_LINKED_THUMBNAIL);
		}
		if (err == 0) {
			err = avrcp_add_img_handle(buf, AVRCP_COVER_ART_HANDLE);
		}
		if (err == 0) {
			err = bt_avrcp_cover_art_ct_get_linked_thumbnail(
				avrcp_cover_art_ct, true, buf);
		}
		break;
	default:
		break;
	}

	if (err != 0) {
		net_buf_unref(buf);
		print_error("cannot send a cover-art request");
	}
}

static void avrcp_ct_get_image_properties(struct bt_avrcp_cover_art_ct *ct,
					  uint8_t rsp_code, struct net_buf *buf)
{
	if (rsp_code == BT_OBEX_RSP_CODE_CONTINUE) {
		avrcp_ct_bytes += buf->len;
		return;
	}
	if (rsp_code != BT_OBEX_RSP_CODE_SUCCESS) {
		print_error("the peer rejected the image-properties request");
		return;
	}
	avrcp_properties_len = avrcp_ct_bytes + buf->len;
	avrcp_properties = true;
	record_event("bip-properties");
	avrcp_ct_step = 1;
	k_work_submit(&avrcp_ct_request_work);
}

static void avrcp_ct_get_image(struct bt_avrcp_cover_art_ct *ct, uint8_t rsp_code,
			       struct net_buf *buf)
{
	if (rsp_code == BT_OBEX_RSP_CODE_CONTINUE) {
		avrcp_ct_bytes += buf->len;
		return;
	}
	if (rsp_code != BT_OBEX_RSP_CODE_SUCCESS) {
		print_error("the peer rejected the image request");
		return;
	}
	avrcp_image_len = avrcp_ct_bytes + buf->len;
	avrcp_image = true;
	record_event("bip-image");
	avrcp_ct_step = 2;
	k_work_submit(&avrcp_ct_request_work);
}

static void avrcp_ct_get_linked_thumbnail(struct bt_avrcp_cover_art_ct *ct,
					  uint8_t rsp_code, struct net_buf *buf)
{
	if (rsp_code == BT_OBEX_RSP_CODE_CONTINUE) {
		avrcp_ct_bytes += buf->len;
		return;
	}
	if (rsp_code != BT_OBEX_RSP_CODE_SUCCESS) {
		print_error("the peer rejected the linked-thumbnail request");
		return;
	}
	avrcp_thumbnail_len = avrcp_ct_bytes + buf->len;
	avrcp_thumbnail = true;
	record_event("bip-thumbnail");
	avrcp_ct_step = 3;
	k_work_submit(&avrcp_ct_request_work);
}

static void avrcp_ct_connect(struct bt_avrcp_cover_art_ct *ct, uint8_t rsp_code,
			     uint8_t version, uint16_t mopl, struct net_buf *buf)
{
	ARG_UNUSED(version);
	ARG_UNUSED(mopl);

	if (rsp_code != BT_OBEX_RSP_CODE_SUCCESS) {
		print_error("the peer rejected the cover-art OBEX connection");
		return;
	}
	avrcp_conn_id_valid = bt_obex_get_header_conn_id(buf, &avrcp_conn_id) == 0;
	avrcp_ct_step = 0;
	avrcp_ct_request_next();
}

static void avrcp_ct_close_avrcp(void)
{
	if (avrcp_ct_avrcp_disconnecting) {
		return;
	}
	avrcp_ct_avrcp_disconnecting = true;
	if (avrcp_conn != NULL) {
		(void)bt_avrcp_disconnect(avrcp_conn);
	}
}

static void avrcp_ct_disconnect(struct bt_avrcp_cover_art_ct *ct, uint8_t rsp_code,
				struct net_buf *buf)
{
	ARG_UNUSED(ct);
	ARG_UNUSED(rsp_code);
	ARG_UNUSED(buf);

	avrcp_ct_close_avrcp();
}

static void avrcp_ct_l2cap_connected(struct bt_avrcp_ct *ct,
				     struct bt_avrcp_cover_art_ct *cover_art_ct)
{
	ARG_UNUSED(ct);
	avrcp_cover_art_ct = cover_art_ct;
	avrcp_cover_art_connected = true;
	avrcp_cover_art_connected_once = true;
	record_event("bip-connected");
	if (bt_avrcp_cover_art_ct_connect(cover_art_ct) != 0) {
		print_error("cannot send the cover-art OBEX connect");
	}
}

static void avrcp_ct_l2cap_disconnected(struct bt_avrcp_cover_art_ct *ct)
{
	ARG_UNUSED(ct);
	avrcp_cover_art_connected = false;
	record_event("bip-disconnected");
}

static void avrcp_ct_connected(struct bt_conn *conn, struct bt_avrcp_ct *ct)
{
	avrcp_conn = bt_conn_ref(conn);
	avrcp_ct = ct;
	avrcp_connected = true;
	avrcp_connected_once = true;
	record_event("avrcp-connected");
	if (bt_avrcp_cover_art_ct_l2cap_connect(ct, &avrcp_cover_art_ct,
					       AVRCP_COVER_ART_PSM) != 0) {
		print_error("cannot open the cover-art L2CAP channel");
	}
}

static void avrcp_ct_disconnected(struct bt_avrcp_ct *ct)
{
	ARG_UNUSED(ct);
	avrcp_connected = false;
	avrcp_closed = true;
	record_event("avrcp-disconnected");
	if (avrcp_conn != NULL) {
		bt_conn_unref(avrcp_conn);
		avrcp_conn = NULL;
	}
}

static struct bt_avrcp_ct_cb avrcp_ct_callbacks = {
	.connected = avrcp_ct_connected,
	.disconnected = avrcp_ct_disconnected,
};

static struct bt_avrcp_cover_art_ct_cb avrcp_cover_art_ct_callbacks = {
	.l2cap_connected = avrcp_ct_l2cap_connected,
	.l2cap_disconnected = avrcp_ct_l2cap_disconnected,
	.connect = avrcp_ct_connect,
	.disconnect = avrcp_ct_disconnect,
	.get_image_properties = avrcp_ct_get_image_properties,
	.get_image = avrcp_ct_get_image,
	.get_linked_thumbnail = avrcp_ct_get_linked_thumbnail,
};

static void avrcp_tg_connected(struct bt_conn *conn, struct bt_avrcp_tg *tg)
{
	ARG_UNUSED(conn);
	avrcp_tg = tg;
	avrcp_connected = true;
	avrcp_connected_once = true;
	record_event("avrcp-connected");
}

static void avrcp_tg_disconnected(struct bt_avrcp_tg *tg)
{
	ARG_UNUSED(tg);
	avrcp_connected = false;
	avrcp_closed = true;
	record_event("avrcp-disconnected");
}

static struct bt_avrcp_tg_cb avrcp_tg_callbacks = {
	.connected = avrcp_tg_connected,
	.disconnected = avrcp_tg_disconnected,
};

static void avrcp_tg_l2cap_connected(struct bt_avrcp_tg *tg,
				     struct bt_avrcp_cover_art_tg *cover_art_tg)
{
	ARG_UNUSED(tg);
	avrcp_cover_art_tg = cover_art_tg;
	avrcp_cover_art_connected = true;
	avrcp_cover_art_connected_once = true;
	record_event("bip-connected");
}

static void avrcp_tg_l2cap_disconnected(struct bt_avrcp_cover_art_tg *tg)
{
	ARG_UNUSED(tg);
	avrcp_cover_art_connected = false;
	record_event("bip-disconnected");
}

static void avrcp_tg_connect(struct bt_avrcp_cover_art_tg *tg, uint8_t version,
			     uint16_t mopl, struct net_buf *buf)
{
	ARG_UNUSED(version);
	ARG_UNUSED(mopl);
	ARG_UNUSED(buf);
	if (bt_avrcp_cover_art_tg_connect(tg, BT_OBEX_RSP_CODE_SUCCESS) != 0) {
		print_error("cannot accept the cover-art OBEX connection");
	}
}

static void avrcp_tg_disconnect(struct bt_avrcp_cover_art_tg *tg, struct net_buf *buf)
{
	ARG_UNUSED(buf);
	if (bt_avrcp_cover_art_tg_disconnect(tg, BT_OBEX_RSP_CODE_SUCCESS) != 0) {
		print_error("cannot answer the cover-art OBEX disconnect");
	}
}

static void avrcp_tg_get_image_properties(struct bt_avrcp_cover_art_tg *tg,
					  bool final, struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);
	struct net_buf *rsp = bt_avrcp_cover_art_tg_create_pdu(tg, NULL);
	int err;

	if (rsp == NULL) {
		print_error("cannot allocate the image-properties response");
		return;
	}
	err = bt_obex_add_header_end_body(rsp, sizeof(avrcp_cover_art_properties) - 1,
					  avrcp_cover_art_properties);
	if (err == 0) {
		err = bt_avrcp_cover_art_tg_get_image_properties(
			tg, BT_OBEX_RSP_CODE_SUCCESS, rsp);
	}
	if (err != 0) {
		net_buf_unref(rsp);
		print_error("cannot send the image-properties response");
		return;
	}
	avrcp_properties = true;
	record_event("bip-properties");
}

static void avrcp_tg_get_image(struct bt_avrcp_cover_art_tg *tg, bool final,
			       struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);
	struct net_buf *rsp = bt_avrcp_cover_art_tg_create_pdu(tg, NULL);
	int err;

	if (rsp == NULL) {
		print_error("cannot allocate the image response");
		return;
	}
	err = bt_obex_add_header_end_body(rsp, sizeof(avrcp_cover_art_image),
					  avrcp_cover_art_image);
	if (err == 0) {
		err = bt_avrcp_cover_art_tg_get_image(tg, BT_OBEX_RSP_CODE_SUCCESS, rsp);
	}
	if (err != 0) {
		net_buf_unref(rsp);
		print_error("cannot send the image response");
		return;
	}
	avrcp_image = true;
	record_event("bip-image");
}

static void avrcp_tg_get_linked_thumbnail(struct bt_avrcp_cover_art_tg *tg,
					  bool final, struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);
	struct net_buf *rsp = bt_avrcp_cover_art_tg_create_pdu(tg, NULL);
	int err;

	if (rsp == NULL) {
		print_error("cannot allocate the thumbnail response");
		return;
	}
	err = bt_obex_add_header_end_body(rsp, sizeof(avrcp_cover_art_thumbnail),
					  avrcp_cover_art_thumbnail);
	if (err == 0) {
		err = bt_avrcp_cover_art_tg_get_linked_thumbnail(
			tg, BT_OBEX_RSP_CODE_SUCCESS, rsp);
	}
	if (err != 0) {
		net_buf_unref(rsp);
		print_error("cannot send the thumbnail response");
		return;
	}
	avrcp_thumbnail = true;
	record_event("bip-thumbnail");
}

static struct bt_avrcp_cover_art_tg_cb avrcp_cover_art_tg_callbacks = {
	.l2cap_connected = avrcp_tg_l2cap_connected,
	.l2cap_disconnected = avrcp_tg_l2cap_disconnected,
	.connect = avrcp_tg_connect,
	.disconnect = avrcp_tg_disconnect,
	.get_image_properties = avrcp_tg_get_image_properties,
	.get_image = avrcp_tg_get_image,
	.get_linked_thumbnail = avrcp_tg_get_linked_thumbnail,
};

static void delay_timer_handler(struct k_timer *timer)
{
	ARG_UNUSED(timer);
	k_work_reschedule(&delay_work, K_NO_WAIT);
}

K_TIMER_DEFINE(delay_timer, delay_timer_handler, NULL);

/* ------------------------------------------------------------------------- */
/* Periodic result reporting                                                 */
/* ------------------------------------------------------------------------- */
static uint32_t report_deadline_ms;

static bool scenario_done(void)
{
	if (role_is_map) {
		return map_done;
	}
	uint32_t now = k_uptime_get_32();

	if (reported) {
		return false;
	}

	if (now - started_at_ms >= target_duration_ms) {
		return true;
	}

	if (role_is_a2dp_source_ag) {
		if (!hfp_closed || !released) {
			return false;
		}
		if (report_deadline_ms == 0) {
			report_deadline_ms = now + DRAIN_GRACE_MS;
		}
		return now >= report_deadline_ms;
	}

	if (role_is_a2dp_hf || role_is_a2dp_ag) {
		if (!hfp_closed || rtp_packets < target_packets) {
			return false;
		}
		if (report_deadline_ms == 0) {
			report_deadline_ms = now + DRAIN_GRACE_MS;
		}
		return now >= report_deadline_ms;
	}

	if (role_is_avrcp) {
		if (!avrcp_closed) {
			return false;
		}
		if (report_deadline_ms == 0) {
			report_deadline_ms = now + DRAIN_GRACE_MS;
		}
		return now >= report_deadline_ms;
	}

	if (role_is_hfp) {
		if (!hfp_closed) {
			return false;
		}
		if (report_deadline_ms == 0) {
			report_deadline_ms = now + DRAIN_GRACE_MS;
		}
		return now >= report_deadline_ms;
	}

	if (role_is_rfcomm) {
		if (!rfcomm_closed) {
			return false;
		}
		if (report_deadline_ms == 0) {
			report_deadline_ms = now + DRAIN_GRACE_MS;
		}
		return now >= report_deadline_ms;
	}

	if (role_is_source) {
		if (abort_scenario || lifecycle_scenario || reconfigure_scenario) {
			return released;
		}
		if (packets_sent >= target_packets) {
			if (report_deadline_ms == 0) {
				report_deadline_ms = now + DRAIN_GRACE_MS;
			}
			return now >= report_deadline_ms;
		}
		return false;
	}

	if (lifecycle_scenario) {
		return released;
	}
	if (rtp_packets >= target_packets) {
		if (report_deadline_ms == 0) {
			report_deadline_ms = now + DRAIN_GRACE_MS;
		}
		return now >= report_deadline_ms;
	}
	return false;
}

static void report_work_handler(struct k_work *work);
static K_WORK_DELAYABLE_DEFINE(report_work, report_work_handler);

static void report_work_handler(struct k_work *work)
{
	ARG_UNUSED(work);

	if (scenario_done()) {
		stop_media();
		k_timer_stop(&delay_timer);
		report_results();
		return;
	}

	k_work_reschedule(&report_work, K_MSEC(REPORT_INTERVAL_MS));
}

/* ------------------------------------------------------------------------- */
/* A2DP callbacks                                                            */
/* ------------------------------------------------------------------------- */
static void stream_configured(struct bt_a2dp_stream *stream)
{
	bool first_configure = !configured;

	configured = true;
	record_event("configure");

	if (role_is_source) {
		struct bt_a2dp_codec_sbc_params *params =
			(struct bt_a2dp_codec_sbc_params *)&stream->codec_config.codec_ie[0];
		sink_channels = bt_a2dp_sbc_get_channel_num(params);
		negotiated_sampling_frequency = bt_a2dp_sbc_get_sampling_frequency(params);
		if (!setup_encoder()) {
			return;
		}
	} else {
		struct bt_a2dp_codec_sbc_params *params =
			(struct bt_a2dp_codec_sbc_params *)&stream->codec_config.codec_ie[0];
		sink_channels = bt_a2dp_sbc_get_channel_num(params);
		sink_blocks = bt_a2dp_sbc_get_block_length(params);
		sink_subbands = bt_a2dp_sbc_get_subband_num(params);
	}

	if (!first_configure) {
		record_event("reconfigure");
	}

	if (role_is_source && !accepting && first_configure) {
		if (bt_a2dp_stream_establish(stream) != 0) {
			print_error("cannot establish the stream");
		}
	} else if (role_is_source && !accepting && pending_start_after_reconfigure) {
		/* The stream is already open, so a successful Reconfigure only needs
		 * a new Start to resume media with the updated codec configuration. */
		if (bt_a2dp_stream_start(stream) != 0) {
			pending_start_after_reconfigure = false;
			print_error("cannot resume the stream");
		}
	}
}

static void stream_established(struct bt_a2dp_stream *stream)
{
	record_event("established");

	if (role_is_source && !accepting) {
		if (bt_a2dp_stream_start(stream) != 0) {
			print_error("cannot start the stream");
		}
	}
}

static void stream_released(struct bt_a2dp_stream *stream)
{
	ARG_UNUSED(stream);

	released = true;
	streaming = false;
	k_work_cancel_delayable(&media_work);
	k_timer_stop(&delay_timer);
	record_event("close");
}

static void stream_started(struct bt_a2dp_stream *stream)
{
	ARG_UNUSED(stream);

	record_event("start");
	begin_send_stream();

	if (!role_is_source) {
		k_timer_start(&delay_timer, K_MSEC(1000), K_MSEC(1000));
	}

	if (pending_start_after_reconfigure) {
		pending_start_after_reconfigure = false;
		phase_resumed = true;
		reconfig_done = true;
	}
}

static void stream_suspended(struct bt_a2dp_stream *stream)
{
	ARG_UNUSED(stream);

	record_event("suspend");
	stop_media();
	k_timer_stop(&delay_timer);
}

static void stream_recv(struct bt_a2dp_stream *stream, struct net_buf *buf,
			uint16_t sequence_number, uint32_t time_stamp)
{
	/* Zephyr's A2DP layer removes the 12-byte RTP header before calling the
	 * sink. It is still contiguous in the net_buf headroom, so push it back to
	 * report the header fields the interop suite inspects. */
	struct rtp_header_view {
		uint8_t flags;
		uint8_t payload_type;
		uint16_t sequence_number;
		uint32_t time_stamp;
		uint32_t synchronization_source;
	} __packed;
	struct rtp_header_view *rtp;
	uint8_t media_header;
	uint8_t frames;
	bool fragmented;

	ARG_UNUSED(stream);

	rtp = net_buf_headroom(buf) >= sizeof(*rtp)
		      ? net_buf_push(buf, sizeof(*rtp))
		      : NULL;
	if (rtp != NULL) {
		if (!have_first_rtp) {
			have_first_rtp = true;
			first_payload_type = rtp->payload_type & 0x7F;
			first_rtp_sequence = sequence_number;
			first_rtp_timestamp = time_stamp;
			first_rtp_ssrc = sys_be32_to_cpu(rtp->synchronization_source);
		}
		if (buf->len > max_rtp_size) {
			max_rtp_size = buf->len;
		}
		net_buf_pull(buf, sizeof(*rtp));
	}

	if (buf->len < 1) {
		malformed++;
		return;
	}

	media_header = net_buf_pull_u8(buf);
	frames = BT_A2DP_SBC_MEDIA_HDR_NUM_FRAMES_GET(media_header);
	fragmented = BT_A2DP_SBC_MEDIA_HDR_F_GET(media_header) != 0;

	if (frames > max_frames_per_packet) {
		max_frames_per_packet = frames;
	}
	if (!have_first_frames) {
		have_first_frames = true;
		first_frames = frames;
	}

	if (buf->len == 0 || (frames == 0 && !fragmented)) {
		malformed++;
		return;
	}
	if (buf->len > 0 && (buf->data[0] & 0xF0) != 0x90) {
		/* SBC frames start with the 0x9C sync word. */
		malformed++;
		return;
	}

	rtp_packets++;
	if (!fragmented) {
		sbc_frames_received += frames;
		decoded_samples += frames * sink_blocks * sink_subbands * sink_channels;
	}

	if (have_last_sequence) {
		if (sequence_number != (uint16_t)(last_sequence + 1)) {
			sequence_gaps++;
		}
		if (time_stamp != last_timestamp +
					 frames * sink_blocks * sink_subbands) {
			timestamp_gaps++;
		}
	} else {
		have_last_sequence = true;
	}
	last_sequence = sequence_number;
	last_timestamp = time_stamp;
}

static void stream_delay_report(struct bt_a2dp_stream *stream, uint16_t value)
{
	ARG_UNUSED(stream);

	delay_received = true;
	peer_delay_100us = value;
	record_event("delay");
}

static struct bt_a2dp_stream_ops stream_ops = {
	.configured = stream_configured,
	.established = stream_established,
	.released = stream_released,
	.started = stream_started,
	.suspended = stream_suspended,
	.recv = stream_recv,
	.delay_report = stream_delay_report,
};

static void app_a2dp_connected(struct bt_a2dp *a2dp, int err)
{
	if (err != 0) {
		print_error("A2DP signaling connection failed");
		return;
	}

	default_a2dp = a2dp;
	record_event("signaling");

	if (role_is_source && !accepting) {
		peer_sbc_found = false;
		if (bt_a2dp_discover(a2dp, &ep_discover_param) != 0) {
			print_error("cannot discover remote A2DP endpoints");
		}
	}
}

static void app_a2dp_disconnected(struct bt_a2dp *a2dp)
{
	ARG_UNUSED(a2dp);

	default_a2dp = NULL;
	stop_media();
	k_timer_stop(&delay_timer);
	record_event("disconnected");
}

static int app_a2dp_config_req(struct bt_a2dp *a2dp, struct bt_a2dp_ep *ep,
			       struct bt_a2dp_codec_cfg *codec_cfg,
			       struct bt_a2dp_stream **stream,
			       uint8_t *rsp_err_code)
{
	ARG_UNUSED(a2dp);
	ARG_UNUSED(ep);

	if (codec_cfg == NULL || codec_cfg->codec_config == NULL) {
		*rsp_err_code = BT_A2DP_INVALID_CODEC_PARAMETER;
		return -EINVAL;
	}

	local_cfg_ie = *codec_cfg->codec_config;
	local_cfg.codec_config = &local_cfg_ie;
	local_cfg.delay_report = codec_cfg->delay_report;

	bt_a2dp_stream_cb_register(&sbc_stream, &stream_ops);
	*stream = &sbc_stream;
	*rsp_err_code = 0;
	record_event("configure");

	return 0;
}

static int app_a2dp_reconfig_req(struct bt_a2dp_stream *stream,
				 struct bt_a2dp_codec_cfg *codec_cfg,
				 uint8_t *rsp_err_code)
{
	ARG_UNUSED(stream);

	if (codec_cfg == NULL || codec_cfg->codec_config == NULL) {
		*rsp_err_code = BT_A2DP_INVALID_CODEC_PARAMETER;
		return -EINVAL;
	}

	local_cfg_ie = *codec_cfg->codec_config;
	*rsp_err_code = 0;
	record_event("reconfigure");

	return 0;
}

static struct bt_a2dp_cb a2dp_cb = {
	.connected = app_a2dp_connected,
	.disconnected = app_a2dp_disconnected,
	.config_req = app_a2dp_config_req,
	.reconfig_req = app_a2dp_reconfig_req,
};

/* ------------------------------------------------------------------------- */
/* Source endpoint discovery                                                 */
/* ------------------------------------------------------------------------- */
static void choose_source_config(const struct bt_a2dp_ep_info *info)
{
	struct bt_a2dp_codec_sbc_params *caps =
		(struct bt_a2dp_codec_sbc_params *)&info->codec_cap.codec_ie[0];
	uint8_t freq = 0;
	uint8_t channel_mode = 0;
	uint8_t blocks = 0;
	uint8_t subbands = 0;
	uint8_t allocation = 0;

	if (caps->config[0] & A2DP_SBC_SAMP_FREQ_44100) {
		freq = A2DP_SBC_SAMP_FREQ_44100;
	} else if (caps->config[0] & A2DP_SBC_SAMP_FREQ_48000) {
		freq = A2DP_SBC_SAMP_FREQ_48000;
	}

	if (caps->config[0] & A2DP_SBC_CH_MODE_JOINT) {
		channel_mode = A2DP_SBC_CH_MODE_JOINT;
	} else if (caps->config[0] & A2DP_SBC_CH_MODE_STEREO) {
		channel_mode = A2DP_SBC_CH_MODE_STEREO;
	} else if (caps->config[0] & A2DP_SBC_CH_MODE_DUAL) {
		channel_mode = A2DP_SBC_CH_MODE_DUAL;
	} else if (caps->config[0] & A2DP_SBC_CH_MODE_MONO) {
		channel_mode = A2DP_SBC_CH_MODE_MONO;
	}

	if (caps->config[1] & A2DP_SBC_BLK_LEN_16) {
		blocks = A2DP_SBC_BLK_LEN_16;
	} else if (caps->config[1] & A2DP_SBC_BLK_LEN_12) {
		blocks = A2DP_SBC_BLK_LEN_12;
	} else if (caps->config[1] & A2DP_SBC_BLK_LEN_8) {
		blocks = A2DP_SBC_BLK_LEN_8;
	} else if (caps->config[1] & A2DP_SBC_BLK_LEN_4) {
		blocks = A2DP_SBC_BLK_LEN_4;
	}

	if (caps->config[1] & A2DP_SBC_SUBBAND_8) {
		subbands = A2DP_SBC_SUBBAND_8;
	} else if (caps->config[1] & A2DP_SBC_SUBBAND_4) {
		subbands = A2DP_SBC_SUBBAND_4;
	}

	if (caps->config[1] & A2DP_SBC_ALLOC_MTHD_LOUDNESS) {
		allocation = A2DP_SBC_ALLOC_MTHD_LOUDNESS;
	} else if (caps->config[1] & A2DP_SBC_ALLOC_MTHD_SNR) {
		allocation = A2DP_SBC_ALLOC_MTHD_SNR;
	}

	local_cfg_ie.len = BT_A2DP_SBC_IE_LENGTH;
	local_cfg_ie.codec_ie[0] = freq | channel_mode;
	local_cfg_ie.codec_ie[1] = blocks | subbands | allocation;
	local_cfg_ie.codec_ie[2] = caps->min_bitpool;
	local_cfg_ie.codec_ie[3] = caps->max_bitpool;
	local_cfg.codec_config = &local_cfg_ie;
	/* Both endpoints must support delay reporting. The source endpoint above
	 * enables it, so follow the remote sink's capability.
	 */
	local_cfg.delay_report = sbc_source_ep.delay_report && info->delay_report;

	reconfig_cfg_ie = local_cfg_ie;
	reconfig_cfg_ie.codec_ie[0] =
		(reconfig_cfg_ie.codec_ie[0] & ~(A2DP_SBC_SAMP_FREQ_44100 |
						 A2DP_SBC_SAMP_FREQ_48000)) |
		A2DP_SBC_SAMP_FREQ_48000;
	reconfig_cfg.codec_config = &reconfig_cfg_ie;
	reconfig_cfg.delay_report = local_cfg.delay_report;
}

static uint8_t a2dp_discover_ep_cb(struct bt_a2dp *a2dp,
				   struct bt_a2dp_ep_info *info,
				   struct bt_a2dp_ep **ep)
{
	if (peer_sbc_found) {
		bt_a2dp_stream_cb_register(&sbc_stream, &stream_ops);
		if (bt_a2dp_stream_config(a2dp, &sbc_stream, &sbc_source_ep,
					  &remote_ep, &local_cfg) != 0) {
			print_error("cannot configure the remote SBC sink");
		}
		return BT_A2DP_DISCOVER_EP_STOP;
	}

	if (info != NULL && info->codec_type == BT_A2DP_SBC) {
		peer_sbc_found = true;
		remote_ep_cap = info->codec_cap;
		remote_ep.codec_type = BT_A2DP_SBC;
		remote_ep.delay_report = info->delay_report;
		remote_ep.codec_cap = &remote_ep_cap;
		if (info->sep_info != NULL) {
			remote_ep.sep.sep_info = *info->sep_info;
		}
		choose_source_config(info);
		if (ep != NULL) {
			*ep = &remote_ep;
		}
	}

	return BT_A2DP_DISCOVER_EP_CONTINUE;
}

static void initialize_discover_param(void)
{
	ep_discover_param.cb = a2dp_discover_ep_cb;
	ep_discover_param.seps_info = found_seps;
	ep_discover_param.sep_count = ARRAY_SIZE(found_seps);
}

/* ------------------------------------------------------------------------- */
/* SDP client                                                                */
/* ------------------------------------------------------------------------- */
NET_BUF_POOL_DEFINE(sdp_discover_pool, 4, BT_L2CAP_BUF_SIZE(CONFIG_BT_L2CAP_TX_MTU),
		    CONFIG_BT_CONN_TX_USER_DATA_SIZE, NULL);

static uint8_t sdp_discover_cb(struct bt_conn *conn,
			       struct bt_sdp_client_result *result,
			       const struct bt_sdp_discover_params *params)
{
	uint16_t psm;

	ARG_UNUSED(params);

	if (result != NULL && result->resp_buf != NULL &&
	    bt_sdp_get_proto_param(result->resp_buf, BT_SDP_PROTO_L2CAP, &psm) == 0 &&
	    psm == BT_UUID_AVDTP_VAL) {
		if (bt_a2dp_connect(conn) == NULL) {
			print_error("cannot open AVDTP signaling");
		}
	}

	return BT_SDP_DISCOVER_UUID_STOP;
}

static struct bt_sdp_discover_params sdp_discover = {
	.type = BT_SDP_DISCOVER_SERVICE_SEARCH_ATTR,
	.func = sdp_discover_cb,
	.pool = &sdp_discover_pool,
	.uuid = BT_UUID_DECLARE_16(BT_SDP_AUDIO_SINK_SVCLASS),
};

/* ------------------------------------------------------------------------- */
/* MAP                                                                       */
/* ------------------------------------------------------------------------- */
#define MAP_VERSION 0x0104
#define MAP_MSG_TYPES 0x1fU
#define MAP_SUPPORTED_FEATURES 0x0000001fU
#define MAP_SRM_ENABLE 0x01U

static const char map_folder_listing[] =
	"<?xml version=\"1.0\"?>\r\n"
	"<folder-listing version=\"1.0\">\r\n"
	"<folder name=\"inbox\"/>\r\n"
	"<folder name=\"sent\"/>\r\n"
	"</folder-listing>";

static const char map_msg_listing[] =
	"<?xml version=\"1.0\"?>\r\n"
	"<MAP-msg-listing version=\"1.0\">\r\n"
	"<msg handle=\"1\" subject=\"Hello\" sender_name=\"Alice\" read=\"no\"/>\r\n"
	"<msg handle=\"2\" subject=\"World\" sender_name=\"Bob\" read=\"yes\"/>\r\n"
	"</MAP-msg-listing>";

static const char map_message_body[] =
	"BEGIN:BMSG\r\n"
	"VERSION:1.0\r\n"
	"STATUS:UNREAD\r\n"
	"TYPE:SMS_GSM\r\n"
	"FOLDER:telecom/msg/inbox\r\n"
	"ORIGINATOR:12345\r\n"
	"BEGIN:MSG\r\n"
	"Hello from Zephyr MAP\r\n"
	"END:MSG\r\n"
	"END:BMSG\r\n";

static struct bt_map_mse_mas mse_mas;
static struct bt_map_mce_mas mce_mas;
static struct bt_map_mse_mas_l2cap_server mse_l2cap_server;
static uint16_t map_mas_psm;
static uint16_t map_mse_mopl;
static uint16_t map_mce_mopl;
static uint32_t map_mce_conn_id;

static uint8_t map_mas_instance_id;
static uint8_t map_supported_message_types = MAP_MSG_TYPES;
static uint32_t map_supported_features = MAP_SUPPORTED_FEATURES;
static uint8_t map_rfcomm_channel = 3;

static struct bt_sdp_attribute map_mas_attrs[] = {
	BT_SDP_NEW_SERVICE,
	BT_SDP_LIST(
		BT_SDP_ATTR_SVCLASS_ID_LIST,
		BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 3),
		BT_SDP_DATA_ELEM_LIST(
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
			BT_SDP_ARRAY_16(BT_SDP_MAP_MSE_SVCLASS)
		},
		)
	),
	BT_SDP_LIST(
		BT_SDP_ATTR_PROTO_DESC_LIST,
		BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 17),
		BT_SDP_DATA_ELEM_LIST(
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 3),
			BT_SDP_DATA_ELEM_LIST(
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
				BT_SDP_ARRAY_16(BT_SDP_PROTO_L2CAP)
			},
			)
		},
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 5),
			BT_SDP_DATA_ELEM_LIST(
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
				BT_SDP_ARRAY_16(BT_SDP_PROTO_RFCOMM)
			},
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UINT8),
				&map_rfcomm_channel
			},
			)
		},
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 3),
			BT_SDP_DATA_ELEM_LIST(
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
				BT_SDP_ARRAY_16(BT_SDP_PROTO_OBEX)
			},
			)
		},
		)
	),
	BT_SDP_LIST(
		BT_SDP_ATTR_PROFILE_DESC_LIST,
		BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 8),
		BT_SDP_DATA_ELEM_LIST(
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 6),
			BT_SDP_DATA_ELEM_LIST(
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
				BT_SDP_ARRAY_16(BT_SDP_MAP_SVCLASS)
			},
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
				BT_SDP_ARRAY_16(MAP_VERSION)
			},
			)
		},
		)
	),
	BT_SDP_SERVICE_NAME("MAP MAS"),
	{
		BT_SDP_ATTR_GOEP_L2CAP_PSM,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
			&map_mas_psm
		}
	},
	{
		BT_SDP_ATTR_MAS_INSTANCE_ID,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT8),
			&map_mas_instance_id
		}
	},
	{
		BT_SDP_ATTR_SUPPORTED_MESSAGE_TYPES,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT8),
			&map_supported_message_types
		}
	},
	{
		BT_SDP_ATTR_MAP_SUPPORTED_FEATURES,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT32),
			(uint8_t *)&map_supported_features
		}
	},
};

static struct bt_sdp_record map_mas_rec = BT_SDP_RECORD(map_mas_attrs);

static int map_add_name(struct net_buf *buf, const char *name)
{
	uint8_t unicode[128];
	size_t length = strlen(name);

	if (length * 2 + 2 > sizeof(unicode)) {
		return -ENOMEM;
	}

	memset(unicode, 0, sizeof(unicode));
	for (size_t index = 0; index < length; index++) {
		unicode[index * 2 + 1] = (uint8_t)name[index];
	}

	return bt_obex_add_header_name(buf, (uint16_t)(length * 2 + 2), unicode);
}

static int map_add_type(struct net_buf *buf, const char *type)
{
	return bt_obex_add_header_type(buf, (uint16_t)(strlen(type) + 1),
				       (const uint8_t *)type);
}

static int map_add_filler(struct net_buf *buf, uint16_t mopl)
{
	uint16_t added = 0;

	return bt_obex_add_header_body_or_end_body(buf, mopl, 1,
						   (const uint8_t *)BT_MAP_FILLER_BYTE,
						   &added);
}

static int map_add_body(struct net_buf *buf, uint16_t mopl, const char *body)
{
	uint16_t added = 0;

	return bt_obex_add_header_body_or_end_body(buf, mopl,
						   (uint16_t)strlen(body),
						   (const uint8_t *)body, &added);
}

static int map_mse_accept(struct bt_conn *conn,
			  struct bt_map_mse_mas_l2cap_server *server,
			  struct bt_map_mse_mas **mse_mas_out)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(server);

	*mse_mas_out = &mse_mas;
	return 0;
}

static void map_mse_connect(struct bt_map_mse_mas *mas, uint8_t version,
			    uint16_t mopl, struct net_buf *buf)
{
	ARG_UNUSED(version);
	ARG_UNUSED(buf);

	map_mse_mopl = mopl;
	map_connected = true;
	record_event("map-connect");
	if (bt_map_mse_mas_connect(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer the MAP CONNECT");
	}
}

static void map_mse_disconnect(struct bt_map_mse_mas *mas, struct net_buf *buf)
{
	ARG_UNUSED(buf);

	map_disconnect = true;
	map_done = true;
	record_event("map-disconnect");
	if (bt_map_mse_mas_disconnect(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer the MAP DISCONNECT");
	}
}

static void map_mse_abort(struct bt_map_mse_mas *mas, struct net_buf *buf)
{
	ARG_UNUSED(buf);

	if (bt_map_mse_mas_abort(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer the MAP ABORT");
	}
}

static void map_mse_set_folder(struct bt_map_mse_mas *mas, uint8_t flags,
			       struct net_buf *buf)
{
	ARG_UNUSED(flags);
	ARG_UNUSED(buf);

	map_folder = true;
	record_event("map-folder");
	if (bt_map_mse_mas_set_folder(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP SETPATH");
	}
}

static void map_mse_set_ntf_reg(struct bt_map_mse_mas *mas, bool final,
				struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	map_notification = true;
	record_event("map-notification");
	if (bt_map_mse_mas_set_ntf_reg(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP notification registration");
	}
}

static void map_mse_get_folder_listing(struct bt_map_mse_mas *mas, bool final,
				       struct net_buf *buf)
{
	struct net_buf *response;

	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	map_listing = true;
	record_event("map-folder-listing");
	response = bt_map_mse_mas_create_pdu(mas, NULL);
	if (response == NULL ||
	    map_add_body(response, map_mse_mopl, map_folder_listing) != 0) {
		if (response != NULL) {
			net_buf_unref(response);
		}
		print_error("cannot build the MAP folder listing");
		return;
	}
	if (bt_map_mse_mas_get_folder_listing(mas, BT_OBEX_RSP_CODE_SUCCESS,
					      response) != 0) {
		print_error("cannot send the MAP folder listing");
	}
}

static void map_mse_get_msg_listing(struct bt_map_mse_mas *mas, bool final,
				    struct net_buf *buf)
{
	struct net_buf *response;

	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	map_listing = true;
	record_event("map-msg-listing");
	response = bt_map_mse_mas_create_pdu(mas, NULL);
	if (response == NULL || map_add_body(response, map_mse_mopl, map_msg_listing) != 0) {
		if (response != NULL) {
			net_buf_unref(response);
		}
		print_error("cannot build the MAP message listing");
		return;
	}
	if (bt_map_mse_mas_get_msg_listing(mas, BT_OBEX_RSP_CODE_SUCCESS,
					   response) != 0) {
		print_error("cannot send the MAP message listing");
	}
}

static void map_mse_get_msg(struct bt_map_mse_mas *mas, bool final,
			    struct net_buf *buf)
{
	struct net_buf *response;

	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	map_message = true;
	record_event("map-message");
	response = bt_map_mse_mas_create_pdu(mas, NULL);
	if (response == NULL || map_add_body(response, map_mse_mopl, map_message_body) != 0) {
		if (response != NULL) {
			net_buf_unref(response);
		}
		print_error("cannot build the MAP message");
		return;
	}
	if (bt_map_mse_mas_get_msg(mas, BT_OBEX_RSP_CODE_SUCCESS, response) != 0) {
		print_error("cannot send the MAP message");
	}
}

static void map_mse_set_msg_status(struct bt_map_mse_mas *mas, bool final,
				   struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	map_status = true;
	record_event("map-status");
	if (bt_map_mse_mas_set_msg_status(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP message status");
	}
}

static void map_mse_push_msg(struct bt_map_mse_mas *mas, bool final,
			     struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	map_upload = true;
	record_event("map-upload");
	if (bt_map_mse_mas_push_msg(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP message upload");
	}
}

static void map_mse_update_inbox(struct bt_map_mse_mas *mas, bool final,
				 struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	map_update = true;
	record_event("map-update");
	if (bt_map_mse_mas_update_inbox(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP inbox update");
	}
}

static void map_mse_get_mas_inst_info(struct bt_map_mse_mas *mas, bool final,
				      struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	record_event("map-instance");
	if (bt_map_mse_mas_get_mas_inst_info(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP instance information");
	}
}

static void map_mse_set_owner_status(struct bt_map_mse_mas *mas, bool final,
				     struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	record_event("map-owner");
	if (bt_map_mse_mas_set_owner_status(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP owner status");
	}
}

static void map_mse_get_owner_status(struct bt_map_mse_mas *mas, bool final,
				     struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	record_event("map-owner");
	if (bt_map_mse_mas_get_owner_status(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP owner status");
	}
}

static void map_mse_get_convo_listing(struct bt_map_mse_mas *mas, bool final,
				      struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	record_event("map-conversation");
	if (bt_map_mse_mas_get_convo_listing(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP conversation listing");
	}
}

static void map_mse_set_ntf_filter(struct bt_map_mse_mas *mas, bool final,
				   struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	record_event("map-filter");
	if (bt_map_mse_mas_set_ntf_filter(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP notification filter");
	}
}

static const struct bt_map_mse_mas_cb map_mse_mas_cb = {
	.connect = map_mse_connect,
	.disconnect = map_mse_disconnect,
	.abort = map_mse_abort,
	.set_ntf_reg = map_mse_set_ntf_reg,
	.set_folder = map_mse_set_folder,
	.get_folder_listing = map_mse_get_folder_listing,
	.get_msg_listing = map_mse_get_msg_listing,
	.get_msg = map_mse_get_msg,
	.set_msg_status = map_mse_set_msg_status,
	.push_msg = map_mse_push_msg,
	.update_inbox = map_mse_update_inbox,
	.get_mas_inst_info = map_mse_get_mas_inst_info,
	.set_owner_status = map_mse_set_owner_status,
	.get_owner_status = map_mse_get_owner_status,
	.get_convo_listing = map_mse_get_convo_listing,
	.set_ntf_filter = map_mse_set_ntf_filter,
};

static int map_mce_new_request(struct net_buf **buf)
{
	*buf = bt_map_mce_mas_create_pdu(&mce_mas, NULL);
	if (*buf == NULL) {
		return -ENOBUFS;
	}
	return bt_obex_add_header_conn_id(*buf, map_mce_conn_id);
}

static void map_mce_set_folder(const char *name)
{
	struct net_buf *buf;
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_name(buf, name);
	}
	if (err == 0) {
		err = bt_map_mce_mas_set_folder(&mce_mas,
						BT_MAP_SET_FOLDER_FLAGS_DOWN, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot request MAP SETPATH");
	}
}

static void map_mce_get_folder_listing(void)
{
	struct net_buf *buf;
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_type(buf, BT_MAP_HDR_TYPE_GET_FOLDER_LISTING);
	}
	if (err == 0) {
		err = bt_obex_add_header_srm(buf, MAP_SRM_ENABLE);
	}
	if (err == 0) {
		err = bt_map_mce_mas_get_folder_listing(&mce_mas, true, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot request MAP folder listing");
	}
}

static void map_mce_get_msg_listing(void)
{
	struct net_buf *buf;
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_type(buf, BT_MAP_HDR_TYPE_GET_MSG_LISTING);
	}
	if (err == 0) {
		err = map_add_name(buf, "");
	}
	if (err == 0) {
		err = bt_obex_add_header_srm(buf, MAP_SRM_ENABLE);
	}
	if (err == 0) {
		err = bt_map_mce_mas_get_msg_listing(&mce_mas, true, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot request MAP message listing");
	}
}

static void map_mce_get_msg(void)
{
	struct net_buf *buf;
	uint8_t attachment = 0;
	uint8_t charset = BT_MAP_CHARSET_UTF8;
	struct bt_obex_tlv params[] = {
		{BT_MAP_APPL_PARAM_TAG_ID_ATTACHMENT, sizeof(attachment), &attachment},
		{BT_MAP_APPL_PARAM_TAG_ID_CHARSET, sizeof(charset), &charset},
	};
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_type(buf, BT_MAP_HDR_TYPE_GET_MSG);
	}
	if (err == 0) {
		err = map_add_name(buf, "1");
	}
	if (err == 0) {
		err = bt_obex_add_header_app_param(buf, ARRAY_SIZE(params), params);
	}
	if (err == 0) {
		err = bt_obex_add_header_srm(buf, MAP_SRM_ENABLE);
	}
	if (err == 0) {
		err = bt_map_mce_mas_get_msg(&mce_mas, true, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot request MAP message");
	}
}

static void map_mce_set_ntf_reg(void)
{
	struct net_buf *buf;
	uint8_t status = 1;
	struct bt_obex_tlv params[] = {
		{BT_MAP_APPL_PARAM_TAG_ID_NTF_STATUS, sizeof(status), &status},
	};
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_type(buf, BT_MAP_HDR_TYPE_SET_NTF_REG);
	}
	if (err == 0) {
		err = bt_obex_add_header_app_param(buf, ARRAY_SIZE(params), params);
	}
	if (err == 0) {
		err = map_add_filler(buf, map_mce_mopl);
	}
	if (err == 0) {
		err = bt_map_mce_mas_set_ntf_reg(&mce_mas, true, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot request MAP notification registration");
	}
}

static void map_mce_set_msg_status(void)
{
	struct net_buf *buf;
	uint8_t indicator = BT_MAP_STATUS_IND_READ;
	uint8_t value = BT_MAP_STATUS_VAL_YES;
	struct bt_obex_tlv params[] = {
		{BT_MAP_APPL_PARAM_TAG_ID_STATUS_IND, sizeof(indicator), &indicator},
		{BT_MAP_APPL_PARAM_TAG_ID_STATUS_VAL, sizeof(value), &value},
	};
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_type(buf, BT_MAP_HDR_TYPE_SET_MSG_STATUS);
	}
	if (err == 0) {
		err = map_add_name(buf, "1");
	}
	if (err == 0) {
		err = bt_obex_add_header_app_param(buf, ARRAY_SIZE(params), params);
	}
	if (err == 0) {
		err = map_add_filler(buf, map_mce_mopl);
	}
	if (err == 0) {
		err = bt_map_mce_mas_set_msg_status(&mce_mas, true, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot request MAP message status");
	}
}

static void map_mce_push_msg(void)
{
	struct net_buf *buf;
	uint8_t charset = BT_MAP_CHARSET_UTF8;
	struct bt_obex_tlv params[] = {
		{BT_MAP_APPL_PARAM_TAG_ID_CHARSET, sizeof(charset), &charset},
	};
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_type(buf, BT_MAP_HDR_TYPE_PUSH_MSG);
	}
	if (err == 0) {
		err = map_add_name(buf, "2");
	}
	if (err == 0) {
		err = bt_obex_add_header_app_param(buf, ARRAY_SIZE(params), params);
	}
	if (err == 0) {
		err = map_add_body(buf, map_mce_mopl, map_message_body);
	}
	if (err == 0) {
		err = bt_map_mce_mas_push_msg(&mce_mas, true, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot upload a MAP message");
	}
}

static void map_mce_update_inbox(void)
{
	struct net_buf *buf;
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_type(buf, BT_MAP_HDR_TYPE_UPDATE_INBOX);
	}
	if (err == 0) {
		err = map_add_filler(buf, map_mce_mopl);
	}
	if (err == 0) {
		err = bt_map_mce_mas_update_inbox(&mce_mas, true, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot request MAP inbox update");
	}
}

static bool map_mce_ok(uint8_t rsp_code)
{
	if (rsp_code != BT_OBEX_RSP_CODE_SUCCESS) {
		print_error("MAP peer rejected a request");
		return false;
	}
	return true;
}

static void map_mce_l2cap_connected(struct bt_conn *conn,
				    struct bt_map_mce_mas *mas)
{
	uint8_t target[BT_UUID_SIZE_128];
	struct net_buf *buf;
	int err;

	ARG_UNUSED(conn);
	ARG_UNUSED(mas);

	const struct bt_uuid_128 *uuid = BT_MAP_UUID_MAS;

	sys_memcpy_swap(target, uuid->val, sizeof(target));
	buf = bt_map_mce_mas_create_pdu(&mce_mas, NULL);
	if (buf == NULL) {
		print_error("cannot allocate the MAP CONNECT");
		return;
	}
	err = bt_obex_add_header_target(buf, sizeof(target), target);
	if (err == 0) {
		err = bt_map_mce_mas_connect(&mce_mas, buf);
	}
	if (err != 0) {
		net_buf_unref(buf);
		print_error("cannot send the MAP CONNECT");
	}
}

static void map_mce_connect(struct bt_map_mce_mas *mas, uint8_t rsp_code,
			    uint8_t version, uint16_t mopl, struct net_buf *buf)
{
	uint32_t conn_id = 0;

	ARG_UNUSED(mas);
	ARG_UNUSED(version);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	if (bt_obex_get_header_conn_id(buf, &conn_id) != 0) {
		print_error("MAP CONNECT response has no connection id");
		return;
	}
	map_mce_conn_id = conn_id;
	map_mce_mopl = mopl;
	map_connected = true;
	record_event("map-connect");
	map_mce_set_folder("telecom");
}

static void map_mce_disconnect(struct bt_map_mce_mas *mas, uint8_t rsp_code,
			       struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_disconnect = true;
	map_done = true;
	record_event("map-disconnect");
}

static void map_mce_set_folder_cb(struct bt_map_mce_mas *mas, uint8_t rsp_code,
				  struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_folder = true;
	switch (map_mce_step++) {
	case 0:
		map_mce_set_folder("msg");
		break;
	case 1:
		map_mce_set_folder("inbox");
		break;
	default:
		map_mce_get_folder_listing();
		break;
	}
}

static void map_mce_get_folder_listing_cb(struct bt_map_mce_mas *mas,
					  uint8_t rsp_code, struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_listing = true;
	map_mce_get_msg_listing();
}

static void map_mce_get_msg_listing_cb(struct bt_map_mce_mas *mas,
				       uint8_t rsp_code, struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_listing = true;
	map_mce_get_msg();
}

static void map_mce_get_msg_cb(struct bt_map_mce_mas *mas, uint8_t rsp_code,
			       struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_message = true;
	map_mce_set_ntf_reg();
}

static void map_mce_set_ntf_reg_cb(struct bt_map_mce_mas *mas, uint8_t rsp_code,
				   struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_notification = true;
	map_mce_set_msg_status();
}

static void map_mce_set_msg_status_cb(struct bt_map_mce_mas *mas,
				      uint8_t rsp_code, struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_status = true;
	map_mce_push_msg();
}

static void map_mce_push_msg_cb(struct bt_map_mce_mas *mas, uint8_t rsp_code,
				struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_upload = true;
	map_mce_update_inbox();
}

static void map_mce_update_inbox_cb(struct bt_map_mce_mas *mas,
				    uint8_t rsp_code, struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_update = true;
	if (bt_map_mce_mas_disconnect(&mce_mas, NULL) != 0) {
		print_error("cannot disconnect the MAP session");
	}
}

static void map_mce_abort_cb(struct bt_map_mce_mas *mas, uint8_t rsp_code,
			     struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);
	ARG_UNUSED(rsp_code);
}

static void map_mce_success_cb(struct bt_map_mce_mas *mas, uint8_t rsp_code,
			       struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);
	ARG_UNUSED(rsp_code);
}

static const struct bt_map_mce_mas_cb map_mce_mas_cb = {
	.l2cap_connected = map_mce_l2cap_connected,
	.connect = map_mce_connect,
	.disconnect = map_mce_disconnect,
	.abort = map_mce_abort_cb,
	.set_ntf_reg = map_mce_set_ntf_reg_cb,
	.set_folder = map_mce_set_folder_cb,
	.get_folder_listing = map_mce_get_folder_listing_cb,
	.get_msg_listing = map_mce_get_msg_listing_cb,
	.get_msg = map_mce_get_msg_cb,
	.set_msg_status = map_mce_set_msg_status_cb,
	.push_msg = map_mce_push_msg_cb,
	.update_inbox = map_mce_update_inbox_cb,
	.get_mas_inst_info = map_mce_success_cb,
	.set_owner_status = map_mce_success_cb,
	.get_owner_status = map_mce_success_cb,
	.get_convo_listing = map_mce_success_cb,
	.set_ntf_filter = map_mce_success_cb,
};

static uint8_t map_sdp_discover_cb(struct bt_conn *conn,
				   struct bt_sdp_client_result *result,
				   const struct bt_sdp_discover_params *params)
{
	uint16_t psm;

	ARG_UNUSED(params);

	if (result == NULL || result->resp_buf == NULL ||
	    bt_sdp_get_proto_param(result->resp_buf, BT_SDP_PROTO_L2CAP, &psm) != 0) {
		print_error("MAP SDP record has no L2CAP PSM");
		return BT_SDP_DISCOVER_UUID_STOP;
	}
	if (bt_map_mce_mas_l2cap_connect(conn, &mce_mas, &map_mce_mas_cb, psm) != 0) {
		print_error("cannot open the MAP MAS channel");
	}
	return BT_SDP_DISCOVER_UUID_STOP;
}

static struct bt_sdp_discover_params map_sdp_discover = {
	.type = BT_SDP_DISCOVER_SERVICE_SEARCH_ATTR,
	.func = map_sdp_discover_cb,
	.pool = &sdp_discover_pool,
	.uuid = BT_UUID_DECLARE_16(BT_SDP_MAP_MSE_SVCLASS),
};

/* ------------------------------------------------------------------------- */
/* Connection and security callbacks                                         */
/* ------------------------------------------------------------------------- */
static void connected(struct bt_conn *conn, uint8_t err)
{
	struct bt_conn_info info;

	if (err != 0) {
		print_error("BR/EDR connection failed");
		return;
	}
	if (bt_conn_get_info(conn, &info) != 0 || info.type != BT_CONN_TYPE_BR) {
		return;
	}

	record_event("connected");
	if (role_is_map_mce) {
		if (bt_sdp_discover(conn, &map_sdp_discover) != 0) {
			print_error("cannot start MAP SDP discovery");
		}
		return;
	}

	if (role_is_hfp_hf && !role_is_a2dp_hf && !hfp_hf_connecting) {
		hfp_hf_connecting = true;
		if (bt_hfp_hf_connect(conn, &hfp_hf, HFP_SERVER_CHANNEL) != 0) {
			print_error("cannot open the HFP RFCOMM channel");
		}
		return;
	}

	if (role_is_rfcomm_client && !rfcomm_started) {
		rfcomm_started = true;
		rfcomm_conn = bt_conn_ref(conn);
		if (bt_rfcomm_dlc_connect(conn, &rfcomm_dlc,
					 RFCOMM_SERVER_CHANNEL) != 0) {
			print_error("cannot open the RFCOMM channel");
		}
		return;
	}

	if (role_is_source && !accepting) {
		if (strcmp(scenario, "direct-connect") == 0) {
			if (bt_a2dp_connect(conn) == NULL) {
				print_error("cannot open AVDTP signaling");
			}
		} else if (bt_sdp_discover(conn, &sdp_discover) != 0) {
			print_error("cannot start SDP discovery");
		}
	}
}

static void disconnected(struct bt_conn *conn, uint8_t reason)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(reason);

	record_event("disconnected");
	if (role_is_rfcomm) {
		rfcomm_closed = true;
	}
	if (role_is_hfp) {
		hfp_closed = true;
	}
	if (role_is_map) {
		map_done = true;
	}
	stop_media();
	k_timer_stop(&delay_timer);
}

static void security_changed(struct bt_conn *conn, bt_security_t level,
			     enum bt_security_err err)
{
	ARG_UNUSED(conn);

	if (err == BT_SECURITY_ERR_SUCCESS && level >= BT_SECURITY_L2) {
		encrypted = true;
		record_event("encrypted");
		// Zephyr's AVRCP and BIP L2CAP servers require BT_SECURITY_L2. Wait
		// until the Rust side has encrypted the link before opening the
		// control channel so both stacks do not start SSP simultaneously.
		if (role_is_avrcp_controller && !avrcp_started) {
			avrcp_started = true;
			if (bt_avrcp_connect(conn) != 0) {
				print_error("cannot open the AVRCP control channel");
			}
		}
	}
}

static struct bt_conn_cb conn_callbacks = {
	.connected = connected,
	.disconnected = disconnected,
	.security_changed = security_changed,
};

static void auth_pairing_confirm(struct bt_conn *conn)
{
	(void)bt_conn_auth_pairing_confirm(conn);
}

static void auth_passkey_confirm(struct bt_conn *conn, unsigned int passkey)
{
	ARG_UNUSED(passkey);
	(void)bt_conn_auth_passkey_confirm(conn);
}

static void auth_cancel(struct bt_conn *conn)
{
	ARG_UNUSED(conn);
}

static struct bt_conn_auth_cb auth_cb = {
	.cancel = auth_cancel,
	.pairing_confirm = auth_pairing_confirm,
	.passkey_confirm = auth_passkey_confirm,
};

static void auth_pairing_complete(struct bt_conn *conn, bool bonded)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(bonded);
	record_event("paired");
}

static void auth_pairing_failed(struct bt_conn *conn, enum bt_security_err reason)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(reason);
	record_event("pairing_failed");
}

static struct bt_conn_auth_info_cb auth_info_cb = {
	.pairing_complete = auth_pairing_complete,
	.pairing_failed = auth_pairing_failed,
};

/* ------------------------------------------------------------------------- */
/* Startup                                                                   */
/* ------------------------------------------------------------------------- */
static void start_paging(void)
{
	struct bt_conn *conn;

	if (!rust_addr_valid) {
		print_error("no valid Rust address");
		return;
	}

	conn = bt_conn_create_br(&rust_addr, BT_BR_CONN_PARAM_DEFAULT);
	if (conn == NULL) {
		print_error("cannot page the Rust host");
		return;
	}
	bt_conn_unref(conn);
}

static void ready(void)
{
	bt_addr_le_t addrs[CONFIG_BT_ID_MAX];
	size_t count = ARRAY_SIZE(addrs);
	bt_addr_t expected;
	char address[BT_ADDR_STR_LEN];
	const char *expected_text = getenv("BT_ZEPHYR_PEER_ADDRESS");

	bt_id_get(addrs, &count);
	if (count == 0) {
		print_error("no local identity address");
		return;
	}

	bt_addr_to_str(&addrs[0].a, address, sizeof(address));
	printk("READY address=%s role=%s scenario=%s\n", address, role, scenario);

	if (expected_text != NULL &&
	    bt_addr_from_str(expected_text, &expected) == 0 &&
	    bt_addr_cmp(&expected, &addrs[0].a) != 0) {
		printk("ERROR local address %s does not match %s\n", address,
		       expected_text);
		saw_error = true;
	}

	if (role_is_source && !accepting) {
		start_paging();
	} else if (role_is_rfcomm_client) {
		start_paging();
	} else if (role_is_hfp_hf && !role_is_a2dp_hf) {
		start_paging();
	} else if (role_is_map_mce) {
		start_paging();
	}
}

static void bt_ready(int err)
{
	if (err != 0) {
		print_error("Bluetooth initialization failed");
		return;
	}

	bt_conn_cb_register(&conn_callbacks);
	bt_conn_auth_cb_register(&auth_cb);
	bt_conn_auth_info_cb_register(&auth_info_cb);

	if (role_is_map) {
		if (role_is_map_mse) {
			if (bt_map_mse_mas_register(&mse_mas, &map_mse_mas_cb) != 0) {
				print_error("cannot register the MAP MSE MAS");
				return;
			}
			mse_l2cap_server.accept = map_mse_accept;
			if (bt_map_mse_mas_l2cap_register(&mse_l2cap_server) != 0) {
				print_error("cannot register the MAP MAS L2CAP server");
				return;
			}
			map_mas_psm = mse_l2cap_server.server.l2cap.psm;
			if (bt_sdp_register_service(&map_mas_rec) != 0) {
				print_error("cannot register the MAP MAS SDP record");
				return;
			}
			if (bt_br_set_connectable(true, NULL) != 0) {
				print_error("cannot make the MAP MSE connectable");
				return;
			}
			(void)bt_br_set_discoverable(true, false);
		}
		started_at_ms = k_uptime_get();
		k_work_reschedule(&report_work, K_MSEC(REPORT_INTERVAL_MS));
		ready();
		return;
	}

	if (role_is_avrcp) {
		if (role_is_avrcp_target) {
			for (size_t index = 0; index < ARRAY_SIZE(avrcp_cover_art_image);
			     index++) {
				avrcp_cover_art_image[index] = (uint8_t)(index % 251);
			}
			if (bt_avrcp_tg_register_cb(&avrcp_tg_callbacks) != 0) {
				print_error("cannot register the AVRCP target");
				return;
			}
			if (bt_avrcp_cover_art_tg_cb_register(
				    &avrcp_cover_art_tg_callbacks) != 0) {
				print_error("cannot register the cover-art target");
				return;
			}
		} else {
			k_work_init(&avrcp_ct_request_work, avrcp_ct_request_work_handler);
			if (bt_avrcp_ct_register_cb(&avrcp_ct_callbacks) != 0) {
				print_error("cannot register the AVRCP controller");
				return;
			}
			if (bt_avrcp_cover_art_ct_cb_register(
				    &avrcp_cover_art_ct_callbacks) != 0) {
				print_error("cannot register the cover-art controller");
				return;
			}
		}

		if (bt_br_set_connectable(true, NULL) != 0) {
			print_error("cannot make the AVRCP peer connectable");
			return;
		}
		(void)bt_br_set_discoverable(true, false);

		started_at_ms = k_uptime_get();
		k_work_reschedule(&report_work, K_MSEC(REPORT_INTERVAL_MS));
		ready();
		return;
	}

	if (role_is_hfp) {
		if (role_is_hfp_ag) {
			if (bt_hfp_ag_register(&hfp_ag_callbacks) != 0) {
				print_error("cannot register the HFP Audio Gateway");
				return;
			}
			if (!role_is_a2dp_ag && !role_is_a2dp_source_ag) {
				if (bt_br_set_connectable(true, NULL) != 0) {
					print_error("cannot make the HFP Audio Gateway connectable");
					return;
				}
				(void)bt_br_set_discoverable(true, false);
			}
		} else if (bt_hfp_hf_register(&hfp_hf_callbacks) != 0) {
			print_error("cannot register the HFP Hands-Free unit");
			return;
		}

		if (!role_is_a2dp_hf && !role_is_a2dp_ag && !role_is_a2dp_source_ag) {
			started_at_ms = k_uptime_get();
			k_work_reschedule(&report_work, K_MSEC(REPORT_INTERVAL_MS));
			ready();
			return;
		}
	}

	if (role_is_rfcomm) {
		rfcomm_expected_length =
			(uint16_t)(target_packets * RFCOMM_CHUNK_BYTES);
		if ((size_t)rfcomm_expected_length > sizeof(rfcomm_rx)) {
			print_error("the requested RFCOMM payload is too large");
			return;
		}

		if (role_is_rfcomm_server &&
		    bt_rfcomm_server_register(&rfcomm_server) != 0) {
			print_error("cannot register the RFCOMM server channel");
			return;
		}

		if (bt_br_set_connectable(true, NULL) != 0) {
			print_error("cannot make the peer connectable");
			return;
		}
		(void)bt_br_set_discoverable(true, false);

		started_at_ms = k_uptime_get();
		k_work_reschedule(&report_work, K_MSEC(REPORT_INTERVAL_MS));
		ready();
		return;
	}

	if (bt_sdp_register_service(role_is_source ? &a2dp_source_rec
						    : &a2dp_sink_rec) != 0) {
		print_error("cannot register the A2DP SDP record");
		return;
	}

	if (multi_endpoint_scenario) {
		if (bt_a2dp_register_ep(role_is_source ? &incompatible_source_ep
						      : &incompatible_sink_ep,
					BT_AVDTP_AUDIO,
					role_is_source ? BT_AVDTP_SOURCE : BT_AVDTP_SINK) != 0) {
			print_error("cannot register the incompatible endpoint");
			return;
		}
	}

	if (bt_a2dp_register_ep(role_is_source ? &sbc_source_ep : &sbc_sink_ep,
				BT_AVDTP_AUDIO,
				role_is_source ? BT_AVDTP_SOURCE : BT_AVDTP_SINK) != 0) {
		print_error("cannot register the SBC endpoint");
		return;
	}

	bt_a2dp_register_cb(&a2dp_cb);

	if (role_is_source && !accepting) {
		/* No page scan needed; the Rust host pages or accepts. */
	} else {
		if (bt_br_set_connectable(true, NULL) != 0) {
			print_error("cannot make the peer connectable");
			return;
		}
		(void)bt_br_set_discoverable(true, false);
	}

	started_at_ms = k_uptime_get();
	k_work_reschedule(&report_work, K_MSEC(REPORT_INTERVAL_MS));

	ready();
}

static void read_environment(void)
{
	const char *value;

	value = getenv("BT_ZEPHYR_ROLE");
	if (value != NULL) {
		role = value;
	}
	role_is_source = strcmp(role, "source") == 0;
	role_is_rfcomm_server = strcmp(role, "rfcomm-server") == 0;
	role_is_rfcomm_client = strcmp(role, "rfcomm-client") == 0;
	role_is_rfcomm = role_is_rfcomm_server || role_is_rfcomm_client;
	role_is_hfp_ag = strcmp(role, "hfp-ag") == 0;
	role_is_a2dp_hf = strcmp(role, "a2dp-hf") == 0;
	role_is_a2dp_ag = strcmp(role, "a2dp-ag") == 0;
	role_is_a2dp_source_ag = strcmp(role, "a2dp-source-ag") == 0;
	role_is_source = role_is_source || role_is_a2dp_source_ag;
	role_is_hfp_ag = role_is_hfp_ag || role_is_a2dp_ag || role_is_a2dp_source_ag;
	role_is_hfp_hf = strcmp(role, "hfp-hf") == 0 || role_is_a2dp_hf;
	role_is_hfp = role_is_hfp_ag || role_is_hfp_hf;
	role_is_avrcp_target = strcmp(role, "avrcp-target") == 0;
	role_is_avrcp_controller = strcmp(role, "avrcp-controller") == 0;
	role_is_avrcp = role_is_avrcp_target || role_is_avrcp_controller;
	role_is_map_mse = strcmp(role, "map-mse") == 0;
	role_is_map_mce = strcmp(role, "map-mce") == 0;
	role_is_map = role_is_map_mse || role_is_map_mce;

	value = getenv("BT_ZEPHYR_SCENARIO");
	if (value != NULL) {
		scenario = value;
	}
	accepting = strcmp(scenario, "acceptor") == 0 ||
		    strcmp(scenario, "signaling") == 0 ||
		    (role_is_source && strcmp(scenario, "multi-endpoint") == 0);
	lifecycle_scenario = strcmp(scenario, "lifecycle") == 0 ||
			     strcmp(scenario, "source-lifecycle") == 0;
	reconfigure_scenario = strcmp(scenario, "source-reconfigure") == 0;
	abort_scenario = strcmp(scenario, "source-abort") == 0;
	multi_endpoint_scenario = strcmp(scenario, "multi-endpoint") == 0;
	profile_switch_source = role_is_a2dp_source_ag;

	value = getenv("BT_ZEPHYR_RUST_ADDRESS");
	if (value != NULL) {
		rust_addr_valid = bt_addr_from_str(value, &rust_addr) == 0;
	}

	value = getenv("BT_ZEPHYR_PACKETS");
	if (value != NULL) {
		target_packets = (uint32_t)strtoul(value, NULL, 10);
		if (target_packets == 0) {
			target_packets = 60;
		}
	}

	value = getenv("BT_ZEPHYR_DURATION");
	if (value != NULL) {
		double seconds = strtod(value, NULL);

		if (seconds > 0.0) {
			target_duration_ms = (uint32_t)(seconds * 1000.0);
		}
	}

	value = getenv("BT_ZEPHYR_ENCRYPT");
	encrypt = value != NULL && strcmp(value, "1") == 0;

	if (!role_is_source && !accepting) {
		/* Media reception needs page scan for an incoming source. */
	}
}

int main(void)
{
	int err;

	read_environment();
	initialize_discover_param();

	printk("Zephyr peer: role=%s scenario=%s packets=%u duration=%ums\n",
	       role, scenario, target_packets, target_duration_ms);

	/* The auth callbacks only matter for the encrypted scenario. */
	if (!encrypt) {
		auth_cb.pairing_confirm = NULL;
		auth_cb.passkey_confirm = NULL;
	}

	err = bt_enable(bt_ready);
	if (err != 0) {
		print_error("bt_enable failed");
	}

	return 0;
}
