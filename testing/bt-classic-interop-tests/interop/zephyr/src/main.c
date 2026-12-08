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
#include <zephyr/bluetooth/classic/classic.h>
#include <zephyr/bluetooth/classic/hfp_ag.h>
#include <zephyr/bluetooth/classic/hfp_hf.h>
#include <zephyr/bluetooth/classic/rfcomm.h>
#include <zephyr/bluetooth/classic/sdp.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/sbc.h>

#include "peer.h"

#define A2DP_VERSION 0x0104
#define SEND_INTERVAL_MS 20
#define MAX_FRAMES_PER_PACKET 4
#define REPORT_INTERVAL_MS 100
#define DRAIN_GRACE_MS 500
#define RECONFIGURE_PAUSE_MS 300
#define DELAY_REPORT_100US 1500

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


/* ------------------------------------------------------------------------- */
/* Runtime configuration                                                     */
/* ------------------------------------------------------------------------- */
peer_role_t role = PEER_ROLE_SINK;
peer_scenario_t scenario = PEER_SCENARIO_STREAM;
peer_transport_t transport = PEER_TRANSPORT_L2CAP;
/* Preserve an unrecognized environment value in the banner even though the
 * dispatch falls back to the default enum value.
 */
static const char *role_text;
static const char *scenario_text;


/* HFP state. Declared before the reporting helpers for the same reason. */
bool hfp_slc;
bool hfp_ring;
bool hfp_answer;
bool hfp_volume;
bool hfp_audio;
bool hfp_codec_msbc;
static bool hfp_closed;
static struct bt_hfp_hf *hfp_hf;
static struct bt_hfp_ag *hfp_ag;
static bool hfp_hf_connecting;
static uint8_t profile_phase;
static bool encrypt;
static bt_addr_t rust_addr;
static bool rust_addr_valid;
uint32_t target_packets = 60;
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
bool configured;
static bool streaming;
bool saw_streaming;
bool released;
bool encrypted;

uint32_t rtp_packets;
uint32_t sbc_frames_received;
uint32_t decoded_samples;
uint32_t sequence_gaps;
uint32_t timestamp_gaps;
uint32_t malformed;
uint32_t packets_sent;
uint32_t sbc_frames_sent;
static uint16_t send_sequence;
static uint32_t send_timestamp;
static uint16_t last_sequence;
static uint32_t last_timestamp;
static bool have_last_sequence;
uint32_t peer_delay_100us;
bool delay_received;
bool delay_sent;
bool reconfig_done;
uint32_t negotiated_sampling_frequency;
static bool have_first_rtp;
static bool have_first_frames;
uint8_t first_payload_type;
uint16_t first_rtp_sequence;
uint32_t first_rtp_timestamp;
uint32_t first_rtp_ssrc;
uint8_t first_frames;
uint8_t max_frames_per_packet;
uint32_t max_rtp_size;
static uint64_t started_at_ms;

/* RFCOMM state. The same DLC object serves both the server and client roles. */
bool rfcomm_open;
bool rfcomm_echo_done;
static bool rfcomm_closed;
static bool rfcomm_started;
bool rfcomm_valid = true;
static uint16_t rfcomm_expected_length;
static uint8_t rfcomm_rx[RFCOMM_MAX_PAYLOAD];
static uint16_t rfcomm_rx_len;
static uint8_t rfcomm_tx[RFCOMM_MAX_PAYLOAD];
static uint16_t rfcomm_tx_len;
static uint16_t rfcomm_tx_offset;
uint32_t rfcomm_bytes_received;
uint32_t rfcomm_bytes_sent;
static struct bt_conn *rfcomm_conn;

static uint8_t sink_channels = 2;
static uint8_t sink_blocks = 16;
static uint8_t sink_subbands = 8;


static struct sbc_encoder encoder;
static int16_t pcm_buffer[MAX_FRAMES_PER_PACKET * 16 * 8 * 2];
static int32_t pcm_phase;
bool encoder_ready;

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
	if (peer_role_is_source()) {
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

	if (peer_scenario_is_abort() && !phase_aborted) {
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
	} else if (role == PEER_ROLE_A2DP_SOURCE_AG) {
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
		if ((peer_scenario_is_lifecycle() || peer_scenario_is_reconfigure()) && !phase_released) {
			phase_released = true;
			stop_media();
			if (bt_a2dp_stream_release(&sbc_stream) != 0) {
				print_error("cannot release the stream");
			}
		} else if (!peer_scenario_is_abort() && !peer_scenario_is_lifecycle() &&
			   !peer_scenario_is_reconfigure()) {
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

	if (!peer_role_is_source() || peer_scenario_is_accepting() || !configured) {
		return;
	}

	if (peer_scenario_is_reconfigure() && phase_suspended && !phase_reconfigured) {
		phase_reconfigured = true;
		pending_start_after_reconfigure = true;
		err = bt_a2dp_stream_reconfig(&sbc_stream, &reconfig_cfg);
		if (err != 0) {
			pending_start_after_reconfigure = false;
			print_error("cannot reconfigure the stream");
		}
		return;
	}

	if ((peer_scenario_is_lifecycle() || peer_scenario_is_reconfigure()) && phase_suspended &&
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

	if (role != PEER_ROLE_A2DP_SOURCE_AG || profile_phase != 2) {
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

	if (!peer_role_is_source() || peer_scenario_is_accepting() || third == 0) {
		return;
	}

	if ((peer_scenario_is_lifecycle() || peer_scenario_is_reconfigure()) && !phase_suspended &&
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

	if (!streaming || peer_role_is_source()) {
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

	if (role == PEER_ROLE_A2DP_SOURCE_AG && profile_phase == 1) {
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
	if (peer_role_is_map()) {
		return map_session_done();
	}
	if (peer_role_is_hid()) {
		if (!hid_session_done()) {
			return false;
		}
		if (report_deadline_ms == 0) {
			report_deadline_ms = k_uptime_get_32() + DRAIN_GRACE_MS;
		}
		return k_uptime_get_32() >= report_deadline_ms;
	}
	if (peer_role_is_pbap()) {
		if (!pbap_session_done()) {
			return false;
		}
		if (report_deadline_ms == 0) {
			report_deadline_ms = k_uptime_get_32() + DRAIN_GRACE_MS;
		}
		return k_uptime_get_32() >= report_deadline_ms;
	}
	uint32_t now = k_uptime_get_32();

	if (peer_results_reported()) {
		return false;
	}

	if (now - started_at_ms >= target_duration_ms) {
		return true;
	}

	if (role == PEER_ROLE_A2DP_SOURCE_AG) {
		if (!hfp_closed || !released) {
			return false;
		}
		if (report_deadline_ms == 0) {
			report_deadline_ms = now + DRAIN_GRACE_MS;
		}
		return now >= report_deadline_ms;
	}

	if (role == PEER_ROLE_A2DP_HF || role == PEER_ROLE_A2DP_AG) {
		if (!hfp_closed || rtp_packets < target_packets) {
			return false;
		}
		if (report_deadline_ms == 0) {
			report_deadline_ms = now + DRAIN_GRACE_MS;
		}
		return now >= report_deadline_ms;
	}

	if (peer_role_is_avrcp()) {
		if (!avrcp_session_done()) {
			return false;
		}
		if (report_deadline_ms == 0) {
			report_deadline_ms = now + DRAIN_GRACE_MS;
		}
		return now >= report_deadline_ms;
	}

	if (peer_role_is_hfp()) {
		if (!hfp_closed) {
			return false;
		}
		if (report_deadline_ms == 0) {
			report_deadline_ms = now + DRAIN_GRACE_MS;
		}
		return now >= report_deadline_ms;
	}

	if (peer_role_is_rfcomm()) {
		if (!rfcomm_closed) {
			return false;
		}
		if (report_deadline_ms == 0) {
			report_deadline_ms = now + DRAIN_GRACE_MS;
		}
		return now >= report_deadline_ms;
	}

	if (peer_role_is_source()) {
		if (peer_scenario_is_abort() || peer_scenario_is_lifecycle() ||
		    peer_scenario_is_reconfigure()) {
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

	if (peer_scenario_is_lifecycle()) {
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

	if (peer_role_is_source()) {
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

	if (peer_role_is_source() && !peer_scenario_is_accepting() && first_configure) {
		if (bt_a2dp_stream_establish(stream) != 0) {
			print_error("cannot establish the stream");
		}
	} else if (peer_role_is_source() && !peer_scenario_is_accepting() && pending_start_after_reconfigure) {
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

	if (peer_role_is_source() && !peer_scenario_is_accepting()) {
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

	if (!peer_role_is_source()) {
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

	if (peer_role_is_source() && !peer_scenario_is_accepting()) {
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

struct net_buf_pool *peer_sdp_discover_pool(void)
{
	return &sdp_discover_pool;
}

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
	if (role == PEER_ROLE_MAP_MCE) {
		map_handle_connected(conn);
		return;
	}

	if (role == PEER_ROLE_MAP_MSE && transport == PEER_TRANSPORT_RFCOMM) {
		map_handle_mns_connected(conn);
		return;
	}

	if (peer_role_is_hid()) {
		hid_handle_connected(conn);
		return;
	}

	if (role == PEER_ROLE_PBAP_CLIENT) {
		pbap_handle_connected(conn);
		return;
	}

	if (role == PEER_ROLE_HFP_HF && !hfp_hf_connecting) {
		hfp_hf_connecting = true;
		if (bt_hfp_hf_connect(conn, &hfp_hf, HFP_SERVER_CHANNEL) != 0) {
			print_error("cannot open the HFP RFCOMM channel");
		}
		return;
	}

	if (role == PEER_ROLE_RFCOMM_CLIENT && !rfcomm_started) {
		rfcomm_started = true;
		rfcomm_conn = bt_conn_ref(conn);
		if (bt_rfcomm_dlc_connect(conn, &rfcomm_dlc,
					 RFCOMM_SERVER_CHANNEL) != 0) {
			print_error("cannot open the RFCOMM channel");
		}
		return;
	}

	if (peer_role_is_source() && !peer_scenario_is_accepting()) {
		if (scenario == PEER_SCENARIO_DIRECT_CONNECT) {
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
	if (peer_role_is_rfcomm()) {
		rfcomm_closed = true;
	}
	if (peer_role_is_hfp()) {
		hfp_closed = true;
	}
	if (peer_role_is_map()) {
		map_handle_disconnected();
	}
	if (peer_role_is_hid()) {
		hid_handle_disconnected();
	}
	if (peer_role_is_pbap()) {
		pbap_handle_disconnected();
	}
	stop_media();
	k_timer_stop(&delay_timer);
}

static void security_changed(struct bt_conn *conn, bt_security_t level,
			     enum bt_security_err err)
{
	if (err == BT_SECURITY_ERR_SUCCESS && level >= BT_SECURITY_L2) {
		encrypted = true;
		record_event("encrypted");
		// Zephyr's AVRCP and BIP L2CAP servers require BT_SECURITY_L2. Wait
		// until the Rust side has encrypted the link before opening the
		// control channel so both stacks do not start SSP simultaneously.
		if (role == PEER_ROLE_AVRCP_CONTROLLER) {
			avrcp_handle_security_changed(conn);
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
	printk("READY address=%s role=%s scenario=%s\n", address,
	       role_text != NULL ? role_text : peer_role_name(role),
	       scenario_text != NULL ? scenario_text : peer_scenario_name(scenario));

	if (expected_text != NULL &&
	    bt_addr_from_str(expected_text, &expected) == 0 &&
	    bt_addr_cmp(&expected, &addrs[0].a) != 0) {
		printk("ERROR local address %s does not match %s\n", address,
		       expected_text);
		saw_error = true;
	}

	if (peer_role_is_source() && !peer_scenario_is_accepting()) {
		start_paging();
	} else if (role == PEER_ROLE_RFCOMM_CLIENT) {
		start_paging();
	} else if (role == PEER_ROLE_HFP_HF) {
		start_paging();
	} else if (role == PEER_ROLE_MAP_MCE) {
		start_paging();
	} else if (peer_role_is_hid()) {
		start_paging();
	} else if (role == PEER_ROLE_PBAP_CLIENT) {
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

	if (peer_role_is_map()) {
		if (map_register() != 0) {
			return;
		}
		started_at_ms = k_uptime_get();
		k_work_reschedule(&report_work, K_MSEC(REPORT_INTERVAL_MS));
		ready();
		return;
	}

	if (peer_role_is_hid() || peer_role_is_pbap()) {
		if (peer_role_is_hid()) {
			if (hid_register() != 0) {
				return;
			}
		} else if (pbap_register() != 0) {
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

	if (peer_role_is_avrcp()) {
		if (avrcp_register() != 0) {
			return;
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

	if (peer_role_is_hfp()) {
		if (peer_role_is_hfp_ag()) {
			if (bt_hfp_ag_register(&hfp_ag_callbacks) != 0) {
				print_error("cannot register the HFP Audio Gateway");
				return;
			}
			if (role != PEER_ROLE_A2DP_AG && role != PEER_ROLE_A2DP_SOURCE_AG) {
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

		if (role != PEER_ROLE_A2DP_HF && role != PEER_ROLE_A2DP_AG &&
		    role != PEER_ROLE_A2DP_SOURCE_AG) {
			started_at_ms = k_uptime_get();
			k_work_reschedule(&report_work, K_MSEC(REPORT_INTERVAL_MS));
			ready();
			return;
		}
	}

	if (peer_role_is_rfcomm()) {
		rfcomm_expected_length =
			(uint16_t)(target_packets * RFCOMM_CHUNK_BYTES);
		if ((size_t)rfcomm_expected_length > sizeof(rfcomm_rx)) {
			print_error("the requested RFCOMM payload is too large");
			return;
		}

		if (role == PEER_ROLE_RFCOMM_SERVER &&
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

	if (bt_sdp_register_service(peer_role_is_source() ? &a2dp_source_rec
						    : &a2dp_sink_rec) != 0) {
		print_error("cannot register the A2DP SDP record");
		return;
	}

	if (peer_scenario_is_multi_endpoint()) {
		if (bt_a2dp_register_ep(peer_role_is_source() ? &incompatible_source_ep
						      : &incompatible_sink_ep,
					BT_AVDTP_AUDIO,
					peer_role_is_source() ? BT_AVDTP_SOURCE : BT_AVDTP_SINK) != 0) {
			print_error("cannot register the incompatible endpoint");
			return;
		}
	}

	if (bt_a2dp_register_ep(peer_role_is_source() ? &sbc_source_ep : &sbc_sink_ep,
				BT_AVDTP_AUDIO,
				peer_role_is_source() ? BT_AVDTP_SOURCE : BT_AVDTP_SINK) != 0) {
		print_error("cannot register the SBC endpoint");
		return;
	}

	bt_a2dp_register_cb(&a2dp_cb);

	if (peer_role_is_source() && !peer_scenario_is_accepting()) {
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
		if (!peer_parse_role(value, &role)) {
			role_text = value;
		}
	}

	value = getenv("BT_ZEPHYR_SCENARIO");
	if (value != NULL) {
		if (!peer_parse_scenario(value, &scenario)) {
			scenario_text = value;
		}
	}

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

	value = getenv("BT_ZEPHYR_TRANSPORT");
	if (value != NULL && strcmp(value, "rfcomm") == 0) {
		transport = PEER_TRANSPORT_RFCOMM;
	}
}

int main(void)
{
	int err;

	read_environment();
	initialize_discover_param();

	printk("Zephyr peer: role=%s scenario=%s transport=%s packets=%u duration=%ums\n",
	       role_text != NULL ? role_text : peer_role_name(role),
	       scenario_text != NULL ? scenario_text : peer_scenario_name(scenario),
	       transport == PEER_TRANSPORT_RFCOMM ? "rfcomm" : "l2cap",
	       target_packets, target_duration_ms);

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
