/*
 * Shared interface for the Zephyr interoperability peer.
 *
 * This header holds the role/scenario model, the shared result fields used by
 * the result writer, and the small init/start/report API exposed by the
 * profile translation units. It is scoped to this peer only: the BTstack peer
 * has its own header because its stack API and output format differ.
 */

#ifndef ZEPHYR_PEER_H
#define ZEPHYR_PEER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "peer_result.h"

typedef enum {
	PEER_ROLE_SINK,
	PEER_ROLE_SOURCE,
	PEER_ROLE_RFCOMM_SERVER,
	PEER_ROLE_RFCOMM_CLIENT,
	PEER_ROLE_HFP_AG,
	PEER_ROLE_HFP_HF,
	PEER_ROLE_A2DP_HF,
	PEER_ROLE_A2DP_AG,
	PEER_ROLE_A2DP_SOURCE_AG,
	PEER_ROLE_AVRCP_TARGET,
	PEER_ROLE_AVRCP_CONTROLLER,
	PEER_ROLE_MAP_MSE,
	PEER_ROLE_MAP_MCE,
	PEER_ROLE_HID_DEVICE,
	PEER_ROLE_HID_HOST,
	PEER_ROLE_PBAP_CLIENT,
	PEER_ROLE_PBAP_SERVER,
} peer_role_t;

typedef enum {
	PEER_SCENARIO_STREAM,
	PEER_SCENARIO_LIFECYCLE,
	PEER_SCENARIO_FRAGMENTED,
	PEER_SCENARIO_NARROW_SINK,
	PEER_SCENARIO_MULTI_ENDPOINT,
	PEER_SCENARIO_SOURCE_LIFECYCLE,
	PEER_SCENARIO_SOURCE_RECONFIGURE,
	PEER_SCENARIO_SOURCE_ABORT,
	PEER_SCENARIO_DIRECT_CONNECT,
	PEER_SCENARIO_ACCEPTOR,
	PEER_SCENARIO_SIGNALING,
	PEER_SCENARIO_RFCOMM_EXCHANGE,
	PEER_SCENARIO_SPP_SESSION,
	PEER_SCENARIO_HSP_SESSION,
	PEER_SCENARIO_HFP_SESSION,
	PEER_SCENARIO_AVRCP_SESSION,
	PEER_SCENARIO_AVRCP_COVER_ART,
	PEER_SCENARIO_HID_SESSION,
	PEER_SCENARIO_PBAP_SESSION,
	PEER_SCENARIO_MAP_SESSION,
} peer_scenario_t;

typedef struct {
	peer_role_t value;
	const char *name;
} peer_role_name_t;

typedef struct {
	peer_scenario_t value;
	const char *name;
} peer_scenario_name_t;

/* OBEX bearer used by the PBAP and MAP roles. */
typedef enum {
	PEER_TRANSPORT_L2CAP,
	PEER_TRANSPORT_RFCOMM,
} peer_transport_t;

/* Runtime configuration shared by every translation unit. */
extern peer_role_t role;
extern peer_scenario_t scenario;
extern peer_transport_t transport;

/* Read-only enum/name tables. The tables themselves are static const in
 * peer_result.c; these accessors keep them in one place.
 */
const peer_role_name_t *peer_role_table(size_t *count);
const peer_scenario_name_t *peer_scenario_table(size_t *count);
const char *peer_role_name(peer_role_t value);
const char *peer_scenario_name(peer_scenario_t value);
bool peer_parse_role(const char *value, peer_role_t *out);
bool peer_parse_scenario(const char *value, peer_scenario_t *out);

/* Role predicates that preserve the combined-role grouping used by the
 * scenario dispatch.
 */
bool peer_role_is_source(void);
bool peer_role_is_rfcomm(void);
bool peer_role_is_hfp_ag(void);
bool peer_role_is_hfp_hf(void);
bool peer_role_is_hfp(void);
bool peer_role_is_avrcp(void);
bool peer_role_is_map(void);
bool peer_role_is_hid(void);
bool peer_role_is_pbap(void);

/* Scenario predicates. */
bool peer_scenario_is_accepting(void);
bool peer_scenario_is_lifecycle(void);
bool peer_scenario_is_reconfigure(void);
bool peer_scenario_is_abort(void);
bool peer_scenario_is_multi_endpoint(void);

/* Shared result fields owned by main.c and read by report_results(). */
extern uint32_t target_packets;
extern bool configured;
extern bool saw_streaming;
extern bool released;
extern bool encrypted;
extern uint32_t rtp_packets;
extern uint32_t sbc_frames_received;
extern uint32_t decoded_samples;
extern uint32_t sequence_gaps;
extern uint32_t timestamp_gaps;
extern uint32_t malformed;
extern uint32_t packets_sent;
extern uint32_t sbc_frames_sent;
extern bool encoder_ready;
extern uint32_t peer_delay_100us;
extern bool delay_received;
extern bool delay_sent;
extern bool reconfig_done;
extern uint32_t negotiated_sampling_frequency;
extern uint8_t first_payload_type;
extern uint16_t first_rtp_sequence;
extern uint32_t first_rtp_timestamp;
extern uint32_t first_rtp_ssrc;
extern uint8_t first_frames;
extern uint8_t max_frames_per_packet;
extern uint32_t max_rtp_size;
extern bool hfp_slc;
extern bool hfp_ring;
extern bool hfp_answer;
extern bool hfp_volume;
extern bool hfp_audio;
extern bool hfp_codec_msbc;
extern bool rfcomm_open;
extern bool rfcomm_echo_done;
extern bool rfcomm_valid;
extern uint32_t rfcomm_bytes_received;
extern uint32_t rfcomm_bytes_sent;

struct bt_conn;
struct net_buf_pool;

/* Shared SDP discovery buffer pool, defined by main.c. */
struct net_buf_pool *peer_sdp_discover_pool(void);

/* MAP MAS/MNS session. */
int map_register(void);
void map_handle_connected(struct bt_conn *conn);
void map_handle_mns_connected(struct bt_conn *conn);
void map_handle_disconnected(void);
bool map_session_done(void);
void map_report_results(void);

/* AVRCP 1.6 cover-art session. */
int avrcp_register(void);
void avrcp_handle_security_changed(struct bt_conn *conn);
bool avrcp_session_done(void);
void avrcp_report_results(void);

/* HID host/device session. */
int hid_register(void);
void hid_handle_connected(struct bt_conn *conn);
void hid_handle_disconnected(void);
bool hid_session_done(void);
void hid_report_results(void);

/* PBAP PCE/PSE session. */
int pbap_register(void);
void pbap_handle_connected(struct bt_conn *conn);
void pbap_handle_disconnected(void);
bool pbap_session_done(void);
void pbap_report_results(void);

#endif /* ZEPHYR_PEER_H */
