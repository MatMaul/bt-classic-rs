/*
 * Result bookkeeping for the Zephyr interoperability peer.
 *
 * The enum/name tables live here so environment parsing, the startup banner,
 * and the result writer all derive their names from the same static const data.
 */

#include <stdint.h>
#include <string.h>

#include <zephyr/sys/printk.h>
#include <zephyr/sys/util.h>

#include "peer.h"

static char events[EVENT_TEXT_LEN];
static bool reported;

bool saw_error;

static const peer_role_name_t peer_roles[] = {
	{PEER_ROLE_SINK, "sink"},
	{PEER_ROLE_SOURCE, "source"},
	{PEER_ROLE_RFCOMM_SERVER, "rfcomm-server"},
	{PEER_ROLE_RFCOMM_CLIENT, "rfcomm-client"},
	{PEER_ROLE_HFP_AG, "hfp-ag"},
	{PEER_ROLE_HFP_HF, "hfp-hf"},
	{PEER_ROLE_A2DP_HF, "a2dp-hf"},
	{PEER_ROLE_A2DP_AG, "a2dp-ag"},
	{PEER_ROLE_A2DP_SOURCE_AG, "a2dp-source-ag"},
	{PEER_ROLE_AVRCP_TARGET, "avrcp-target"},
	{PEER_ROLE_AVRCP_CONTROLLER, "avrcp-controller"},
	{PEER_ROLE_MAP_MSE, "map-mse"},
	{PEER_ROLE_MAP_MCE, "map-mce"},
	{PEER_ROLE_HID_DEVICE, "hid-device"},
	{PEER_ROLE_HID_HOST, "hid-host"},
	{PEER_ROLE_PBAP_CLIENT, "pbap-client"},
	{PEER_ROLE_PBAP_SERVER, "pbap-server"},
};

static const peer_scenario_name_t peer_scenarios[] = {
	{PEER_SCENARIO_STREAM, "stream"},
	{PEER_SCENARIO_LIFECYCLE, "lifecycle"},
	{PEER_SCENARIO_FRAGMENTED, "fragmented"},
	{PEER_SCENARIO_NARROW_SINK, "narrow-sink"},
	{PEER_SCENARIO_MULTI_ENDPOINT, "multi-endpoint"},
	{PEER_SCENARIO_SOURCE_LIFECYCLE, "source-lifecycle"},
	{PEER_SCENARIO_SOURCE_RECONFIGURE, "source-reconfigure"},
	{PEER_SCENARIO_SOURCE_ABORT, "source-abort"},
	{PEER_SCENARIO_DIRECT_CONNECT, "direct-connect"},
	{PEER_SCENARIO_ACCEPTOR, "acceptor"},
	{PEER_SCENARIO_SIGNALING, "signaling"},
	{PEER_SCENARIO_RFCOMM_EXCHANGE, "rfcomm-exchange"},
	{PEER_SCENARIO_SPP_SESSION, "spp-session"},
	{PEER_SCENARIO_HSP_SESSION, "hsp-session"},
	{PEER_SCENARIO_HFP_SESSION, "hfp-session"},
	{PEER_SCENARIO_AVRCP_SESSION, "avrcp-session"},
	{PEER_SCENARIO_AVRCP_COVER_ART, "avrcp-cover-art"},
	{PEER_SCENARIO_HID_SESSION, "hid-session"},
	{PEER_SCENARIO_PBAP_SESSION, "pbap-session"},
	{PEER_SCENARIO_MAP_SESSION, "map-session"},
};

const peer_role_name_t *peer_role_table(size_t *count)
{
	if (count != NULL) {
		*count = ARRAY_SIZE(peer_roles);
	}
	return peer_roles;
}

const peer_scenario_name_t *peer_scenario_table(size_t *count)
{
	if (count != NULL) {
		*count = ARRAY_SIZE(peer_scenarios);
	}
	return peer_scenarios;
}

const char *peer_role_name(peer_role_t value)
{
	size_t count;
	const peer_role_name_t *names = peer_role_table(&count);

	for (size_t index = 0; index < count; index++) {
		if (names[index].value == value) {
			return names[index].name;
		}
	}
	return "";
}

const char *peer_scenario_name(peer_scenario_t value)
{
	size_t count;
	const peer_scenario_name_t *names = peer_scenario_table(&count);

	for (size_t index = 0; index < count; index++) {
		if (names[index].value == value) {
			return names[index].name;
		}
	}
	return "";
}

bool peer_parse_role(const char *value, peer_role_t *out)
{
	size_t count;
	const peer_role_name_t *names = peer_role_table(&count);

	for (size_t index = 0; index < count; index++) {
		if (strcmp(value, names[index].name) == 0) {
			*out = names[index].value;
			return true;
		}
	}
	return false;
}

bool peer_parse_scenario(const char *value, peer_scenario_t *out)
{
	size_t count;
	const peer_scenario_name_t *names = peer_scenario_table(&count);

	for (size_t index = 0; index < count; index++) {
		if (strcmp(value, names[index].name) == 0) {
			*out = names[index].value;
			return true;
		}
	}
	return false;
}

bool peer_role_is_source(void)
{
	return role == PEER_ROLE_SOURCE || role == PEER_ROLE_A2DP_SOURCE_AG;
}

bool peer_role_is_rfcomm(void)
{
	return role == PEER_ROLE_RFCOMM_SERVER || role == PEER_ROLE_RFCOMM_CLIENT;
}

bool peer_role_is_hfp_ag(void)
{
	return role == PEER_ROLE_HFP_AG || role == PEER_ROLE_A2DP_AG ||
	       role == PEER_ROLE_A2DP_SOURCE_AG;
}

bool peer_role_is_hfp_hf(void)
{
	return role == PEER_ROLE_HFP_HF || role == PEER_ROLE_A2DP_HF;
}

bool peer_role_is_hfp(void)
{
	return peer_role_is_hfp_ag() || peer_role_is_hfp_hf();
}

bool peer_role_is_avrcp(void)
{
	return role == PEER_ROLE_AVRCP_TARGET || role == PEER_ROLE_AVRCP_CONTROLLER;
}

bool peer_role_is_map(void)
{
	return role == PEER_ROLE_MAP_MSE || role == PEER_ROLE_MAP_MCE;
}

bool peer_role_is_hid(void)
{
	return role == PEER_ROLE_HID_DEVICE || role == PEER_ROLE_HID_HOST;
}

bool peer_role_is_pbap(void)
{
	return role == PEER_ROLE_PBAP_CLIENT || role == PEER_ROLE_PBAP_SERVER;
}

bool peer_scenario_is_accepting(void)
{
	return scenario == PEER_SCENARIO_ACCEPTOR ||
	       scenario == PEER_SCENARIO_SIGNALING ||
	       (peer_role_is_source() && scenario == PEER_SCENARIO_MULTI_ENDPOINT);
}

bool peer_scenario_is_lifecycle(void)
{
	return scenario == PEER_SCENARIO_LIFECYCLE ||
	       scenario == PEER_SCENARIO_SOURCE_LIFECYCLE;
}

bool peer_scenario_is_reconfigure(void)
{
	return scenario == PEER_SCENARIO_SOURCE_RECONFIGURE;
}

bool peer_scenario_is_abort(void)
{
	return scenario == PEER_SCENARIO_SOURCE_ABORT;
}

bool peer_scenario_is_multi_endpoint(void)
{
	return scenario == PEER_SCENARIO_MULTI_ENDPOINT;
}

void record_event(const char *name)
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

void print_error(const char *message)
{
	saw_error = true;
	printk("ERROR %s\n", message);
}

void peer_print_result_tail(void)
{
	printk("RESULT encrypted=%s\n", encrypted ? "true" : "false");
	printk("RESULT events=%s\n", events);
	printk("RESULT done=true\n");
}

bool peer_results_reported(void)
{
	return reported;
}

void report_results(void)
{
	bool valid;

	if (reported) {
		return;
	}
	reported = true;

	if (peer_role_is_map()) {
		map_report_results();
		return;
	}

	if (peer_role_is_hid()) {
		hid_report_results();
		return;
	}

	if (peer_role_is_pbap()) {
		pbap_report_results();
		return;
	}

	if (role == PEER_ROLE_A2DP_HF || role == PEER_ROLE_A2DP_AG) {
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
		peer_print_result_tail();
		return;
	}

	if (role == PEER_ROLE_A2DP_SOURCE_AG) {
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
		peer_print_result_tail();
		return;
	}

	if (peer_role_is_hfp()) {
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
		peer_print_result_tail();
		return;
	}

	if (peer_role_is_avrcp()) {
		avrcp_report_results();
		return;
	}

	if (peer_role_is_rfcomm()) {
		bool rfcomm_valid_result =
			!saw_error && rfcomm_open && rfcomm_echo_done && rfcomm_valid;

		printk("RESULT rfcomm_open=%s\n", rfcomm_open ? "true" : "false");
		printk("RESULT rfcomm_bytes_received=%u\n", rfcomm_bytes_received);
		printk("RESULT rfcomm_bytes_sent=%u\n", rfcomm_bytes_sent);
		printk("RESULT rfcomm_valid=%s\n",
		       rfcomm_valid_result ? "true" : "false");
		peer_print_result_tail();
		return;
	}

	if (peer_role_is_source()) {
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
	peer_print_result_tail();
}
