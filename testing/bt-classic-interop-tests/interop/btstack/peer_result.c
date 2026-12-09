/*
 * Result bookkeeping for the BTstack interoperability peer.
 *
 * The enum/name tables live here so parsing, the `--help` role list, and the
 * result writer all derive their names from the same static const data.
 */

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "peer.h"

static char events[MAX_EVENTS][EVENT_NAME_MAX];
static unsigned int event_count;
static btstack_timer_source_t finish_timer;

bool valid = true;
char error_message[256];
const char * result_path;

static const peer_role_name_t peer_roles[] = {
    { PEER_ROLE_SINK, "sink" },
    { PEER_ROLE_SOURCE, "source" },
    { PEER_ROLE_ERTM, "ertm" },
    { PEER_ROLE_RFCOMM_SERVER, "rfcomm-server" },
    { PEER_ROLE_RFCOMM_CLIENT, "rfcomm-client" },
    { PEER_ROLE_SPP_SERVER, "spp-server" },
    { PEER_ROLE_SPP_CLIENT, "spp-client" },
    { PEER_ROLE_HSP_AG, "hsp-ag" },
    { PEER_ROLE_HSP_HS, "hsp-hs" },
    { PEER_ROLE_HFP_AG, "hfp-ag" },
    { PEER_ROLE_HFP_HF, "hfp-hf" },
    { PEER_ROLE_A2DP_HF, "a2dp-hf" },
    { PEER_ROLE_A2DP_AG, "a2dp-ag" },
    { PEER_ROLE_A2DP_SOURCE_AG, "a2dp-source-ag" },
    { PEER_ROLE_AVRCP_TARGET, "avrcp-target" },
    { PEER_ROLE_AVRCP_CONTROLLER, "avrcp-controller" },
    { PEER_ROLE_HID_DEVICE, "hid-device" },
    { PEER_ROLE_HID_HOST, "hid-host" },
    { PEER_ROLE_PBAP_CLIENT, "pbap-client" },
    { PEER_ROLE_PANU, "panu" },
    { PEER_ROLE_NAP, "nap" },
    { PEER_ROLE_GN, "gn" },
};

static const peer_scenario_name_t peer_scenarios[] = {
    { PEER_SCENARIO_STREAM, "stream" },
    { PEER_SCENARIO_LIFECYCLE, "lifecycle" },
    { PEER_SCENARIO_SOURCE_LIFECYCLE, "source-lifecycle" },
    { PEER_SCENARIO_ACCEPTOR, "acceptor" },
    { PEER_SCENARIO_SIGNALING, "signaling" },
    { PEER_SCENARIO_SOURCE_RECONFIGURE, "source-reconfigure" },
    { PEER_SCENARIO_SOURCE_ABORT, "source-abort" },
    { PEER_SCENARIO_MULTI_ENDPOINT, "multi-endpoint" },
    { PEER_SCENARIO_RFCOMM_EXCHANGE, "rfcomm-exchange" },
    { PEER_SCENARIO_SPP_SESSION, "spp-session" },
    { PEER_SCENARIO_HSP_SESSION, "hsp-session" },
    { PEER_SCENARIO_HFP_SESSION, "hfp-session" },
    { PEER_SCENARIO_AVRCP_SESSION, "avrcp-session" },
    { PEER_SCENARIO_AVRCP_COVER_ART, "avrcp-cover-art" },
    { PEER_SCENARIO_HID_SESSION, "hid-session" },
    { PEER_SCENARIO_PBAP_SESSION, "pbap-session" },
    { PEER_SCENARIO_PAN_SESSION, "pan-session" },
};

const peer_role_name_t * peer_role_table(size_t * count) {
    if (count) {
        *count = sizeof(peer_roles) / sizeof(peer_roles[0]);
    }
    return peer_roles;
}

const peer_scenario_name_t * peer_scenario_table(size_t * count) {
    if (count) {
        *count = sizeof(peer_scenarios) / sizeof(peer_scenarios[0]);
    }
    return peer_scenarios;
}

const char * peer_role_name(peer_role_t value) {
    size_t count;
    const peer_role_name_t * names = peer_role_table(&count);
    for (size_t i = 0; i < count; i++) {
        if (names[i].value == value) {
            return names[i].name;
        }
    }
    return "";
}

const char * peer_scenario_name(peer_scenario_t value) {
    size_t count;
    const peer_scenario_name_t * names = peer_scenario_table(&count);
    for (size_t i = 0; i < count; i++) {
        if (names[i].value == value) {
            return names[i].name;
        }
    }
    return "";
}

bool peer_parse_role(const char * value, peer_role_t * out) {
    size_t count;
    const peer_role_name_t * names = peer_role_table(&count);
    for (size_t i = 0; i < count; i++) {
        if (strcmp(value, names[i].name) == 0) {
            *out = names[i].value;
            return true;
        }
    }
    return false;
}

bool peer_parse_scenario(const char * value, peer_scenario_t * out) {
    size_t count;
    const peer_scenario_name_t * names = peer_scenario_table(&count);
    for (size_t i = 0; i < count; i++) {
        if (strcmp(value, names[i].name) == 0) {
            *out = names[i].value;
            return true;
        }
    }
    return false;
}

void add_event(const char * name) {
    if (event_count == MAX_EVENTS) return;
    snprintf(events[event_count], EVENT_NAME_MAX, "%s", name);
    event_count++;
}

void set_error(const char * message) {
    snprintf(error_message, sizeof(error_message), "%s", message);
    valid = false;
}

void write_result(void) {
    if (!result_path) return;

    char temporary[512];
    snprintf(temporary, sizeof(temporary), "%s.tmp", result_path);
    FILE * output = fopen(temporary, "w");
    if (!output) return;

    fprintf(output, "role=%s\n", peer_role_name(role));
    fprintf(output, "scenario=%s\n", peer_scenario_name(scenario));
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
        peer_avrcp_write_result(output);
    } else if (role == PEER_ROLE_PBAP_CLIENT) {
        peer_pbap_write_result(output);
    } else if (role == PEER_ROLE_HID_DEVICE || role == PEER_ROLE_HID_HOST) {
        peer_hid_write_result(output);
    } else if (role == PEER_ROLE_PANU || role == PEER_ROLE_NAP || role == PEER_ROLE_GN) {
        fprintf(output, "pan_role=%s\n", peer_role_name(role));
        fprintf(output, "pan_connected=%s\n", pan_connected ? "true" : "false");
        fprintf(output, "pan_closed=%s\n", pan_closed ? "true" : "false");
        fprintf(output, "pan_frames_sent=%" PRIu32 "\n", pan_frames_sent);
        fprintf(output, "pan_frames_received=%" PRIu32 "\n", pan_frames_received);
        fprintf(output, "pan_bytes_received=%" PRIu32 "\n", pan_bytes_received);
        fprintf(output, "pan_net_filter_sent=%s\n",
                pan_net_filter_sent ? "true" : "false");
        fprintf(output, "pan_multicast_filter_sent=%s\n",
                pan_multicast_filter_sent ? "true" : "false");
        fprintf(output, "pan_valid=%s\n",
                (valid && pan_connected && pan_closed &&
                 pan_frames_sent == pan_expected_frames &&
                 pan_frames_received == pan_expected_frames &&
                 pan_net_filter_sent && pan_multicast_filter_sent)
                    ? "true" : "false");
    } else if (role == PEER_ROLE_HFP_AG || role == PEER_ROLE_HFP_HF) {
        fprintf(output, "hfp_slc=%s\n", hfp_slc ? "true" : "false");
        fprintf(output, "hfp_ring=%s\n", hfp_ring ? "true" : "false");
        fprintf(output, "hfp_answer=%s\n", hfp_answer ? "true" : "false");
        fprintf(output, "hfp_volume=%s\n", hfp_volume ? "true" : "false");
        fprintf(output, "hfp_audio=%s\n", hfp_audio ? "true" : "false");
        fprintf(output, "hfp_audio_rx=%" PRIu32 "\n", hfp_audio_rx);
        fprintf(output, "hfp_audio_tx=%" PRIu32 "\n", hfp_audio_tx);
        fprintf(output, "hfp_audio_valid=%s\n",
                hfp_audio_valid ? "true" : "false");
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
        fprintf(output, "hfp_audio_rx=%" PRIu32 "\n", hfp_audio_rx);
        fprintf(output, "hfp_audio_tx=%" PRIu32 "\n", hfp_audio_tx);
        fprintf(output, "hfp_audio_valid=%s\n",
                hfp_audio_valid ? "true" : "false");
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

void finish(int status) {
    write_result();
    exit(status);
}

static void finish_from_timer(btstack_timer_source_t * timer) {
    (void) timer;
    finish(0);
}

void schedule_finish(uint32_t delay_ms) {
    btstack_run_loop_remove_timer(&finish_timer);
    btstack_run_loop_set_timer_handler(&finish_timer, &finish_from_timer);
    btstack_run_loop_set_timer(&finish_timer, delay_ms);
    btstack_run_loop_add_timer(&finish_timer);
}
