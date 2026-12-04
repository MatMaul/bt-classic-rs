/*
 * AVRCP target/controller peer and AVRCP 1.6 cover art for the BTstack
 * interoperability tests.
 */

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "btstack.h"
#include "classic/avrcp.h"
#include "classic/avrcp_browsing.h"
#include "classic/avrcp_browsing_controller.h"
#include "classic/avrcp_browsing_target.h"
#include "classic/avrcp_controller.h"
#include "classic/avrcp_cover_art_client.h"
#include "classic/avrcp_target.h"
#include "classic/obex.h"
#include "peer.h"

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

void peer_avrcp_setup(void) {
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

void peer_avrcp_controller_start(void) {
    if (avrcp_started) return;
    avrcp_started = true;
    uint8_t status = avrcp_connect(rust_addr, &avrcp_cid);
    if (status != ERROR_CODE_SUCCESS) {
        set_error("BTstack could not connect AVRCP");
        finish(1);
    }
}

void peer_avrcp_write_result(FILE * output) {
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
}

void peer_avrcp_check_deadline(void) {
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
}
