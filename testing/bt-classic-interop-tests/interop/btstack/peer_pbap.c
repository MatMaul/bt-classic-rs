/*
 * PBAP client peer for the BTstack interoperability tests.
 */

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "btstack.h"
#include "classic/pbap_client.h"
#include "peer.h"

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

void peer_pbap_client_setup(void) {
    l2cap_init();
    sdp_init();
    pbap_client_init();

    gap_set_local_name("bt-classic BTstack PBAP client");
    gap_set_class_of_device(0x200404);
    gap_connectable_control(1);
}

void peer_pbap_client_start(void) {
    uint8_t status = pbap_connect(pbap_packet_handler, rust_addr, &pbap_cid);
    if (status != ERROR_CODE_SUCCESS) {
        set_error("BTstack could not start the PBAP connection");
        finish(1);
    }
}

void peer_pbap_write_result(FILE * output) {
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
}

void peer_pbap_check_deadline(void) {
    if (!pbap_connected || !pbap_size_received || !pbap_phonebook_valid ||
        !pbap_listing_valid || !pbap_vcard_valid) {
        set_error("the PBAP session did not complete");
    }
}
