/*
 * HID device/host peer for the BTstack interoperability tests.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "btstack.h"
#include "classic/hid_device.h"
#include "classic/hid_host.h"
#include "peer.h"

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

void peer_hid_setup(void) {
    if (role == PEER_ROLE_HID_DEVICE) {
        hid_device_setup();
    } else {
        hid_host_setup();
    }
}

void peer_hid_start(void) {
    if (role == PEER_ROLE_HID_HOST) {
        uint8_t status = hid_host_connect(rust_addr, HID_PROTOCOL_MODE_REPORT, &hid_cid);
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
    }
}

void peer_hid_write_result(FILE * output) {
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
}

void peer_hid_check_deadline(void) {
    if (!hid_connected) {
        set_error("the HID connection did not open");
    } else if (role == PEER_ROLE_HID_DEVICE &&
               (!hid_input_sent || !hid_output_received || !hid_get_report_received)) {
        set_error("the HID device session did not complete");
    } else if (role == PEER_ROLE_HID_HOST &&
               (!hid_input_report_received || !hid_set_report_ok || !hid_get_report_ok)) {
        set_error("the HID host session did not complete");
    }
}
