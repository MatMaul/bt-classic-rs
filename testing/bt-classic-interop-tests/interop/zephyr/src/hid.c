/*
 * HID host/device session for the Zephyr interoperability peer.
 *
 * Both roles share one small keyboard fixture. The peer deliberately keeps
 * the control channel exchange simple: the device sends an input report as
 * soon as both channels open, the host answers with SET_REPORT and GET_REPORT,
 * and the device answers GET_REPORT from the same fixture.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/classic/classic.h>
#include <zephyr/bluetooth/classic/hid.h>
#include <zephyr/bluetooth/classic/hid_device.h>
#include <zephyr/bluetooth/classic/hid_host.h>
#include <zephyr/bluetooth/classic/sdp.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/util.h>

#include "peer.h"

#define HID_DEVICE_VERSION 0x0101
#define HID_PARSER_VERSION 0x0111
#define HID_DEVICE_SUBCLASS 0x40 /* Keyboard */
#define HID_DEVICE_COUNTRY_CODE 0x00
#define HID_SUPERVISION_TIMEOUT 1000
#define HID_SSR_HOST_MAX_LATENCY 240
#define HID_SSR_HOST_MIN_TIMEOUT 0

#define HID_REPORT_ID 1
#define HID_L2CAP_PSM_CONTROL 0x0011
#define HID_L2CAP_PSM_INTERRUPT 0x0013

/* A compact keyboard descriptor that declares Report ID 1. Keeping the
 * descriptor small matters because Zephyr's SDP server has a 200-byte data
 * MTU and the HID host requests the whole optional attribute range.
 */
static const uint8_t hid_descriptor[] = {
	0x05, 0x01,       /* Usage Page (Generic Desktop) */
	0x09, 0x06,       /* Usage (Keyboard) */
	0xa1, 0x01,       /* Collection (Application) */
	0x85, 0x01,       /* Report ID (1) */
	0x05, 0x07,       /* Usage Page (Key codes) */
	0x19, 0xe0,       /* Usage Minimum (Keyboard LeftControl) */
	0x29, 0xe7,       /* Usage Maximum (Keyboard Right GUI) */
	0x15, 0x00,       /* Logical Minimum (0) */
	0x25, 0x01,       /* Logical Maximum (1) */
	0x75, 0x01,       /* Report Size (1) */
	0x95, 0x08,       /* Report Count (8) */
	0x81, 0x02,       /* Input (Data, Variable, Absolute) */
	0x95, 0x01,       /* Report Count (1) */
	0x75, 0x08,       /* Report Size (8) */
	0x81, 0x01,       /* Input (Constant) */
	0xc0,             /* End Collection */
};

/* The keyboard report the Rust host and device fixtures agree on. */
static const uint8_t hid_input_report[8] = {
	0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static struct bt_sdp_attribute hid_attrs[] = {
	BT_SDP_NEW_SERVICE,
	BT_SDP_LIST(
		BT_SDP_ATTR_SVCLASS_ID_LIST,
		BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 3),
		BT_SDP_DATA_ELEM_LIST(
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
			BT_SDP_ARRAY_16(BT_SDP_HID_SVCLASS)
		}
		)
	),
	BT_SDP_LIST(
		BT_SDP_ATTR_PROTO_DESC_LIST,
		BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 13),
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
				BT_SDP_ARRAY_16(HID_L2CAP_PSM_CONTROL)
			}
			)
		},
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 3),
			BT_SDP_DATA_ELEM_LIST(
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
				BT_SDP_ARRAY_16(BT_SDP_PROTO_HID)
			}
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
				BT_SDP_ARRAY_16(BT_SDP_HID_SVCLASS)
			},
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
				BT_SDP_ARRAY_16(HID_DEVICE_VERSION)
			}
			)
		}
		)
	),
	BT_SDP_LIST(
		BT_SDP_ATTR_ADD_PROTO_DESC_LIST,
		BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 15),
		BT_SDP_DATA_ELEM_LIST(
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 13),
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
					BT_SDP_ARRAY_16(HID_L2CAP_PSM_INTERRUPT)
				}
				)
			},
			{
				BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 3),
				BT_SDP_DATA_ELEM_LIST(
				{
					BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
					BT_SDP_ARRAY_16(BT_SDP_PROTO_HID)
				}
				)
			}
			)
		}
		)
	),
	{
		BT_SDP_ATTR_HID_DEVICE_RELEASE_NUMBER,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
			BT_SDP_ARRAY_16(HID_DEVICE_VERSION)
		}
	},
	{
		BT_SDP_ATTR_HID_PARSER_VERSION,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
			BT_SDP_ARRAY_16(HID_PARSER_VERSION)
		}
	},
	{
		BT_SDP_ATTR_HID_DEVICE_SUBCLASS,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT8),
			BT_SDP_ARRAY_8(HID_DEVICE_SUBCLASS)
		}
	},
	{
		BT_SDP_ATTR_HID_COUNTRY_CODE,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT8),
			BT_SDP_ARRAY_8(HID_DEVICE_COUNTRY_CODE)
		}
	},
	{
		BT_SDP_ATTR_HID_VIRTUAL_CABLE,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_BOOL),
			BT_SDP_ARRAY_8(0x01)
		}
	},
	{
		BT_SDP_ATTR_HID_RECONNECT_INITIATE,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_BOOL),
			BT_SDP_ARRAY_8(0x01)
		}
	},
	BT_SDP_LIST(
		BT_SDP_ATTR_HID_DESCRIPTOR_LIST,
		BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ16, sizeof(hid_descriptor) + 8),
		BT_SDP_DATA_ELEM_LIST(
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ16, sizeof(hid_descriptor) + 5),
			BT_SDP_DATA_ELEM_LIST(
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UINT8),
				BT_SDP_ARRAY_8(0x22)
			},
			{
				BT_SDP_TYPE_SIZE_VAR(BT_SDP_TEXT_STR16, sizeof(hid_descriptor)),
				hid_descriptor
			}
			)
		}
		)
	),
	{
		BT_SDP_ATTR_HID_BOOT_DEVICE,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_BOOL),
			BT_SDP_ARRAY_8(0x01)
		}
	},
	{
		BT_SDP_ATTR_HID_PROFILE_VERSION,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
			BT_SDP_ARRAY_16(HID_DEVICE_VERSION)
		}
	},
	{
		BT_SDP_ATTR_HID_REMOTE_WAKEUP,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_BOOL),
			BT_SDP_ARRAY_8(0x01)
		}
	},
	{
		BT_SDP_ATTR_HID_NORMALLY_CONNECTABLE,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_BOOL),
			BT_SDP_ARRAY_8(0x01)
		}
	},
	{
		BT_SDP_ATTR_HID_SUPERVISION_TIMEOUT,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
			BT_SDP_ARRAY_16(HID_SUPERVISION_TIMEOUT)
		}
	},
	{
		BT_SDP_ATTR_HID_SSR_HOST_MAX_LATENCY,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
			BT_SDP_ARRAY_16(HID_SSR_HOST_MAX_LATENCY)
		}
	},
	{
		BT_SDP_ATTR_HID_SSR_HOST_MIN_TIMEOUT,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
			BT_SDP_ARRAY_16(HID_SSR_HOST_MIN_TIMEOUT)
		}
	},
};

static struct bt_sdp_record hid_rec = BT_SDP_RECORD(hid_attrs);

static struct bt_hid_host *hid_host;
static struct bt_hid_device *hid_device;
static bool hid_started;

bool hid_connected;
bool hid_input_sent;
bool hid_input_report_received;
bool hid_output_received;
bool hid_get_report_received;
bool hid_set_report_ok;
bool hid_get_report_ok;
bool hid_disconnected;

static bool hid_input_report_valid(struct net_buf *buf)
{
	return buf != NULL && buf->len == sizeof(hid_input_report) &&
	       memcmp(buf->data, hid_input_report, sizeof(hid_input_report)) == 0;
}

static int hid_device_set_report_cb(struct bt_hid_device *hid, uint8_t type,
				    struct net_buf *buf)
{
	ARG_UNUSED(hid);

	if (type != BT_HID_REPORT_TYPE_OUTPUT || buf == NULL ||
	    buf->len != 2 || buf->data[0] != HID_REPORT_ID ||
	    buf->data[1] != 0x02) {
		print_error("unexpected HID SET_REPORT payload");
		return -EINVAL;
	}

	hid_output_received = true;
	record_event("hid-output");
	return 0;
}

static int hid_device_get_report_cb(struct bt_hid_device *hid, uint8_t type,
				    bool size_present, struct net_buf *req,
				    struct net_buf *rsp)
{
	uint8_t report_id;

	ARG_UNUSED(hid);
	ARG_UNUSED(size_present);

	if (req == NULL || req->len < 1) {
		return -EINVAL;
	}

	report_id = net_buf_pull_u8(req);
	if (type != BT_HID_REPORT_TYPE_INPUT || report_id != HID_REPORT_ID) {
		return -ENOENT;
	}

	net_buf_add_u8(rsp, HID_REPORT_ID);
	net_buf_add_mem(rsp, hid_input_report, sizeof(hid_input_report));

	hid_get_report_received = true;
	record_event("hid-get-report");
	return 0;
}

static int hid_device_set_protocol_cb(struct bt_hid_device *hid, uint8_t protocol)
{
	ARG_UNUSED(hid);

	return protocol == BT_HID_PROTOCOL_REPORT_MODE ? 0 : -ENOTSUP;
}

static void hid_device_send_input(struct bt_hid_device *hid)
{
	struct net_buf *buf;

	buf = bt_hid_device_create_pdu(NULL);
	if (buf == NULL) {
		print_error("cannot allocate the HID input report");
		return;
	}

	net_buf_add_u8(buf, HID_REPORT_ID);
	net_buf_add_mem(buf, hid_input_report, sizeof(hid_input_report));

	if (bt_hid_device_input_report(hid, buf) != 0) {
		net_buf_unref(buf);
		print_error("cannot send the HID input report");
		return;
	}

	hid_input_sent = true;
	record_event("hid-input-sent");
}

static void hid_device_connected_cb(struct bt_hid_device *hid)
{
	hid_connected = true;
	record_event("hid-connected");
	hid_device_send_input(hid);
}

static void hid_device_disconnected_cb(struct bt_hid_device *hid)
{
	ARG_UNUSED(hid);

	hid_disconnected = true;
	record_event("hid-closed");
}

static const struct bt_hid_device_cb hid_device_cb = {
	.connected = hid_device_connected_cb,
	.disconnected = hid_device_disconnected_cb,
	.set_report = hid_device_set_report_cb,
	.get_report = hid_device_get_report_cb,
	.set_protocol = hid_device_set_protocol_cb,
};

static void hid_host_connected_cb(struct bt_hid_host *hid)
{
	struct net_buf *buf;

	hid_connected = true;
	record_event("hid-connected");

	buf = bt_hid_host_create_pdu(NULL);
	if (buf == NULL) {
		print_error("cannot allocate the HID SET_REPORT");
		return;
	}
	net_buf_add_u8(buf, 0x02);

	if (bt_hid_host_set_report(hid, BT_HID_REPORT_TYPE_OUTPUT, buf) != 0) {
		net_buf_unref(buf);
		print_error("cannot send the HID SET_REPORT");
	}
}

static void hid_host_disconnected_cb(struct bt_hid_host *hid)
{
	ARG_UNUSED(hid);

	hid_disconnected = true;
	record_event("hid-closed");
}

static void hid_host_input_report_cb(struct bt_hid_host *hid, struct net_buf *buf)
{
	ARG_UNUSED(hid);

	if (!hid_input_report_valid(buf)) {
		print_error("unexpected HID input report");
		return;
	}

	hid_input_report_received = true;
	record_event("hid-input-report");
}

static void hid_host_set_report_cb(struct bt_hid_host *hid, uint8_t result_code)
{
	if (result_code != BT_HID_HS_RSP_SUCCESS) {
		print_error("the HID SET_REPORT was rejected");
		return;
	}

	hid_set_report_ok = true;
	record_event("hid-set-report");

	/* Report ID 0 omits the field: the Rust device does not declare IDs. */
	if (bt_hid_host_get_report(hid, BT_HID_REPORT_TYPE_INPUT, 0, 0) != 0) {
		print_error("cannot send the HID GET_REPORT");
	}
}

static void hid_host_get_report_cb(struct bt_hid_host *hid, uint8_t result_code,
				   uint8_t type, struct net_buf *buf)
{
	ARG_UNUSED(hid);

	if (result_code != BT_HID_HS_RSP_SUCCESS ||
	    type != BT_HID_REPORT_TYPE_INPUT ||
	    buf == NULL || buf->len != sizeof(hid_input_report) ||
	    memcmp(buf->data, hid_input_report, sizeof(hid_input_report)) != 0) {
		print_error("unexpected HID GET_REPORT response");
		return;
	}

	hid_get_report_ok = true;
	record_event("hid-get-report-response");
}

static const struct bt_hid_host_cb hid_host_cb = {
	.connected = hid_host_connected_cb,
	.disconnected = hid_host_disconnected_cb,
	.input_report = hid_host_input_report_cb,
	.set_report = hid_host_set_report_cb,
	.get_report = hid_host_get_report_cb,
};

int hid_register(void)
{
	if (role == PEER_ROLE_HID_DEVICE) {
		if (bt_hid_device_register(&hid_device_cb) != 0) {
			print_error("cannot register the HID Device");
			return -1;
		}
		if (bt_sdp_register_service(&hid_rec) != 0) {
			print_error("cannot register the HID SDP record");
			return -1;
		}
	} else if (bt_hid_host_register(&hid_host_cb) != 0) {
		print_error("cannot register the HID Host");
		return -1;
	}

	return 0;
}

void hid_handle_connected(struct bt_conn *conn)
{
	if (hid_started) {
		return;
	}
	hid_started = true;

	if (role == PEER_ROLE_HID_DEVICE) {
		if (bt_hid_device_connect(conn, &hid_device) != 0) {
			print_error("cannot open the HID Device channels");
		}
	} else if (bt_hid_host_connect(conn, &hid_host) != 0) {
		print_error("cannot open the HID Host channels");
	}
}

void hid_handle_disconnected(void)
{
	hid_disconnected = true;
}

bool hid_session_done(void)
{
	if (role == PEER_ROLE_HID_DEVICE) {
		return hid_connected && hid_input_sent && hid_output_received &&
		       hid_get_report_received;
	}

	return hid_connected && hid_input_report_received && hid_set_report_ok &&
	       hid_get_report_ok;
}

void hid_report_results(void)
{
	bool valid = !saw_error && hid_connected;

	if (role == PEER_ROLE_HID_DEVICE) {
		valid = valid && hid_input_sent && hid_output_received &&
			hid_get_report_received;
	} else {
		valid = valid && hid_input_report_received && hid_set_report_ok &&
			hid_get_report_ok;
	}

	printk("RESULT hid_connected=%s\n", hid_connected ? "true" : "false");
	printk("RESULT hid_input_sent=%s\n", hid_input_sent ? "true" : "false");
	printk("RESULT hid_input_report_received=%s\n",
	       hid_input_report_received ? "true" : "false");
	printk("RESULT hid_output_received=%s\n",
	       hid_output_received ? "true" : "false");
	printk("RESULT hid_get_report_received=%s\n",
	       hid_get_report_received ? "true" : "false");
	printk("RESULT hid_set_report_ok=%s\n",
	       hid_set_report_ok ? "true" : "false");
	printk("RESULT hid_get_report_ok=%s\n",
	       hid_get_report_ok ? "true" : "false");
	printk("RESULT hid_valid=%s\n", valid ? "true" : "false");
	peer_print_result_tail();
}
