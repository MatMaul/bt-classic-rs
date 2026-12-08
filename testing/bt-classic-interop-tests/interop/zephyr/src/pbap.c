/*
 * PBAP PCE/PSE session for the Zephyr interoperability peer.
 *
 * The peer runs the same small phonebook sequence in both directions. The PSE
 * answers the Rust client's size query, phonebook pull, folder navigation,
 * listing, and vCard pull from one deterministic database. The PCE discovers
 * the Rust PSE record over SDP, opens the OBEX channel in ERTM, and drives the
 * same sequence.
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
#include <zephyr/bluetooth/classic/obex.h>
#include <zephyr/bluetooth/classic/pbap.h>
#include <zephyr/bluetooth/classic/sdp.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/util.h>

#include "peer.h"

#define PBAP_PHONEBOOK_SIZE 2

static const char pbap_phonebook[] =
	"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Alice\r\nTEL:12345\r\nEND:VCARD\r\n"
	"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob\r\nTEL:67890\r\nEND:VCARD\r\n";

static const char pbap_listing[] =
	"<vCard-listing version=\"1.0\">"
	"<card handle=\"1.vcf\" name=\"Alice\"/>"
	"<card handle=\"2.vcf\" name=\"Bob\"/>"
	"</vCard-listing>";

static const char pbap_vcard[] =
	"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Alice\r\nTEL:12345\r\nEND:VCARD\r\n";

bool pbap_connected;
bool pbap_disconnected;
bool pbap_phonebook_pulled;
bool pbap_listing_pulled;
bool pbap_vcard_pulled;
bool pbap_size_ok;
bool pbap_phonebook_valid;
bool pbap_listing_valid;
bool pbap_vcard_valid;
bool pbap_done;

static uint16_t pbap_size;
static uint16_t pbap_phonebook_bytes;
static uint16_t pbap_listing_bytes;
static uint16_t pbap_vcard_bytes;

static struct bt_pbap_pce pbap_pce;
static struct bt_pbap_pse pbap_pse;
static struct bt_pbap_pse_l2cap pse_l2cap;
static struct bt_pbap_pse_rfcomm pse_rfcomm;

static uint32_t pce_conn_id;
static uint16_t pse_peer_mopl;
static bool pce_started;
static bool pse_disconnect_seen;

typedef enum {
	PCE_STEP_SIZE,
	PCE_STEP_PHONEBOOK,
	PCE_STEP_ROOT_1,
	PCE_STEP_TELECOM_1,
	PCE_STEP_LISTING,
	PCE_STEP_ROOT_2,
	PCE_STEP_TELECOM_2,
	PCE_STEP_PB,
	PCE_STEP_VCARD,
	PCE_STEP_DISCONNECT,
} pce_step_t;

static pce_step_t pce_step;

struct app_param_scan {
	bool size_request;
	bool has_phonebook_size;
	uint16_t phonebook_size;
};

static bool app_param_scan_cb(struct bt_obex_tlv *tlv, void *user_data)
{
	struct app_param_scan *scan = user_data;

	if (tlv == NULL || tlv->data == NULL) {
		return true;
	}

	if (tlv->type == BT_PBAP_APPL_PARAM_TAG_ID_MAX_LIST_COUNT &&
	    tlv->data_len == sizeof(uint16_t)) {
		uint16_t count = ((uint16_t)tlv->data[0] << 8) | tlv->data[1];

		if (count == 0) {
			scan->size_request = true;
		}
	} else if (tlv->type == BT_PBAP_APPL_PARAM_TAG_ID_PHONEBOOK_SIZE &&
		   tlv->data_len == sizeof(uint16_t)) {
		scan->phonebook_size = ((uint16_t)tlv->data[0] << 8) | tlv->data[1];
		scan->has_phonebook_size = true;
	}

	return true;
}

static void scan_app_params(struct net_buf *buf, struct app_param_scan *scan)
{
	uint16_t length;
	const uint8_t *data;

	memset(scan, 0, sizeof(*scan));

	if (buf == NULL ||
	    bt_obex_get_header_app_param(buf, &length, &data) != 0) {
		return;
	}

	(void)bt_obex_tlv_parse(length, data, app_param_scan_cb, scan);
}

static bool buffer_contains(const uint8_t *haystack, size_t haystack_len,
			    const char *needle)
{
	size_t needle_len = strlen(needle);

	if (needle_len == 0 || needle_len > haystack_len) {
		return false;
	}

	for (size_t index = 0; index + needle_len <= haystack_len; index++) {
		if (memcmp(&haystack[index], needle, needle_len) == 0) {
			return true;
		}
	}

	return false;
}

/* ------------------------------------------------------------------------- */
/* PCE                                                                       */
/* ------------------------------------------------------------------------- */

static int pce_add_name(struct net_buf *buf, const char *name)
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

static int pce_add_type(struct net_buf *buf, const char *type)
{
	return bt_obex_add_header_type(buf, (uint16_t)(strlen(type) + 1),
				       (const uint8_t *)type);
}

static struct net_buf *pce_new_request(void)
{
	struct net_buf *buf = bt_pbap_pce_create_pdu(&pbap_pce, NULL);

	if (buf != NULL && bt_obex_add_header_conn_id(buf, pce_conn_id) != 0) {
		net_buf_unref(buf);
		return NULL;
	}

	return buf;
}

static int pce_send_pull(const char *type, const char *name, bool size_request)
{
	struct net_buf *buf;
	int err;

	buf = pce_new_request();
	if (buf == NULL) {
		return -ENOMEM;
	}

	err = pce_add_name(buf, name);
	if (err == 0) {
		err = pce_add_type(buf, type);
	}
	if (err == 0) {
		err = bt_obex_add_header_srm(buf, 0x01);
	}
	if (err == 0 && size_request) {
		uint8_t zero[2] = {0x00, 0x00};
		struct bt_obex_tlv param = {
			.type = BT_PBAP_APPL_PARAM_TAG_ID_MAX_LIST_COUNT,
			.data_len = sizeof(zero),
			.data = zero,
		};

		err = bt_obex_add_header_app_param(buf, 1, &param);
	}
	if (err != 0) {
		net_buf_unref(buf);
		return err;
	}

	if (strcmp(type, BT_PBAP_PULL_PHONE_BOOK_TYPE) == 0) {
		return bt_pbap_pce_pull_phone_book(&pbap_pce, buf);
	}
	if (strcmp(type, BT_PBAP_PULL_VCARD_LISTING_TYPE) == 0) {
		return bt_pbap_pce_pull_vcard_listing(&pbap_pce, buf);
	}
	if (strcmp(type, BT_PBAP_PULL_VCARD_ENTRY_TYPE) == 0) {
		return bt_pbap_pce_pull_vcard_entry(&pbap_pce, buf);
	}

	net_buf_unref(buf);
	return -EINVAL;
}

static int pce_set_path(const char *name)
{
	struct net_buf *buf;
	int err;

	buf = pce_new_request();
	if (buf == NULL) {
		return -ENOMEM;
	}

	if (name != NULL && name[0] != '\0') {
		err = pce_add_name(buf, name);
		if (err != 0) {
			net_buf_unref(buf);
			return err;
		}
	}

	return bt_pbap_pce_set_phone_book(
		&pbap_pce, BT_PBAP_SET_PHONE_BOOK_FLAGS_DOWN_OR_ROOT, buf);
}

static int pce_get_body(struct net_buf *buf, const uint8_t **body,
			uint16_t *length)
{
	if (buf == NULL) {
		return -EINVAL;
	}

	return bt_obex_get_header_end_body(buf, length, body);
}

static void pce_pull_phonebook_cb(struct bt_pbap_pce *pce, uint8_t rsp_code,
				  struct net_buf *buf)
{
	const uint8_t *body;
	uint16_t length;

	ARG_UNUSED(pce);

	if (rsp_code != BT_PBAP_RSP_CODE_SUCCESS) {
		print_error("the PBAP phonebook-sized request failed");
		return;
	}

	if (pce_step == PCE_STEP_SIZE) {
		struct app_param_scan scan;

		scan_app_params(buf, &scan);
		if (!scan.has_phonebook_size) {
			print_error("the PBAP size response has no PhonebookSize");
			return;
		}

		pbap_size = scan.phonebook_size;
		pbap_size_ok = pbap_size == PBAP_PHONEBOOK_SIZE;
		if (!pbap_size_ok) {
			print_error("unexpected PBAP phonebook size");
			return;
		}

		pce_step = PCE_STEP_PHONEBOOK;
		if (pce_send_pull(BT_PBAP_PULL_PHONE_BOOK_TYPE, "telecom/pb.vcf",
				  false) != 0) {
			print_error("cannot pull the PBAP phonebook");
		}
		return;
	}

	if (pce_get_body(buf, &body, &length) != 0) {
		print_error("the PBAP phonebook response was invalid");
		return;
	}

	pbap_phonebook_pulled = true;
	pbap_phonebook_bytes = length;
	pbap_phonebook_valid = buffer_contains(body, length, "BEGIN:VCARD") &&
			       buffer_contains(body, length, "FN:Alice") &&
			       buffer_contains(body, length, "FN:Bob");
	if (!pbap_phonebook_valid) {
		print_error("the PBAP phonebook did not contain both contacts");
		return;
	}

	pce_step = PCE_STEP_ROOT_1;
	if (pce_set_path(NULL) != 0) {
		print_error("cannot send the first PBAP SETPATH");
	}
}

static void pce_pull_listing_cb(struct bt_pbap_pce *pce, uint8_t rsp_code,
				struct net_buf *buf)
{
	const uint8_t *body;
	uint16_t length;

	ARG_UNUSED(pce);

	if (rsp_code != BT_PBAP_RSP_CODE_SUCCESS ||
	    pce_get_body(buf, &body, &length) != 0) {
		print_error("the PBAP vCard listing was invalid");
		return;
	}

	pbap_listing_pulled = true;
	pbap_listing_bytes = length;
	pbap_listing_valid = buffer_contains(body, length, "1.vcf") &&
			     buffer_contains(body, length, "2.vcf") &&
			     buffer_contains(body, length, "Alice") &&
			     buffer_contains(body, length, "Bob");
	if (!pbap_listing_valid) {
		print_error("the PBAP listing did not contain both cards");
		return;
	}

	pce_step = PCE_STEP_ROOT_2;
	if (pce_set_path(NULL) != 0) {
		print_error("cannot return to the PBAP root");
	}
}

static void pce_pull_vcard_cb(struct bt_pbap_pce *pce, uint8_t rsp_code,
			      struct net_buf *buf)
{
	const uint8_t *body;
	uint16_t length;

	ARG_UNUSED(pce);

	if (rsp_code != BT_PBAP_RSP_CODE_SUCCESS ||
	    pce_get_body(buf, &body, &length) != 0) {
		print_error("the PBAP vCard response was invalid");
		return;
	}

	pbap_vcard_pulled = true;
	pbap_vcard_bytes = length;
	pbap_vcard_valid = buffer_contains(body, length, "BEGIN:VCARD") &&
			   buffer_contains(body, length, "FN:Alice");
	if (!pbap_vcard_valid) {
		print_error("the PBAP vCard did not contain the first contact");
		return;
	}

	pce_step = PCE_STEP_DISCONNECT;
	if (bt_pbap_pce_disconnect(&pbap_pce, NULL) != 0) {
		print_error("cannot disconnect the PBAP session");
	}
}

static void pce_set_phone_book_cb(struct bt_pbap_pce *pce, uint8_t rsp_code,
				  struct net_buf *buf)
{
	ARG_UNUSED(pce);
	ARG_UNUSED(buf);

	if (rsp_code != BT_PBAP_RSP_CODE_SUCCESS) {
		print_error("the PBAP SETPATH was rejected");
		return;
	}

	switch (pce_step) {
	case PCE_STEP_ROOT_1:
		pce_step = PCE_STEP_TELECOM_1;
		if (pce_set_path("telecom") != 0) {
			print_error("cannot enter the PBAP telecom folder");
		}
		break;
	case PCE_STEP_TELECOM_1:
		pce_step = PCE_STEP_LISTING;
		if (pce_send_pull(BT_PBAP_PULL_VCARD_LISTING_TYPE, "pb", false) != 0) {
			print_error("cannot pull the PBAP vCard listing");
		}
		break;
	case PCE_STEP_ROOT_2:
		pce_step = PCE_STEP_TELECOM_2;
		if (pce_set_path("telecom") != 0) {
			print_error("cannot return to the PBAP telecom folder");
		}
		break;
	case PCE_STEP_TELECOM_2:
		pce_step = PCE_STEP_PB;
		if (pce_set_path("pb") != 0) {
			print_error("cannot enter the PBAP phonebook folder");
		}
		break;
	case PCE_STEP_PB:
		pce_step = PCE_STEP_VCARD;
		if (pce_send_pull(BT_PBAP_PULL_VCARD_ENTRY_TYPE, "1.vcf", false) != 0) {
			print_error("cannot pull the PBAP vCard");
		}
		break;
	default:
		print_error("unexpected PBAP SETPATH response");
		break;
	}
}

static void pce_connect_cb(struct bt_pbap_pce *pce, uint8_t rsp_code,
			   uint8_t version, uint16_t mopl, struct net_buf *buf)
{
	uint32_t conn_id;

	ARG_UNUSED(pce);
	ARG_UNUSED(version);

	if (rsp_code != BT_PBAP_RSP_CODE_SUCCESS) {
		print_error("the PBAP connection was rejected");
		return;
	}
	if (bt_obex_get_header_conn_id(buf, &conn_id) != 0) {
		print_error("the PBAP CONNECT response has no connection id");
		return;
	}

	ARG_UNUSED(mopl);

	pce_conn_id = conn_id;
	pbap_connected = true;
	record_event("pbap-connect");

	pce_step = PCE_STEP_SIZE;
	if (pce_send_pull(BT_PBAP_PULL_PHONE_BOOK_TYPE, "telecom/pb.vcf", true) != 0) {
		print_error("cannot request the PBAP phonebook size");
	}
}


static void pce_disconnect_cb(struct bt_pbap_pce *pce, uint8_t rsp_code,
			      struct net_buf *buf)
{
	ARG_UNUSED(pce);
	ARG_UNUSED(buf);

	if (rsp_code != BT_PBAP_RSP_CODE_SUCCESS) {
		print_error("the PBAP disconnect was rejected");
		return;
	}

	pbap_disconnected = true;
	pbap_done = true;
	record_event("pbap-close");
}

static uint16_t goep_mopl(void)
{
	return transport == PEER_TRANSPORT_RFCOMM ? CONFIG_BT_GOEP_RFCOMM_MTU
						  : CONFIG_BT_GOEP_L2CAP_MTU;
}

static void pce_send_connect(void)
{
	if (bt_pbap_pce_connect(&pbap_pce, goep_mopl(), NULL) != 0) {
		print_error("cannot send the PBAP CONNECT");
	}
}

static void pce_l2cap_connected(struct bt_conn *conn,
				struct bt_pbap_pce *pce)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(pce);

	pce_send_connect();
}

static void pce_l2cap_disconnected(struct bt_pbap_pce *pce)
{
	ARG_UNUSED(pce);

	pbap_disconnected = true;
	if (pce_step == PCE_STEP_DISCONNECT) {
		pbap_done = true;
	}
}

static void pce_rfcomm_connected(struct bt_conn *conn,
				 struct bt_pbap_pce *pce)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(pce);

	pce_send_connect();
}

static void pce_rfcomm_disconnected(struct bt_pbap_pce *pce)
{
	ARG_UNUSED(pce);

	pbap_disconnected = true;
	if (pce_step == PCE_STEP_DISCONNECT) {
		pbap_done = true;
	}
}

static struct bt_pbap_pce_cb pbap_pce_cb = {
	.rfcomm_connected = pce_rfcomm_connected,
	.rfcomm_disconnected = pce_rfcomm_disconnected,
	.l2cap_connected = pce_l2cap_connected,
	.l2cap_disconnected = pce_l2cap_disconnected,
	.connect = pce_connect_cb,
	.disconnect = pce_disconnect_cb,
	.pull_phone_book = pce_pull_phonebook_cb,
	.pull_vcard_listing = pce_pull_listing_cb,
	.pull_vcard_entry = pce_pull_vcard_cb,
	.set_phone_book = pce_set_phone_book_cb,
};

/* Reads the RFCOMM channel from either the primary or the additional
 * protocol descriptor list. Our Rust PSE record advertises the channel in the
 * additional list when the record offers both bearers.
 */
static int sdp_rfcomm_channel(const struct net_buf *buf, uint16_t *channel)
{
	if (bt_sdp_get_proto_param(buf, BT_SDP_PROTO_RFCOMM, channel) == 0) {
		return 0;
	}

	return bt_sdp_get_addl_proto_param(buf, BT_SDP_PROTO_RFCOMM, 0, channel);
}

static uint8_t pbap_sdp_cb(struct bt_conn *conn,
			   struct bt_sdp_client_result *result,
			   const struct bt_sdp_discover_params *params)
{
	struct bt_sdp_attribute attr;
	struct bt_sdp_attr_value value;
	uint16_t param;

	ARG_UNUSED(params);

	if (result == NULL || result->resp_buf == NULL) {
		print_error("the PBAP PSE SDP record was not found");
		return BT_SDP_DISCOVER_UUID_STOP;
	}

	if (transport == PEER_TRANSPORT_RFCOMM) {
		if (sdp_rfcomm_channel(result->resp_buf, &param) != 0) {
			print_error("the PBAP PSE record has no RFCOMM channel");
			return BT_SDP_DISCOVER_UUID_STOP;
		}
		if (bt_pbap_pce_rfcomm_connect(conn, &pbap_pce, &pbap_pce_cb,
					       (uint8_t)param) != 0) {
			print_error("cannot open the PBAP PSE RFCOMM channel");
		}
		return BT_SDP_DISCOVER_UUID_STOP;
	}

	if (bt_sdp_get_attr(result->resp_buf, BT_SDP_ATTR_GOEP_L2CAP_PSM, &attr) != 0 ||
	    bt_sdp_attr_read(&attr, NULL, &value) != 0 ||
	    value.type != BT_SDP_ATTR_VALUE_TYPE_UINT ||
	    value.uint.size != sizeof(param)) {
		print_error("the PBAP PSE record has no L2CAP PSM");
		return BT_SDP_DISCOVER_UUID_STOP;
	}

	param = value.uint.u16;
	if (bt_pbap_pce_l2cap_connect(conn, &pbap_pce, &pbap_pce_cb, param) != 0) {
		print_error("cannot open the PBAP PSE channel");
	}

	return BT_SDP_DISCOVER_UUID_STOP;
}

static struct bt_sdp_discover_params pbap_sdp_discover = {
	.type = BT_SDP_DISCOVER_SERVICE_SEARCH_ATTR,
	.func = pbap_sdp_cb,
	.uuid = BT_UUID_DECLARE_16(BT_SDP_PBAP_PSE_SVCLASS),
};

/* ------------------------------------------------------------------------- */
/* PSE                                                                       */
/* ------------------------------------------------------------------------- */

static uint16_t pse_mopl(void)
{
	return pse_peer_mopl != 0 ? pse_peer_mopl : goep_mopl();
}

static int pse_add_srm(struct net_buf *buf)
{
	return bt_obex_add_header_srm(buf, 0x01);
}

static int pse_add_body(struct net_buf *buf, const char *body)
{
	uint16_t added = 0;

	return bt_obex_add_header_body_or_end_body(
		buf, pse_mopl(), (uint16_t)strlen(body), (const uint8_t *)body,
		&added);
}

static int pse_add_phonebook_size(struct net_buf *buf)
{
	uint8_t size[2] = {
		(uint8_t)(PBAP_PHONEBOOK_SIZE >> 8),
		(uint8_t)PBAP_PHONEBOOK_SIZE,
	};
	struct bt_obex_tlv param = {
		.type = BT_PBAP_APPL_PARAM_TAG_ID_PHONEBOOK_SIZE,
		.data_len = sizeof(size),
		.data = size,
	};

	return bt_obex_add_header_app_param(buf, 1, &param);
}

static void pse_connect_cb(struct bt_pbap_pse *pse, uint8_t version,
			   uint16_t mopl, struct net_buf *buf)
{
	ARG_UNUSED(version);
	ARG_UNUSED(buf);

	pse_peer_mopl = mopl;
	pbap_connected = true;
	record_event("pbap-connect");

	if (bt_pbap_pse_connect_rsp(pse, goep_mopl(),
				    BT_PBAP_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer the PBAP CONNECT");
	}
}

static void pse_disconnect_cb(struct bt_pbap_pse *pse, struct net_buf *buf)
{
	ARG_UNUSED(buf);

	pse_disconnect_seen = true;
	pbap_disconnected = true;
	record_event("pbap-disconnect");

	if (bt_pbap_pse_disconnect_rsp(pse, BT_PBAP_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer the PBAP DISCONNECT");
	}
}

static void pse_pull_phonebook_cb(struct bt_pbap_pse *pse, struct net_buf *buf)
{
	struct app_param_scan scan;
	struct net_buf *response;
	int err;

	scan_app_params(buf, &scan);
	response = bt_pbap_pse_create_pdu(pse, NULL);
	if (response == NULL) {
		print_error("cannot allocate the PBAP phonebook response");
		return;
	}

	if (scan.size_request) {
		err = pse_add_srm(response);
		if (err == 0) {
			err = pse_add_phonebook_size(response);
		}
		if (err == 0) {
			err = bt_pbap_pse_pull_phone_book_rsp(
				pse, BT_PBAP_RSP_CODE_SUCCESS, response);
		}
	} else {
		pbap_phonebook_pulled = true;
		pbap_phonebook_bytes = sizeof(pbap_phonebook) - 1;
		err = pse_add_srm(response);
		if (err == 0) {
			err = pse_add_body(response, pbap_phonebook);
		}
		if (err == 0) {
			err = bt_pbap_pse_pull_phone_book_rsp(
				pse, BT_PBAP_RSP_CODE_SUCCESS, response);
		}
	}

	if (err != 0) {
		net_buf_unref(response);
		print_error("cannot answer the PBAP phonebook request");
	}
}

static void pse_pull_listing_cb(struct bt_pbap_pse *pse, struct net_buf *buf)
{
	struct net_buf *response;
	int err;

	ARG_UNUSED(buf);

	pbap_listing_pulled = true;
	pbap_listing_bytes = sizeof(pbap_listing) - 1;
	response = bt_pbap_pse_create_pdu(pse, NULL);
	if (response == NULL) {
		print_error("cannot allocate the PBAP listing response");
		return;
	}

	err = pse_add_srm(response);
	if (err == 0) {
		err = pse_add_phonebook_size(response);
	}
	if (err == 0) {
		err = pse_add_body(response, pbap_listing);
	}
	if (err == 0) {
		err = bt_pbap_pse_pull_vcard_listing_rsp(
			pse, BT_PBAP_RSP_CODE_SUCCESS, response);
	}
	if (err != 0) {
		net_buf_unref(response);
		print_error("cannot answer the PBAP listing request");
	}
}

static void pse_pull_vcard_cb(struct bt_pbap_pse *pse, struct net_buf *buf)
{
	struct net_buf *response;
	int err;

	ARG_UNUSED(buf);

	pbap_vcard_pulled = true;
	pbap_vcard_bytes = sizeof(pbap_vcard) - 1;
	response = bt_pbap_pse_create_pdu(pse, NULL);
	if (response == NULL) {
		print_error("cannot allocate the PBAP vCard response");
		return;
	}

	err = pse_add_srm(response);
	if (err == 0) {
		err = pse_add_body(response, pbap_vcard);
	}
	if (err == 0) {
		err = bt_pbap_pse_pull_vcard_entry_rsp(
			pse, BT_PBAP_RSP_CODE_SUCCESS, response);
	}
	if (err != 0) {
		net_buf_unref(response);
		print_error("cannot answer the PBAP vCard request");
	}
}

static void pse_set_phone_book_cb(struct bt_pbap_pse *pse, uint8_t flags,
				  struct net_buf *buf)
{
	ARG_UNUSED(flags);
	ARG_UNUSED(buf);

	if (bt_pbap_pse_set_phone_book_rsp(pse, BT_PBAP_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer the PBAP SETPATH");
	}
}

static void pse_abort_cb(struct bt_pbap_pse *pse, struct net_buf *buf)
{
	ARG_UNUSED(buf);

	if (bt_pbap_pse_abort_rsp(pse, BT_PBAP_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer the PBAP ABORT");
	}
}

static void pse_l2cap_connected(struct bt_conn *conn,
				struct bt_pbap_pse *pse)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(pse);

	record_event("pbap-transport");
}

static void pse_l2cap_disconnected(struct bt_pbap_pse *pse)
{
	ARG_UNUSED(pse);

	pbap_disconnected = true;
}

static void pse_rfcomm_connected(struct bt_conn *conn,
				 struct bt_pbap_pse *pse)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(pse);

	record_event("pbap-transport");
}

static void pse_rfcomm_disconnected(struct bt_pbap_pse *pse)
{
	ARG_UNUSED(pse);

	pbap_disconnected = true;
}

static struct bt_pbap_pse_cb pbap_pse_cb = {
	.rfcomm_connected = pse_rfcomm_connected,
	.rfcomm_disconnected = pse_rfcomm_disconnected,
	.l2cap_connected = pse_l2cap_connected,
	.l2cap_disconnected = pse_l2cap_disconnected,
	.connect = pse_connect_cb,
	.disconnect = pse_disconnect_cb,
	.pull_phone_book = pse_pull_phonebook_cb,
	.pull_vcard_listing = pse_pull_listing_cb,
	.pull_vcard_entry = pse_pull_vcard_cb,
	.set_phone_book = pse_set_phone_book_cb,
	.abort = pse_abort_cb,
};

static int pse_accept(struct bt_conn *conn, struct bt_pbap_pse_l2cap *server,
		      struct bt_pbap_pse **pse)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(server);

	*pse = &pbap_pse;
	return 0;
}

static int pse_accept_rfcomm(struct bt_conn *conn, struct bt_pbap_pse_rfcomm *server,
			     struct bt_pbap_pse **pse)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(server);

	*pse = &pbap_pse;
	return 0;
}

/* ------------------------------------------------------------------------- */
/* Shared entry points                                                       */
/* ------------------------------------------------------------------------- */

int pbap_register(void)
{
	if (role == PEER_ROLE_PBAP_SERVER) {
		if (transport == PEER_TRANSPORT_RFCOMM) {
			pse_rfcomm.accept = pse_accept_rfcomm;
			if (bt_pbap_pse_rfcomm_register(&pse_rfcomm) != 0) {
				print_error("cannot register the PBAP PSE RFCOMM server");
				return -1;
			}
		} else {
			pse_l2cap.accept = pse_accept;
			if (bt_pbap_pse_l2cap_register(&pse_l2cap) != 0) {
				print_error("cannot register the PBAP PSE L2CAP server");
				return -1;
			}
		}
		if (bt_pbap_pse_register(&pbap_pse, &pbap_pse_cb) != 0) {
			print_error("cannot register the PBAP PSE");
			return -1;
		}
	}

	return 0;
}

void pbap_handle_connected(struct bt_conn *conn)
{
	if (role != PEER_ROLE_PBAP_CLIENT || pce_started) {
		return;
	}
	pce_started = true;

	pbap_sdp_discover.pool = peer_sdp_discover_pool();
	if (bt_sdp_discover(conn, &pbap_sdp_discover) != 0) {
		print_error("cannot start PBAP PSE SDP discovery");
	}
}

void pbap_handle_disconnected(void)
{
	pbap_disconnected = true;
	if (role == PEER_ROLE_PBAP_CLIENT && pce_step == PCE_STEP_DISCONNECT) {
		pbap_done = true;
	}
}

bool pbap_session_done(void)
{
	if (role == PEER_ROLE_PBAP_SERVER) {
		return pse_disconnect_seen;
	}

	return pbap_done;
}

void pbap_report_results(void)
{
	bool valid;

	if (role == PEER_ROLE_PBAP_SERVER) {
		valid = !saw_error && pbap_connected && pbap_phonebook_pulled &&
			pbap_listing_pulled && pbap_vcard_pulled &&
			pse_disconnect_seen;
		printk("RESULT pbap_connected=%s\n",
		       pbap_connected ? "true" : "false");
		printk("RESULT pbap_phonebook=%s\n",
		       pbap_phonebook_pulled ? "true" : "false");
		printk("RESULT pbap_listing=%s\n",
		       pbap_listing_pulled ? "true" : "false");
		printk("RESULT pbap_vcard=%s\n",
		       pbap_vcard_pulled ? "true" : "false");
		printk("RESULT pbap_disconnect=%s\n",
		       pse_disconnect_seen ? "true" : "false");
		printk("RESULT pbap_valid=%s\n", valid ? "true" : "false");
		peer_print_result_tail();
		return;
	}

	valid = !saw_error && pbap_connected && pbap_size_ok &&
		pbap_phonebook_valid && pbap_listing_valid && pbap_vcard_valid;

	printk("RESULT pbap_connected=%s\n", pbap_connected ? "true" : "false");
	printk("RESULT pbap_size=%u\n", pbap_size);
	printk("RESULT pbap_phonebook_bytes=%u\n", pbap_phonebook_bytes);
	printk("RESULT pbap_phonebook_valid=%s\n",
	       pbap_phonebook_valid ? "true" : "false");
	printk("RESULT pbap_listing_cards=%u\n",
	       pbap_listing_valid ? 2U : 0U);
	printk("RESULT pbap_listing_bytes=%u\n", pbap_listing_bytes);
	printk("RESULT pbap_listing_valid=%s\n",
	       pbap_listing_valid ? "true" : "false");
	printk("RESULT pbap_vcard_bytes=%u\n", pbap_vcard_bytes);
	printk("RESULT pbap_vcard_valid=%s\n",
	       pbap_vcard_valid ? "true" : "false");
	printk("RESULT pbap_valid=%s\n", valid ? "true" : "false");
	peer_print_result_tail();
}
