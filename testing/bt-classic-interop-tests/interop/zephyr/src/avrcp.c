/*
 * AVRCP 1.6 cover-art session for the Zephyr interoperability peer.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/classic/avrcp.h>
#include <zephyr/bluetooth/classic/avrcp_cover_art.h>
#include <zephyr/bluetooth/classic/bip.h>
#include <zephyr/bluetooth/classic/classic.h>
#include <zephyr/bluetooth/classic/obex.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/util.h>

#include "peer.h"

/* AVRCP 1.6 cover art. The Rust target uses the standard OBEX PSM and serves
 * the same seven-character handle and 400-octet image as the other peers. */
#define AVRCP_COVER_ART_PSM 0x1001
#define AVRCP_COVER_ART_HANDLE "1234567"
#define AVRCP_COVER_ART_IMAGE_SIZE 400
#define AVRCP_COVER_ART_MAX_CHUNK 1024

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

int avrcp_register(void)
{
	if (role == PEER_ROLE_AVRCP_TARGET) {
		for (size_t index = 0; index < ARRAY_SIZE(avrcp_cover_art_image);
		     index++) {
			avrcp_cover_art_image[index] = (uint8_t)(index % 251);
		}
		if (bt_avrcp_tg_register_cb(&avrcp_tg_callbacks) != 0) {
			print_error("cannot register the AVRCP target");
			return -1;
		}
		if (bt_avrcp_cover_art_tg_cb_register(
			    &avrcp_cover_art_tg_callbacks) != 0) {
			print_error("cannot register the cover-art target");
			return -1;
		}
	} else {
		k_work_init(&avrcp_ct_request_work, avrcp_ct_request_work_handler);
		if (bt_avrcp_ct_register_cb(&avrcp_ct_callbacks) != 0) {
			print_error("cannot register the AVRCP controller");
			return -1;
		}
		if (bt_avrcp_cover_art_ct_cb_register(
			    &avrcp_cover_art_ct_callbacks) != 0) {
			print_error("cannot register the cover-art controller");
			return -1;
		}
	}
	return 0;
}

void avrcp_handle_security_changed(struct bt_conn *conn)
{
	if (avrcp_started) {
		return;
	}
	avrcp_started = true;
	if (bt_avrcp_connect(conn) != 0) {
		print_error("cannot open the AVRCP control channel");
	}
}

bool avrcp_session_done(void)
{
	return avrcp_closed;
}

void avrcp_report_results(void)
{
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
	peer_print_result_tail();
}
