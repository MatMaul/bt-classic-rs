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
#include <zephyr/sys/byteorder.h>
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
/* AVRCP control-plane observations. The cover-art session keeps its own BIP
 * fields below; these are shared by the control target and controller roles.
 */
static bool avrcp_capabilities;
static bool avrcp_play_status;
static bool avrcp_metadata;
static bool avrcp_volume;
static bool avrcp_passthrough;
static bool avrcp_notification;
static bool avrcp_notification_update;
static bool avrcp_browsing_seen;
static bool avrcp_browsing_done;
static bool avrcp_volume_notify_registered;
static bool avrcp_volume_requested;
static uint8_t avrcp_volume_notify_tid;
static uint8_t avrcp_control_tid;
static struct k_work avrcp_control_work;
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

/* ---- AVRCP control controller ----------------------------------------- */

static void avrcp_control_fail(const char *message)
{
	print_error(message);
	if (avrcp_conn != NULL) {
		(void)bt_avrcp_disconnect(avrcp_conn);
	}
}

static uint8_t avrcp_next_tid(void)
{
	uint8_t tid = avrcp_control_tid & 0x0f;

	avrcp_control_tid = (avrcp_control_tid + 1) & 0x0f;
	return tid;
}

static void avrcp_ct_send_passthrough(uint8_t state)
{
	if (avrcp_ct == NULL) {
		return;
	}
	if (bt_avrcp_ct_passthrough(avrcp_ct, avrcp_next_tid(), BT_AVRCP_OPID_PLAY,
				    state, NULL, 0) != 0) {
		avrcp_control_fail("cannot send an AVRCP passthrough operation");
	}
}

static void avrcp_ct_send_get_caps(uint8_t cap_id)
{
	if (avrcp_ct == NULL) {
		return;
	}
	if (bt_avrcp_ct_get_caps(avrcp_ct, avrcp_next_tid(), cap_id) != 0) {
		avrcp_control_fail("cannot request AVRCP capabilities");
	}
}

static void avrcp_ct_send_get_play_status(void)
{
	if (avrcp_ct == NULL) {
		return;
	}
	if (bt_avrcp_ct_get_play_status(avrcp_ct, avrcp_next_tid()) != 0) {
		avrcp_control_fail("cannot request the AVRCP play status");
	}
}

static void avrcp_ct_send_get_element_attrs(void)
{
	struct bt_avrcp_get_element_attrs_cmd *cmd;
	struct net_buf *buf;
	int err;

	if (avrcp_ct == NULL) {
		return;
	}

	buf = bt_avrcp_create_vendor_pdu(NULL);
	if (buf == NULL) {
		avrcp_control_fail("cannot allocate an AVRCP metadata request");
		return;
	}
	cmd = net_buf_add(buf, sizeof(*cmd));
	memset(cmd->identifier, 0, sizeof(cmd->identifier));
	cmd->num_attrs = 2;
	net_buf_add_be32(buf, BT_AVRCP_MEDIA_ATTR_ID_TITLE);
	net_buf_add_be32(buf, BT_AVRCP_MEDIA_ATTR_ID_ARTIST);

	err = bt_avrcp_ct_get_element_attrs(avrcp_ct, avrcp_next_tid(), buf);
	if (err < 0) {
		net_buf_unref(buf);
		avrcp_control_fail("cannot request the AVRCP element attributes");
	}
}

static void avrcp_ct_send_set_browsed_player(void)
{
	if (avrcp_ct == NULL) {
		return;
	}
	if (bt_avrcp_ct_set_browsed_player(avrcp_ct, avrcp_next_tid(), 1) != 0) {
		avrcp_control_fail("cannot select the AVRCP browsed player");
	}
}

static void avrcp_ct_send_get_total_items(void)
{
	if (avrcp_ct == NULL) {
		return;
	}
	if (bt_avrcp_ct_get_total_number_of_items(avrcp_ct, avrcp_next_tid(),
						   BT_AVRCP_SCOPE_MEDIA_PLAYER_LIST) != 0) {
		avrcp_control_fail("cannot request the AVRCP item count");
	}
}

static void avrcp_ct_notify_changed(struct bt_avrcp_ct *ct, uint8_t event_id,
				    struct bt_avrcp_event_data *data);

static void avrcp_ct_send_register_volume(void)
{
	if (avrcp_ct == NULL) {
		return;
	}
	if (bt_avrcp_ct_register_notification(
		    avrcp_ct, avrcp_next_tid(), BT_AVRCP_EVT_VOLUME_CHANGED, 0,
		    avrcp_ct_notify_changed) != 0) {
		avrcp_control_fail("cannot register the AVRCP volume notification");
	}
}

static void avrcp_ct_control_get_caps(struct bt_avrcp_ct *ct, uint8_t tid,
				      uint8_t status, struct net_buf *buf)
{
	struct bt_avrcp_get_caps_rsp *rsp;

	ARG_UNUSED(ct);
	ARG_UNUSED(tid);

	if (status != BT_AVRCP_STATUS_SUCCESS || buf == NULL ||
	    buf->len < sizeof(*rsp)) {
		avrcp_control_fail("the peer rejected AVRCP GetCapabilities");
		return;
	}
	rsp = net_buf_pull_mem(buf, sizeof(*rsp));
	if (rsp->cap_id == BT_AVRCP_CAP_EVENTS_SUPPORTED) {
		avrcp_capabilities = true;
		record_event("capabilities");
		avrcp_ct_send_get_caps(BT_AVRCP_CAP_COMPANY_ID);
	} else if (rsp->cap_id == BT_AVRCP_CAP_COMPANY_ID) {
		avrcp_ct_send_get_play_status();
	}
}

static void avrcp_ct_control_get_play_status(struct bt_avrcp_ct *ct,
					     uint8_t tid, uint8_t status,
					     struct net_buf *buf)
{
	struct bt_avrcp_get_play_status_rsp *rsp;

	ARG_UNUSED(ct);
	ARG_UNUSED(tid);

	if (status != BT_AVRCP_STATUS_SUCCESS || buf == NULL ||
	    buf->len < sizeof(*rsp)) {
		avrcp_control_fail("the peer rejected AVRCP GetPlayStatus");
		return;
	}
	rsp = net_buf_pull_mem(buf, sizeof(*rsp));
	avrcp_play_status = rsp->play_status == BT_AVRCP_PLAYBACK_STATUS_PLAYING;
	record_event("play-status");
	avrcp_ct_send_get_element_attrs();
}

static void avrcp_ct_control_get_element_attrs(struct bt_avrcp_ct *ct,
					       uint8_t tid, uint8_t status,
					       struct net_buf *buf)
{
	struct bt_avrcp_get_element_attrs_rsp *rsp;
	uint8_t remaining;

	ARG_UNUSED(ct);
	ARG_UNUSED(tid);

	if (status != BT_AVRCP_STATUS_SUCCESS || buf == NULL ||
	    buf->len < sizeof(*rsp)) {
		avrcp_control_fail("the peer rejected AVRCP GetElementAttributes");
		return;
	}

	rsp = net_buf_pull_mem(buf, sizeof(*rsp));
	remaining = rsp->num_attrs;
	while (remaining > 0 && buf->len >= sizeof(struct bt_avrcp_media_attr)) {
		struct bt_avrcp_media_attr *attr =
			net_buf_pull_mem(buf, sizeof(struct bt_avrcp_media_attr));
		uint16_t len = sys_be16_to_cpu(attr->attr_len);
		const uint8_t *value;

		if (buf->len < len) {
			break;
		}
		value = net_buf_pull_mem(buf, len);
		if (sys_be32_to_cpu(attr->attr_id) ==
			    BT_AVRCP_MEDIA_ATTR_ID_TITLE &&
		    len == strlen("Title") && memcmp(value, "Title", len) == 0) {
			avrcp_metadata = true;
		}
		remaining--;
	}

	if (avrcp_metadata) {
		record_event("metadata");
	} else {
		avrcp_control_fail("the peer did not return the expected AVRCP metadata");
		return;
	}
	avrcp_ct_send_passthrough(BT_AVRCP_BUTTON_PRESSED);
}

static void avrcp_ct_control_passthrough(struct bt_avrcp_ct *ct, uint8_t tid,
					 bt_avrcp_rsp_t result,
					 const struct bt_avrcp_passthrough_rsp *rsp)
{
	ARG_UNUSED(ct);
	ARG_UNUSED(tid);

	if (result != BT_AVRCP_RSP_ACCEPTED || rsp == NULL) {
		avrcp_control_fail("the peer rejected an AVRCP passthrough operation");
		return;
	}

	if (BT_AVRCP_PASSTHROUGH_GET_OPID(rsp) != BT_AVRCP_OPID_PLAY) {
		return;
	}
	if (BT_AVRCP_PASSTHROUGH_GET_STATE(rsp) == BT_AVRCP_BUTTON_PRESSED) {
		avrcp_passthrough = true;
		record_event("passthrough");
		avrcp_ct_send_passthrough(BT_AVRCP_BUTTON_RELEASED);
	} else if (avrcp_conn != NULL &&
		   bt_avrcp_browsing_connect(avrcp_conn) != 0) {
		avrcp_control_fail("cannot open the AVRCP browsing channel");
	}
}

static void avrcp_ct_control_browsing_connected(struct bt_conn *conn,
						struct bt_avrcp_ct *ct)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(ct);

	avrcp_browsing_seen = true;
	record_event("browsing");
	avrcp_ct_send_set_browsed_player();
}

static void avrcp_ct_control_set_browsed_player(struct bt_avrcp_ct *ct,
						uint8_t tid, struct net_buf *buf)
{
	ARG_UNUSED(ct);
	ARG_UNUSED(tid);

	if (buf == NULL || buf->len < 1 ||
	    buf->data[0] != BT_AVRCP_STATUS_SUCCESS) {
		avrcp_control_fail("the peer rejected AVRCP SetBrowsedPlayer");
		return;
	}
	avrcp_ct_send_get_total_items();
}

static void avrcp_ct_control_get_total_items(struct bt_avrcp_ct *ct,
					     uint8_t tid, struct net_buf *buf)
{
	ARG_UNUSED(ct);
	ARG_UNUSED(tid);

	if (buf == NULL || buf->len < 1 ||
	    buf->data[0] != BT_AVRCP_STATUS_SUCCESS) {
		avrcp_control_fail("the peer rejected AVRCP GetTotalNumberOfItems");
		return;
	}
	avrcp_browsing_done = true;
	record_event("browsing-items");
	avrcp_ct_send_register_volume();
}

static void avrcp_ct_control_notification(struct bt_avrcp_ct *ct, uint8_t tid,
					  uint8_t status, uint8_t event_id,
					  struct bt_avrcp_event_data *data)
{
	ARG_UNUSED(tid);
	ARG_UNUSED(data);

	if (status != BT_AVRCP_STATUS_SUCCESS ||
	    event_id != BT_AVRCP_EVT_VOLUME_CHANGED) {
		return;
	}

	avrcp_notification = true;
	record_event("notification");
	if (!avrcp_volume_requested) {
		avrcp_volume_requested = true;
		if (ct == NULL ||
		    bt_avrcp_ct_set_absolute_volume(ct, avrcp_next_tid(), 0x20) != 0) {
			avrcp_control_fail("cannot set the AVRCP absolute volume");
		}
	}
}

static void avrcp_ct_notify_changed(struct bt_avrcp_ct *ct, uint8_t event_id,
				    struct bt_avrcp_event_data *data)
{
	ARG_UNUSED(ct);
	ARG_UNUSED(data);

	if (event_id != BT_AVRCP_EVT_VOLUME_CHANGED) {
		return;
	}

	avrcp_notification_update = true;
	record_event("notification-update");
	// `bt_avrcp_disconnect` closes the browsing channel first, then the
	// control channel, which is the order the Rust target expects.
	if (avrcp_conn != NULL && bt_avrcp_disconnect(avrcp_conn) != 0) {
		print_error("cannot close the AVRCP control channel");
	}
}

static void avrcp_ct_control_set_absolute_volume(struct bt_avrcp_ct *ct,
						 uint8_t tid, uint8_t status,
						 uint8_t absolute_volume)
{
	ARG_UNUSED(ct);
	ARG_UNUSED(tid);
	ARG_UNUSED(absolute_volume);

	if (status != BT_AVRCP_STATUS_SUCCESS) {
		avrcp_control_fail("the peer rejected AVRCP SetAbsoluteVolume");
		return;
	}
	avrcp_volume = true;
	record_event("volume");
}

static void avrcp_ct_control_browsing_disconnected(struct bt_avrcp_ct *ct)
{
	ARG_UNUSED(ct);

	record_event("browsing-close");
}

static void avrcp_control_work_handler(struct k_work *work)
{
	ARG_UNUSED(work);

	avrcp_ct_send_get_caps(BT_AVRCP_CAP_EVENTS_SUPPORTED);
}

static void avrcp_ct_connected(struct bt_conn *conn, struct bt_avrcp_ct *ct)
{
	avrcp_conn = bt_conn_ref(conn);
	avrcp_ct = ct;
	avrcp_connected = true;
	avrcp_connected_once = true;
	avrcp_control_tid = 0;
	record_event("avrcp-connected");
	if (scenario == PEER_SCENARIO_AVRCP_COVER_ART) {
		if (bt_avrcp_cover_art_ct_l2cap_connect(ct, &avrcp_cover_art_ct,
						       AVRCP_COVER_ART_PSM) != 0) {
			print_error("cannot open the cover-art L2CAP channel");
		}
	} else {
		k_work_submit(&avrcp_control_work);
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
	.browsing_connected = avrcp_ct_control_browsing_connected,
	.browsing_disconnected = avrcp_ct_control_browsing_disconnected,
	.get_caps = avrcp_ct_control_get_caps,
	.passthrough_rsp = avrcp_ct_control_passthrough,
	.set_browsed_player = avrcp_ct_control_set_browsed_player,
	.get_total_number_of_items = avrcp_ct_control_get_total_items,
	.notification = avrcp_ct_control_notification,
	.set_absolute_volume = avrcp_ct_control_set_absolute_volume,
	.get_element_attrs = avrcp_ct_control_get_element_attrs,
	.get_play_status = avrcp_ct_control_get_play_status,
};

/* ---- AVRCP control target --------------------------------------------- */

static const uint8_t avrcp_supported_events[] = {
	BT_AVRCP_EVT_PLAYBACK_STATUS_CHANGED,
	BT_AVRCP_EVT_TRACK_CHANGED,
	BT_AVRCP_EVT_VOLUME_CHANGED,
};

static const struct {
	uint32_t id;
	const char *value;
} avrcp_media_attrs[] = {
	{BT_AVRCP_MEDIA_ATTR_ID_TITLE, "Title"},
	{BT_AVRCP_MEDIA_ATTR_ID_ARTIST, "Artist"},
	{BT_AVRCP_MEDIA_ATTR_ID_ALBUM, "Album"},
	{BT_AVRCP_MEDIA_ATTR_ID_GENRE, "Rock"},
};


static void avrcp_tg_control_unit_info(struct bt_avrcp_tg *tg, uint8_t tid)
{
	struct bt_avrcp_unit_info_rsp rsp = {
		.unit_type = BT_AVRCP_SUBUNIT_TYPE_PANEL,
		.company_id = BT_AVRCP_COMPANY_ID_BLUETOOTH_SIG,
	};

	if (bt_avrcp_tg_send_unit_info_rsp(tg, tid, &rsp) != 0) {
		print_error("cannot answer AVRCP UnitInfo");
	}
}

static void avrcp_tg_control_subunit_info(struct bt_avrcp_tg *tg, uint8_t tid)
{
	if (bt_avrcp_tg_send_subunit_info_rsp(tg, tid) != 0) {
		print_error("cannot answer AVRCP SubunitInfo");
	}
}

static void avrcp_tg_control_get_caps(struct bt_avrcp_tg *tg, uint8_t tid,
				      uint8_t cap_id)
{
	struct bt_avrcp_get_caps_rsp *rsp;
	struct net_buf *buf;

	buf = bt_avrcp_create_vendor_pdu(NULL);
	if (buf == NULL) {
		print_error("cannot allocate an AVRCP GetCapabilities response");
		return;
	}

	rsp = net_buf_add(buf, sizeof(*rsp));
	rsp->cap_id = cap_id;
	if (cap_id == BT_AVRCP_CAP_COMPANY_ID) {
		rsp->cap_cnt = 1;
		net_buf_add(buf, BT_AVRCP_COMPANY_ID_SIZE);
		sys_put_be24(BT_AVRCP_COMPANY_ID_BLUETOOTH_SIG, rsp->cap);
	} else if (cap_id == BT_AVRCP_CAP_EVENTS_SUPPORTED) {
		rsp->cap_cnt = (uint8_t)ARRAY_SIZE(avrcp_supported_events);
		net_buf_add_mem(buf, avrcp_supported_events,
				ARRAY_SIZE(avrcp_supported_events));
	} else {
		net_buf_unref(buf);
		return;
	}

	if (bt_avrcp_tg_get_caps(tg, tid, BT_AVRCP_STATUS_SUCCESS, buf) != 0) {
		net_buf_unref(buf);
		print_error("cannot answer AVRCP GetCapabilities");
	}
}

static void avrcp_tg_control_passthrough(struct bt_avrcp_tg *tg, uint8_t tid,
					 struct net_buf *buf)
{
	struct bt_avrcp_passthrough_cmd *cmd;
	struct bt_avrcp_passthrough_rsp *rsp;
	struct net_buf *rsp_buf;
	uint8_t state;
	uint8_t opid;

	if (buf->len < sizeof(*cmd)) {
		print_error("malformed AVRCP passthrough request");
		return;
	}
	cmd = net_buf_pull_mem(buf, sizeof(*cmd));
	state = BT_AVRCP_PASSTHROUGH_GET_STATE(cmd);
	opid = BT_AVRCP_PASSTHROUGH_GET_OPID(cmd);
	if (opid == BT_AVRCP_OPID_PLAY) {
		avrcp_passthrough = true;
		record_event("passthrough");
	}

	rsp_buf = bt_avrcp_create_pdu(NULL);
	if (rsp_buf == NULL) {
		print_error("cannot allocate an AVRCP passthrough response");
		return;
	}
	rsp = net_buf_add(rsp_buf, sizeof(*rsp));
	BT_AVRCP_PASSTHROUGH_SET_STATE_OPID(rsp, state, opid);
	rsp->data_len = 0;

	if (bt_avrcp_tg_send_passthrough_rsp(tg, tid, BT_AVRCP_RSP_ACCEPTED,
					     rsp_buf) != 0) {
		net_buf_unref(rsp_buf);
		print_error("cannot answer an AVRCP passthrough operation");
	}
}

static void avrcp_tg_control_get_play_status(struct bt_avrcp_tg *tg,
					     uint8_t tid)
{
	struct bt_avrcp_get_play_status_rsp *rsp;
	struct net_buf *buf;

	buf = bt_avrcp_create_vendor_pdu(NULL);
	if (buf == NULL) {
		print_error("cannot allocate an AVRCP GetPlayStatus response");
		return;
	}
	rsp = net_buf_add(buf, sizeof(*rsp));
	rsp->song_length = sys_cpu_to_be32(123000U);
	rsp->song_position = sys_cpu_to_be32(4000U);
	rsp->play_status = BT_AVRCP_PLAYBACK_STATUS_PLAYING;

	if (bt_avrcp_tg_get_play_status(tg, tid, BT_AVRCP_STATUS_SUCCESS, buf) != 0) {
		net_buf_unref(buf);
		print_error("cannot answer AVRCP GetPlayStatus");
	}
}

static void avrcp_tg_control_get_element_attrs(struct bt_avrcp_tg *tg,
					       uint8_t tid,
					       struct net_buf *buf)
{
	struct bt_avrcp_get_element_attrs_rsp *rsp;
	struct net_buf *rsp_buf;
	uint32_t requested[8];
	size_t requested_count = 0;
	bool all = true;

	if (buf->len >= sizeof(struct bt_avrcp_get_element_attrs_cmd)) {
		struct bt_avrcp_get_element_attrs_cmd *cmd =
			net_buf_pull_mem(buf, sizeof(*cmd));
		uint8_t count = cmd->num_attrs;

		all = count == 0;
		while (!all && count > 0 && buf->len >= sizeof(uint32_t) &&
		       requested_count < ARRAY_SIZE(requested)) {
			requested[requested_count++] = sys_get_be32(
				net_buf_pull_mem(buf, sizeof(uint32_t)));
			count--;
		}
	}

	rsp_buf = bt_avrcp_create_vendor_pdu(NULL);
	if (rsp_buf == NULL) {
		print_error("cannot allocate an AVRCP GetElementAttributes response");
		return;
	}
	rsp = net_buf_add(rsp_buf, sizeof(*rsp));
	rsp->num_attrs = 0;

	for (size_t index = 0; index < ARRAY_SIZE(avrcp_media_attrs); index++) {
		struct bt_avrcp_media_attr *attr;
		const char *value;
		uint16_t len;
		bool wanted = all;

		for (size_t request = 0; !wanted && request < requested_count;
		     request++) {
			wanted = requested[request] == avrcp_media_attrs[index].id;
		}
		if (!wanted) {
			continue;
		}
		attr = net_buf_add(rsp_buf, sizeof(*attr));
		value = avrcp_media_attrs[index].value;
		len = (uint16_t)strlen(value);
		attr->attr_id = sys_cpu_to_be32(avrcp_media_attrs[index].id);
		attr->charset_id = sys_cpu_to_be16(BT_AVRCP_CHARSET_UTF8);
		attr->attr_len = sys_cpu_to_be16(len);
		net_buf_add_mem(rsp_buf, value, len);
		rsp->num_attrs++;
	}

	if (bt_avrcp_tg_get_element_attrs(tg, tid, BT_AVRCP_STATUS_SUCCESS,
					  rsp_buf) != 0) {
		net_buf_unref(rsp_buf);
		print_error("cannot answer AVRCP GetElementAttributes");
	}
}

static void avrcp_tg_control_register_notification(struct bt_avrcp_tg *tg,
						   uint8_t tid,
						   uint8_t event_id,
						   uint32_t interval)
{
	struct bt_avrcp_event_data data = {0};

	ARG_UNUSED(interval);

	if (event_id == BT_AVRCP_EVT_VOLUME_CHANGED) {
		avrcp_volume_notify_tid = tid;
		avrcp_volume_notify_registered = true;
		data.absolute_volume = 0x30;
		if (bt_avrcp_tg_notification(tg, tid, BT_AVRCP_STATUS_SUCCESS,
					     event_id, &data) != 0) {
			print_error("cannot send the AVRCP volume notification");
			return;
		}
		avrcp_notification = true;
		record_event("notification");
	} else if (bt_avrcp_tg_notification(tg, tid,
					    BT_AVRCP_STATUS_NOT_IMPLEMENTED,
					    event_id, &data) != 0) {
		print_error("cannot reject an AVRCP notification registration");
	}
}

static void avrcp_tg_control_set_absolute_volume(struct bt_avrcp_tg *tg,
						 uint8_t tid,
						 uint8_t absolute_volume)
{
	struct bt_avrcp_event_data data = {0};

	if (bt_avrcp_tg_absolute_volume(tg, tid, BT_AVRCP_STATUS_SUCCESS,
					absolute_volume) != 0) {
		print_error("cannot answer AVRCP SetAbsoluteVolume");
		return;
	}
	avrcp_volume = true;
	record_event("volume");

	if (!avrcp_volume_notify_registered) {
		return;
	}
	data.absolute_volume = absolute_volume;
	if (bt_avrcp_tg_notification(tg, avrcp_volume_notify_tid,
				     BT_AVRCP_STATUS_SUCCESS,
				     BT_AVRCP_EVT_VOLUME_CHANGED, &data) != 0) {
		print_error("cannot send the AVRCP volume change");
		return;
	}
	avrcp_notification_update = true;
	record_event("notification-update");
}

static void avrcp_tg_control_browsing_connected(struct bt_conn *conn,
						struct bt_avrcp_tg *tg)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(tg);

	avrcp_browsing_seen = true;
	record_event("browsing");
}

static void avrcp_tg_control_browsing_disconnected(struct bt_avrcp_tg *tg)
{
	ARG_UNUSED(tg);

	record_event("browsing-close");
}

static void avrcp_tg_control_set_browsed_player(struct bt_avrcp_tg *tg,
						uint8_t tid,
						uint16_t player_id)
{
	struct bt_avrcp_set_browsed_player_rsp *rsp;
	struct net_buf *buf;

	ARG_UNUSED(player_id);

	buf = bt_avrcp_create_pdu(NULL);
	if (buf == NULL) {
		print_error("cannot allocate an AVRCP SetBrowsedPlayer response");
		return;
	}
	rsp = net_buf_add(buf, sizeof(*rsp));
	rsp->status = BT_AVRCP_STATUS_SUCCESS;
	rsp->uid_counter = sys_cpu_to_be16(7);
	rsp->num_items = sys_cpu_to_be32(3);
	rsp->charset_id = sys_cpu_to_be16(BT_AVRCP_CHARSET_UTF8);
	rsp->folder_depth = 0;

	if (bt_avrcp_tg_set_browsed_player(tg, tid, buf) != 0) {
		net_buf_unref(buf);
		print_error("cannot answer AVRCP SetBrowsedPlayer");
	}
}

static void avrcp_tg_control_get_total_items(struct bt_avrcp_tg *tg,
					     uint8_t tid, uint8_t scope)
{
	struct bt_avrcp_get_total_number_of_items_rsp *rsp;
	struct net_buf *buf;

	ARG_UNUSED(scope);

	buf = bt_avrcp_create_pdu(NULL);
	if (buf == NULL) {
		print_error("cannot allocate an AVRCP GetTotalNumberOfItems response");
		return;
	}
	rsp = net_buf_add(buf, sizeof(*rsp));
	rsp->status = BT_AVRCP_STATUS_SUCCESS;
	rsp->uid_counter = sys_cpu_to_be16(7);
	rsp->num_items = sys_cpu_to_be32(3);

	if (bt_avrcp_tg_get_total_number_of_items(tg, tid, buf) != 0) {
		net_buf_unref(buf);
		print_error("cannot answer AVRCP GetTotalNumberOfItems");
	}
}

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
	.browsing_connected = avrcp_tg_control_browsing_connected,
	.browsing_disconnected = avrcp_tg_control_browsing_disconnected,
	.unit_info_req = avrcp_tg_control_unit_info,
	.subunit_info_req = avrcp_tg_control_subunit_info,
	.get_caps = avrcp_tg_control_get_caps,
	.passthrough_req = avrcp_tg_control_passthrough,
	.get_play_status = avrcp_tg_control_get_play_status,
	.get_element_attrs = avrcp_tg_control_get_element_attrs,
	.register_notification = avrcp_tg_control_register_notification,
	.set_absolute_volume = avrcp_tg_control_set_absolute_volume,
	.set_browsed_player = avrcp_tg_control_set_browsed_player,
	.get_total_number_of_items = avrcp_tg_control_get_total_items,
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
	bool cover_art = scenario == PEER_SCENARIO_AVRCP_COVER_ART;

	if (role == PEER_ROLE_AVRCP_TARGET) {
		if (cover_art) {
			for (size_t index = 0; index < ARRAY_SIZE(avrcp_cover_art_image);
			     index++) {
				avrcp_cover_art_image[index] = (uint8_t)(index % 251);
			}
		}
		if (bt_avrcp_tg_register_cb(&avrcp_tg_callbacks) != 0) {
			print_error("cannot register the AVRCP target");
			return -1;
		}
		if (cover_art && bt_avrcp_cover_art_tg_cb_register(
				    &avrcp_cover_art_tg_callbacks) != 0) {
			print_error("cannot register the cover-art target");
			return -1;
		}
	} else {
		k_work_init(&avrcp_ct_request_work, avrcp_ct_request_work_handler);
		k_work_init(&avrcp_control_work, avrcp_control_work_handler);
		if (bt_avrcp_ct_register_cb(&avrcp_ct_callbacks) != 0) {
			print_error("cannot register the AVRCP controller");
			return -1;
		}
		if (cover_art && bt_avrcp_cover_art_ct_cb_register(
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
	bool controller;
	bool browsing_ok;
	bool control_ok;

	if (scenario == PEER_SCENARIO_AVRCP_COVER_ART) {
		bool cover_art_ok = !saw_error && avrcp_connected_once &&
				    avrcp_cover_art_connected_once &&
				    avrcp_properties && avrcp_image &&
				    avrcp_thumbnail;

		printk("RESULT avrcp_connected=%s\n",
		       avrcp_connected_once ? "true" : "false");
		printk("RESULT avrcp_bip_connected=%s\n",
		       avrcp_cover_art_connected_once ? "true" : "false");
		printk("RESULT avrcp_bip_properties=%s\n",
		       avrcp_properties ? "true" : "false");
		printk("RESULT avrcp_bip_image=%s\n",
		       avrcp_image ? "true" : "false");
		printk("RESULT avrcp_bip_thumbnail=%s\n",
		       avrcp_thumbnail ? "true" : "false");
		printk("RESULT avrcp_bip_properties_bytes=%u\n",
		       avrcp_properties_len);
		printk("RESULT avrcp_bip_image_bytes=%u\n", avrcp_image_len);
		printk("RESULT avrcp_bip_thumbnail_bytes=%u\n",
		       avrcp_thumbnail_len);
		printk("RESULT avrcp_valid=%s\n",
		       cover_art_ok ? "true" : "false");
		peer_print_result_tail();
		return;
	}

	controller = role == PEER_ROLE_AVRCP_CONTROLLER;
	browsing_ok = controller ? avrcp_browsing_done : avrcp_browsing_seen;
	control_ok = !saw_error && avrcp_connected_once &&
		     avrcp_passthrough && avrcp_volume &&
		     avrcp_notification_update && browsing_ok;

	if (controller) {
		control_ok = control_ok && avrcp_capabilities &&
			     avrcp_play_status && avrcp_metadata &&
			     avrcp_notification;
	}

	printk("RESULT avrcp_connected=%s\n",
	       avrcp_connected_once ? "true" : "false");
	printk("RESULT avrcp_capabilities=%s\n",
	       avrcp_capabilities ? "true" : "false");
	printk("RESULT avrcp_play_status=%s\n",
	       avrcp_play_status ? "true" : "false");
	printk("RESULT avrcp_metadata=%s\n",
	       avrcp_metadata ? "true" : "false");
	printk("RESULT avrcp_volume=%s\n", avrcp_volume ? "true" : "false");
	printk("RESULT avrcp_passthrough=%s\n",
	       avrcp_passthrough ? "true" : "false");
	printk("RESULT avrcp_notification=%s\n",
	       avrcp_notification ? "true" : "false");
	printk("RESULT avrcp_notification_update=%s\n",
	       avrcp_notification_update ? "true" : "false");
	printk("RESULT avrcp_browsing=%s\n",
	       browsing_ok ? "true" : "false");
	printk("RESULT avrcp_valid=%s\n", control_ok ? "true" : "false");
	peer_print_result_tail();
}
