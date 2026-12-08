/*
 * MAP MAS/MNS session for the Zephyr interoperability peer.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/bluetooth/classic/classic.h>
#include <zephyr/bluetooth/classic/map.h>
#include <zephyr/bluetooth/classic/obex.h>
#include <zephyr/bluetooth/classic/sdp.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/util.h>

#include "peer.h"

#define MAP_VERSION 0x0104
#define MAP_MSG_TYPES 0x1fU
#define MAP_SUPPORTED_FEATURES 0x0000001fU
#define MAP_SRM_ENABLE 0x01U

static const char map_folder_listing[] =
	"<?xml version=\"1.0\"?>\r\n"
	"<folder-listing version=\"1.0\">\r\n"
	"<folder name=\"inbox\"/>\r\n"
	"<folder name=\"sent\"/>\r\n"
	"</folder-listing>";

static const char map_msg_listing[] =
	"<?xml version=\"1.0\"?>\r\n"
	"<MAP-msg-listing version=\"1.0\">\r\n"
	"<msg handle=\"1\" subject=\"Hello\" sender_name=\"Alice\" read=\"no\"/>\r\n"
	"<msg handle=\"2\" subject=\"World\" sender_name=\"Bob\" read=\"yes\"/>\r\n"
	"</MAP-msg-listing>";

static const char map_message_body[] =
	"BEGIN:BMSG\r\n"
	"VERSION:1.0\r\n"
	"STATUS:UNREAD\r\n"
	"TYPE:SMS_GSM\r\n"
	"FOLDER:telecom/msg/inbox\r\n"
	"ORIGINATOR:12345\r\n"
	"BEGIN:MSG\r\n"
	"Hello from Zephyr MAP\r\n"
	"END:MSG\r\n"
	"END:BMSG\r\n";

static const char map_event_report[] =
	"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\r\n"
	"<MAP-event-report version=\"1.0\">\r\n"
	"<event type=\"NewMessage\" handle=\"1\" folder=\"inbox\" "
	"msg_type=\"SMS_GSM\"/>\r\n"
	"</MAP-event-report>";

static bool map_connected;
static bool map_folder;
static bool map_listing;
static bool map_message;
static bool map_notification;
static bool map_status;
static bool map_upload;
static bool map_update;
static bool map_disconnect;
static bool map_done;
static bool map_mns_event;
static bool map_mns_done;
static uint8_t map_mce_step;

static struct bt_map_mse_mas mse_mas;
static struct bt_map_mce_mas mce_mas;
static struct bt_map_mse_mas_l2cap_server mse_l2cap_server;
static struct bt_map_mse_mas_rfcomm_server mse_rfcomm_server;
static struct bt_map_mse_mns mse_mns;
static uint16_t map_mas_psm;
static uint16_t map_mse_mopl;
static uint16_t map_mce_mopl;
static uint16_t map_mns_mopl;
static uint32_t map_mce_conn_id;
static uint32_t map_mns_conn_id;
static bool map_mns_connected;

static uint8_t map_mas_instance_id;
static uint8_t map_supported_message_types = MAP_MSG_TYPES;
static uint32_t map_supported_features = MAP_SUPPORTED_FEATURES;
static uint8_t map_rfcomm_channel = 3;


static struct bt_sdp_attribute map_mas_attrs[] = {
	BT_SDP_NEW_SERVICE,
	BT_SDP_LIST(
		BT_SDP_ATTR_SVCLASS_ID_LIST,
		BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 3),
		BT_SDP_DATA_ELEM_LIST(
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
			BT_SDP_ARRAY_16(BT_SDP_MAP_MSE_SVCLASS)
		},
		)
	),
	BT_SDP_LIST(
		BT_SDP_ATTR_PROTO_DESC_LIST,
		BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 17),
		BT_SDP_DATA_ELEM_LIST(
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 3),
			BT_SDP_DATA_ELEM_LIST(
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
				BT_SDP_ARRAY_16(BT_SDP_PROTO_L2CAP)
			},
			)
		},
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 5),
			BT_SDP_DATA_ELEM_LIST(
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
				BT_SDP_ARRAY_16(BT_SDP_PROTO_RFCOMM)
			},
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UINT8),
				&map_rfcomm_channel
			},
			)
		},
		{
			BT_SDP_TYPE_SIZE_VAR(BT_SDP_SEQ8, 3),
			BT_SDP_DATA_ELEM_LIST(
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UUID16),
				BT_SDP_ARRAY_16(BT_SDP_PROTO_OBEX)
			},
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
				BT_SDP_ARRAY_16(BT_SDP_MAP_SVCLASS)
			},
			{
				BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
				BT_SDP_ARRAY_16(MAP_VERSION)
			},
			)
		},
		)
	),
	BT_SDP_SERVICE_NAME("MAP MAS"),
	{
		BT_SDP_ATTR_MAS_INSTANCE_ID,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT8),
			&map_mas_instance_id
		}
	},
	{
		BT_SDP_ATTR_SUPPORTED_MESSAGE_TYPES,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT8),
			&map_supported_message_types
		}
	},
	{
		BT_SDP_ATTR_MAP_SUPPORTED_FEATURES,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT32),
			(uint8_t *)&map_supported_features
		}
	},
	/* Last so the RFCOMM-only configuration can omit it by shortening the
	 * record's attribute count.
	 */
	{
		BT_SDP_ATTR_GOEP_L2CAP_PSM,
		{
			BT_SDP_TYPE_SIZE(BT_SDP_UINT16),
			&map_mas_psm
		}
	},
};

static struct bt_sdp_record map_mas_rec = BT_SDP_RECORD(map_mas_attrs);

static int map_add_name(struct net_buf *buf, const char *name)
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

static int map_add_type(struct net_buf *buf, const char *type)
{
	return bt_obex_add_header_type(buf, (uint16_t)(strlen(type) + 1),
				       (const uint8_t *)type);
}

static int map_add_filler(struct net_buf *buf, uint16_t mopl)
{
	uint16_t added = 0;

	return bt_obex_add_header_body_or_end_body(buf, mopl, 1,
						   (const uint8_t *)BT_MAP_FILLER_BYTE,
						   &added);
}

static int map_add_body(struct net_buf *buf, uint16_t mopl, const char *body)
{
	uint16_t added = 0;

	return bt_obex_add_header_body_or_end_body(buf, mopl,
						   (uint16_t)strlen(body),
						   (const uint8_t *)body, &added);
}

static int map_mse_accept(struct bt_conn *conn,
			  struct bt_map_mse_mas_l2cap_server *server,
			  struct bt_map_mse_mas **mse_mas_out)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(server);

	*mse_mas_out = &mse_mas;
	return 0;
}

static int map_mse_accept_rfcomm(struct bt_conn *conn,
				 struct bt_map_mse_mas_rfcomm_server *server,
				 struct bt_map_mse_mas **mse_mas_out)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(server);

	*mse_mas_out = &mse_mas;
	return 0;
}

static void map_mse_connect(struct bt_map_mse_mas *mas, uint8_t version,
			    uint16_t mopl, struct net_buf *buf)
{
	ARG_UNUSED(version);
	ARG_UNUSED(buf);

	map_mse_mopl = mopl;
	map_connected = true;
	record_event("map-connect");
	if (bt_map_mse_mas_connect(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer the MAP CONNECT");
	}
}

static void map_mse_disconnect(struct bt_map_mse_mas *mas, struct net_buf *buf)
{
	ARG_UNUSED(buf);

	map_disconnect = true;
	map_done = true;
	record_event("map-disconnect");
	if (bt_map_mse_mas_disconnect(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer the MAP DISCONNECT");
	}
}

static void map_mse_abort(struct bt_map_mse_mas *mas, struct net_buf *buf)
{
	ARG_UNUSED(buf);

	if (bt_map_mse_mas_abort(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer the MAP ABORT");
	}
}

static void map_mse_set_folder(struct bt_map_mse_mas *mas, uint8_t flags,
			       struct net_buf *buf)
{
	ARG_UNUSED(flags);
	ARG_UNUSED(buf);

	map_folder = true;
	record_event("map-folder");
	if (bt_map_mse_mas_set_folder(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP SETPATH");
	}
}

static void map_mse_set_ntf_reg(struct bt_map_mse_mas *mas, bool final,
				struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	map_notification = true;
	record_event("map-notification");
	if (bt_map_mse_mas_set_ntf_reg(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP notification registration");
	}
}

static void map_mse_get_folder_listing(struct bt_map_mse_mas *mas, bool final,
				       struct net_buf *buf)
{
	struct net_buf *response;

	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	map_listing = true;
	record_event("map-folder-listing");
	response = bt_map_mse_mas_create_pdu(mas, NULL);
	if (response == NULL ||
	    map_add_body(response, map_mse_mopl, map_folder_listing) != 0) {
		if (response != NULL) {
			net_buf_unref(response);
		}
		print_error("cannot build the MAP folder listing");
		return;
	}
	if (bt_map_mse_mas_get_folder_listing(mas, BT_OBEX_RSP_CODE_SUCCESS,
					      response) != 0) {
		print_error("cannot send the MAP folder listing");
	}
}

static void map_mse_get_msg_listing(struct bt_map_mse_mas *mas, bool final,
				    struct net_buf *buf)
{
	struct net_buf *response;

	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	map_listing = true;
	record_event("map-msg-listing");
	response = bt_map_mse_mas_create_pdu(mas, NULL);
	if (response == NULL || map_add_body(response, map_mse_mopl, map_msg_listing) != 0) {
		if (response != NULL) {
			net_buf_unref(response);
		}
		print_error("cannot build the MAP message listing");
		return;
	}
	if (bt_map_mse_mas_get_msg_listing(mas, BT_OBEX_RSP_CODE_SUCCESS,
					   response) != 0) {
		print_error("cannot send the MAP message listing");
	}
}

static void map_mse_get_msg(struct bt_map_mse_mas *mas, bool final,
			    struct net_buf *buf)
{
	struct net_buf *response;

	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	map_message = true;
	record_event("map-message");
	response = bt_map_mse_mas_create_pdu(mas, NULL);
	if (response == NULL || map_add_body(response, map_mse_mopl, map_message_body) != 0) {
		if (response != NULL) {
			net_buf_unref(response);
		}
		print_error("cannot build the MAP message");
		return;
	}
	if (bt_map_mse_mas_get_msg(mas, BT_OBEX_RSP_CODE_SUCCESS, response) != 0) {
		print_error("cannot send the MAP message");
	}
}

static void map_mse_set_msg_status(struct bt_map_mse_mas *mas, bool final,
				   struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	map_status = true;
	record_event("map-status");
	if (bt_map_mse_mas_set_msg_status(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP message status");
	}
}

static void map_mse_push_msg(struct bt_map_mse_mas *mas, bool final,
			     struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	map_upload = true;
	record_event("map-upload");
	if (bt_map_mse_mas_push_msg(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP message upload");
	}
}

static void map_mse_update_inbox(struct bt_map_mse_mas *mas, bool final,
				 struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	map_update = true;
	record_event("map-update");
	if (bt_map_mse_mas_update_inbox(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP inbox update");
	}
}

static void map_mse_get_mas_inst_info(struct bt_map_mse_mas *mas, bool final,
				      struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	record_event("map-instance");
	if (bt_map_mse_mas_get_mas_inst_info(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP instance information");
	}
}

static void map_mse_set_owner_status(struct bt_map_mse_mas *mas, bool final,
				     struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	record_event("map-owner");
	if (bt_map_mse_mas_set_owner_status(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP owner status");
	}
}

static void map_mse_get_owner_status(struct bt_map_mse_mas *mas, bool final,
				     struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	record_event("map-owner");
	if (bt_map_mse_mas_get_owner_status(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP owner status");
	}
}

static void map_mse_get_convo_listing(struct bt_map_mse_mas *mas, bool final,
				      struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	record_event("map-conversation");
	if (bt_map_mse_mas_get_convo_listing(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP conversation listing");
	}
}

static void map_mse_set_ntf_filter(struct bt_map_mse_mas *mas, bool final,
				   struct net_buf *buf)
{
	ARG_UNUSED(final);
	ARG_UNUSED(buf);

	record_event("map-filter");
	if (bt_map_mse_mas_set_ntf_filter(mas, BT_OBEX_RSP_CODE_SUCCESS, NULL) != 0) {
		print_error("cannot answer MAP notification filter");
	}
}

static const struct bt_map_mse_mas_cb map_mse_mas_cb = {
	.connect = map_mse_connect,
	.disconnect = map_mse_disconnect,
	.abort = map_mse_abort,
	.set_ntf_reg = map_mse_set_ntf_reg,
	.set_folder = map_mse_set_folder,
	.get_folder_listing = map_mse_get_folder_listing,
	.get_msg_listing = map_mse_get_msg_listing,
	.get_msg = map_mse_get_msg,
	.set_msg_status = map_mse_set_msg_status,
	.push_msg = map_mse_push_msg,
	.update_inbox = map_mse_update_inbox,
	.get_mas_inst_info = map_mse_get_mas_inst_info,
	.set_owner_status = map_mse_set_owner_status,
	.get_owner_status = map_mse_get_owner_status,
	.get_convo_listing = map_mse_get_convo_listing,
	.set_ntf_filter = map_mse_set_ntf_filter,
};

static int map_mce_new_request(struct net_buf **buf)
{
	*buf = bt_map_mce_mas_create_pdu(&mce_mas, NULL);
	if (*buf == NULL) {
		return -ENOBUFS;
	}
	return bt_obex_add_header_conn_id(*buf, map_mce_conn_id);
}

static void map_mce_set_folder(const char *name)
{
	struct net_buf *buf;
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_name(buf, name);
	}
	if (err == 0) {
		err = bt_map_mce_mas_set_folder(&mce_mas,
						BT_MAP_SET_FOLDER_FLAGS_DOWN, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot request MAP SETPATH");
	}
}

static void map_mce_get_folder_listing(void)
{
	struct net_buf *buf;
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_type(buf, BT_MAP_HDR_TYPE_GET_FOLDER_LISTING);
	}
	if (err == 0) {
		err = bt_obex_add_header_srm(buf, MAP_SRM_ENABLE);
	}
	if (err == 0) {
		err = bt_map_mce_mas_get_folder_listing(&mce_mas, true, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot request MAP folder listing");
	}
}

static void map_mce_get_msg_listing(void)
{
	struct net_buf *buf;
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_type(buf, BT_MAP_HDR_TYPE_GET_MSG_LISTING);
	}
	if (err == 0) {
		err = map_add_name(buf, "");
	}
	if (err == 0) {
		err = bt_obex_add_header_srm(buf, MAP_SRM_ENABLE);
	}
	if (err == 0) {
		err = bt_map_mce_mas_get_msg_listing(&mce_mas, true, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot request MAP message listing");
	}
}

static void map_mce_get_msg(void)
{
	struct net_buf *buf;
	uint8_t attachment = 0;
	uint8_t charset = BT_MAP_CHARSET_UTF8;
	struct bt_obex_tlv params[] = {
		{BT_MAP_APPL_PARAM_TAG_ID_ATTACHMENT, sizeof(attachment), &attachment},
		{BT_MAP_APPL_PARAM_TAG_ID_CHARSET, sizeof(charset), &charset},
	};
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_type(buf, BT_MAP_HDR_TYPE_GET_MSG);
	}
	if (err == 0) {
		err = map_add_name(buf, "1");
	}
	if (err == 0) {
		err = bt_obex_add_header_app_param(buf, ARRAY_SIZE(params), params);
	}
	if (err == 0) {
		err = bt_obex_add_header_srm(buf, MAP_SRM_ENABLE);
	}
	if (err == 0) {
		err = bt_map_mce_mas_get_msg(&mce_mas, true, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot request MAP message");
	}
}

static void map_mce_set_ntf_reg(void)
{
	struct net_buf *buf;
	uint8_t status = 1;
	struct bt_obex_tlv params[] = {
		{BT_MAP_APPL_PARAM_TAG_ID_NTF_STATUS, sizeof(status), &status},
	};
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_type(buf, BT_MAP_HDR_TYPE_SET_NTF_REG);
	}
	if (err == 0) {
		err = bt_obex_add_header_app_param(buf, ARRAY_SIZE(params), params);
	}
	if (err == 0) {
		err = map_add_filler(buf, map_mce_mopl);
	}
	if (err == 0) {
		err = bt_map_mce_mas_set_ntf_reg(&mce_mas, true, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot request MAP notification registration");
	}
}

static void map_mce_set_msg_status(void)
{
	struct net_buf *buf;
	uint8_t indicator = BT_MAP_STATUS_IND_READ;
	uint8_t value = BT_MAP_STATUS_VAL_YES;
	struct bt_obex_tlv params[] = {
		{BT_MAP_APPL_PARAM_TAG_ID_STATUS_IND, sizeof(indicator), &indicator},
		{BT_MAP_APPL_PARAM_TAG_ID_STATUS_VAL, sizeof(value), &value},
	};
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_type(buf, BT_MAP_HDR_TYPE_SET_MSG_STATUS);
	}
	if (err == 0) {
		err = map_add_name(buf, "1");
	}
	if (err == 0) {
		err = bt_obex_add_header_app_param(buf, ARRAY_SIZE(params), params);
	}
	if (err == 0) {
		err = map_add_filler(buf, map_mce_mopl);
	}
	if (err == 0) {
		err = bt_map_mce_mas_set_msg_status(&mce_mas, true, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot request MAP message status");
	}
}

static void map_mce_push_msg(void)
{
	struct net_buf *buf;
	uint8_t charset = BT_MAP_CHARSET_UTF8;
	struct bt_obex_tlv params[] = {
		{BT_MAP_APPL_PARAM_TAG_ID_CHARSET, sizeof(charset), &charset},
	};
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_type(buf, BT_MAP_HDR_TYPE_PUSH_MSG);
	}
	if (err == 0) {
		err = map_add_name(buf, "2");
	}
	if (err == 0) {
		err = bt_obex_add_header_app_param(buf, ARRAY_SIZE(params), params);
	}
	if (err == 0) {
		err = map_add_body(buf, map_mce_mopl, map_message_body);
	}
	if (err == 0) {
		err = bt_map_mce_mas_push_msg(&mce_mas, true, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot upload a MAP message");
	}
}

static void map_mce_update_inbox(void)
{
	struct net_buf *buf;
	int err;

	err = map_mce_new_request(&buf);
	if (err == 0) {
		err = map_add_type(buf, BT_MAP_HDR_TYPE_UPDATE_INBOX);
	}
	if (err == 0) {
		err = map_add_filler(buf, map_mce_mopl);
	}
	if (err == 0) {
		err = bt_map_mce_mas_update_inbox(&mce_mas, true, buf);
	}
	if (err != 0) {
		if (buf != NULL) {
			net_buf_unref(buf);
		}
		print_error("cannot request MAP inbox update");
	}
}

static bool map_mce_ok(uint8_t rsp_code)
{
	if (rsp_code != BT_OBEX_RSP_CODE_SUCCESS) {
		print_error("MAP peer rejected a request");
		return false;
	}
	return true;
}

static void map_mce_start_connect(void)
{
	uint8_t target[BT_UUID_SIZE_128];
	struct net_buf *buf;
	int err;

	const struct bt_uuid_128 *uuid = BT_MAP_UUID_MAS;

	sys_memcpy_swap(target, uuid->val, sizeof(target));
	buf = bt_map_mce_mas_create_pdu(&mce_mas, NULL);
	if (buf == NULL) {
		print_error("cannot allocate the MAP CONNECT");
		return;
	}
	err = bt_obex_add_header_target(buf, sizeof(target), target);
	if (err == 0) {
		err = bt_map_mce_mas_connect(&mce_mas, buf);
	}
	if (err != 0) {
		net_buf_unref(buf);
		print_error("cannot send the MAP CONNECT");
	}
}

static void map_mce_l2cap_connected(struct bt_conn *conn,
				    struct bt_map_mce_mas *mas)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(mas);

	map_mce_start_connect();
}

static void map_mce_rfcomm_connected(struct bt_conn *conn,
				     struct bt_map_mce_mas *mas)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(mas);

	map_mce_start_connect();
}

static void map_mce_connect(struct bt_map_mce_mas *mas, uint8_t rsp_code,
			    uint8_t version, uint16_t mopl, struct net_buf *buf)
{
	uint32_t conn_id = 0;

	ARG_UNUSED(mas);
	ARG_UNUSED(version);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	if (bt_obex_get_header_conn_id(buf, &conn_id) != 0) {
		print_error("MAP CONNECT response has no connection id");
		return;
	}
	map_mce_conn_id = conn_id;
	map_mce_mopl = mopl;
	map_connected = true;
	record_event("map-connect");
	map_mce_set_folder("telecom");
}

static void map_mce_disconnect(struct bt_map_mce_mas *mas, uint8_t rsp_code,
			       struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_disconnect = true;
	map_done = true;
	record_event("map-disconnect");
}

static void map_mce_set_folder_cb(struct bt_map_mce_mas *mas, uint8_t rsp_code,
				  struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_folder = true;
	switch (map_mce_step++) {
	case 0:
		map_mce_set_folder("msg");
		break;
	case 1:
		map_mce_set_folder("inbox");
		break;
	default:
		map_mce_get_folder_listing();
		break;
	}
}

static void map_mce_get_folder_listing_cb(struct bt_map_mce_mas *mas,
					  uint8_t rsp_code, struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_listing = true;
	map_mce_get_msg_listing();
}

static void map_mce_get_msg_listing_cb(struct bt_map_mce_mas *mas,
				       uint8_t rsp_code, struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_listing = true;
	map_mce_get_msg();
}

static void map_mce_get_msg_cb(struct bt_map_mce_mas *mas, uint8_t rsp_code,
			       struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_message = true;
	map_mce_set_ntf_reg();
}

static void map_mce_set_ntf_reg_cb(struct bt_map_mce_mas *mas, uint8_t rsp_code,
				   struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_notification = true;
	map_mce_set_msg_status();
}

static void map_mce_set_msg_status_cb(struct bt_map_mce_mas *mas,
				      uint8_t rsp_code, struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_status = true;
	map_mce_push_msg();
}

static void map_mce_push_msg_cb(struct bt_map_mce_mas *mas, uint8_t rsp_code,
				struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_upload = true;
	map_mce_update_inbox();
}

static void map_mce_update_inbox_cb(struct bt_map_mce_mas *mas,
				    uint8_t rsp_code, struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);

	if (!map_mce_ok(rsp_code)) {
		return;
	}
	map_update = true;
	if (bt_map_mce_mas_disconnect(&mce_mas, NULL) != 0) {
		print_error("cannot disconnect the MAP session");
	}
}

static void map_mce_abort_cb(struct bt_map_mce_mas *mas, uint8_t rsp_code,
			     struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);
	ARG_UNUSED(rsp_code);
}

static void map_mce_success_cb(struct bt_map_mce_mas *mas, uint8_t rsp_code,
			       struct net_buf *buf)
{
	ARG_UNUSED(mas);
	ARG_UNUSED(buf);
	ARG_UNUSED(rsp_code);
}

static const struct bt_map_mce_mas_cb map_mce_mas_cb = {
	.rfcomm_connected = map_mce_rfcomm_connected,
	.l2cap_connected = map_mce_l2cap_connected,
	.connect = map_mce_connect,
	.disconnect = map_mce_disconnect,
	.abort = map_mce_abort_cb,
	.set_ntf_reg = map_mce_set_ntf_reg_cb,
	.set_folder = map_mce_set_folder_cb,
	.get_folder_listing = map_mce_get_folder_listing_cb,
	.get_msg_listing = map_mce_get_msg_listing_cb,
	.get_msg = map_mce_get_msg_cb,
	.set_msg_status = map_mce_set_msg_status_cb,
	.push_msg = map_mce_push_msg_cb,
	.update_inbox = map_mce_update_inbox_cb,
	.get_mas_inst_info = map_mce_success_cb,
	.set_owner_status = map_mce_success_cb,
	.get_owner_status = map_mce_success_cb,
	.get_convo_listing = map_mce_success_cb,
	.set_ntf_filter = map_mce_success_cb,
};

/* Reads the RFCOMM channel from either the primary or the additional
 * protocol descriptor list. Our Rust peers advertise the channel in the
 * additional list when the record offers both bearers.
 */
static int sdp_rfcomm_channel(const struct net_buf *buf, uint16_t *channel)
{
	if (bt_sdp_get_proto_param(buf, BT_SDP_PROTO_RFCOMM, channel) == 0) {
		return 0;
	}

	return bt_sdp_get_addl_proto_param(buf, BT_SDP_PROTO_RFCOMM, 0, channel);
}

static uint8_t map_sdp_discover_cb(struct bt_conn *conn,
				   struct bt_sdp_client_result *result,
				   const struct bt_sdp_discover_params *params)
{
	uint16_t param;

	ARG_UNUSED(params);

	if (result == NULL || result->resp_buf == NULL) {
		print_error("the MAP MAS SDP record was not found");
		return BT_SDP_DISCOVER_UUID_STOP;
	}

	if (transport == PEER_TRANSPORT_RFCOMM) {
		if (sdp_rfcomm_channel(result->resp_buf, &param) != 0) {
			print_error("MAP SDP record has no RFCOMM channel");
			return BT_SDP_DISCOVER_UUID_STOP;
		}
		if (bt_map_mce_mas_rfcomm_connect(conn, &mce_mas, &map_mce_mas_cb,
						  (uint8_t)param) != 0) {
			print_error("cannot open the MAP MAS RFCOMM channel");
		}
		return BT_SDP_DISCOVER_UUID_STOP;
	}

	if (bt_sdp_get_proto_param(result->resp_buf, BT_SDP_PROTO_L2CAP, &param) != 0) {
		print_error("MAP SDP record has no L2CAP PSM");
		return BT_SDP_DISCOVER_UUID_STOP;
	}
	if (bt_map_mce_mas_l2cap_connect(conn, &mce_mas, &map_mce_mas_cb, param) != 0) {
		print_error("cannot open the MAP MAS channel");
	}
	return BT_SDP_DISCOVER_UUID_STOP;
}

static struct bt_sdp_discover_params map_sdp_discover = {
	.type = BT_SDP_DISCOVER_SERVICE_SEARCH_ATTR,
	.func = map_sdp_discover_cb,
	.uuid = BT_UUID_DECLARE_16(BT_SDP_MAP_MSE_SVCLASS),
};

/* ------------------------------------------------------------------------- */
/* MSE MNS client (RFCOMM only)                                              */
/* ------------------------------------------------------------------------- */

static void map_mse_mns_send_event(void)
{
	struct net_buf *buf;
	uint8_t instance_id = map_mas_instance_id;
	struct bt_obex_tlv params[] = {
		{BT_MAP_APPL_PARAM_TAG_ID_MAS_INST_ID, sizeof(instance_id), &instance_id},
	};
	uint16_t added = 0;
	uint16_t mopl = map_mns_mopl != 0 ? map_mns_mopl : CONFIG_BT_GOEP_RFCOMM_MTU;
	int err;

	buf = bt_map_mse_mns_create_pdu(&mse_mns, NULL);
	if (buf == NULL) {
		print_error("cannot allocate the MAP event report");
		return;
	}

	err = bt_obex_add_header_conn_id(buf, map_mns_conn_id);
	if (err == 0) {
		err = map_add_type(buf, BT_MAP_HDR_TYPE_SEND_EVENT);
	}
	if (err == 0) {
		err = bt_obex_add_header_app_param(buf, ARRAY_SIZE(params), params);
	}
	if (err == 0) {
		err = bt_obex_add_header_body_or_end_body(
			buf, mopl, (uint16_t)(sizeof(map_event_report) - 1),
			(const uint8_t *)map_event_report, &added);
	}
	if (err == 0) {
		err = bt_map_mse_mns_send_event(&mse_mns, true, buf);
	}
	if (err != 0) {
		net_buf_unref(buf);
		print_error("cannot send the MAP event report");
	}
}

static void map_mse_mns_rfcomm_connected(struct bt_conn *conn,
					  struct bt_map_mse_mns *mns)
{
	uint8_t target[BT_UUID_SIZE_128];
	const struct bt_uuid_128 *uuid = BT_MAP_UUID_MNS;
	struct net_buf *buf;
	int err;

	ARG_UNUSED(conn);
	ARG_UNUSED(mns);

	sys_memcpy_swap(target, uuid->val, sizeof(target));
	buf = bt_map_mse_mns_create_pdu(&mse_mns, NULL);
	if (buf == NULL) {
		print_error("cannot allocate the MNS CONNECT");
		return;
	}
	err = bt_obex_add_header_target(buf, sizeof(target), target);
	if (err == 0) {
		err = bt_map_mse_mns_connect(&mse_mns, buf);
	}
	if (err != 0) {
		net_buf_unref(buf);
		print_error("cannot send the MNS CONNECT");
	}
}

static void map_mse_mns_rfcomm_disconnected(struct bt_map_mse_mns *mns)
{
	ARG_UNUSED(mns);

	if (map_mns_event) {
		map_mns_done = true;
		map_done = true;
	}
}

static void map_mse_mns_connect(struct bt_map_mse_mns *mns, uint8_t rsp_code,
				uint8_t version, uint16_t mopl, struct net_buf *buf)
{
	uint32_t conn_id = 0;

	ARG_UNUSED(mns);
	ARG_UNUSED(version);

	if (rsp_code != BT_OBEX_RSP_CODE_SUCCESS) {
		print_error("the MNS connection was rejected");
		return;
	}
	if (bt_obex_get_header_conn_id(buf, &conn_id) == 0) {
		map_mns_conn_id = conn_id;
	}
	map_mns_mopl = mopl;
	map_mns_connected = true;
	record_event("map-mns-connect");
	map_mse_mns_send_event();
}

static void map_mse_mns_disconnect(struct bt_map_mse_mns *mns, uint8_t rsp_code,
				   struct net_buf *buf)
{
	ARG_UNUSED(mns);
	ARG_UNUSED(rsp_code);
	ARG_UNUSED(buf);

	map_mns_done = true;
	map_done = true;
	record_event("map-mns-close");
}

static void map_mse_mns_abort(struct bt_map_mse_mns *mns, uint8_t rsp_code,
			      struct net_buf *buf)
{
	ARG_UNUSED(mns);
	ARG_UNUSED(rsp_code);
	ARG_UNUSED(buf);
}

static void map_mse_mns_send_event_cb(struct bt_map_mse_mns *mns, uint8_t rsp_code,
				      struct net_buf *buf)
{
	ARG_UNUSED(mns);
	ARG_UNUSED(buf);

	if (rsp_code != BT_OBEX_RSP_CODE_SUCCESS) {
		print_error("the MNS event report was rejected");
		return;
	}
	map_mns_event = true;
	record_event("map-mns");
	if (bt_map_mse_mns_disconnect(&mse_mns, NULL) != 0) {
		print_error("cannot disconnect the MNS session");
	}
}

static const struct bt_map_mse_mns_cb map_mse_mns_cb = {
	.rfcomm_connected = map_mse_mns_rfcomm_connected,
	.rfcomm_disconnected = map_mse_mns_rfcomm_disconnected,
	.connect = map_mse_mns_connect,
	.disconnect = map_mse_mns_disconnect,
	.abort = map_mse_mns_abort,
	.send_event = map_mse_mns_send_event_cb,
};

static uint8_t map_mns_sdp_cb(struct bt_conn *conn,
			      struct bt_sdp_client_result *result,
			      const struct bt_sdp_discover_params *params)
{
	uint16_t channel;

	ARG_UNUSED(params);

	if (result == NULL || result->resp_buf == NULL) {
		/* A peer without an MNS record is not an error: the same MAS peer
		 * configuration serves both the MAS and the MNS scenarios.
		 */
		printk("MAP MNS: peer advertises no MNS record\n");
		return BT_SDP_DISCOVER_UUID_STOP;
	}
	if (sdp_rfcomm_channel(result->resp_buf, &channel) != 0) {
		printk("MAP MNS: peer record has no RFCOMM channel\n");
		return BT_SDP_DISCOVER_UUID_STOP;
	}
	if (bt_map_mse_mns_rfcomm_connect(conn, &mse_mns, &map_mse_mns_cb,
					  (uint8_t)channel) != 0) {
		print_error("cannot open the MAP MNS RFCOMM channel");
	}
	return BT_SDP_DISCOVER_UUID_STOP;
}

static struct bt_sdp_discover_params map_mns_sdp_discover = {
	.type = BT_SDP_DISCOVER_SERVICE_SEARCH_ATTR,
	.func = map_mns_sdp_cb,
	.uuid = BT_UUID_DECLARE_16(BT_SDP_MAP_MCE_SVCLASS),
};

int map_register(void)
{
	if (role == PEER_ROLE_MAP_MSE) {
		if (bt_map_mse_mas_register(&mse_mas, &map_mse_mas_cb) != 0) {
			print_error("cannot register the MAP MSE MAS");
			return -1;
		}
		if (transport == PEER_TRANSPORT_RFCOMM) {
			mse_rfcomm_server.accept = map_mse_accept_rfcomm;
			/* Pin the channel advertised in the SDP record. */
			mse_rfcomm_server.server.rfcomm.channel = map_rfcomm_channel;
			if (bt_map_mse_mas_rfcomm_register(&mse_rfcomm_server) != 0) {
				print_error("cannot register the MAP MAS RFCOMM server");
				return -1;
			}
			/* The GOEP L2CAP PSM is the last attribute and does not apply. */
			map_mas_rec.attr_count = ARRAY_SIZE(map_mas_attrs) - 1;
		} else {
			mse_l2cap_server.accept = map_mse_accept;
			if (bt_map_mse_mas_l2cap_register(&mse_l2cap_server) != 0) {
				print_error("cannot register the MAP MAS L2CAP server");
				return -1;
			}
			map_mas_psm = mse_l2cap_server.server.l2cap.psm;
		}
		if (bt_sdp_register_service(&map_mas_rec) != 0) {
			print_error("cannot register the MAP MAS SDP record");
			return -1;
		}
		if (bt_br_set_connectable(true, NULL) != 0) {
			print_error("cannot make the MAP MSE connectable");
			return -1;
		}
		(void)bt_br_set_discoverable(true, false);
	}
	return 0;
}

void map_handle_connected(struct bt_conn *conn)
{
	map_sdp_discover.pool = peer_sdp_discover_pool();
	if (bt_sdp_discover(conn, &map_sdp_discover) != 0) {
		print_error("cannot start MAP SDP discovery");
	}
}

void map_handle_mns_connected(struct bt_conn *conn)
{
	map_mns_sdp_discover.pool = peer_sdp_discover_pool();
	if (bt_sdp_discover(conn, &map_mns_sdp_discover) != 0) {
		print_error("cannot start MAP MNS SDP discovery");
	}
}

void map_handle_disconnected(void)
{
	map_done = true;
}

bool map_session_done(void)
{
	return map_done;
}

void map_report_results(void)
{
	bool map_valid_result = !saw_error && map_connected && map_folder &&
				map_listing && map_message && map_notification &&
				map_status && map_upload && map_update &&
				map_disconnect;
	bool map_mns_valid = !saw_error && map_mns_event && map_mns_done;

	printk("RESULT map_connected=%s\n", map_connected ? "true" : "false");
	printk("RESULT map_folder=%s\n", map_folder ? "true" : "false");
	printk("RESULT map_listing=%s\n", map_listing ? "true" : "false");
	printk("RESULT map_message=%s\n", map_message ? "true" : "false");
	printk("RESULT map_notification=%s\n",
	       map_notification ? "true" : "false");
	printk("RESULT map_status=%s\n", map_status ? "true" : "false");
	printk("RESULT map_upload=%s\n", map_upload ? "true" : "false");
	printk("RESULT map_update=%s\n", map_update ? "true" : "false");
	printk("RESULT map_disconnect=%s\n",
	       map_disconnect ? "true" : "false");
	printk("RESULT map_mns_connected=%s\n",
	       map_mns_connected ? "true" : "false");
	printk("RESULT map_mns_event=%s\n",
	       map_mns_event ? "true" : "false");
	printk("RESULT map_mns_valid=%s\n", map_mns_valid ? "true" : "false");
	printk("RESULT map_valid=%s\n", map_valid_result ? "true" : "false");
	peer_print_result_tail();
}
