/*
 * Minimal BTstack configuration for the bt-classic-rs interoperability peer.
 *
 * The peer only needs BR/EDR, L2CAP, SDP, AVDTP, A2DP, SBC, RFCOMM, and
 * BNEP/PAN. Keeping the configuration classic-only makes the build small and
 * deterministic.
 */

#ifndef BTSTACK_CONFIG_H
#define BTSTACK_CONFIG_H

#define HAVE_ASSERT
#define HAVE_MALLOC
#define HAVE_POSIX_TIME

#define ENABLE_CLASSIC
#define ENABLE_AVRCP_COVER_ART
#define ENABLE_GOEP_L2CAP
#define ENABLE_HFP_WIDE_BAND_SPEECH
#define ENABLE_L2CAP_ENHANCED_RETRANSMISSION_MODE
// Route SCO payloads over the HCI transport so the test peer can exchange
// deterministic PCM with the Rust stack. BTstack's HSP implementation only
// controls the audio link; the application owns the SCO data path.
#define ENABLE_SCO_OVER_HCI
#define ENABLE_LOG_ERROR
#define ENABLE_LOG_INFO
#define ENABLE_PRINTF_HEXDUMP
#define ENABLE_PRINTF_TO_LOG
#define ENABLE_SDP_EXTRA_QUERIES
#define ENABLE_SOFTWARE_AES128

#define HCI_ACL_PAYLOAD_SIZE 1024
#define HCI_INCOMING_PRE_BUFFER_SIZE 8

#define NVM_NUM_LINK_KEYS 8
#define NVM_NUM_DEVICE_DB_ENTRIES 8

#endif
