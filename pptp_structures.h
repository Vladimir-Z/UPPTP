#pragma once
/*
 * pptp_structures.h — wire formats for PPTP (RFC 2637).
 *
 * Everything is packed and stored in NETWORK byte order; always use
 * ntohs()/ntohl() when reading fields and htons()/htonl() when filling them.
 */
#include <stdint.h>
#include <stddef.h>

/* ── Control channel constants ─────────────────────────────────────────────── */
#define PPTP_MAGIC_COOKIE       0x1A2B3C4Du
#define PPTP_CTRL_MSG_TYPE      1u
#define PPTP_PROTOCOL_VERSION   0x0100u      /* 1.0 */

/* Control message types — RFC 2637 §3.1 */
#define PPTP_SCCRQ      1u   /* Start-Control-Connection-Request   */
#define PPTP_SCCRP      2u   /* Start-Control-Connection-Reply     */
#define PPTP_STOPCCRQ   3u   /* Stop-Control-Connection-Request    */
#define PPTP_STOPCCRP   4u   /* Stop-Control-Connection-Reply      */
#define PPTP_ECHO_RQ    5u   /* Echo-Request                       */
#define PPTP_ECHO_RP    6u   /* Echo-Reply                         */
#define PPTP_OCRQ       7u   /* Outgoing-Call-Request              */
#define PPTP_OCRP       8u   /* Outgoing-Call-Reply                */
#define PPTP_ICRQ       9u   /* Incoming-Call-Request              */
#define PPTP_ICRP      10u   /* Incoming-Call-Reply                */
#define PPTP_ICCN      11u   /* Incoming-Call-Connected            */
#define PPTP_CCRQ      12u   /* Call-Clear-Request                 */
#define PPTP_CDN       13u   /* Call-Disconnect-Notify             */
#define PPTP_WEN       14u   /* WAN-Error-Notify                   */
#define PPTP_SLI       15u   /* Set-Link-Info                      */

static inline const char *pptp_ctrl_type_name(uint16_t t)
{
    switch (t) {
    case PPTP_SCCRQ:    return "Start-Control-Connection-Request";
    case PPTP_SCCRP:    return "Start-Control-Connection-Reply";
    case PPTP_STOPCCRQ: return "Stop-Control-Connection-Request";
    case PPTP_STOPCCRP: return "Stop-Control-Connection-Reply";
    case PPTP_ECHO_RQ:  return "Echo-Request";
    case PPTP_ECHO_RP:  return "Echo-Reply";
    case PPTP_OCRQ:     return "Outgoing-Call-Request";
    case PPTP_OCRP:     return "Outgoing-Call-Reply";
    case PPTP_ICRQ:     return "Incoming-Call-Request";
    case PPTP_ICRP:     return "Incoming-Call-Reply";
    case PPTP_ICCN:     return "Incoming-Call-Connected";
    case PPTP_CCRQ:     return "Call-Clear-Request";
    case PPTP_CDN:      return "Call-Disconnect-Notify";
    case PPTP_WEN:      return "WAN-Error-Notify";
    case PPTP_SLI:      return "Set-Link-Info";
    default:            return "UNKNOWN";
    }
}

/* SCCRP result codes — RFC 2637 §3.2. Some vendors use their own values. */
static inline const char *pptp_sccrp_result_name(uint8_t r)
{
    switch (r) {
    case 1:  return "OK";
    case 2:  return "General error";
    case 3:  return "Command channel already exists";
    case 4:  return "Requester is not authorized";
    case 5:  return "Protocol version not supported";
    default: return "vendor-specific / unknown";
    }
}

/* ── Shared control message header (12 bytes) ───────────────────────────────── */
struct pptp_ctrl_hdr {
    uint16_t length;             /* total length incl. this header */
    uint16_t pptp_msg_type;      /* PPTP_CTRL_MSG_TYPE (1)          */
    uint32_t magic_cookie;       /* PPTP_MAGIC_COOKIE               */
    uint16_t ctrl_type;          /* one of PPTP_* above             */
    uint16_t reserved;
} __attribute__((__packed__));

/* ── Start-Control-Connection-Request (client → server) ─────────────────────── */
struct pptp_sccrq {
    pptp_ctrl_hdr hdr;
    uint16_t protocol_version;
    uint16_t reserved1;
    uint32_t framing_cap;        /* bit0 = async HDLC, bit1 = sync */
    uint32_t bearer_cap;         /* bit0 = analog, bit1 = digital  */
    uint16_t max_channels;
    uint16_t firmware_rev;
    char     hostname[64];
    char     vendor[64];
} __attribute__((__packed__));

/* ── Start-Control-Connection-Reply (server → client) ───────────────────────── */
struct pptp_sccrp {
    pptp_ctrl_hdr hdr;
    uint16_t protocol_version;
    uint8_t  result_code;
    uint8_t  error_code;
    uint32_t framing_cap;
    uint32_t bearer_cap;
    uint16_t max_channels;
    uint16_t firmware_rev;
    char     hostname[64];
    char     vendor[64];
} __attribute__((__packed__));

/* ── Outgoing-Call-Request (client → server) ───────────────────────────────── */
struct pptp_ocrq {
    pptp_ctrl_hdr hdr;
    uint16_t call_id;            /* OUR local call ID               */
    uint16_t call_serial;
    uint32_t min_bps;
    uint32_t max_bps;
    uint32_t bearer_type;        /* 1=analog 2=digital 3=any        */
    uint32_t framing_type;       /* 1=async  2=sync    3=any        */
    uint16_t recv_window_size;
    uint16_t processing_delay;
    uint16_t phone_num_len;
    uint16_t reserved1;
    char     phone_number[64];
    char     subaddress[64];
} __attribute__((__packed__));

/* ── Outgoing-Call-Reply (server → client) ─────────────────────────────────── */
struct pptp_ocrp {
    pptp_ctrl_hdr hdr;
    uint16_t call_id;            /* SERVER's call ID: outbound GRE  */
    uint16_t peer_call_id;       /* OUR call ID echoed from OCRQ    */
    uint8_t  result_code;        /* 1 = connected                   */
    uint8_t  error_code;
    uint16_t cause_code;
    uint32_t connect_speed;
    uint16_t recv_window_size;
    uint16_t processing_delay;
    uint32_t phys_channel_id;
} __attribute__((__packed__));

/* ── Echo-Request / Echo-Reply ─────────────────────────────────────────────── */
struct pptp_echo_req {
    pptp_ctrl_hdr hdr;
    uint32_t identifier;
} __attribute__((__packed__));

struct pptp_echo_rp {
    pptp_ctrl_hdr hdr;
    uint32_t identifier;
    uint8_t  result_code;
    uint8_t  error_code;
    uint16_t reserved;
} __attribute__((__packed__));

/* ── Call-Disconnect-Notify (server → client) ──────────────────────────────── */
struct pptp_cdn {
    pptp_ctrl_hdr hdr;
    uint16_t call_id;            /* our call ID    */
    uint8_t  result_code;
    uint8_t  error_code;
    uint16_t cause_code;
    uint16_t reserved1;
} __attribute__((__packed__));

/* ── WAN-Error-Notify (server → client) ────────────────────────────────────── */
struct pptp_wan_error {
    pptp_ctrl_hdr hdr;
    uint16_t peer_call_id;
    uint16_t reserved1;
    uint32_t crc_errors;
    uint32_t framing_errors;
    uint32_t hardware_overruns;
    uint32_t buffer_overruns;
    uint32_t timeout_errors;
    uint32_t alignment_errors;
} __attribute__((__packed__));

/* ── Set-Link-Info (server → client) ───────────────────────────────────────── */
struct pptp_set_link_info {
    pptp_ctrl_hdr hdr;
    uint16_t peer_call_id;
    uint16_t reserved1;
    uint32_t send_accm;
    uint32_t recv_accm;
} __attribute__((__packed__));

/* ── Enhanced GRE header — RFC 2637 §4.1 ───────────────────────────────────── */
/*
 *  bit 15 C  checksum present          bit  7 A  acknowledgement present
 *  bit 14 R  routing present           bits 6-4  flags (must be 0)
 *  bit 13 K  key present               bits 3-0  version (must be 1)
 *  bit 12 S  sequence present
 *  bit 11 s  strict source route
 *  bits 10-8 recursion control
 *
 * Layout:  [flags_ver:2][protocol:2][payload_len:2][call_id:2]
 *          [checksum+reserved:4 if C][seq:4 if S][ack:4 if A]
 */
#define PPTP_GRE_PROTO       0x880Bu   /* protocol type = PPP             */

#define PPTP_GRE_F_C         0x8000u   /* checksum present                */
#define PPTP_GRE_F_R         0x4000u   /* routing present                 */
#define PPTP_GRE_F_K         0x2000u   /* key present                     */
#define PPTP_GRE_F_S         0x1000u   /* sequence present                */
#define PPTP_GRE_F_s         0x0800u   /* strict source route             */
#define PPTP_GRE_F_RECUR     0x0700u   /* recursion control               */
#define PPTP_GRE_F_A         0x0080u   /* acknowledgement present         */
#define PPTP_GRE_F_FLAGS     0x0070u   /* reserved flags                  */
#define PPTP_GRE_F_VER       0x000Fu   /* version                         */

/* What we send: K=1, S=1, Ver=1 → 0x3001 */
#define PPTP_GRE_FLAG_KS     0x3001u

struct pptp_gre_hdr {
    uint16_t flags_ver;
    uint16_t protocol;
    uint16_t payload_len;    /* with K=1 this is the PPP payload length */
    uint16_t call_id;        /* peer's call ID on TX, ours on RX        */
    uint32_t seq_num;        /* present because S=1                     */
} __attribute__((__packed__));
