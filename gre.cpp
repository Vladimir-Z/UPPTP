#include "gre.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>

#include <arpa/inet.h>
#include <sys/socket.h>

#include "logging.h"
#include "pptp_structures.h"
#include "wire_utils.h"

static constexpr size_t MAX_IP_PACKET = 65536;

static uint32_t g_tx_seq = 0;
static uint32_t g_rx_seq = 0;
static bool g_have_rx_seq = false;
static struct sockaddr_in g_peer{};
static bool g_have_peer = false;

void gre_reset(const struct sockaddr_in &peer)
{
    g_peer = peer;
    g_peer.sin_port = 0;
    g_have_peer = true;
    g_tx_seq = 0;
    g_rx_seq = 0;
    g_have_rx_seq = false;
}

static const char *ppp_proto_name(uint16_t p)
{
    switch (p) {
    case 0x0021: return "IPv4";
    case 0x0057: return "IPv6";
    case 0x8021: return "IPCP";
    case 0x8057: return "IPv6CP";
    case 0xc021: return "LCP";
    case 0xc023: return "PAP";
    case 0xc223: return "CHAP";
    case 0x80fd: return "CCP";
    default: return "unknown";
    }
}

static void trace_ppp(const char *arrow, const uint8_t *b, size_t n)
{
    if (LOG_TRACE > g_loglevel) return;

    if (n > 0 && b[0] == 0x7e) {
        log_msg(LOG_ERR,
                "%s invalid PPP framing: HDLC flag remains in GRE payload",
                arrow);
        return;
    }

    if (n < 1) {
        log_msg(LOG_TRACE, "%s PPP runt: %zu bytes", arrow, n);
        return;
    }

    bool has_ac = (n >= 2 && b[0] == 0xff && b[1] == 0x03);
    size_t off = has_ac ? 2 : 0;

    if (n <= off) {
        log_msg(LOG_TRACE, "%s PPP runt: %zu bytes", arrow, n);
        return;
    }

    uint16_t proto = 0;
    if (b[off] & 0x01) {
        proto = b[off];
        off += 1;
    } else {
        if (n < off + 2) {
            log_msg(LOG_TRACE, "%s PPP runt (proto): %zu bytes", arrow, n);
            return;
        }
        proto = rd16(b + off);
        off += 2;
    }

    std::string extra;
    size_t avail_payload = n - off;

    if (proto == 0xc021) {
        if (avail_payload >= 4) {
            uint8_t code = b[off];
            uint8_t id = b[off + 1];
            uint16_t lcp_len = rd16(b + off + 2);

            if (lcp_len >= 4 && lcp_len <= avail_payload) {
                const char *cname = "Unknown";
                switch (code) {
                case 1: cname = "Configure-Request"; break;
                case 2: cname = "Configure-Ack"; break;
                case 3: cname = "Configure-Nak"; break;
                case 4: cname = "Configure-Reject"; break;
                case 5: cname = "Terminate-Request"; break;
                case 6: cname = "Terminate-Ack"; break;
                case 7: cname = "Code-Reject"; break;
                case 8: cname = "Protocol-Reject"; break;
                case 9: cname = "Echo-Request"; break;
                case 10: cname = "Echo-Reply"; break;
                }

                extra = " " + std::string(cname) + "(code=" + std::to_string(code)
                      + " id=" + std::to_string(id) + " len=" + std::to_string(lcp_len) + ")";

                if (code >= 1 && code <= 4) {
                    size_t opt_off = off + 4;
                    size_t opt_end = off + lcp_len;
                    std::string opts;
                    while (opt_off < opt_end) {
                        size_t rem = opt_end - opt_off;
                        if (rem < 2) {
                            opts += " [malformed-opt]";
                            break;
                        }
                        uint8_t otype = b[opt_off];
                        uint8_t olen = b[opt_off + 1];
                        if (olen < 2 || olen > rem) {
                            opts += " [bad-opt-len]";
                            break;
                        }

                        char obuf[64];
                        if (otype == 1 && olen == 4) {
                            snprintf(obuf, sizeof(obuf), " MRU=%u", rd16(b + opt_off + 2));
                            opts += obuf;
                        } else if (otype == 2 && olen == 6) {
                            snprintf(obuf, sizeof(obuf), " ACCM=0x%08x", rd32(b + opt_off + 2));
                            opts += obuf;
                        } else if (otype == 3 && olen >= 4) {
                            uint16_t aproto = rd16(b + opt_off + 2);
                            if (aproto == 0xc223) {
                                if (olen >= 5 && b[opt_off + 4] == 0x81) {
                                    opts += " Auth=CHAP(MS-CHAPv2)";
                                } else if (olen >= 5) {
                                    snprintf(obuf, sizeof(obuf), " Auth=CHAP(alg=0x%02x)", b[opt_off + 4]);
                                    opts += obuf;
                                } else {
                                    opts += " Auth=CHAP";
                                }
                            } else if (aproto == 0xc023) {
                                opts += " Auth=PAP";
                            } else {
                                snprintf(obuf, sizeof(obuf), " Auth=0x%04x", aproto);
                                opts += obuf;
                            }
                        } else if (otype == 5 && olen == 6) {
                            snprintf(obuf, sizeof(obuf), " Magic=0x%08x", rd32(b + opt_off + 2));
                            opts += obuf;
                        } else if (otype == 7 && olen == 2) {
                            opts += " PFC";
                        } else if (otype == 8 && olen == 2) {
                            opts += " ACFC";
                        } else {
                            snprintf(obuf, sizeof(obuf), " opt=%u(len=%u)", otype, olen);
                            opts += obuf;
                        }
                        opt_off += olen;
                    }
                    extra += opts;
                } else if (code == 8) {
                    if (lcp_len >= 6) {
                        uint16_t rej = rd16(b + off + 4);
                        char rbuf[32];
                        snprintf(rbuf, sizeof(rbuf), " rej_proto=0x%04x", rej);
                        extra += rbuf;
                        if (rej == 0x7eff) {
                            extra += " — сервер отверг разделители PTY, а не учётные данные";
                        }
                    }
                }
            } else {
                extra = " (invalid LCP header/length)";
            }
        }
    } else if (proto == 0xc223) {
        if (avail_payload >= 4) {
            uint8_t code = b[off];
            uint8_t id = b[off + 1];
            uint16_t chap_len = rd16(b + off + 2);

            if (chap_len >= 4 && chap_len <= avail_payload) {
                const char *cn = code == 1 ? "Challenge"
                               : code == 2 ? "Response"
                               : code == 3 ? "Success"
                               : code == 4 ? "Failure" : "Unknown";
                extra = " " + std::string(cn) + "(id=" + std::to_string(id)
                      + " len=" + std::to_string(chap_len) + ")";

                if (code == 4) {
                    size_t msg_len = chap_len - 4;
                    if (msg_len > 256) msg_len = 256;
                    std::string msg;
                    for (size_t i = 0; i < msg_len; ++i) {
                        uint8_t c = b[off + 4 + i];
                        msg.push_back(c >= 0x20 && c < 0x7f ? static_cast<char>(c) : '.');
                    }
                    extra += " msg=\"" + msg + "\"";
                }
            } else {
                extra = " (invalid CHAP header/length)";
            }
        }
    }

    log_msg(LOG_TRACE, "%s PPP %s, %zu bytes, ac-field=%s%s",
            arrow, ppp_proto_name(proto), n,
            has_ac ? "present" : "absent", extra.c_str());

    if (proto != 0xc023 && proto != 0xc223) {
        hex_dump(LOG_TRACE, arrow, b, n, 96);
    }
}

static void trace_gre(const char *arrow, const uint8_t *gre,
                      size_t avail, const char *verdict)
{
    if (LOG_TRACE > g_loglevel) return;

    if (avail < 8) {
        log_msg(LOG_TRACE, "%s GRE runt: %zu bytes  -> %s",
                arrow, avail, verdict);
        hex_dump(LOG_TRACE, arrow, gre, avail, 64);
        return;
    }

    uint16_t fv = rd16(gre);
    uint16_t proto = rd16(gre + 2);
    uint16_t plen = rd16(gre + 4);
    uint16_t cid = rd16(gre + 6);

    char tmp[192];
    snprintf(tmp, sizeof(tmp),
             "%s GRE flags_ver=0x%04x [%c%c%c%c%c ver=%u] proto=0x%04x%s "
             "payload_len=%u call_id=%u",
             arrow, fv,
             (fv & PPTP_GRE_F_C) ? 'C' : '-',
             (fv & PPTP_GRE_F_R) ? 'R' : '-',
             (fv & PPTP_GRE_F_K) ? 'K' : '-',
             (fv & PPTP_GRE_F_S) ? 'S' : '-',
             (fv & PPTP_GRE_F_A) ? 'A' : '-',
             static_cast<unsigned>(fv & PPTP_GRE_F_VER),
             proto, proto == PPTP_GRE_PROTO ? " (PPP)" : " (not PPP)",
             plen, cid);
    std::string line = tmp;

    size_t o = 8;
    if ((fv & PPTP_GRE_F_C) && avail >= o + 4) {
        snprintf(tmp, sizeof(tmp), " checksum=0x%04x", rd16(gre + o));
        line += tmp;
        o += 4;
    }
    if ((fv & PPTP_GRE_F_S) && avail >= o + 4) {
        snprintf(tmp, sizeof(tmp), " seq=%u", rd32(gre + o));
        line += tmp;
        o += 4;
    }
    if ((fv & PPTP_GRE_F_A) && avail >= o + 4) {
        snprintf(tmp, sizeof(tmp), " ack=%u", rd32(gre + o));
        line += tmp;
        o += 4;
    }

    line += "  -> ";
    line += verdict;
    log_msg(LOG_TRACE, "%s", line.c_str());

    size_t hlen = 8;
    if (fv & PPTP_GRE_F_C) hlen += 4;
    if (fv & PPTP_GRE_F_S) hlen += 4;
    if (fv & PPTP_GRE_F_A) hlen += 4;

    size_t hdr_dump_len = avail < hlen ? avail : hlen;
    hex_dump(LOG_TRACE, arrow, gre, hdr_dump_len, hdr_dump_len);
}

static bool send_datagram(int fd, const struct sockaddr_in &dest,
                          const uint8_t *data, size_t size)
{
    struct sockaddr_in address = dest;
    address.sin_port = 0;

    ssize_t sent;
    do {
        sent = sendto(
            fd, data, size, 0,
            reinterpret_cast<const struct sockaddr *>(&address),
            sizeof(address));
    } while (sent < 0 && errno == EINTR);

    if (sent < 0) {
        log_msg(LOG_ERR, "GRE sendto: %s", strerror(errno));
        return false;
    }
    if (static_cast<size_t>(sent) != size) {
        log_msg(LOG_ERR, "GRE sendto mismatch: sent %zd bytes, expected %zu",
                sent, size);
        return false;
    }
    return true;
}

static bool send_ack(int fd, uint16_t server_call_id)
{
    uint8_t ack[12];
    wr16(ack, PPTP_GRE_F_K | PPTP_GRE_F_A | 1);
    wr16(ack + 2, PPTP_GRE_PROTO);
    wr16(ack + 4, 0);
    wr16(ack + 6, server_call_id);
    wr32(ack + 8, g_rx_seq);

    if (!send_datagram(fd, g_peer, ack, sizeof(ack))) return false;
    trace_gre(">>", ack, sizeof(ack), "outbound cumulative ACK");
    return true;
}

bool gre_send(int gre_fd, const struct sockaddr_in &dest,
              uint8_t *buf, size_t cap,
              uint16_t gre_key,
              const uint8_t *ppp, size_t ppp_len)
{
    if (ppp_len == 0 || ppp_len > MAX_PPP_FRAME) return false;
    if (cap < GRE_HDR_LEN + ppp_len) {
        log_msg(LOG_ERR, "gre_send: buffer too small (%zu < %zu)",
                cap, GRE_HDR_LEN + ppp_len);
        return false;
    }

    wr16(buf, PPTP_GRE_FLAG_KS);
    wr16(buf + 2, PPTP_GRE_PROTO);
    wr16(buf + 4, static_cast<uint16_t>(ppp_len));
    wr16(buf + 6, gre_key);
    wr32(buf + 8, g_tx_seq++);
    memcpy(buf + GRE_HDR_LEN, ppp, ppp_len);

    if (!send_datagram(gre_fd, dest, buf, GRE_HDR_LEN + ppp_len))
        return false;

    trace_gre(">>", buf, GRE_HDR_LEN, "outbound PPP");
    trace_ppp(">>", ppp, ppp_len);
    return true;
}

ssize_t gre_recv(int gre_fd,
                 uint16_t our_call_id, uint16_t server_call_id,
                 uint8_t *ppp_buf, size_t buf_size)
{
    if (!g_have_peer) {
        log_msg(LOG_ERR, "GRE session is not initialized");
        return -1;
    }

    uint8_t raw[MAX_IP_PACKET];
    struct sockaddr_in source{};
    socklen_t source_len = sizeof(source);
    ssize_t total = recvfrom(
        gre_fd, raw, sizeof(raw), 0,
        reinterpret_cast<struct sockaddr *>(&source), &source_len);
    if (total < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
            return 0;
        log_msg(LOG_ERR, "GRE recvfrom: %s", strerror(errno));
        return -1;
    }
    if (total == 0) return 0;

    if (source.sin_family != AF_INET ||
        source.sin_addr.s_addr != g_peer.sin_addr.s_addr) {
        log_msg(LOG_TRACE, "<< GRE DROP: unexpected source address");
        return 0;
    }

    size_t size = static_cast<size_t>(total);
    size_t ip_off = 0;
    bool has_ip = false;

    if ((raw[0] >> 4) == 4) {
        if (size < 20) return 0;
        size_t ihl = static_cast<size_t>(raw[0] & 0x0f) * 4;
        if (ihl < 20 || ihl > size || raw[9] != IPPROTO_GRE)
            return 0;
        if (memcmp(raw + 12, &g_peer.sin_addr.s_addr, 4) != 0)
            return 0;
        has_ip = true;
        ip_off = ihl;
    }

    if (LOG_TRACE <= g_loglevel && has_ip) {
        char src[INET_ADDRSTRLEN] = {};
        char dst[INET_ADDRSTRLEN] = {};
        inet_ntop(AF_INET, raw + 12, src, sizeof(src));
        inet_ntop(AF_INET, raw + 16, dst, sizeof(dst));
        log_msg(LOG_TRACE,
                "<< IP %s -> %s proto=%u hdr_len=%zu received_bytes=%zu",
                src, dst, raw[9], ip_off, size);
    }

    const uint8_t *gre = raw + ip_off;
    size_t avail = size - ip_off;

    if (avail < 8) {
        trace_gre("<<", gre, avail, "DROP: runt");
        return 0;
    }

    uint16_t fv = rd16(gre);
    uint16_t proto = rd16(gre + 2);
    uint16_t plen = rd16(gre + 4);
    uint16_t cid = rd16(gre + 6);

    if ((fv & PPTP_GRE_F_VER) != 1) {
        trace_gre("<<", gre, avail, "DROP: not GRE version 1");
        return 0;
    }
    if (fv & (PPTP_GRE_F_C | PPTP_GRE_F_R | PPTP_GRE_F_s |
              PPTP_GRE_F_RECUR | PPTP_GRE_F_FLAGS)) {
        trace_gre("<<", gre, avail, "DROP: invalid flags");
        return 0;
    }
    if (proto != PPTP_GRE_PROTO) {
        trace_gre("<<", gre, avail, "DROP: protocol != 0x880B");
        return 0;
    }
    if (!(fv & PPTP_GRE_F_K)) {
        trace_gre("<<", gre, avail, "DROP: key bit clear");
        return 0;
    }

    if (cid != our_call_id) {
        char verdict[64];
        snprintf(verdict, sizeof(verdict),
                 "DROP: call_id %u != expected %u", cid, our_call_id);
        trace_gre("<<", gre, avail, verdict);
        return 0;
    }

    size_t hlen = 8;
    if (fv & PPTP_GRE_F_S) hlen += 4;
    if (fv & PPTP_GRE_F_A) hlen += 4;

    if (avail < hlen) {
        trace_gre("<<", gre, avail, "DROP: truncated header");
        return 0;
    }
    if (plen > avail - hlen) {
        trace_gre("<<", gre, avail, "DROP: truncated payload");
        return 0;
    }

    if (!(fv & PPTP_GRE_F_S)) {
        if (plen != 0 || !(fv & PPTP_GRE_F_A)) {
            trace_gre("<<", gre, avail, "DROP: invalid ACK-only packet");
        } else {
            trace_gre("<<", gre, avail, "SKIP: ACK-only");
        }
        return 0;
    }

    if (plen == 0) {
        trace_gre("<<", gre, avail, "DROP: sequence without payload");
        return 0;
    }
    if (plen > buf_size || plen > MAX_PPP_FRAME) {
        trace_gre("<<", gre, avail, "DROP: payload too large");
        return 0;
    }

    uint32_t seq = rd32(gre + 8);
    uint32_t distance = seq - g_rx_seq;
    if (g_have_rx_seq &&
        (distance == 0 || distance >= 0x80000000u)) {
        trace_gre("<<", gre, avail, "DROP: duplicate or old sequence");
        return send_ack(gre_fd, server_call_id) ? 0 : -1;
    }

    /*
     * Accept forward progress even across gaps. GRE does not retransmit.
     * Late packets are discarded; upper layers recover packet loss.
     */
    g_rx_seq = seq;
    g_have_rx_seq = true;
    if (!send_ack(gre_fd, server_call_id)) return -1;

    memcpy(ppp_buf, gre + hlen, plen);
    trace_gre("<<", gre, avail, "ACCEPT (PPP payload follows)");
    trace_ppp("<<", ppp_buf, plen);
    return static_cast<ssize_t>(plen);
}