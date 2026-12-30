#include "pptp_control.h"

#include <cerrno>
#include <cstring>
#include <utility>

#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>

#include "app_state.h"
#include "logging.h"
#include "wire_utils.h"

static constexpr uint16_t LOCAL_CALL_ID = 1;
static constexpr size_t CTRL_MAX_LEN = 4096;

bool resolve_ipv4(const char *host, uint16_t port,
                  struct sockaddr_in &out)
{
    struct addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    struct addrinfo *res = nullptr;
    int rc = getaddrinfo(host, nullptr, &hints, &res);
    if (rc != 0) {
        log_msg(LOG_ERR, "cannot resolve \"%s\": %s", host,
                static_cast<const char *>(gai_strerror(rc)));
        return false;
    }

    bool ok = false;
    for (struct addrinfo *p = res; p != nullptr; p = p->ai_next) {
        if (p->ai_family != AF_INET ||
            p->ai_addrlen != sizeof(struct sockaddr_in))
            continue;

        memcpy(&out, p->ai_addr, sizeof(struct sockaddr_in));
        out.sin_port = htons(port);
        ok = true;
        break;
    }
    freeaddrinfo(res);

    if (!ok)
        log_msg(LOG_ERR, "\"%s\" resolved, but no usable IPv4 address",
                host);
    return ok;
}

static bool send_all(int fd, const void *buf, size_t len)
{
    auto *p = static_cast<const uint8_t *>(buf);
    size_t done = 0;

    while (done < len) {
        ssize_t n = send(fd, p + done, len - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

static int wait_readable(int fd, int timeout_ms)
{
    struct pollfd p{};
    p.fd = fd;
    p.events = POLLIN;

    int r = poll(&p, 1, timeout_ms);
    if (r < 0) return errno == EINTR ? 0 : -1;
    return r == 0 ? 0 : 1;
}

static bool recv_exact(int fd, void *buf, size_t len,
                       int timeout_ms, std::string &err)
{
    auto *p = static_cast<uint8_t *>(buf);
    size_t done = 0;

    while (done < len) {
        int w = wait_readable(fd, timeout_ms);
        if (w == 0) {
            err = "timeout waiting for data";
            return false;
        }
        if (w < 0) {
            err = std::string("poll: ") + strerror(errno);
            return false;
        }

        ssize_t n = recv(fd, p + done, len - done, 0);
        if (n == 0) {
            err = "peer closed the connection (EOF)";
            return false;
        }
        if (n < 0) {
            if (errno == EINTR) continue;
            err = strerror(errno);
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
}

bool read_ctrl_msg(int fd, CtrlMsg &out, int timeout_ms)
{
    out = CtrlMsg{};
    std::string err;

    uint8_t hdrbuf[sizeof(pptp_ctrl_hdr)];
    if (!recv_exact(fd, hdrbuf, sizeof(hdrbuf), timeout_ms, err)) {
        out.error = "header: " + err;
        return false;
    }
    memcpy(&out.hdr, hdrbuf, sizeof(out.hdr));

    const uint16_t len = ntohs(out.hdr.length);
    if (len < sizeof(pptp_ctrl_hdr)) {
        out.error = "bogus length=" + std::to_string(len);
        return false;
    }
    if (len > CTRL_MAX_LEN) {
        out.error = "length too large=" + std::to_string(len);
        return false;
    }
    if (ntohl(out.hdr.magic_cookie) != PPTP_MAGIC_COOKIE) {
        out.error = "invalid PPTP magic cookie";
        return false;
    }
    if (ntohs(out.hdr.pptp_msg_type) != PPTP_CTRL_MSG_TYPE) {
        out.error = "invalid PPTP message type=" +
                    std::to_string(ntohs(out.hdr.pptp_msg_type));
        return false;
    }
    if (out.hdr.reserved != 0) {
        out.error = "nonzero PPTP header reserved field";
        return false;
    }

    out.raw.resize(len);
    memcpy(out.raw.data(), hdrbuf, sizeof(hdrbuf));

    const size_t remain = len - sizeof(hdrbuf);
    if (remain &&
        !recv_exact(fd, out.raw.data() + sizeof(hdrbuf),
                    remain, timeout_ms, err)) {
        out.error = "body(" + std::to_string(remain) + "B): " + err;
        return false;
    }
    return true;
}

template <typename T>
static bool parse_as(const CtrlMsg &m, T &out)
{
    if (m.raw.size() < sizeof(T)) return false;
    memcpy(&out, m.raw.data(), sizeof(T));
    return true;
}

static void decode_ctrl(const char *arrow, const CtrlMsg &m)
{
    const uint16_t type = ntohs(m.hdr.ctrl_type);
    (void)arrow;

    switch (type) {
    case PPTP_SCCRP: {
        pptp_sccrp s{};
        if (!parse_as(m, s)) {
            log_msg(LOG_ERR,
                    "    SCCRP too short: %zu bytes, expected %zu",
                    m.raw.size(), sizeof(s));
            break;
        }
        log_msg(LOG_INFO, "    protocol_version = 0x%04x%s",
                ntohs(s.protocol_version),
                ntohs(s.protocol_version) == PPTP_PROTOCOL_VERSION
                    ? "" : "  <<< NOT 1.0");
        log_msg(LOG_INFO, "    result_code      = %u (%s)",
                s.result_code, pptp_sccrp_result_name(s.result_code));
        log_msg(LOG_INFO, "    error_code       = %u", s.error_code);
        log_msg(LOG_INFO, "    framing_cap      = 0x%08x%s",
                ntohl(s.framing_cap),
                (ntohl(s.framing_cap) & 1u)
                    ? " (async HDLC ok)" : "  <<< NO async HDLC");
        log_msg(LOG_INFO, "    bearer_cap       = 0x%08x",
                ntohl(s.bearer_cap));
        log_msg(LOG_INFO, "    max_channels     = %u",
                ntohs(s.max_channels));
        log_msg(LOG_INFO, "    firmware_rev     = 0x%04x",
                ntohs(s.firmware_rev));
        log_msg(LOG_INFO, "    hostname         = \"%.64s\"", s.hostname);
        log_msg(LOG_INFO, "    vendor           = \"%.64s\"", s.vendor);
        break;
    }
    case PPTP_SCCRQ: {
        pptp_sccrq s{};
        if (!parse_as(m, s)) break;
        log_msg(LOG_DBG,
                "    protocol_version=0x%04x framing_cap=0x%08x "
                "bearer_cap=0x%08x host=\"%.64s\"",
                ntohs(s.protocol_version), ntohl(s.framing_cap),
                ntohl(s.bearer_cap), s.hostname);
        break;
    }
    case PPTP_OCRP: {
        pptp_ocrp o{};
        if (!parse_as(m, o)) {
            log_msg(LOG_ERR,
                    "    OCRP too short: %zu bytes, expected %zu",
                    m.raw.size(), sizeof(o));
            break;
        }
        log_msg(LOG_INFO, "    call_id          = %u (серверный ID, используется в исходящем GRE)",
                ntohs(o.call_id));
        log_msg(LOG_INFO, "    peer_call_id     = %u (наш ID, ожидается во входящем GRE)",
                ntohs(o.peer_call_id));
        log_msg(LOG_INFO, "    result_code      = %u %s",
                o.result_code,
                o.result_code == 1 ? "(connected)" : "(FAILURE)");
        log_msg(LOG_INFO, "    error_code       = %u", o.error_code);
        log_msg(LOG_INFO, "    cause_code       = %u (0x%04x)",
                ntohs(o.cause_code), ntohs(o.cause_code));
        log_msg(LOG_INFO, "    connect_speed    = %u bps",
                ntohl(o.connect_speed));
        log_msg(LOG_INFO, "    recv_window_size = %u",
                ntohs(o.recv_window_size));
        log_msg(LOG_INFO, "    processing_delay = %u",
                ntohs(o.processing_delay));
        log_msg(LOG_INFO, "    phys_channel_id  = %u",
                ntohl(o.phys_channel_id));
        break;
    }
    case PPTP_OCRQ: {
        pptp_ocrq o{};
        if (!parse_as(m, o)) break;
        log_msg(LOG_DBG,
                "    call_id=%u serial=%u bps=%u..%u "
                "bearer=%u framing=%u win=%u",
                ntohs(o.call_id), ntohs(o.call_serial), ntohl(o.min_bps),
                ntohl(o.max_bps), ntohl(o.bearer_type),
                ntohl(o.framing_type), ntohs(o.recv_window_size));
        break;
    }
    case PPTP_ECHO_RQ:
    case PPTP_ECHO_RP: {
        if (m.raw.size() >= sizeof(pptp_echo_req)) {
            pptp_echo_req e{};
            parse_as(m, e);
            log_msg(LOG_DBG, "    identifier = %u", ntohl(e.identifier));
        }
        break;
    }
    case PPTP_CDN: {
        pptp_cdn c{};
        if (!parse_as(m, c)) break;
        log_msg(LOG_ERR,
                "    call_id=%u result_code=%u error_code=%u cause_code=%u",
                ntohs(c.call_id), c.result_code, c.error_code,
                ntohs(c.cause_code));
        break;
    }
    case PPTP_WEN: {
        pptp_wan_error w{};
        if (!parse_as(m, w)) break;
        log_msg(LOG_INFO,
                "    peer_call_id=%u crc=%u framing=%u hw_ovr=%u "
                "buf_ovr=%u timeout=%u align=%u",
                ntohs(w.peer_call_id), ntohl(w.crc_errors),
                ntohl(w.framing_errors), ntohl(w.hardware_overruns),
                ntohl(w.buffer_overruns), ntohl(w.timeout_errors),
                ntohl(w.alignment_errors));
        break;
    }
    case PPTP_SLI: {
        pptp_set_link_info s{};
        if (!parse_as(m, s)) break;
        log_msg(LOG_INFO,
                "    peer_call_id=%u send_accm=0x%08x recv_accm=0x%08x",
                ntohs(s.peer_call_id), ntohl(s.send_accm),
                ntohl(s.recv_accm));
        break;
    }
    default:
        log_msg(LOG_INFO, "    (no decoder for type %u)", type);
        break;
    }
}

void trace_ctrl(const char *arrow, const CtrlMsg &m)
{
    const uint16_t len = ntohs(m.hdr.length);
    const uint16_t type = ntohs(m.hdr.ctrl_type);
    const uint16_t mtype = ntohs(m.hdr.pptp_msg_type);
    const uint32_t cookie = ntohl(m.hdr.magic_cookie);

    log_msg(LOG_INFO,
            "%s CTRL len=%u type=%u (%s) msg_type=%u cookie=0x%08x%s",
            arrow, len, type, pptp_ctrl_type_name(type), mtype, cookie,
            cookie == PPTP_MAGIC_COOKIE ? "" : "   <<< BAD MAGIC COOKIE");

    if (mtype != PPTP_CTRL_MSG_TYPE)
        log_msg(LOG_ERR, "    msg_type != 1 (not a PPTP control message)");

    hex_dump(LOG_DBG, arrow, m.raw.data(), m.raw.size(), 256);

    if (type == PPTP_SCCRP || type == PPTP_OCRP ||
        type == PPTP_CDN || type == PPTP_WEN || type == PPTP_SLI ||
        (g_loglevel >= LOG_DBG &&
         (type == PPTP_SCCRQ || type == PPTP_OCRQ ||
          type == PPTP_ECHO_RQ || type == PPTP_ECHO_RP))) {
        decode_ctrl(arrow, m);
    }
}

bool send_ctrl(int fd, const void *msg, size_t len, const char *what)
{
    CtrlMsg tmp;
    tmp.raw.assign(static_cast<const uint8_t *>(msg),
                   static_cast<const uint8_t *>(msg) + len);
    memcpy(&tmp.hdr, msg, sizeof(tmp.hdr));
    trace_ctrl(">>", tmp);

    if (!send_all(fd, msg, len)) {
        log_msg(LOG_ERR, "send %s failed: %s", what, strerror(errno));
        return false;
    }
    return true;
}

void fill_ctrl_hdr(pptp_ctrl_hdr *h, uint16_t ctrl_type,
                   uint16_t total_len)
{
    h->length = htons(total_len);
    h->pptp_msg_type = htons(PPTP_CTRL_MSG_TYPE);
    h->magic_cookie = htonl(PPTP_MAGIC_COOKIE);
    h->ctrl_type = htons(ctrl_type);
    h->reserved = 0;
}

bool send_echo_reply(int fd, const CtrlMsg &req)
{
    if (req.raw.size() < sizeof(pptp_ctrl_hdr) + 4) {
        log_msg(LOG_ERR, "Echo-Request message too short (%zu bytes)",
                req.raw.size());
        return false;
    }
    uint32_t ident = rd32(req.raw.data() + sizeof(pptp_ctrl_hdr));

    pptp_echo_rp rp{};
    fill_ctrl_hdr(&rp.hdr, PPTP_ECHO_RP, sizeof(rp));
    rp.identifier = htonl(ident);
    rp.result_code = 1;
    rp.error_code = 0;
    rp.reserved = 0;

    log_msg(LOG_INFO, "replying to Echo-Request (identifier=%u)",
            ident);
    return send_ctrl(fd, &rp, sizeof(rp), "Echo-Reply");
}

static bool wait_for_ctrl(int fd, uint16_t want,
                          int timeout_ms, CtrlMsg &out)
{
    struct timespec t0{};
    clock_gettime(CLOCK_MONOTONIC, &t0);

    while (g_running) {
        struct timespec t1{};
        clock_gettime(CLOCK_MONOTONIC, &t1);
        long elapsed = (t1.tv_sec - t0.tv_sec) * 1000
                     + (t1.tv_nsec - t0.tv_nsec) / 1000000;
        int left = timeout_ms - static_cast<int>(elapsed);

        if (left <= 0) {
            log_msg(LOG_ERR, "timeout: no %s (%u) within %d ms",
                    pptp_ctrl_type_name(want), want, timeout_ms);
            return false;
        }

        CtrlMsg m;
        if (!read_ctrl_msg(fd, m, left)) {
            log_msg(LOG_ERR, "control read failed: %s", m.error.c_str());
            if (!m.raw.empty())
                hex_dump(LOG_ERR, "<<", m.raw.data(), m.raw.size(), 512);
            return false;
        }
        trace_ctrl("<<", m);

        uint16_t t = ntohs(m.hdr.ctrl_type);
        if (t == want) {
            out = std::move(m);
            return true;
        }
        if (t == PPTP_ECHO_RQ) {
            send_echo_reply(fd, m);
            continue;
        }
        if (t == PPTP_CDN) {
            log_msg(LOG_ERR,
                    "server tore the call down during setup "
                    "(Call-Disconnect-Notify)");
            return false;
        }

        log_msg(LOG_INFO,
                "ignoring unexpected type=%u (%s) while waiting for %u",
                t, pptp_ctrl_type_name(t), want);
    }
    return false;
}

bool do_handshake(int fd, const Config &cfg,
                  uint16_t &our_call_id_out,
                  uint16_t &server_call_id_out)
{
    pptp_sccrq sccrq{};
    fill_ctrl_hdr(&sccrq.hdr, PPTP_SCCRQ, sizeof(sccrq));
    sccrq.protocol_version = htons(PPTP_PROTOCOL_VERSION);
    sccrq.framing_cap = htonl(1);
    sccrq.bearer_cap = htonl(1);
    sccrq.max_channels = htons(1);
    sccrq.firmware_rev = htons(0);
    strncpy(sccrq.hostname, "pptp-client", sizeof(sccrq.hostname) - 1);
    strncpy(sccrq.vendor, "pptp-client", sizeof(sccrq.vendor) - 1);

    if (!send_ctrl(fd, &sccrq, sizeof(sccrq), "SCCRQ")) return false;

    CtrlMsg reply;
    if (!wait_for_ctrl(fd, PPTP_SCCRP, cfg.ctrl_timeout * 1000, reply))
        return false;

    pptp_sccrp sccrp{};
    if (!parse_as(reply, sccrp)) {
        log_msg(LOG_ERR, "SCCRP shorter than expected (%zu bytes)",
                reply.raw.size());
        return false;
    }
    if (sccrp.result_code != 1) {
        log_msg(LOG_ERR, "SCCRP rejected: result=%u (%s) error=%u",
                sccrp.result_code,
                pptp_sccrp_result_name(sccrp.result_code),
                sccrp.error_code);
        return false;
    }
    if ((ntohl(sccrp.framing_cap) & 1u) == 0)
        log_msg(LOG_ERR,
                "server does not advertise asynchronous HDLC framing — "
                "PPP over PPTP is unlikely to work");

    pptp_ocrq ocrq{};
    fill_ctrl_hdr(&ocrq.hdr, PPTP_OCRQ, sizeof(ocrq));
    ocrq.call_id = htons(LOCAL_CALL_ID);
    ocrq.call_serial = htons(1);
    ocrq.min_bps = htonl(300);
    ocrq.max_bps = htonl(100000000);
    ocrq.bearer_type = htonl(3);
    ocrq.framing_type = htonl(3);
    ocrq.recv_window_size = htons(64);
    ocrq.phone_num_len = 0;

    if (!send_ctrl(fd, &ocrq, sizeof(ocrq), "OCRQ")) return false;
    if (!wait_for_ctrl(fd, PPTP_OCRP, cfg.ctrl_timeout * 1000, reply))
        return false;

    pptp_ocrp ocrp{};
    if (!parse_as(reply, ocrp)) {
        log_msg(LOG_ERR, "OCRP shorter than expected (%zu bytes)",
                reply.raw.size());
        return false;
    }
    if (ocrp.result_code != 1) {
        log_msg(LOG_ERR, "OCRP rejected: result=%u error=%u cause=%u",
                ocrp.result_code, ocrp.error_code, ntohs(ocrp.cause_code));
        return false;
    }

    our_call_id_out = ntohs(ocrp.peer_call_id);
    server_call_id_out = ntohs(ocrp.call_id);

    if (our_call_id_out == 0 || server_call_id_out == 0)
        log_msg(LOG_ERR,
                "server returned a zero call ID — GRE will not work");

    log_msg(LOG_INFO,
            "handshake complete: our_call_id=%u (inbound GRE key) "
            "server_call_id=%u (outbound GRE key) "
            "server=\"%.64s\" vendor=\"%.64s\"",
            our_call_id_out, server_call_id_out,
            sccrp.hostname, sccrp.vendor);
    return true;
}
