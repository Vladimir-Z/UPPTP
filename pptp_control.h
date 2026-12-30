#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <netinet/in.h>

#include "config.h"
#include "pptp_structures.h"

struct CtrlMsg {
    std::vector<uint8_t> raw;
    pptp_ctrl_hdr hdr{};
    std::string error;
};

bool resolve_ipv4(const char *host, uint16_t port,
                  struct sockaddr_in &out);

bool read_ctrl_msg(int fd, CtrlMsg &out, int timeout_ms);

void trace_ctrl(const char *arrow, const CtrlMsg &m);

bool send_ctrl(int fd, const void *msg, size_t len, const char *what);

void fill_ctrl_hdr(pptp_ctrl_hdr *h, uint16_t ctrl_type,
                   uint16_t total_len);

bool send_echo_reply(int fd, const CtrlMsg &req);

bool do_handshake(int fd, const Config &cfg,
                  uint16_t &our_call_id_out,
                  uint16_t &server_call_id_out);
