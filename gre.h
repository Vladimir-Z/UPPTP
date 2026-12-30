#pragma once

#include <cstddef>
#include <cstdint>

#include <netinet/in.h>
#include <sys/types.h>

inline constexpr size_t MAX_PPP_FRAME = 8192;
inline constexpr size_t GRE_HDR_LEN = 12;

/* One active GRE session per process. Call before using the relay. */
void gre_reset(const struct sockaddr_in &peer);

bool gre_send(int gre_fd, const struct sockaddr_in &dest,
              uint8_t *buf, size_t cap,
              uint16_t gre_key,
              const uint8_t *ppp, size_t ppp_len);

ssize_t gre_recv(int gre_fd,
                 uint16_t our_call_id, uint16_t server_call_id,
                 uint8_t *ppp_buf, size_t buf_size);