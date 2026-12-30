#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <vector>

namespace hdlc {

using FrameHandler = std::function<bool(const uint8_t *, size_t)>;

/*
 * Stateful asynchronous PPP decoder (RFC 1662).
 *
 * Output includes the original PPP address/control and protocol fields,
 * but excludes HDLC flags, escaping and FCS.
 *
 * The callback's data pointer is valid only during the callback.
 */
class Decoder {
public:
    explicit Decoder(size_t max_frame);

    bool feed(const uint8_t *data, size_t size,
              const FrameHandler &on_frame);

private:
    void start_frame();

    size_t max_frame_;
    std::vector<uint8_t> buffer_;
    uint16_t fcs_ = 0xffff;
    bool started_ = false;
    bool escaped_ = false;
    bool discard_ = false;
};

/*
 * Add address/control bytes if absent, calculate FCS and frame for PTY.
 * All control characters are escaped, independently of negotiated ACCM.
 */
void encode(const uint8_t *packet, size_t size,
            std::vector<uint8_t> &out);

}