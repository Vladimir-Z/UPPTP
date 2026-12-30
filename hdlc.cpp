#include "hdlc.h"

#include <limits>
#include <stdexcept>

#include "logging.h"

namespace hdlc {
namespace {

uint16_t update_fcs(uint16_t fcs, uint8_t byte)
{
    fcs ^= byte;
    for (unsigned i = 0; i < 8; ++i) {
        fcs = static_cast<uint16_t>(
            (fcs >> 1) ^ ((fcs & 1) ? 0x8408 : 0));
    }
    return fcs;
}

void append_escaped(std::vector<uint8_t> &out, uint8_t byte)
{
    if (byte < 0x20 || byte == 0x7d || byte == 0x7e) {
        out.push_back(0x7d);
        out.push_back(static_cast<uint8_t>(byte ^ 0x20));
    } else {
        out.push_back(byte);
    }
}

}

Decoder::Decoder(size_t max_frame) : max_frame_(max_frame)
{
    if (max_frame == 0 ||
        max_frame > std::numeric_limits<size_t>::max() - 2) {
        throw std::invalid_argument("invalid maximum HDLC frame size");
    }
    buffer_.reserve(max_frame + 2);
}

void Decoder::start_frame()
{
    buffer_.clear();
    fcs_ = 0xffff;
    started_ = true;
    escaped_ = false;
    discard_ = false;
}

bool Decoder::feed(const uint8_t *data, size_t size,
                   const FrameHandler &on_frame)
{
    for (size_t i = 0; i < size; ++i) {
        uint8_t byte = data[i];

        /*
         * Check flags before processing escapes: escape followed by flag
         * aborts the old frame and starts a new one.
         */
        if (byte == 0x7e) {
            if (started_ && !discard_) {
                if (escaped_) {
                    log_msg(LOG_DBG, "HDLC: aborted frame");
                } else if (!buffer_.empty()) {
                    if (buffer_.size() < 3) {
                        log_msg(LOG_DBG, "HDLC: short frame (%zu bytes)",
                                buffer_.size());
                    } else if (fcs_ != 0xf0b8) {
                        log_msg(LOG_DBG,
                                "HDLC: bad FCS (length=%zu, remainder=0x%04x)",
                                buffer_.size(),
                                static_cast<unsigned>(fcs_));
                    } else {
                        buffer_.resize(buffer_.size() - 2);
                        if (!on_frame(buffer_.data(), buffer_.size())) {
                            start_frame();
                            return false;
                        }
                    }
                }
            }

            start_frame();
            continue;
        }

        if (!started_ || discard_) continue;

        if (escaped_) {
            byte ^= 0x20;
            escaped_ = false;
        } else if (byte == 0x7d) {
            escaped_ = true;
            continue;
        }

        if (buffer_.size() >= max_frame_ + 2) {
            log_msg(LOG_DBG, "HDLC: frame exceeds %zu bytes", max_frame_);
            buffer_.clear();
            discard_ = true;
            continue;
        }

        /*
         * Do not discard unescaped control characters: this stream is
         * produced by the local PTY, not a noisy serial transport.
         */
        buffer_.push_back(byte);
        fcs_ = update_fcs(fcs_, byte);
    }

    return true;
}

void encode(const uint8_t *packet, size_t size,
            std::vector<uint8_t> &out)
{
    out.clear();
    out.push_back(0x7e);

    uint16_t fcs = 0xffff;
    auto append = [&](uint8_t byte) {
        fcs = update_fcs(fcs, byte);
        append_escaped(out, byte);
    };

    if (size < 2 || packet[0] != 0xff || packet[1] != 0x03) {
        append(0xff);
        append(0x03);
    }

    for (size_t i = 0; i < size; ++i) append(packet[i]);

    uint16_t complement = static_cast<uint16_t>(fcs ^ 0xffff);
    append_escaped(out, static_cast<uint8_t>(complement));
    append_escaped(out, static_cast<uint8_t>(complement >> 8));
    out.push_back(0x7e);
}

}
