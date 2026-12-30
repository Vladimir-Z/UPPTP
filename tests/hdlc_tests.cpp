#include "hdlc.h"

#include <cstdio>
#include <stdexcept>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;
using Frames = std::vector<Bytes>;

void check(bool condition, const char *message)
{
    if (!condition) throw std::runtime_error(message);
}

Bytes encode(const Bytes &packet)
{
    Bytes framed;
    hdlc::encode(packet.data(), packet.size(), framed);
    return framed;
}

hdlc::FrameHandler collect(Frames &frames)
{
    return [&frames](const uint8_t *data, size_t size) {
        frames.emplace_back(data, data + size);
        return true;
    };
}

void append(Bytes &destination, const Bytes &source)
{
    destination.insert(destination.end(), source.begin(), source.end());
}

void test_round_trip()
{
    const Bytes packet{0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 4};
    const Bytes framed = encode(packet);
    hdlc::Decoder decoder(8192);
    Frames frames;

    check(decoder.feed(framed.data(), framed.size(), collect(frames)),
          "round trip feed failed");
    check(frames == Frames{packet}, "round trip changed packet");
}

void test_missing_address_control()
{
    const Bytes packet{0xc0, 0x21, 1, 1, 0, 4};
    const Bytes expected{0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 4};
    const Bytes framed = encode(packet);
    hdlc::Decoder decoder(8192);
    Frames frames;

    check(decoder.feed(framed.data(), framed.size(), collect(frames)),
          "missing address/control feed failed");
    check(frames == Frames{expected},
          "address/control prefix missing or duplicated");
}

void test_all_bytes_and_fragmentation()
{
    Bytes packet{0xff, 0x03, 0x00, 0x21};
    for (unsigned value = 0; value <= 255; ++value)
        packet.push_back(static_cast<uint8_t>(value));

    const Bytes framed = encode(packet);
    hdlc::Decoder decoder(8192);
    Frames frames;
    bool saw_escape = false;

    for (size_t i = 0; i < framed.size(); ++i) {
        if (framed[i] == 0x7d) saw_escape = true;
        check(decoder.feed(framed.data() + i, 1, collect(frames)),
              "bytewise feed failed");
    }

    check(saw_escape, "test did not exercise escape fragmentation");
    check(frames == Frames{packet}, "all-byte round trip failed");
}

void test_multiple_frames()
{
    const Bytes first{0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 4};
    const Bytes second{0xff, 0x03, 0xc0, 0x21, 2, 1, 0, 4};
    Bytes stream = encode(first);
    append(stream, encode(second));

    hdlc::Decoder decoder(8192);
    Frames frames;
    check(decoder.feed(stream.data(), stream.size(), collect(frames)),
          "multiple-frame feed failed");
    check(frames == Frames{first, second}, "multiple frames lost or merged");
}

void test_bad_fcs_and_recovery()
{
    const Bytes packet{0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 4};
    Bytes stream = encode(packet);

    check(stream.size() > 2 && stream[1] == 0xff,
          "unexpected test frame");
    stream[1] = 0xfe;
    append(stream, encode(packet));

    hdlc::Decoder decoder(8192);
    Frames frames;
    check(decoder.feed(stream.data(), stream.size(), collect(frames)),
          "bad-FCS recovery feed failed");
    check(frames == Frames{packet}, "bad FCS accepted or recovery failed");
}

void test_abort_and_recovery()
{
    const Bytes packet{0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 4};
    Bytes stream{0x7e, 0xff, 0x03, 0x7d, 0x7e};
    append(stream, encode(packet));

    hdlc::Decoder decoder(8192);
    Frames frames;
    check(decoder.feed(stream.data(), stream.size(), collect(frames)),
          "abort recovery feed failed");
    check(frames == Frames{packet}, "aborted frame accepted");
}

void test_overflow_and_recovery()
{
    const Bytes packet{0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 4};
    Bytes stream{0x7e};
    stream.insert(stream.end(), 32, 0x55);
    stream.push_back(0x7e);
    append(stream, encode(packet));

    hdlc::Decoder decoder(packet.size());
    Frames frames;
    check(decoder.feed(stream.data(), stream.size(), collect(frames)),
          "overflow recovery feed failed");
    check(frames == Frames{packet}, "overflow recovery failed");
}

void test_noise_and_empty_flags()
{
    const Bytes packet{0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 4};
    Bytes stream{0x11, 0x22, 0x7d, 0x7e, 0x7e, 0x7e};
    append(stream, encode(packet));

    hdlc::Decoder decoder(8192);
    Frames frames;
    check(decoder.feed(stream.data(), stream.size(), collect(frames)),
          "noise feed failed");
    check(frames == Frames{packet}, "noise or empty flags emitted a packet");
}

void test_callback_failure()
{
    const Bytes packet{0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 4};
    Bytes stream = encode(packet);
    append(stream, encode(packet));

    hdlc::Decoder decoder(8192);
    unsigned calls = 0;
    bool result = decoder.feed(
        stream.data(), stream.size(),
        [&calls](const uint8_t *, size_t) {
            ++calls;
            return false;
        });

    check(!result && calls == 1, "callback failure did not stop decoding");

    const Bytes framed = encode(packet);
    Frames frames;
    check(decoder.feed(framed.data(), framed.size(), collect(frames)),
          "decoder did not recover after callback failure");
    check(frames == Frames{packet}, "callback failure left stale state");
}

}

int main()
{
    try {
        test_round_trip();
        test_missing_address_control();
        test_all_bytes_and_fragmentation();
        test_multiple_frames();
        test_bad_fcs_and_recovery();
        test_abort_and_recovery();
        test_overflow_and_recovery();
        test_noise_and_empty_flags();
        test_callback_failure();
        std::puts("HDLC tests passed");
        return 0;
    } catch (const std::exception &error) {
        std::fprintf(stderr, "HDLC test failed: %s\n", error.what());
        return 1;
    }
}
