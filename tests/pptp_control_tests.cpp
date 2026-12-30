#include "pptp_control.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <sys/socket.h>
#include <unistd.h>

#include "app_state.h"
#include "logging.h"
#include "wire_utils.h"

volatile sig_atomic_t g_running = 1;

namespace {

class SocketPair {
public:
    SocketPair()
    {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds_) < 0)
            throw std::runtime_error("socketpair failed");
    }

    ~SocketPair()
    {
        close(fds_[0]);
        close(fds_[1]);
    }

    SocketPair(const SocketPair &) = delete;
    SocketPair &operator=(const SocketPair &) = delete;

    int reader() const { return fds_[0]; }
    int writer() const { return fds_[1]; }

private:
    int fds_[2]{-1, -1};
};

void require(bool condition, const char *message)
{
    if (!condition) throw std::runtime_error(message);
}

std::vector<uint8_t> message(size_t size = sizeof(pptp_echo_req))
{
    std::vector<uint8_t> bytes(size, 0);
    wr16(bytes.data(), static_cast<uint16_t>(size));
    wr16(bytes.data() + 2, PPTP_CTRL_MSG_TYPE);
    wr32(bytes.data() + 4, PPTP_MAGIC_COOKIE);
    wr16(bytes.data() + 8, PPTP_ECHO_RQ);
    if (size >= sizeof(pptp_echo_req))
        wr32(bytes.data() + sizeof(pptp_ctrl_hdr), 0x12345678);
    return bytes;
}

bool write_bytes(int fd, const uint8_t *bytes, size_t size)
{
    size_t done = 0;
    while (done < size) {
        ssize_t n = send(fd, bytes + done, size - done, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

void expect_rejected(const std::vector<uint8_t> &bytes,
                     const char *error_fragment)
{
    SocketPair sockets;
    require(write_bytes(sockets.writer(), bytes.data(), bytes.size()),
            "cannot write test message");
    require(shutdown(sockets.writer(), SHUT_WR) == 0, "shutdown failed");

    CtrlMsg result;
    require(!read_ctrl_msg(sockets.reader(), result, 100),
            "invalid message was accepted");
    require(result.error.find(error_fragment) != std::string::npos,
            "unexpected rejection reason");
}

void valid_message()
{
    SocketPair sockets;
    const auto bytes = message();
    require(write_bytes(sockets.writer(), bytes.data(), bytes.size()),
            "cannot write test message");

    CtrlMsg result;
    require(read_ctrl_msg(sockets.reader(), result, 100),
            "valid message was rejected");
    require(result.raw == bytes, "message bytes changed");
    require(result.error.empty(), "successful read retained an error");
}

void consecutive_messages()
{
    SocketPair sockets;
    const auto bytes = message();
    for (int i = 0; i < 2; ++i)
        require(write_bytes(sockets.writer(), bytes.data(), bytes.size()),
                "cannot write test message");

    for (int i = 0; i < 2; ++i) {
        CtrlMsg result;
        require(read_ctrl_msg(sockets.reader(), result, 100),
                "consecutive message was rejected");
        require(result.raw == bytes, "message boundary was lost");
    }
}

void fragmented_message()
{
    SocketPair sockets;
    const auto bytes = message();
    bool write_ok = false;
    std::thread producer([&] {
        write_ok = true;
        for (uint8_t byte : bytes) {
            if (!write_bytes(sockets.writer(), &byte, 1)) {
                write_ok = false;
                break;
            }
        }
        shutdown(sockets.writer(), SHUT_WR);
    });

    CtrlMsg result;
    const bool read_ok = read_ctrl_msg(sockets.reader(), result, 1000);
    producer.join();
    require(write_ok, "cannot write fragmented message");
    require(read_ok, "fragmented message was rejected");
    require(result.raw == bytes, "fragmented message bytes changed");
}

void invalid_cookie()
{
    auto bytes = message();
    wr32(bytes.data() + 4, 0);
    expect_rejected(bytes, "magic cookie");
}

void invalid_message_type()
{
    auto bytes = message();
    wr16(bytes.data() + 2, 2);
    expect_rejected(bytes, "message type");
}

void invalid_reserved()
{
    auto bytes = message();
    wr16(bytes.data() + 10, 1);
    expect_rejected(bytes, "reserved");
}

void invalid_lengths()
{
    auto bytes = message(sizeof(pptp_ctrl_hdr));
    wr16(bytes.data(), sizeof(pptp_ctrl_hdr) - 1);
    expect_rejected(bytes, "bogus length");
    wr16(bytes.data(), 4097);
    expect_rejected(bytes, "length too large");
}

void truncated_messages()
{
    auto bytes = message();
    bytes.resize(sizeof(pptp_ctrl_hdr) - 1);
    expect_rejected(bytes, "header:");
    bytes = message();
    bytes.pop_back();
    expect_rejected(bytes, "body(");
}

void eof_clears_previous_result()
{
    SocketPair sockets;
    require(shutdown(sockets.writer(), SHUT_WR) == 0, "shutdown failed");
    CtrlMsg result;
    result.raw = message();
    result.error = "old error";
    require(!read_ctrl_msg(sockets.reader(), result, 100),
            "EOF was accepted");
    require(result.raw.empty(), "previous message data was retained");
    require(result.error.find("EOF") != std::string::npos,
            "EOF diagnostic is missing");
}

}

int main()
{
    g_loglevel = LOG_ERR;
    struct Test {
        const char *name;
        void (*run)();
    };
    const Test tests[] = {
        {"valid message", valid_message},
        {"consecutive messages", consecutive_messages},
        {"fragmented message", fragmented_message},
        {"invalid cookie", invalid_cookie},
        {"invalid message type", invalid_message_type},
        {"invalid reserved", invalid_reserved},
        {"invalid lengths", invalid_lengths},
        {"truncated messages", truncated_messages},
        {"EOF clears previous result", eof_clears_previous_result},
    };

    int failures = 0;
    for (const auto &test : tests) {
        try {
            test.run();
            std::printf("PASS: %s\n", test.name);
        } catch (const std::exception &e) {
            std::fprintf(stderr, "FAIL: %s: %s\n", test.name, e.what());
            ++failures;
        }
    }
    return failures == 0 ? 0 : 1;
}
