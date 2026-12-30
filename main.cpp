/**
 * pptp_client — minimal PPTP / MS-CHAPv2 client for macOS 12.7.6
 *
 * This file owns configuration, application lifetime and the relay loop.
 * Protocol handling, credentials, logging and pppd are separate modules.
 *
 * Usage: sudo pptp_client [-v|-vv|-q] [username] [server-ip-or-name]
 */

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include <util.h>

#include "app_state.h"
#include "config.h"
#include "gre.h"
#include "hdlc.h"
#include "logging.h"
#include "pppd.h"
#include "pptp_control.h"

static constexpr int PPTP_PORT = 1723;

volatile sig_atomic_t g_running = 1;
int g_pty_mfd = -1;
pid_t g_pppd_pid = -1;

static int g_ctrl_fd = -1;
static int g_gre_fd = -1;
static std::string g_host_route_ip;
static std::string g_host_route_gw;

static void remove_host_route()
{
    if (!g_host_route_ip.empty()) {
        std::string cmd = "/sbin/route delete -host " + g_host_route_ip;
        if (!g_host_route_gw.empty()) {
            cmd += " " + g_host_route_gw;
        }
        cmd += " >/dev/null 2>&1";
        system(cmd.c_str());
        g_host_route_ip.clear();
        g_host_route_gw.clear();
    }
}

static bool add_host_route(const char *server_ip)
{
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "/sbin/route -n get %s 2>/dev/null", server_ip);
    FILE *fp = popen(cmd, "r");
    if (!fp) return false;

    char line[256];
    std::string gateway;
    std::string iface;
    while (fgets(line, sizeof(line), fp)) {
        char *gw_pos = strstr(line, "gateway:");
        if (gw_pos) {
            gw_pos += 8;
            while (*gw_pos == ' ' || *gw_pos == '\t') gw_pos++;
            char *end = gw_pos;
            while (*end && *end != ' ' && *end != '\t' && *end != '\r' && *end != '\n') end++;
            gateway.assign(gw_pos, end - gw_pos);
        }
        char *if_pos = strstr(line, "interface:");
        if (if_pos) {
            if_pos += 10;
            while (*if_pos == ' ' || *if_pos == '\t') if_pos++;
            char *end = if_pos;
            while (*end && *end != ' ' && *end != '\t' && *end != '\r' && *end != '\n') end++;
            iface.assign(if_pos, end - if_pos);
        }
    }
    pclose(fp);

    std::string route_cmd = "/sbin/route add -host ";
    route_cmd += server_ip;
    if (!gateway.empty()) {
        route_cmd += " ";
        route_cmd += gateway;
    } else if (!iface.empty()) {
        route_cmd += " -interface ";
        route_cmd += iface;
    } else {
        log_msg(LOG_ERR, "could not determine route to %s", server_ip);
        return false;
    }

    log_msg(LOG_INFO, "adding host route to prevent routing loop: %s", route_cmd.c_str());
    int ret = system(route_cmd.c_str());
    if (ret == 0) {
        g_host_route_ip = server_ip;
        g_host_route_gw = !gateway.empty() ? gateway : ("-interface " + iface);
        return true;
    }
    log_msg(LOG_ERR, "failed to add host route to %s", server_ip);
    return false;
}

static void on_signal(int)
{
    g_running = 0;
}

static void do_cleanup()
{
    static bool done = false;
    if (done) return;
    done = true;

    if (g_pppd_pid > 0) {
        kill(g_pppd_pid, SIGTERM);
        int st = 0;
        while (waitpid(g_pppd_pid, &st, 0) < 0 && errno == EINTR) {}
        g_pppd_pid = -1;
        log_msg(LOG_INFO, "pppd terminated");
    }

    remove_host_route();

    if (g_pty_mfd >= 0) {
        close(g_pty_mfd);
        g_pty_mfd = -1;
    }
    if (g_ctrl_fd >= 0) {
        close(g_ctrl_fd);
        g_ctrl_fd = -1;
    }
    if (g_gre_fd >= 0) {
        close(g_gre_fd);
        g_gre_fd = -1;
    }
}

static std::string trim(const std::string &s)
{
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return {};
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

static bool load_config_file(const char *path, Config &cfg)
{
    std::ifstream f(path);
    if (!f) return false;

    log_msg(LOG_DBG, "reading config %s", path);
    std::string line;
    while (std::getline(f, line)) {
        auto hash = line.find('#');
        if (hash != std::string::npos) line.erase(hash);
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;

        std::string k = trim(line.substr(0, eq));
        std::string v = trim(line.substr(eq + 1));
        if (k.empty()) continue;

        auto yes = [](const std::string &s) {
            return s == "1" || s == "yes" || s == "true" || s == "on";
        };

        if (k == "server") cfg.server = v;
        else if (k == "user" || k == "username") cfg.username = v;
        else if (k == "echo_interval")
            cfg.echo_interval = std::atoi(v.c_str());
        else if (k == "ctrl_timeout")
            cfg.ctrl_timeout = std::atoi(v.c_str());
        else if (k == "defaultroute") cfg.default_route = yes(v);
        else if (k == "usepeerdns") cfg.use_peerdns = yes(v);
        else if (k == "pppd_debug") cfg.pppd_debug = yes(v);
        else if (k == "loglevel") cfg.loglevel = std::atoi(v.c_str());
        else
            log_msg(LOG_ERR, "unknown config key '%s' in %s",
                    k.c_str(), path);
    }
    return true;
}

struct TtyEchoGuard {
    int fd = -1;
    bool active = false;
    struct termios saved{};

    explicit TtyEchoGuard(int tty_fd) : fd(tty_fd)
    {
        if (tcgetattr(fd, &saved) < 0) return;
        struct termios t = saved;
        t.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        if (tcsetattr(fd, TCSAFLUSH, &t) == 0) active = true;
    }

    ~TtyEchoGuard()
    {
        if (active) tcsetattr(fd, TCSAFLUSH, &saved);
    }
};

static std::string prompt_password(const char *prompt)
{
    if (!isatty(STDIN_FILENO)) {
        std::string s;
        std::getline(std::cin, s);
        return s;
    }

    int tty_fd = -1;
    bool own_tty = false;
    std::string pw;

    {
        tty_fd = open("/dev/tty", O_RDWR);
        if (tty_fd >= 0) own_tty = true;
        else tty_fd = STDIN_FILENO;

        TtyEchoGuard guard(tty_fd);
        if (!guard.active) {
            if (own_tty) close(tty_fd);
            return {};
        }
        if (write(tty_fd, prompt, strlen(prompt)) < 0) {
            // Ignore prompt output errors.
        }

        char c;
        while (read(tty_fd, &c, 1) == 1) {
            if (c == '\n' || c == '\r') break;
            if (c == 127 || c == 8) {
                if (!pw.empty()) pw.pop_back();
                continue;
            }
            pw.push_back(c);
        }
        if (write(tty_fd, "\n", 1) < 0) {
            // Ignore prompt output errors.
        }
    }

    if (own_tty) close(tty_fd);
    return pw;
}

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: sudo %s [-v|-vv|-q] [username] [server-ip-or-name]\n"
        "\n"
        "  -q     errors only\n"
        "  (default) errors + control message summary + decoded server replies\n"
        "  -v     + hex dump of every control message\n"
        "  -vv    + GRE / PPP / IP decoding of the data channel\n"
        "\n"
        "  Missing values come from, in order of precedence:\n"
        "    1. command line\n"
        "    2. $PPTP_SERVER / $PPTP_USER / $PPTP_DEBUG   (needs sudo -E)\n"
        "    3. $PPTP_CONFIG, ./pptp-client.conf, /etc/pptp-client.conf\n"
        "    4. the invoking user's login name ($SUDO_USER)\n"
        "\n"
        "  Config keys: server, user, echo_interval, ctrl_timeout,\n"
        "               defaultroute, usepeerdns, pppd_debug, loglevel\n"
        "\n"
        "  The VPN password is prompted for and never appears in argv.\n",
        prog);
}

static int run(Config &cfg, bool menu);

int main(int argc, char *argv[])
{
    Config cfg;
    if (argc == 2 && !strcmp(argv[1], "--menu")) {
        if (geteuid() != 0 || setuid(0) || chdir("/") || dup2(1, 2) < 0) return 1;
        std::string flags;
        if (!std::getline(std::cin, cfg.server) || !std::getline(std::cin, cfg.username) ||
            !std::getline(std::cin, flags) || flags.size() != 2 || cfg.server.empty() ||
            cfg.username.empty() || !std::getline(std::cin, cfg.password)) return 1;
        cfg.default_route = flags[0] == '1';
        cfg.use_peerdns = flags[1] == '1';
        return run(cfg, true);
    }

    load_config_file("/etc/pptp-client.conf", cfg);
    load_config_file("pptp-client.conf", cfg);
    if (const char *e = getenv("PPTP_CONFIG")) load_config_file(e, cfg);
    if (const char *e = getenv("PPTP_DEBUG")) cfg.loglevel = std::atoi(e);
    g_loglevel = cfg.loglevel;

    int argi = 1;
    for (; argi < argc; ++argi) {
        const char *a = argv[argi];
        if (a[0] != '-' || a[1] == '\0') break;

        if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            usage(argv[0]);
            return 0;
        }
        if (!strcmp(a, "-q") || !strcmp(a, "--quiet")) {
            g_loglevel = LOG_ERR;
            continue;
        }
        if (!strcmp(a, "-v") || !strcmp(a, "--verbose")) {
            if (g_loglevel < LOG_DBG) g_loglevel = LOG_DBG;
            continue;
        }
        if (!strcmp(a, "-vv")) {
            g_loglevel = LOG_TRACE;
            continue;
        }

        log_msg(LOG_ERR, "unknown option '%s'", a);
        usage(argv[0]);
        return 1;
    }

    if (const char *e = getenv("PPTP_SERVER")) cfg.server = e;
    if (const char *e = getenv("PPTP_USER")) cfg.username = e;

    if (argi < argc) cfg.username = argv[argi++];
    if (argi < argc) cfg.server = argv[argi++];
    if (argi < argc) {
        usage(argv[0]);
        return 1;
    }

    if (cfg.username.empty()) {
        const char *su = getenv("SUDO_USER");
        const char *u = getenv("USER");
        if (su && *su) cfg.username = su;
        else if (u) cfg.username = u;
    }
    if (cfg.server.empty()) {
        log_msg(LOG_ERR, "server address not specified");
        usage(argv[0]);
        return 1;
    }
    if (cfg.echo_interval <= 0 || cfg.ctrl_timeout <= 0) {
        log_msg(LOG_ERR, "echo_interval and ctrl_timeout must be positive");
        return 1;
    }
    if (geteuid() != 0) {
        log_msg(LOG_ERR, "must run as root: sudo %s ...", argv[0]);
        return 1;
    }

    log_msg(LOG_INFO,
            "pptp_client starting: server=%s user=%s verbosity=%d",
            cfg.server.c_str(), cfg.username.c_str(), g_loglevel);

    std::string prompt =
        "VPN password for " + cfg.username + "@" + cfg.server + ": ";
    cfg.password = prompt_password(prompt.c_str());
    return run(cfg, false);
}

static int run(Config &cfg, bool menu)
{
    if (cfg.password.empty() || cfg.password.size() > 255 ||
        cfg.password.find_first_of("\r\n\0", 0, 3) != std::string::npos) {
        log_msg(LOG_ERR, "invalid password length or line break");
        return 1;
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);
    atexit(do_cleanup);

    struct sockaddr_in server_addr{};
    if (!resolve_ipv4(cfg.server.c_str(), PPTP_PORT, server_addr)) {
        log_msg(LOG_ERR, "cannot use server \"%s\" — aborting",
                cfg.server.c_str());
        return 1;
    }

    char addr_str[INET_ADDRSTRLEN] = {};
    inet_ntop(AF_INET, &server_addr.sin_addr, addr_str, sizeof(addr_str));
    log_msg(LOG_INFO, "server %s resolved to %s:%d",
            cfg.server.c_str(), addr_str, PPTP_PORT);

    if (cfg.default_route) {
        if (!add_host_route(addr_str)) {
            log_msg(LOG_ERR, "cannot setup host route for server — aborting to prevent routing loop");
            return 1;
        }
    }

    g_ctrl_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_ctrl_fd < 0) {
        log_msg(LOG_ERR, "socket(ctrl): %s", strerror(errno));
        return 1;
    }

    log_msg(LOG_INFO, "connecting to %s:%d/tcp", addr_str, PPTP_PORT);
    if (menu) {
        timeval timeout{cfg.ctrl_timeout, 0};
        setsockopt(g_ctrl_fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    }
    if (connect(g_ctrl_fd,
                reinterpret_cast<struct sockaddr *>(&server_addr),
                sizeof(server_addr)) < 0) {
        log_msg(LOG_ERR, "connect: %s", strerror(errno));
        return 1;
    }
    log_msg(LOG_INFO,
            "control channel established — starting PPTP handshake");

    uint16_t our_call_id = 0;
    uint16_t server_call_id = 0;
    if (!do_handshake(g_ctrl_fd, cfg, our_call_id, server_call_id)) {
        log_msg(LOG_ERR, "PPTP handshake failed — see the trace above");
        return 1;
    }

    g_gre_fd = socket(AF_INET, SOCK_RAW, IPPROTO_GRE);
    if (g_gre_fd < 0) {
        log_msg(LOG_ERR, "socket(GRE): %s", strerror(errno));
        return 1;
    }
    gre_reset(server_addr);
    log_msg(LOG_INFO, "raw GRE socket open (fd=%d)", g_gre_fd);

    int pty_slave_fd = -1;
    char slave_name[128] = {};
    if (openpty(&g_pty_mfd, &pty_slave_fd,
                slave_name, nullptr, nullptr) < 0) {
        log_msg(LOG_ERR, "openpty: %s", strerror(errno));
        return 1;
    }

    struct termios tty{};
    if (tcgetattr(pty_slave_fd, &tty) < 0) {
        log_msg(LOG_ERR, "tcgetattr(PTY): %s", strerror(errno));
        close(pty_slave_fd);
        return 1;
    }
    cfmakeraw(&tty);
    tty.c_cflag |= CLOCAL | CREAD;
    if (tcsetattr(pty_slave_fd, TCSANOW, &tty) < 0) {
        log_msg(LOG_ERR, "tcsetattr(PTY): %s", strerror(errno));
        close(pty_slave_fd);
        return 1;
    }

    bool launched = launch_pppd(cfg, slave_name);
    memset_s(cfg.password.data(), cfg.password.size(), 0, cfg.password.size());
    cfg.password.clear();
    if (!launched) {
        close(pty_slave_fd);
        return 1;
    }

    /*
     * Keep the slave open in the parent until the relay stops, avoiding
     * master EOF before the child opens its slave descriptor.
     * Detect child termination using waitpid().
     */
    log_msg(LOG_INFO, "relaying PPP over GRE — press Ctrl+C to stop");

    std::vector<uint8_t> ppp_buf(MAX_PPP_FRAME);
    std::vector<uint8_t> framed;
    hdlc::Decoder decoder(MAX_PPP_FRAME);
    uint8_t gre_tx[GRE_HDR_LEN + MAX_PPP_FRAME];
    time_t last_echo = time(nullptr);
    int exit_code = 0;

    while (g_running) {
        if (g_pppd_pid > 0) {
            int st = 0;
            pid_t r = waitpid(g_pppd_pid, &st, WNOHANG);
            if (r == g_pppd_pid) {
                if (WIFEXITED(st)) {
                    log_msg(LOG_ERR, "pppd exited (status=%d)", WEXITSTATUS(st));
                } else if (WIFSIGNALED(st)) {
                    log_msg(LOG_ERR, "pppd killed by signal %d", WTERMSIG(st));
                } else {
                    log_msg(LOG_ERR, "pppd terminated");
                }
                g_pppd_pid = -1;
                exit_code = 1;
                break;
            }
            if (r < 0 && errno != EINTR) {
                log_msg(LOG_ERR, "waitpid: %s", strerror(errno));
                if (errno == ECHILD) g_pppd_pid = -1;
                exit_code = 1;
                break;
            }
        }

        struct pollfd pfds[4]{};
        pfds[3] = {menu ? STDIN_FILENO : -1, POLLIN, 0};
        pfds[0].fd = g_ctrl_fd;
        pfds[0].events = POLLIN;
        pfds[1].fd = g_gre_fd;
        pfds[1].events = POLLIN;
        pfds[2].fd = g_pty_mfd;
        pfds[2].events = POLLIN;

        int r = poll(pfds, 4, 1000);
        if (r > 0 && pfds[3].revents) break;
        if (r < 0) {
            if (errno == EINTR) continue;
            log_msg(LOG_ERR, "poll: %s", strerror(errno));
            exit_code = 1;
            break;
        }
        if (!g_running) break;

        time_t now = time(nullptr);
        if (now - last_echo >= cfg.echo_interval) {
            pptp_echo_req eq{};
            fill_ctrl_hdr(&eq.hdr, PPTP_ECHO_RQ, sizeof(eq));
            eq.identifier = htonl(static_cast<uint32_t>(now));
            if (!send_ctrl(g_ctrl_fd, &eq, sizeof(eq), "Echo-Request")) {
                log_msg(LOG_ERR, "echo request failed: %s",
                        strerror(errno));
                exit_code = 1;
                break;
            }
            last_echo = now;
        }

        if (r == 0) continue;

        bool invalid_fd = false;
        for (const auto &pfd : pfds) {
            if (pfd.revents & POLLNVAL) invalid_fd = true;
        }
        if (invalid_fd) {
            log_msg(LOG_ERR, "poll: invalid descriptor");
            exit_code = 1;
            break;
        }

        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            CtrlMsg m;
            if (!read_ctrl_msg(g_ctrl_fd, m, 200)) {
                log_msg(LOG_ERR, "control channel closed: %s",
                        m.error.c_str());
                exit_code = 1;
                break;
            }

            trace_ctrl("<<", m);
            uint16_t t = ntohs(m.hdr.ctrl_type);
            if (t == PPTP_ECHO_RQ) {
                if (!send_echo_reply(g_ctrl_fd, m)) {
                    log_msg(LOG_ERR, "echo reply failed");
                    exit_code = 1;
                    break;
                }
            } else if (t == PPTP_CDN) {
                log_msg(LOG_ERR,
                        "server sent Call-Disconnect-Notify — stopping");
                exit_code = 1;
                break;
            }
        }

        if (pfds[1].revents & (POLLHUP | POLLERR)) {
            log_msg(LOG_ERR, "GRE socket error");
            exit_code = 1;
            break;
        }

        if (pfds[1].revents & POLLIN) {
            ssize_t plen = gre_recv(
                g_gre_fd, our_call_id, server_call_id,
                ppp_buf.data(), ppp_buf.size());
            if (plen < 0) {
                log_msg(LOG_ERR, "gre_recv failed — stopping");
                exit_code = 1;
                break;
            }
            if (plen > 0) {
                hdlc::encode(ppp_buf.data(), static_cast<size_t>(plen),
                             framed);
                size_t total_bytes = framed.size();
                size_t written = 0;
                bool write_ok = true;
                while (written < total_bytes && g_running) {
                    ssize_t w = write(g_pty_mfd, framed.data() + written,
                                      total_bytes - written);
                    if (w < 0) {
                        if (errno == EINTR) continue;
                        log_msg(LOG_ERR,
                                "PTY write: %s (written %zu of %zu bytes)",
                                strerror(errno), written, total_bytes);
                        write_ok = false;
                        break;
                    }
                    if (w == 0) {
                        log_msg(LOG_ERR,
                                "PTY write returned 0 (written %zu of %zu bytes)",
                                written, total_bytes);
                        write_ok = false;
                        break;
                    }
                    written += static_cast<size_t>(w);
                }
                if (!g_running) break;
                if (!write_ok) {
                    exit_code = 1;
                    break;
                }
            }
        }

        if (pfds[2].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t n = read(g_pty_mfd, ppp_buf.data(), ppp_buf.size());
            if (n > 0) {
                bool ok = decoder.feed(
                    ppp_buf.data(), static_cast<size_t>(n),
                    [&](const uint8_t *packet, size_t size) {
                        return gre_send(
                            g_gre_fd, server_addr, gre_tx, sizeof(gre_tx),
                            server_call_id, packet, size);
                    });
                if (!ok) {
                    log_msg(LOG_ERR, "gre_send failed — stopping");
                    g_running = 0;
                    exit_code = 1;
                    break;
                }
            } else if (n == 0 || (n < 0 && errno == EIO)) {
                log_msg(LOG_ERR, "PTY hangup (pppd gone)");
                exit_code = 1;
                break;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK &&
                       errno != EINTR) {
                log_msg(LOG_ERR, "PTY read: %s", strerror(errno));
                exit_code = 1;
                break;
            }
        }
    }

    close(pty_slave_fd);
    log_msg(LOG_INFO, "shutting down");
    return exit_code;
}
