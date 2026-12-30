#include "pppd.h"

#include <cerrno>
#include <cstdio>
#include <cstring>

#include <fcntl.h>
#include <unistd.h>

#include "app_state.h"
#include "logging.h"

bool launch_pppd(const Config &cfg, const char *slave_dev)
{
    bool debug = cfg.pppd_debug || g_loglevel >= LOG_TRACE;
    log_msg(LOG_INFO,
            "starting pppd: user=%s, tty=%s, debug=%s, mppe/ccp=disabled",
            cfg.username.c_str(), slave_dev, debug ? "on" : "off");

    // pppd reads its quoted option from an inherited anonymous pipe, never argv.
    int channel[2];
    if (pipe(channel) < 0) return false;
    std::string option = "password \"";
    for (char c : cfg.password) {
        if (c == '"' || c == '\\') option += '\\';
        option += c;
    }
    option += "\"\n";
    bool sent = write(channel[1], option.data(), option.size()) == (ssize_t)option.size();
    memset_s(option.data(), option.size(), 0, option.size());
    close(channel[1]);
    if (!sent) { close(channel[0]); return false; }
    g_pppd_pid = fork();
    if (g_pppd_pid != 0) close(channel[0]);
    if (g_pppd_pid < 0) {
        log_msg(LOG_ERR, "fork: %s", strerror(errno));
        return false;
    }

    if (g_pppd_pid == 0) {
        if (setsid() < 0) {
            perror("setsid");
            _exit(1);
        }
        if (g_pty_mfd >= 0) close(g_pty_mfd);

        int slave_fd = open(slave_dev, O_RDWR);
        if (slave_fd < 0) {
            perror("open slave pty");
            _exit(1);
        }
        if (dup2(slave_fd, STDIN_FILENO) < 0 ||
            dup2(slave_fd, STDOUT_FILENO) < 0) {
            perror("dup2 slave pty");
            _exit(1);
        }

        // Keep diagnostics separate from the PPP stream on the PTY.
        if (slave_fd > STDERR_FILENO) close(slave_fd);

        if (dup2(channel[0], 3) < 0) _exit(1);
        for (int fd = 4, limit = getdtablesize(); fd < limit; ++fd) close(fd);

        char *args[48];
        int i = 0;
        auto add = [&](const char *s) {
            args[i++] = const_cast<char *>(s);
        };

        add("/usr/sbin/pppd");
        add(slave_dev);
        add("115200");
        add("nodetach");
        add("local");
        add("noipdefault");

        // Authenticate to the server without requiring it to authenticate.
        add("noauth");
        add("refuse-pap");
        add("refuse-chap");
        add("refuse-mschap");

        add("nomppe");
        add("noccp");
        add("nopcomp");
        add("noaccomp");
        add("asyncmap");
        add("0");
        add("lcp-echo-failure");
        add("4");
        add("lcp-echo-interval");
        add("30");
        add("logfd");
        add("2");

        if (cfg.default_route) add("defaultroute");
        if (cfg.use_peerdns) add("usepeerdns");
        if (debug) add("debug");

        add("user");
        add(cfg.username.c_str());
        add("file");
        add("/dev/fd/3");
        args[i] = nullptr;

        execv("/usr/sbin/pppd", args);
        perror("execv pppd");
        _exit(1);
    }

    log_msg(LOG_INFO, "pppd started, pid=%d, tty=%s",
            static_cast<int>(g_pppd_pid), slave_dev);
    return true;
}
