#include "logging.h"

#include <algorithm>
#include <cstdarg>
#include <ctime>
#include <string>

int g_loglevel = LOG_INFO;
FILE *g_log = stderr;

void log_msg(int level, const char *fmt, ...)
{
    if (level > g_loglevel) return;

    const char *tag = level == LOG_ERR ? "ERROR"
                    : level == LOG_INFO ? "INFO"
                    : level == LOG_DBG ? "DEBUG"
                                       : "TRACE";

    char ts[16] = "--:--:--";
    time_t now = time(nullptr);
    struct tm tmv{};
    if (localtime_r(&now, &tmv))
        strftime(ts, sizeof(ts), "%H:%M:%S", &tmv);

    fprintf(g_log, "[%s] %-5s ", ts, tag);

    va_list ap;
    va_start(ap, fmt);
    vfprintf(g_log, fmt, ap);
    va_end(ap);

    fputc('\n', g_log);
    fflush(g_log);
}

void hex_dump(int level, const char *prefix,
              const uint8_t *b, size_t len, size_t max_bytes)
{
    if (level > g_loglevel) return;

    size_t shown = std::min(len, max_bytes);
    char tmp[16];

    for (size_t off = 0; off < shown; off += 16) {
        size_t n = std::min<size_t>(16, shown - off);
        snprintf(tmp, sizeof(tmp), "%04zx  ", off);

        std::string line = tmp;
        std::string ascii;

        for (size_t i = 0; i < 16; ++i) {
            if (i < n) {
                snprintf(tmp, sizeof(tmp), "%02x ", b[off + i]);
                line += tmp;
                ascii.push_back(
                    b[off + i] >= 0x20 && b[off + i] < 0x7f
                        ? static_cast<char>(b[off + i]) : '.');
            } else {
                line += "   ";
            }
            if (i == 7) line += ' ';
        }

        line += " |";
        line += ascii;
        line += '|';
        log_msg(level, "%s %s", prefix, line.c_str());
    }

    if (len > shown)
        log_msg(level, "%s ... %zu more byte(s) suppressed",
                prefix, len - shown);
}
