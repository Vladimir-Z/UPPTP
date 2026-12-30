#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>

enum LogLevel {
    LOG_ERR = 0,
    LOG_INFO = 1,
    LOG_DBG = 2,
    LOG_TRACE = 3
};

extern int g_loglevel;
extern FILE *g_log;

void log_msg(int level, const char *fmt, ...);

void hex_dump(int level, const char *prefix,
              const uint8_t *b, size_t len, size_t max_bytes);
