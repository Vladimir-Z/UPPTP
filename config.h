#pragma once

#include <string>

#include "logging.h"

struct Config {
    std::string server;
    std::string username;
    std::string password;
    int echo_interval = 30;
    int ctrl_timeout = 15;
    bool default_route = true;
    bool use_peerdns = true;
    bool pppd_debug = false;
    int loglevel = LOG_INFO;
};
