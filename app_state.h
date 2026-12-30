#pragma once

#include <csignal>
#include <sys/types.h>

extern volatile sig_atomic_t g_running;
extern int g_pty_mfd;
extern pid_t g_pppd_pid;
