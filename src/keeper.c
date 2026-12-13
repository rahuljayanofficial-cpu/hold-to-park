/* htp-keeper: starts the gateway under its own user ID (never root) and restarts it whenever it dies.
 * The QNX image used here has no SLM, so this does SLM's job for the one non-critical process.
 * The gateway inherits only its log file; it cannot open the root-only directory it was started from.
 * Copyright (c) 2026 the Hold to Park authors. MIT licence, see LICENSE. */
#include "htp.h"
#include <grp.h>
#include <sys/wait.h>

int main(int argc, char **argv)
{
    const char *port = argc > 1 ? argv[1] : "4140";
    FILE *log = fopen(HTP_DIR "/keeper.log", "a");
    if (!log) {
        perror("keeper: log");
        return 1;
    }
    for (unsigned starts = 1;; starts++) {
        int out = open(HTP_DIR "/gateway.log", O_WRONLY | O_CREAT | O_APPEND, 0600);
        pid_t pid = fork();
        if (pid == 0) {
            gid_t g = HTP_GW_UID;
            int nul = open("/dev/null", O_RDONLY);
            if (out != -1) {
                dup2(out, 1);
                dup2(out, 2);
                close(out);
            }
            if (nul != -1) {
                dup2(nul, 0);
                close(nul);
            }
            if (setgroups(1, &g) == -1 || setgid(HTP_GW_UID) == -1 || setuid(HTP_GW_UID) == -1)
                _exit(111);
            if (chdir(HTP_GW_DIR) == -1)
                _exit(112);
            execl(HTP_GW_DIR "/htp-gateway", "htp-gateway", port, (char *)NULL);
            _exit(113);
        }
        if (out != -1)
            close(out);
        if (pid == -1) {
            fprintf(log, "%.3f FORK failed errno=%d\n", htp_ms(htp_now_ns()), errno);
            fflush(log);
            sleep(1);
            continue;
        }
        fprintf(log, "%.3f START gateway pid=%d uid=%d start=%u\n", htp_ms(htp_now_ns()), (int)pid, HTP_GW_UID, starts);
        fflush(log);
        int st = 0;
        while (waitpid(pid, &st, 0) == -1 && errno == EINTR)
            ;
        fprintf(log, "%.3f EXIT gateway pid=%d %s=%d restart_in_ms=200\n", htp_ms(htp_now_ns()), (int)pid,
                WIFSIGNALED(st) ? "signal" : "status", WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st));
        fflush(log);
        usleep(200000);
    }
    return 0;
}
