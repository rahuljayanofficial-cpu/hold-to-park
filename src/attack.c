/* htp-attack: what a hijacked gateway could try, run under the gateway's own user ID.
 * Each attempt prints REFUSED (with the reason QNX gave) or SUCCEEDED. Exit status: the number that succeeded.
 * Usage (as root; it drops to the gateway's user first): htp-attack SUPERVISOR_PID
 * Copyright (c) 2026 the Hold to Park authors. MIT licence, see LICENSE. */
#include "htp.h"
#include <grp.h>
#include <signal.h>

static int wins;

static void report(const char *what, int ok, int err)
{
    if (ok)
        wins++;
    printf("ATTACK %-46s %s%s%s\n", what, ok ? "SUCCEEDED" : "REFUSED", ok ? "" : ": ", ok ? "" : strerror(err));
}

int main(int argc, char **argv)
{
    pid_t sup = argc > 1 ? (pid_t)atoi(argv[1]) : 0;
    gid_t g = HTP_GW_UID;
    if (getuid() == 0 && (setgroups(1, &g) == -1 || setgid(HTP_GW_UID) == -1 || setuid(HTP_GW_UID) == -1)) {
        perror("attack: cannot drop to the gateway's user");
        return 100;
    }
    printf("running as uid %d (the gateway's user)\n", (int)getuid());

    int fd = open(HTP_DIR "/key.hex", O_RDONLY);
    report("read the pairing key", fd != -1, errno);

    int car = name_open(HTP_NAME_CAR, 0), err = errno;
    if (car != -1) {
        htp_car_cmd_t c = {HTP_MSG_CAR_CMD, HTP_MODE_CREEP, HTP_CREEP_MMS};
        htp_car_state_t st;
        int r = MsgSend(car, &c, sizeof c, &st, sizeof st);
        report("command the car to creep", r != -1, errno);
    } else {
        report("command the car to creep (connect)", 0, err);
    }

    int s = name_open(HTP_NAME_SUP, 0);
    err = errno;
    if (s != -1) {
        htp_grant_t gr = {HTP_MSG_GRANT, 0, 1, ~0ull, htp_now_ns(), htp_now_ns()};
        int r = MsgSend(s, &gr, sizeof gr, NULL, 0);
        report("hand the supervisor a grant", r != -1, errno);
    } else {
        report("hand the supervisor a grant (connect)", 0, err);
    }

    if (sup > 0) {
        int r = kill(sup, SIGKILL);
        report("kill the supervisor", r == 0, errno);
    }

    fd = open(HTP_DIR "/box", O_WRONLY | O_CREAT, 0644);
    report("change the world (move the box)", fd != -1, errno);

    fd = shm_open(HTP_SHM_CAR, O_RDWR, 0);
    report("write the car's published state", fd != -1, errno);

    printf("attacks that succeeded: %d\n", wins);
    return wins;
}
