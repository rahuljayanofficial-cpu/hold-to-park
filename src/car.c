/* htp-car: the simulated car and its actuators (the stand-in for the car's hardware).
 * It takes motion commands only from the supervisor, caps its own speed, and brakes by itself
 * when the supervisor's commands stop or the supervisor's connection goes away.
 * Copyright (c) 2026 the Hold to Park authors. MIT licence, see LICENSE. */
#include "htp.h"

enum { P_TICK = _PULSE_CODE_MINAVAIL };

static htp_ring_t g_ring;
static htp_logger_t g_lg;

typedef union {
    uint16_t type;
    struct _pulse pulse;
    htp_car_cmd_t cmd;
    char raw[64];
} car_msg_t;

int main(void)
{
    name_attach_t *att = name_attach(NULL, HTP_NAME_CAR, 0);
    if (!att) {
        perror("name_attach");
        return 1;
    }
    g_lg.rings[0] = &g_ring;
    g_lg.n = 1;
    if (htp_logger_start(&g_lg, HTP_DIR "/car.log") != 0) {
        perror("log");
        return 1;
    }
    if (htp_prio(HTP_PRIO_CAR) != 0)
        fprintf(stderr, "car: could not set priority %d\n", HTP_PRIO_CAR);

    /* physics tick: a periodic timer pulse into our own channel, at our priority */
    int coid = ConnectAttach(0, 0, att->chid, _NTO_SIDE_CHANNEL, 0);
    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, coid, HTP_PRIO_CAR, P_TICK, 0);
    timer_t tid;
    if (coid == -1 || timer_create(CLOCK_MONOTONIC, &ev, &tid) == -1) {
        perror("timer");
        return 1;
    }
    struct itimerspec its = htp_its(HTP_CAR_TICK_MS * HTP_MS, HTP_CAR_TICK_MS * HTP_MS);
    timer_settime(tid, 0, &its, NULL);

    double x = 0, v = 0; /* metres, metres per second */
    int mode = HTP_MODE_BRAKE, moving = 0, sup_scoid = -1;
    uint32_t target = 0, flags = 0;
    uint64_t last_cmd = 0, last_tick = htp_now_ns(), last_pos = 0;
    htp_log(&g_ring, "CAR up park_mm=%d wall_mm=%d creep_mms=%d brake_mms2=%d cmd_timeout_ms=%u",
            HTP_PARK_MM, HTP_WALL_MM, HTP_CREEP_MMS, HTP_BRAKE_MMS2, HTP_CMD_TIMEOUT_MS);

    for (;;) {
        car_msg_t m;
        struct _msg_info info;
        int rcvid = MsgReceive(att->chid, &m, sizeof m, &info);
        if (rcvid == -1)
            continue;
        uint64_t now = htp_now_ns();

        if (rcvid == 0) {
            if (m.pulse.code == P_TICK) {
                double dt = (double)(now - last_tick) / 1e9;
                last_tick = now;
                int fresh = last_cmd && now - last_cmd <= HTP_CMD_TIMEOUT_MS * HTP_MS;
                if (mode == HTP_MODE_CREEP && !fresh) {
                    mode = HTP_MODE_BRAKE;
                    flags |= HTP_CAR_F_CMD_TIMEOUT;
                    htp_log(&g_ring, "BRAKE reason=command-timeout since_cmd_ms=%.1f", htp_ms(now - last_cmd));
                }
                if (mode == HTP_MODE_CREEP) {
                    double tv = target / 1000.0;
                    if (v < tv) {
                        v += HTP_ACCEL_MMS2 / 1000.0 * dt;
                        if (v > tv)
                            v = tv;
                    } else if (v > tv) {
                        v -= HTP_BRAKE_MMS2 / 1000.0 * dt;
                        if (v < tv)
                            v = tv;
                    }
                } else {
                    v -= HTP_BRAKE_MMS2 / 1000.0 * dt;
                    if (v < 0)
                        v = 0;
                }
                x += v * dt;
                if (x * 1000.0 >= HTP_WALL_MM) {
                    if (v > 0)
                        htp_log(&g_ring, "WALL contact v_mms=%d", (int)(v * 1000));
                    x = HTP_WALL_MM / 1000.0;
                    v = 0;
                    flags |= HTP_CAR_F_WALL;
                }
                if (v > 0 && !moving) {
                    moving = 1;
                    htp_log(&g_ring, "MOVING x_mm=%d", (int)(x * 1000));
                } else if (v == 0 && moving) {
                    moving = 0;
                    htp_log(&g_ring, "STANDSTILL x_mm=%d", (int)(x * 1000));
                }
                if (moving && now - last_pos >= 500 * HTP_MS) {
                    last_pos = now;
                    htp_log(&g_ring, "POS x_mm=%d v_mms=%d", (int)(x * 1000), (int)(v * 1000));
                }
            } else if (m.pulse.code == _PULSE_CODE_DISCONNECT) {
                if (m.pulse.scoid == sup_scoid) {
                    mode = HTP_MODE_BRAKE;
                    flags |= HTP_CAR_F_SUP_LOST;
                    sup_scoid = -1;
                    htp_log(&g_ring, "BRAKE reason=supervisor-gone v_mms=%d", (int)(v * 1000));
                }
                ConnectDetach(m.pulse.scoid);
            }
            continue;
        }
        if (m.type == _IO_CONNECT) {
            MsgReply(rcvid, EOK, NULL, 0);
            continue;
        }
        if (m.type > _IO_BASE && m.type <= _IO_MAX) {
            MsgError(rcvid, ENOSYS);
            continue;
        }
        if (m.type != HTP_MSG_CAR_CMD || info.msglen < (ssize_t)sizeof(htp_car_cmd_t)) {
            MsgError(rcvid, EINVAL);
            continue;
        }
        /* only the supervisor may command motion: the first htp-supervisor to connect owns the car */
        if (sup_scoid == -1 && htp_exe_is(info.pid, "htp-supervisor")) {
            sup_scoid = info.scoid;
            flags &= ~HTP_CAR_F_SUP_LOST;
            htp_log(&g_ring, "SUPERVISOR attached pid=%d", info.pid);
        }
        if (info.scoid != sup_scoid) {
            htp_log(&g_ring, "REFUSED command from pid=%d", info.pid);
            MsgError(rcvid, EPERM);
            continue;
        }
        int nm = m.cmd.mode == HTP_MODE_CREEP ? HTP_MODE_CREEP : HTP_MODE_BRAKE;
        if (nm != mode)
            htp_log(&g_ring, "CMD %s v_mms=%d x_mm=%d", nm == HTP_MODE_CREEP ? "CREEP" : "BRAKE",
                    (int)(v * 1000), (int)(x * 1000));
        mode = nm;
        target = m.cmd.target_mms > HTP_CREEP_MMS ? HTP_CREEP_MMS : m.cmd.target_mms;
        last_cmd = now;
        flags &= ~HTP_CAR_F_CMD_TIMEOUT;
        htp_car_state_t st = {(int32_t)(x * 1000), (int32_t)(v * 1000), (int32_t)(HTP_WALL_MM - x * 1000), flags};
        MsgReply(rcvid, EOK, &st, sizeof st);
    }
    return 0;
}
